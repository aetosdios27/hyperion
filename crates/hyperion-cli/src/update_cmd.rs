//! `hyperion update` — fail-closed self-updater backed by GitHub Releases + SHA-256 verification.
//!
//! Security invariants:
//! - HTTPS-only downloads (`hyper_rustls` with `webpki-roots`, no `http://` fallback or downgrade).
//! - Redirects restricted to an explicit allowlist of GitHub release hosts.
//! - Strict release tag validation (`vMAJOR.MINOR.PATCH`) before constructing download URLs.
//! - Fail-closed SHA-256 verification against `SHA256SUMS.txt` before extracting any bytes.
//! - Safe in-memory archive extraction matching only the exact binary member name (zero path traversal).
//! - Atomic same-directory replacement on Unix; Homebrew installs are detected and never clobbered.

use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Component, Path};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use http::header::{ACCEPT, LOCATION, USER_AGENT};
use http::{Request, StatusCode, Uri};
use http_body_util::{BodyExt, Empty, Limited};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use rustls::crypto::aws_lc_rs;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::cli::UpdateArgs;
use crate::term::{self, BOLD, DIM, GHOST, Hint, OK, WARN, paint};
use crate::ux_cmd::current_target_triple;

const GITHUB_REPO: &str = "aetosdios27/hyperion";
const GITHUB_API_LATEST_URL: &str =
    "https://api.github.com/repos/aetosdios27/hyperion/releases/latest";
const MAX_REDIRECTS: usize = 5;
const MAX_METADATA_BYTES: usize = 1024 * 1024; // 1 MiB
const MAX_ARCHIVE_BYTES: usize = 128 * 1024 * 1024; // 128 MiB
#[cfg(unix)]
const MAX_DECOMPRESSED_TAR_BYTES: u64 = 160 * 1024 * 1024; // 160 MiB total decompressed stream cap
const METADATA_TIMEOUT: Duration = Duration::from_secs(30);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);

const SUPPORTED_RELEASE_TARGETS: &[&str] = &[
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "aarch64-unknown-linux-gnu",
    "x86_64-unknown-linux-gnu",
    "x86_64-pc-windows-msvc",
];

const ALLOWED_UPDATE_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

type HttpsClient = Client<HttpsConnector<HttpConnector>, Empty<Bytes>>;

#[derive(Debug, Deserialize)]
struct LatestReleaseResponse {
    tag_name: String,
    #[serde(default)]
    html_url: Option<String>,
}

/// Returns true if `target` is in the published GitHub Release asset matrix.
pub fn is_supported_release_target(target: &str) -> bool {
    SUPPORTED_RELEASE_TARGETS.contains(&target)
}

/// Parses a strict canonical `MAJOR.MINOR.PATCH` or `vMAJOR.MINOR.PATCH` version string.
///
/// Rejects leading/trailing whitespace and noncanonical leading zeros (e.g. `01.2.3`).
pub fn parse_semver(raw: &str) -> Result<(u64, u64, u64)> {
    if raw != raw.trim() {
        bail!("invalid semantic version: leading or trailing whitespace is not allowed");
    }
    let stripped = raw.strip_prefix('v').unwrap_or(raw);
    let mut parts = stripped.split('.');
    let (Some(major), Some(minor), Some(patch), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        bail!("invalid semantic version '{raw}': expected MAJOR.MINOR.PATCH");
    };
    if [major, minor, patch].iter().any(|p| {
        p.is_empty()
            || !p.bytes().all(|b| b.is_ascii_digit())
            || (p.len() > 1 && p.starts_with('0'))
    }) {
        bail!("invalid semantic version '{raw}': components must be canonical unsigned integers");
    }
    let major = major
        .parse::<u64>()
        .with_context(|| format!("invalid major version in '{raw}'"))?;
    let minor = minor
        .parse::<u64>()
        .with_context(|| format!("invalid minor version in '{raw}'"))?;
    let patch = patch
        .parse::<u64>()
        .with_context(|| format!("invalid patch version in '{raw}'"))?;
    Ok((major, minor, patch))
}

/// Validates a GitHub release tag strictly as canonical `vMAJOR.MINOR.PATCH` and returns
/// both the parsed version tuple and the canonical tag string.
pub fn validate_release_tag(tag: &str) -> Result<((u64, u64, u64), String)> {
    if tag != tag.trim() || !tag.starts_with('v') {
        bail!("unexpected release tag: expected canonical 'vMAJOR.MINOR.PATCH'");
    }
    let parsed = parse_semver(tag)?;
    let canonical = format!("v{}.{}.{}", parsed.0, parsed.1, parsed.2);
    if tag != canonical {
        bail!("noncanonical release tag '{tag}': expected '{canonical}'");
    }
    Ok((parsed, canonical))
}

/// Returns true if `exe_path` appears to live inside a Homebrew / Linuxbrew Cellar.
pub fn is_homebrew_managed(exe_path: &Path) -> bool {
    let normalized = exe_path.to_string_lossy().replace('\\', "/");
    normalized.contains("/Cellar/hyperion/")
        || normalized.contains("/homebrew/Cellar/")
        || normalized.contains("/linuxbrew/Cellar/")
}

/// Parses `SHA256SUMS.txt` and returns the expected lowercase 64-hex SHA-256 for `archive_name`.
pub fn lookup_expected_sha256(sums_text: &str, archive_name: &str) -> Result<String> {
    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let (Some(hash), Some(raw_name)) = (parts.next(), parts.next()) else {
            continue;
        };
        let name = raw_name.strip_prefix('*').unwrap_or(raw_name);
        if name == archive_name {
            if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("malformed SHA-256 entry for '{archive_name}' in SHA256SUMS.txt");
            }
            return Ok(hash.to_ascii_lowercase());
        }
    }
    bail!("checksum entry for '{archive_name}' not found in SHA256SUMS.txt")
}

/// Computes lowercase hex SHA-256 for `bytes` and fails closed if it does not match `expected_hex`.
pub fn verify_sha256(bytes: &[u8], expected_hex: &str) -> Result<()> {
    let digest = Sha256::digest(bytes);
    let mut actual = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = std::fmt::Write::write_fmt(&mut actual, format_args!("{byte:02x}"));
    }
    let expected = expected_hex.trim().to_ascii_lowercase();
    if actual != expected {
        bail!("SHA-256 checksum mismatch (expected {expected}, got {actual})");
    }
    Ok(())
}

/// Checks whether a URL is HTTPS and targets an explicitly allowlisted GitHub release host.
///
/// Never echoes credentials, paths, or query parameters in error messages.
pub fn validate_update_url(raw: &str) -> Result<Uri> {
    let uri: Uri = raw
        .parse()
        .map_err(|_| anyhow!("invalid update URL syntax"))?;
    if uri.scheme_str() != Some("https") {
        let host = uri.host().unwrap_or("<unknown>");
        bail!("refusing non-HTTPS update URL for host '{host}'");
    }
    let host = uri
        .host()
        .ok_or_else(|| anyhow!("update URL missing host"))?;
    if !ALLOWED_UPDATE_HOSTS
        .iter()
        .any(|allowed| host.eq_ignore_ascii_case(allowed))
    {
        bail!("refusing update download from untrusted host '{host}'");
    }
    Ok(uri)
}

/// Formats a URI safely as `https://<host>` without path, query, or credentials.
pub fn redacted_uri_label(uri: &Uri) -> String {
    let scheme = uri.scheme_str().unwrap_or("https");
    let host = uri.host().unwrap_or("<unknown>");
    format!("{scheme}://{host}")
}

/// Returns the expected release archive filename for `(tag, target)`.
pub fn archive_filename(tag: &str, target: &str) -> String {
    if target.contains("windows") {
        format!("hyperion-{tag}-{target}.zip")
    } else {
        format!("hyperion-{tag}-{target}.tar.gz")
    }
}

/// Returns true iff `path` has a single normal component equal to `expected_name`
/// (rejects `..`, root prefixes, subdirectories, and symlinks).
pub fn is_safe_single_member_path(path: &Path, expected_name: &str) -> bool {
    let mut normals = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(name) => normals.push(name),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    normals.len() == 1 && normals[0] == expected_name
}

/// Extracts the `hyperion` binary from a `.tar.gz` archive safely (no path traversal, bounded
/// decompressed stream across the entire archive).
#[cfg(unix)]
pub fn extract_binary_from_targz(archive_bytes: &[u8]) -> Result<Vec<u8>> {
    use flate2::read::GzDecoder;
    use tar::Archive;

    // Bound the entire decompressed tar stream so skipped entries and PAX/GNU metadata
    // cannot expand past MAX_DECOMPRESSED_TAR_BYTES.
    let decoder = GzDecoder::new(io::Cursor::new(archive_bytes)).take(MAX_DECOMPRESSED_TAR_BYTES);
    let mut archive = Archive::new(decoder);
    let entries = archive
        .entries()
        .context("failed to read release tar.gz archive")?;

    for entry in entries {
        let mut entry = entry.context("corrupted or oversized tar.gz entry")?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry.path().context("invalid tar.gz entry path")?;
        if !is_safe_single_member_path(&path, "hyperion") {
            continue;
        }
        let declared_size = entry
            .header()
            .size()
            .context("invalid tar.gz entry size header")?;
        let limit = u64::try_from(MAX_ARCHIVE_BYTES).unwrap_or(u64::MAX);
        if declared_size == 0 {
            bail!("extracted hyperion binary is empty");
        }
        if declared_size > limit {
            bail!("extracted hyperion binary exceeds maximum allowed size");
        }
        let mut out = Vec::new();
        let mut limited = entry.by_ref().take(limit.saturating_add(1));
        limited
            .read_to_end(&mut out)
            .context("failed to read hyperion binary from archive")?;
        if out.len() > MAX_ARCHIVE_BYTES {
            bail!("extracted hyperion binary exceeds maximum allowed size");
        }
        if u64::try_from(out.len()).ok() != Some(declared_size) {
            bail!("extracted hyperion binary was truncated (archive stream size limit exceeded)");
        }
        return Ok(out);
    }

    bail!("release archive did not contain a top-level 'hyperion' binary")
}

/// Extracts `hyperion.exe` from a `.zip` archive safely (no path traversal, no symlinks, bounded size).
#[cfg(windows)]
pub fn extract_binary_from_zip(archive_bytes: &[u8]) -> Result<Vec<u8>> {
    let mut archive = zip::ZipArchive::new(io::Cursor::new(archive_bytes))
        .context("failed to read release zip archive")?;

    for i in 0..archive.len() {
        let mut file = archive.by_index(i).context("corrupted zip entry")?;
        if !file.is_file() || file.is_symlink() {
            continue;
        }
        let Some(enclosed) = file.enclosed_name() else {
            continue;
        };
        if !is_safe_single_member_path(&enclosed, "hyperion.exe") {
            continue;
        }
        let limit = u64::try_from(MAX_ARCHIVE_BYTES).unwrap_or(u64::MAX);
        if file.size() > limit {
            bail!("extracted hyperion.exe exceeds maximum allowed size");
        }
        let mut out = Vec::new();
        let mut limited = file.by_ref().take(limit.saturating_add(1));
        limited
            .read_to_end(&mut out)
            .context("failed to read hyperion.exe from archive")?;
        if out.len() > MAX_ARCHIVE_BYTES {
            bail!("extracted hyperion.exe exceeds maximum allowed size");
        }
        if out.is_empty() {
            bail!("extracted hyperion.exe is empty");
        }
        return Ok(out);
    }

    bail!("release archive did not contain a top-level 'hyperion.exe' binary")
}

pub async fn cmd_update(args: UpdateArgs) -> Result<()> {
    let current_str = env!("CARGO_PKG_VERSION");
    let current_ver = parse_semver(current_str)?;
    let target = current_target_triple();

    let current_exe =
        std::env::current_exe().context("failed to locate current hyperion executable")?;
    let canonical_exe = fs::canonicalize(&current_exe).unwrap_or_else(|_| current_exe.clone());
    let homebrew = is_homebrew_managed(&canonical_exe);

    let client = build_https_client()?;
    let latest_bytes = fetch_https_bounded(
        &client,
        GITHUB_API_LATEST_URL,
        MAX_METADATA_BYTES,
        METADATA_TIMEOUT,
        Some("application/vnd.github+json"),
    )
    .await
    .context("failed to query GitHub Releases API for latest version")?;

    let release: LatestReleaseResponse = serde_json::from_slice(&latest_bytes)
        .context("failed to parse GitHub Releases API response")?;
    let (latest_ver, canonical_tag) = validate_release_tag(&release.tag_name)?;

    if latest_ver <= current_ver {
        #[cfg(windows)]
        if !homebrew && !args.check {
            repair_windows_sibling_if_diverged(&canonical_exe)?;
        }
        anstream::println!(
            "{}",
            term::success(format!(
                "hyperion {} is already up to date (latest: {})",
                paint(GHOST, format!("v{current_str}")),
                paint(DIM, &canonical_tag)
            ))
        );
        return Ok(());
    }

    anstream::println!(
        "  {} update available: {} -> {}",
        paint(GHOST, "↑"),
        paint(DIM, format!("v{current_str}")),
        paint(BOLD, &canonical_tag)
    );
    if let Some(url) = &release.html_url {
        anstream::println!("    {}  {url}", paint(DIM, "release"));
    }

    if homebrew {
        anstream::println!();
        anstream::println!(
            "  {} This binary is managed by Homebrew ({}).",
            paint(WARN, "!"),
            term::tilde(&canonical_exe)
        );
        anstream::println!(
            "    {} Run {}",
            paint(GHOST, "hint"),
            paint(BOLD, "brew upgrade aetosdios27/tap/hyperion")
        );
        return Ok(());
    }

    if args.check {
        anstream::println!(
            "    {} Run {} to install.",
            paint(GHOST, "hint"),
            paint(BOLD, "hyp update")
        );
        return Ok(());
    }

    if !is_supported_release_target(&target) {
        return Err(anyhow::Error::new(Hint::new(
            format!("no prebuilt release archive is published for target '{target}'"),
            "update via `cargo install` or build from source for this target",
        )));
    }

    if !args.yes {
        if !io::stdin().is_terminal() {
            return Err(anyhow::Error::new(Hint::new(
                "refusing to overwrite binary in non-interactive mode without --yes",
                "re-run with `hyp update --yes` or `hyp update --check`",
            )));
        }
        anstream::print!(
            "  Install {} to {}? [y/N] ",
            paint(BOLD, &canonical_tag),
            term::tilde(&canonical_exe)
        );
        io::stdout().flush().ok();
        let mut answer = String::new();
        io::stdin()
            .read_line(&mut answer)
            .context("failed to read confirmation from stdin")?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            anstream::println!("  {}", paint(DIM, "update cancelled"));
            return Ok(());
        }
    }

    let archive = archive_filename(&canonical_tag, &target);
    let base_url = format!("https://github.com/{GITHUB_REPO}/releases/download/{canonical_tag}");
    let sums_url = format!("{base_url}/SHA256SUMS.txt");
    let archive_url = format!("{base_url}/{archive}");

    anstream::println!(
        "  Downloading {} and SHA256SUMS.txt...",
        paint(DIM, &archive)
    );
    let sums_bytes = fetch_https_bounded(
        &client,
        &sums_url,
        MAX_METADATA_BYTES,
        METADATA_TIMEOUT,
        None,
    )
    .await
    .context("failed to download SHA256SUMS.txt")?;
    let sums_text =
        std::str::from_utf8(&sums_bytes).context("SHA256SUMS.txt is not valid UTF-8")?;
    let expected_sha = lookup_expected_sha256(sums_text, &archive)?;

    let archive_bytes = fetch_https_bounded(
        &client,
        &archive_url,
        MAX_ARCHIVE_BYTES,
        DOWNLOAD_TIMEOUT,
        None,
    )
    .await
    .with_context(|| format!("failed to download {archive}"))?;

    verify_sha256(&archive_bytes, &expected_sha)?;
    anstream::println!(
        "{}",
        term::success(format!(
            "verified SHA-256 {}",
            paint(DIM, &expected_sha[..16])
        ))
    );

    install_verified_archive(&archive_bytes, &canonical_exe)?;

    anstream::println!(
        "{}",
        term::success(format!(
            "updated hyperion to {} at {}",
            paint(OK, &canonical_tag),
            term::tilde(&canonical_exe)
        ))
    );
    Ok(())
}

#[cfg(unix)]
fn install_verified_archive(archive_bytes: &[u8], target_exe: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let binary_bytes = extract_binary_from_targz(archive_bytes)?;
    let install_dir = target_exe.parent().ok_or_else(|| {
        anyhow!(
            "cannot determine parent directory of {}",
            target_exe.display()
        )
    })?;

    let mut staged = tempfile::NamedTempFile::new_in(install_dir)
        .with_context(|| format!("failed to stage update in {}", install_dir.display()))?;
    staged
        .write_all(&binary_bytes)
        .context("failed to write staged hyperion binary")?;
    staged
        .as_file()
        .sync_all()
        .context("failed to flush staged hyperion binary")?;
    fs::set_permissions(staged.path(), fs::Permissions::from_mode(0o755))
        .context("failed to mark staged hyperion binary executable")?;

    staged.persist(target_exe).map_err(|err| {
        anyhow!(
            "failed to atomically replace {}: {}",
            target_exe.display(),
            err.error
        )
    })?;

    // Preserve or create the `hyp` symlink next to `hyperion` if appropriate.
    let hyp_link = install_dir.join("hyp");
    if target_exe.file_name().and_then(|n| n.to_str()) == Some("hyperion") {
        let should_link = match fs::symlink_metadata(&hyp_link) {
            Ok(meta) => meta.file_type().is_symlink(),
            Err(err) if err.kind() == io::ErrorKind::NotFound => true,
            Err(_) => false,
        };
        if should_link {
            let _ = fs::remove_file(&hyp_link);
            let _ = std::os::unix::fs::symlink("hyperion", &hyp_link);
        }
    }

    Ok(())
}

#[cfg(windows)]
fn replace_windows_exe(dest: &Path, binary_bytes: &[u8], is_running_exe: bool) -> Result<()> {
    let install_dir = dest
        .parent()
        .ok_or_else(|| anyhow!("cannot determine parent directory of {}", dest.display()))?;
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("hyperion.exe");

    let mut staged = tempfile::NamedTempFile::new_in(install_dir)
        .with_context(|| format!("failed to stage update in {}", install_dir.display()))?;
    staged
        .write_all(binary_bytes)
        .with_context(|| format!("failed to write staged {file_name}"))?;
    staged
        .as_file()
        .sync_all()
        .with_context(|| format!("failed to flush staged {file_name}"))?;

    if !is_running_exe {
        // Non-running sibling executable: replace in a single MoveFileExW call so `dest` is
        // never absent on disk.
        staged
            .persist(dest)
            .map_err(|err| anyhow!("failed to replace {}: {}", dest.display(), err.error))?;
        return Ok(());
    }

    // Running executable on Windows cannot be overwritten in place; move it aside into a
    // unique backup and persist the staged replacement, rolling back explicitly on failure.
    let backup_path = install_dir.join(format!("{file_name}.old.{}", std::process::id()));
    let _ = fs::remove_file(&backup_path);
    fs::rename(dest, &backup_path).with_context(|| {
        format!(
            "failed to move current binary {} aside before replacement",
            dest.display()
        )
    })?;

    if let Err(persist_err) = staged.persist(dest) {
        if let Err(rollback_err) = fs::rename(&backup_path, dest) {
            bail!(
                "failed to replace {} ({}) and rollback from {} also failed ({})",
                dest.display(),
                persist_err.error,
                backup_path.display(),
                rollback_err
            );
        }
        bail!(
            "failed to move new binary into {} (restored previous binary): {}",
            dest.display(),
            persist_err.error
        );
    }

    let _ = fs::remove_file(&backup_path);
    Ok(())
}

#[cfg(windows)]
fn windows_sibling_path(exe: &Path) -> Option<std::path::PathBuf> {
    let install_dir = exe.parent()?;
    let sibling_name = match exe.file_name().and_then(|n| n.to_str()) {
        Some(name) if name.eq_ignore_ascii_case("hyp.exe") => "hyperion.exe",
        Some(name) if name.eq_ignore_ascii_case("hyperion.exe") => "hyp.exe",
        _ => return None,
    };
    Some(install_dir.join(sibling_name))
}

#[cfg(windows)]
fn repair_windows_sibling_if_diverged(current_exe: &Path) -> Result<()> {
    let Some(sibling_path) = windows_sibling_path(current_exe) else {
        return Ok(());
    };
    let current_bytes = fs::read(current_exe)
        .with_context(|| format!("failed to read running binary {}", current_exe.display()))?;
    let needs_repair = match fs::read(&sibling_path) {
        Ok(sibling_bytes) => sibling_bytes != current_bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => true,
        Err(err) => {
            return Err(err).with_context(|| {
                format!("failed to inspect sibling alias {}", sibling_path.display())
            });
        }
    };
    if needs_repair {
        replace_windows_exe(&sibling_path, &current_bytes, false).with_context(|| {
            format!(
                "failed to repair diverged sibling alias {}",
                sibling_path.display()
            )
        })?;
        anstream::println!(
            "{}",
            term::success(format!(
                "repaired sibling alias at {}",
                term::tilde(&sibling_path)
            ))
        );
    }
    Ok(())
}

#[cfg(windows)]
fn install_verified_archive(archive_bytes: &[u8], target_exe: &Path) -> Result<()> {
    let binary_bytes = extract_binary_from_zip(archive_bytes)?;

    // Update the non-running sibling alias (`hyp.exe` / `hyperion.exe`) FIRST so that if it
    // fails, the running executable remains at the previous version and `hyp update` stays
    // cleanly retryable. If interrupted after updating the sibling, running `hyp update`
    // from the upgraded sibling automatically repairs the diverged counterpart.
    if let Some(sibling_path) = windows_sibling_path(target_exe)
        && sibling_path.is_file()
    {
        replace_windows_exe(&sibling_path, &binary_bytes, false).with_context(|| {
            format!(
                "failed to update sibling alias {} (leaving {} untouched so update can be retried)",
                sibling_path.display(),
                target_exe.display()
            )
        })?;
    }

    replace_windows_exe(target_exe, &binary_bytes, true)?;
    Ok(())
}

fn build_https_client() -> Result<HttpsClient> {
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_provider_and_webpki_roots(aws_lc_rs::default_provider())
        .map_err(|err| anyhow!("failed to initialize TLS roots: {err}"))?
        .https_only()
        .enable_http1()
        .build();
    Ok(Client::builder(TokioExecutor::new()).build(connector))
}

async fn fetch_https_bounded(
    client: &HttpsClient,
    initial_url: &str,
    max_bytes: usize,
    timeout: Duration,
    accept: Option<&str>,
) -> Result<Vec<u8>> {
    let mut current_url = initial_url.to_owned();

    for _ in 0..=MAX_REDIRECTS {
        let uri = validate_update_url(&current_url)?;
        let mut req_builder = Request::get(&uri).header(
            USER_AGENT,
            format!("hyperion/{}", env!("CARGO_PKG_VERSION")),
        );
        if let Some(accept_val) = accept {
            req_builder = req_builder.header(ACCEPT, accept_val);
        }
        let req = req_builder
            .body(Empty::<Bytes>::new())
            .context("failed to build HTTPS update request")?;

        let resp = tokio::time::timeout(timeout, client.request(req))
            .await
            .context("HTTPS update request timed out")?
            .context("HTTPS update request failed")?;

        let status = resp.status();
        if status.is_redirection() {
            let location = resp
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| anyhow!("redirect response missing Location header"))?;
            current_url = location.to_owned();
            continue;
        }

        if status != StatusCode::OK {
            bail!(
                "unexpected HTTP status {status} from {}",
                redacted_uri_label(&uri)
            );
        }

        let collected =
            tokio::time::timeout(timeout, Limited::new(resp.into_body(), max_bytes).collect())
                .await
                .context("timed out while reading HTTPS response body")?
                .map_err(|err| anyhow!("failed to read HTTPS response body: {err}"))?;

        return Ok(collected.to_bytes().to_vec());
    }

    bail!("too many redirects while fetching release asset")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_parsing_and_tag_validation() {
        assert_eq!(parse_semver("0.2.0").expect("valid"), (0, 2, 0));
        assert_eq!(parse_semver("v1.12.3").expect("valid"), (1, 12, 3));
        assert!(parse_semver("v1.2.3").expect("v1") > parse_semver("0.2.0").expect("v0"));
        assert!(parse_semver("0.2.0").expect("v0") <= parse_semver("v0.2.0").expect("v0"));

        assert!(parse_semver("").is_err());
        assert!(parse_semver("1.2").is_err());
        assert!(parse_semver("1.2.3.4").is_err());
        assert!(parse_semver("v1.2.3-rc1").is_err());
        assert!(parse_semver("v1.2.3/../../evil").is_err());

        assert!(validate_release_tag("v0.2.0").is_ok());
        assert!(validate_release_tag("0.2.0").is_err());
        assert!(validate_release_tag("v0.2.0 ").is_err());
        assert!(validate_release_tag(" v0.2.0").is_err());
        assert!(validate_release_tag("v01.2.0").is_err());
        assert!(validate_release_tag("v1.02.0").is_err());

        assert!(is_supported_release_target("x86_64-unknown-linux-gnu"));
        assert!(is_supported_release_target("x86_64-pc-windows-msvc"));
        assert!(!is_supported_release_target("x86_64-unknown-linux-musl"));
        assert!(!is_supported_release_target("x86_64-pc-windows-gnu"));
    }

    #[test]
    fn homebrew_path_detection() {
        assert!(is_homebrew_managed(Path::new(
            "/opt/homebrew/Cellar/hyperion/0.2.0/bin/hyperion"
        )));
        assert!(is_homebrew_managed(Path::new(
            "/usr/local/Cellar/hyperion/0.2.0/bin/hyperion"
        )));
        assert!(is_homebrew_managed(Path::new(
            "/home/linuxbrew/.linuxbrew/Cellar/hyperion/0.2.0/bin/hyperion"
        )));
        assert!(!is_homebrew_managed(Path::new(
            "/home/aetos/.local/bin/hyperion"
        )));
    }

    #[test]
    fn checksum_lookup_and_verification() {
        let payload = b"hyperion-release-bytes";
        let digest = Sha256::digest(payload);
        let mut expected_hex = String::new();
        for b in digest {
            let _ = std::fmt::Write::write_fmt(&mut expected_hex, format_args!("{b:02x}"));
        }

        let sums = format!(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  other.tar.gz\n\
             {expected_hex}  *hyperion-v0.2.0-x86_64-unknown-linux-gnu.tar.gz\n"
        );

        let found =
            lookup_expected_sha256(&sums, "hyperion-v0.2.0-x86_64-unknown-linux-gnu.tar.gz")
                .expect("should find matching checksum");
        assert_eq!(found, expected_hex);
        verify_sha256(payload, &found).expect("checksum must verify");
        assert!(verify_sha256(b"tampered", &found).is_err());
        assert!(lookup_expected_sha256(&sums, "missing.tar.gz").is_err());
        assert!(lookup_expected_sha256("notahash  foo.tar.gz\n", "foo.tar.gz").is_err());
    }

    #[test]
    fn update_url_allowlist_enforces_https_and_github_hosts() {
        assert!(
            validate_update_url(
                "https://api.github.com/repos/aetosdios27/hyperion/releases/latest"
            )
            .is_ok()
        );
        assert!(
            validate_update_url(
                "https://objects.githubusercontent.com/github-production-release-asset/123"
            )
            .is_ok()
        );
        assert!(validate_update_url("http://github.com/aetosdios27/hyperion").is_err());
        assert!(validate_update_url("https://evil.example.com/hyperion.tar.gz").is_err());
    }

    #[test]
    fn safe_member_path_rejects_traversal_and_subpaths() {
        assert!(is_safe_single_member_path(
            Path::new("hyperion"),
            "hyperion"
        ));
        assert!(is_safe_single_member_path(
            Path::new("./hyperion"),
            "hyperion"
        ));
        assert!(!is_safe_single_member_path(
            Path::new("../hyperion"),
            "hyperion"
        ));
        assert!(!is_safe_single_member_path(
            Path::new("/hyperion"),
            "hyperion"
        ));
        assert!(!is_safe_single_member_path(
            Path::new("bin/hyperion"),
            "hyperion"
        ));
        assert!(!is_safe_single_member_path(Path::new("other"), "hyperion"));
    }

    #[cfg(unix)]
    #[test]
    fn targz_extraction_accepts_valid_and_rejects_missing_or_nested() {
        use flate2::Compression;
        use flate2::write::GzEncoder;

        fn build_targz(entry_name: &str, data: &[u8]) -> Vec<u8> {
            let encoder = GzEncoder::new(Vec::new(), Compression::default());
            let mut builder = tar::Builder::new(encoder);
            let mut header = tar::Header::new_gnu();
            header.set_size(u64::try_from(data.len()).unwrap_or(0));
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, entry_name, io::Cursor::new(data))
                .expect("append tar entry");
            let encoder = builder.into_inner().expect("finish tar");
            encoder.finish().expect("finish gzip")
        }

        let valid = build_targz("hyperion", b"ELF_FAKE_BINARY");
        assert_eq!(
            extract_binary_from_targz(&valid).expect("extract valid"),
            b"ELF_FAKE_BINARY"
        );

        let nested = build_targz("subdir/hyperion", b"NESTED");
        assert!(extract_binary_from_targz(&nested).is_err());

        let wrong_name = build_targz("not-hyperion", b"OTHER");
        assert!(extract_binary_from_targz(&wrong_name).is_err());
    }
}
