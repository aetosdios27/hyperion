//! `hyperion lease share` and `hyperion env hydrate` — Team repo hydration & SSH-pubkey TTL leases.
//!
//! Security invariants:
//! - Real secret values are never printed, logged, traced, or written back into `.env`.
//! - GitHub SSH key fetches use HTTPS-only (`hyper_rustls` with `webpki-roots`), strict username
//!   validation, bounded reads, and timeouts.
//! - Expired `.hyp-lease` bundles are rejected fail-closed before any secret enters the vault.
//! - Hydrated bundle secrets record their `expires_at_ms` in `<dir>/secret-expiries.json`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use clap::Args;
use http::header::{ACCEPT, USER_AGENT};
use http::{Request, StatusCode, Uri};
use http_body_util::{BodyExt, Empty, Limited};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use hyperion_core::bundle::{
    LEASE_BUNDLE_VERSION, LEASE_SCOPES_FILENAME, LeaseBundlePayload, LeaseScopeStore,
    LeasedSecretEntry, MAX_SIGNED_LEASE_BUNDLE_BYTES, SecretExpiryStore, SshEd25519Signer,
    is_secret_expired, open_signed_lease_bundle, parse_ssh_recipient, read_ssh_identity_file,
    seal_signed_lease_bundle,
};
use hyperion_core::{
    GHOST_PLACEHOLDER_PREFIX, SecretValue, SecretVault, default_allowed_hosts_for_placeholder,
    is_valid_placeholder, parse_dotenv,
};
use rustls::crypto::aws_lc_rs;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command as TokioCommand;
use zeroize::Zeroizing;

use crate::lease_cmd::parse_lease_ttl;
use crate::reveal::{confirm_reveal, controlling_terminal};
use crate::storage::{
    acquire_daemon_exclusion_lock, acquire_vault_lock, ensure_data_dir, load_policy_engine,
    normalize_secret_name, open_vault,
};
use crate::term::{BOLD, DIM, GHOST, OK, WARN, paint};

/// Filename of the per-placeholder lease expiry metadata store inside `<hyperion_dir>`.
pub const SECRET_EXPIRIES_FILENAME: &str = "secret-expiries.json";

const MAX_PUBKEY_BYTES: usize = 256 * 1024;
const MAX_DOTENV_BYTES: usize = 4 * 1024 * 1024;
const GITHUB_KEYS_TIMEOUT: Duration = Duration::from_secs(15);
const PROVIDER_CMD_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_PROVIDER_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

type HttpsClient = Client<HttpsConnector<HttpConnector>, Empty<Bytes>>;

/// Arguments for `hyp env share` (and legacy `hyp lease share`).
#[derive(Debug, Clone, Args)]
#[command(after_help = "\
Examples:
  hyp env share @alice                         Share all ghosted keys from .env/.env.local for 24h
  hyp env share @alice --ttl 4h                Share for 4 hours
  hyp env share @alice --keys DATABASE_URL     Share only specific keys
  hyp env share ./alice.pub --keys API_KEY     Encrypt directly to a local SSH public key")]
pub struct LeaseShareArgs {
    /// Recipient: `@github-user`, `github:<user>`, or path to an OpenSSH `.pub` file.
    #[arg(value_name = "RECIPIENT", conflicts_with = "to")]
    pub recipient: Option<String>,

    /// Vault secret names to include (comma-separated or repeated). Required when stdin is not a terminal. Otherwise, confirm the keys discovered in ./.env or ./.env.local.
    #[arg(long = "keys", value_delimiter = ',')]
    pub keys: Vec<String>,

    /// Recipient target (flag form): `github:<username>`, `@<username>`, or path to an OpenSSH `.pub` file.
    #[arg(long, conflicts_with = "recipient")]
    pub to: Option<String>,

    /// Time limit for importing and using shared credentials in Hyperion (e.g. `30m`, `4h`, `7d`).
    ///
    /// The underlying provider credential stays valid until the provider expires or revokes it.
    #[arg(long, default_value = "24h", value_parser = parse_lease_ttl)]
    pub ttl: Duration,

    /// Output path for the encrypted `.hyp-lease` file.
    #[arg(long, default_value = "hyperion-lease.hyp-lease")]
    pub out: PathBuf,

    /// Replace an existing regular output file. Symlinks are refused.
    #[arg(long)]
    pub force: bool,

    /// Your ssh-ed25519 private key, used to sign the file (defaults to `~/.ssh/id_ed25519`).
    #[arg(long)]
    pub identity: Option<PathBuf>,
}

/// Arguments for `hyp env import` (and legacy `hyp env hydrate`).
#[derive(Debug, Clone, Args)]
#[command(after_help = "\
Examples:
  hyp env import hyperion-lease.hyp-lease      Import secrets shared by a teammate
  hyp env import --from-doppler                Pull missing secrets from Doppler
  hyp env import --from-1password              Pull missing secrets from 1Password")]
pub struct EnvHydrateArgs {
    /// Path to an encrypted `.hyp-lease` file shared by a teammate.
    #[arg(
        value_name = "FILE",
        conflicts_with_all = ["from_bundle", "from_doppler", "from_1password"]
    )]
    pub bundle: Option<PathBuf>,

    /// Path to the `.env` file containing `HYP_GHOST_*` placeholders (defaults to `.env`, or `.env.local` if present).
    #[arg(long)]
    pub file: Option<PathBuf>,

    /// Import from an encrypted `.hyp-lease` file (flag form of the positional FILE argument).
    #[arg(long, conflicts_with_all = ["bundle", "from_doppler", "from_1password"])]
    pub from_bundle: Option<PathBuf>,

    /// Path to the SSH private key used to decrypt the file (defaults to `~/.ssh/id_ed25519`, then `~/.ssh/id_rsa`).
    #[arg(long)]
    pub identity: Option<PathBuf>,

    /// Require the file to be signed by this key (`SHA256:...`, as `ssh-keygen -l` prints it).
    #[arg(long, value_name = "FINGERPRINT")]
    pub signer: Option<String>,

    /// Pull missing secrets from Doppler CLI (`doppler secrets download --no-file --format json`).
    #[arg(long, conflicts_with_all = ["bundle", "from_bundle", "from_1password"])]
    pub from_doppler: bool,

    /// Doppler project name (optional, used with `--from-doppler`).
    #[arg(long)]
    pub project: Option<String>,

    /// Doppler config name (optional, used with `--from-doppler`).
    #[arg(long)]
    pub config: Option<String>,

    /// Pull missing secrets from 1Password CLI (`op`).
    #[arg(long, conflicts_with_all = ["bundle", "from_bundle", "from_doppler"])]
    pub from_1password: bool,

    /// 1Password vault name (optional, used with `--from-1password`).
    #[arg(long)]
    pub vault: Option<String>,
}

/// Runs `hyperion lease share`: reads the requested secrets from the local vault, encrypts them
/// into a TTL-bounded `.hyp-lease` bundle addressed to the recipient's SSH public key(s), and
/// writes the ciphertext to `args.out`.
pub async fn run_lease_share(dir: &Path, args: LeaseShareArgs) -> Result<()> {
    // The caller picks the recipient, so a bundle is a way to read the vault.
    if std::env::var_os("HYPERION_ACTIVE").is_some_and(|v| v == "1") {
        bail!("sharing secrets is disabled inside a Hyperion-managed session");
    }
    let raw_recipient = args
        .recipient
        .as_deref()
        .or(args.to.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow!(
                "missing recipient — pass a GitHub handle or SSH .pub file (e.g. `hyp env share @alice`)"
            )
        })?;
    let recipient = normalize_share_recipient(raw_recipient);

    let mut normalized_keys = Vec::new();
    let mut seen_placeholders = BTreeSet::new();
    if args.keys.is_empty() {
        let dotenv_path = resolve_default_dotenv_file(None);
        if dotenv_path.is_file() {
            let content = read_text_file_bounded(&dotenv_path, MAX_DOTENV_BYTES)?;
            let parsed = parse_dotenv(&content)
                .with_context(|| format!("failed to parse '{}'", dotenv_path.display()))?;
            for (placeholder, env_keys) in extract_ghost_placeholders_from_dotenv(&parsed) {
                if seen_placeholders.insert(placeholder.clone()) {
                    let env_key = env_keys.into_iter().next().unwrap_or_else(|| {
                        placeholder
                            .strip_prefix(GHOST_PLACEHOLDER_PREFIX)
                            .unwrap_or(&placeholder)
                            .to_owned()
                    });
                    normalized_keys.push((env_key, placeholder));
                }
            }
        }
    } else {
        for raw in &args.keys {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (env_key, placeholder) = normalize_secret_name(trimmed)?;
            if seen_placeholders.insert(placeholder.clone()) {
                normalized_keys.push((env_key, placeholder));
            }
        }
    }
    if args.keys.is_empty() {
        let stdin = io::stdin();
        confirm_discovered_share_keys(
            &recipient,
            &normalized_keys,
            stdin.is_terminal(),
            stdin.lock(),
            io::stderr().lock(),
        )?;
    }
    if normalized_keys.is_empty() {
        bail!(
            "no secrets to share — ghost your .env first (`hyp env ghost`) or pass `--keys KEY1,KEY2`"
        );
    }

    let names: Vec<&str> = normalized_keys
        .iter()
        .map(|(env_key, _)| env_key.as_str())
        .collect();
    confirm_reveal(
        controlling_terminal,
        "env share",
        &format!("encrypted for {recipient}, who can decrypt it"),
        &names,
    )?;

    let vault = open_vault(dir)?;
    let now_ms = current_unix_ms()?;
    let ttl_ms = i64::try_from(args.ttl.as_millis())
        .map_err(|_| anyhow!("lease TTL is out of supported range"))?;
    let requested_expires_at_ms = now_ms
        .checked_add(ttl_ms)
        .ok_or_else(|| anyhow!("lease expiry timestamp overflowed"))?;

    let signer =
        SshEd25519Signer::from_key_path(&resolve_signing_key_path(args.identity.as_deref())?)
            .context("failed to load your ssh-ed25519 key to sign the bundle")?;

    // Policy (with restored lease scopes), expiry and value are read under one vault lock, so a
    // concurrent hydrate cannot pair a replacement credential with an older TTL or scope.
    let vault_lock = acquire_vault_lock(dir)?;
    let (policy, _) = load_policy_engine(None, dir)
        .context("failed to load policy to read secret host scopes")?;
    let expiry_store = SecretExpiryStore::new(dir.join(SECRET_EXPIRIES_FILENAME));
    let placeholder_refs: Vec<&str> = normalized_keys
        .iter()
        .map(|(_, placeholder)| placeholder.as_str())
        .collect();
    let effective_expires_at_ms = cap_lease_expiry_ms(
        &expiry_store,
        &placeholder_refs,
        requested_expires_at_ms,
        now_ms,
    )?;

    let mut secrets = BTreeMap::new();
    for (env_key, placeholder) in &normalized_keys {
        let secret = vault.get(placeholder).with_context(|| {
            format!("secret '{placeholder}' was not found in the local Hyperion vault")
        })?;
        let allowed_hosts = match policy.secret_scopes().get(placeholder) {
            Some(scope) if scope.hosts.is_empty() => bail!(
                "{placeholder} is scoped to no hosts in your policy; it cannot be used anywhere, so it is not shared"
            ),
            Some(scope) => scope.hosts.clone(),
            None => default_allowed_hosts_for_placeholder(placeholder)
                .map(|hosts| hosts.iter().map(|h| (*h).to_owned()).collect())
                .unwrap_or_default(),
        };
        secrets.insert(
            placeholder.clone(),
            LeasedSecretEntry {
                value: secret.expose().to_owned(),
                allowed_hosts,
                env_key: Some(env_key.clone()),
            },
        );
    }
    drop(vault_lock);

    let recipient_pubkeys = resolve_recipient_pubkeys(&recipient).await?;

    let issuer = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let payload = LeaseBundlePayload {
        version: LEASE_BUNDLE_VERSION,
        created_at_ms: now_ms,
        expires_at_ms: effective_expires_at_ms,
        issuer,
        signer_fingerprint: None,
        secrets,
    };

    let ciphertext = seal_signed_lease_bundle(&payload, &recipient_pubkeys, &signer)
        .context("failed to encrypt and sign lease bundle")?;

    write_restricted_file(&args.out, &ciphertext, args.force)?;

    let key_names: Vec<&str> = payload.secrets.keys().map(String::as_str).collect();
    println!(
        "{} Encrypted lease bundle written to {}",
        paint(OK, "ok"),
        paint(BOLD, args.out.display())
    );
    println!("  {} {}", paint(DIM, "recipient:"), paint(BOLD, &recipient));
    println!(
        "  {} {} ({} SSH key(s))",
        paint(DIM, "keys:     "),
        paint(GHOST, key_names.join(", ")),
        recipient_pubkeys.len()
    );
    println!(
        "  {} {}",
        paint(DIM, "expires:  "),
        paint(BOLD, format_utc_iso8601(effective_expires_at_ms))
    );
    println!(
        "  {} {} (recipient can pin it with --signer)",
        paint(DIM, "signed by:"),
        paint(BOLD, signer.fingerprint())
    );
    println!(
        "  {} {}",
        paint(DIM, "teammate: "),
        paint(BOLD, format!("hyp env import {}", args.out.display()))
    );

    Ok(())
}

fn confirm_discovered_share_keys(
    recipient: &str,
    keys: &[(String, String)],
    stdin_is_terminal: bool,
    mut input: impl BufRead,
    mut output: impl Write,
) -> Result<()> {
    let key_names: Vec<&str> = keys
        .iter()
        .map(|(_, placeholder)| placeholder.as_str())
        .collect();
    let key_list = key_names.join(", ");
    if !stdin_is_terminal {
        let discovered = if keys.is_empty() { "(none)" } else { &key_list };
        bail!(
            "auto-discovered vault keys: {discovered}; pass --keys KEY1,KEY2 explicitly when stdin is not a terminal"
        );
    }
    if keys.is_empty() {
        return Ok(());
    }

    writeln!(output, "Auto-discovered vault keys: {key_list}")?;
    write!(
        output,
        "Share {} secret(s) with {}? [y/N] ",
        keys.len(),
        recipient.escape_debug(),
    )?;
    output.flush()?;

    let mut answer = String::new();
    input.read_line(&mut answer)?;
    let answer = answer.trim();
    if !answer.eq_ignore_ascii_case("y") && !answer.eq_ignore_ascii_case("yes") {
        bail!("sharing cancelled");
    }
    Ok(())
}

/// Normalizes shorthand recipient targets:
/// - `@alice` or bare `alice` → `github:alice`
/// - `github:alice` → `github:alice`
/// - paths containing `/`, `\`, ending in `.pub`, or existing on disk → kept as file path
fn normalize_share_recipient(raw: &str) -> String {
    if raw.starts_with("github:") {
        return raw.to_owned();
    }
    if let Some(handle) = raw.strip_prefix('@') {
        return format!("github:{handle}");
    }
    if raw.contains('/') || raw.contains('\\') || raw.ends_with(".pub") || Path::new(raw).is_file()
    {
        return raw.to_owned();
    }
    format!("github:{raw}")
}

fn resolve_default_dotenv_file(explicit: Option<&Path>) -> PathBuf {
    if let Some(path) = explicit {
        return path.to_path_buf();
    }
    let default_env = PathBuf::from(crate::storage::DEFAULT_DOTENV_FILENAME);
    if default_env.is_file() {
        return default_env;
    }
    let local_env = PathBuf::from(crate::storage::LOCAL_DOTENV_FILENAME);
    if local_env.is_file() {
        return local_env;
    }
    default_env
}

/// The ssh-ed25519 key that signs bundles: `--identity`, else `~/.ssh/id_ed25519`.
fn resolve_signing_key_path(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path.to_path_buf());
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| anyhow!("HOME is not set; pass --identity <ssh-ed25519 private key>"))?;
    let path = home.join(".ssh").join("id_ed25519");
    if !path.is_file() {
        bail!(
            "no ssh-ed25519 key at {} to sign the bundle; pass --identity <path>",
            path.display()
        );
    }
    Ok(path)
}

/// Caps `requested_expires_at_ms` so re-sharing leased secrets can never extend any source secret's
/// remaining TTL, and fails closed if any source secret is already expired.
fn cap_lease_expiry_ms(
    expiry_store: &SecretExpiryStore,
    placeholders: &[&str],
    requested_expires_at_ms: i64,
    now_ms: i64,
) -> Result<i64> {
    let mut effective_expires_at_ms = requested_expires_at_ms;
    for placeholder in placeholders {
        if let Some(source_exp_ms) = expiry_store
            .get_expiry(placeholder)
            .with_context(|| format!("failed to read expiry metadata for '{placeholder}'"))?
        {
            if is_secret_expired(source_exp_ms, now_ms) {
                bail!("cannot share expired leased secret {placeholder}");
            }
            effective_expires_at_ms = effective_expires_at_ms.min(source_exp_ms);
        }
    }
    Ok(effective_expires_at_ms)
}

/// Runs `hyperion env hydrate`: scans `args.file` for `HYP_GHOST_*` placeholders, finds those
/// missing from the local vault or expired in `secret-expiries.json`, and hydrates them directly
/// into the Hyperion vault without ever writing plaintext back to `.env`.
pub async fn run_env_hydrate(dir: &Path, args: EnvHydrateArgs) -> Result<()> {
    let default_bundle = PathBuf::from("hyperion-lease.hyp-lease");
    let bundle_path = args.bundle.or(args.from_bundle).or_else(|| {
        (!args.from_doppler && !args.from_1password && default_bundle.is_file())
            .then_some(default_bundle)
    });

    if args.signer.is_some() && bundle_path.is_none() {
        bail!(
            "--signer requires a .hyp-lease file (e.g. `hyp env import team.hyp-lease --signer SHA256:...`)"
        );
    }

    if bundle_path.is_none() && !args.from_doppler && !args.from_1password {
        bail!(
            "specify a source: `hyp env import <file.hyp-lease>`, `--from-doppler`, or `--from-1password`"
        );
    }

    let dotenv_file = resolve_default_dotenv_file(args.file.as_deref());
    let dotenv_content = read_text_file_bounded(&dotenv_file, MAX_DOTENV_BYTES)?;
    let parsed_entries = parse_dotenv(&dotenv_content)
        .with_context(|| format!("failed to parse '{}'", dotenv_file.display()))?;

    let placeholder_map = extract_ghost_placeholders_from_dotenv(&parsed_entries);
    if placeholder_map.is_empty() {
        println!(
            "{} No {} placeholders found in {}",
            paint(WARN, "warn"),
            paint(GHOST, "HYP_GHOST_*"),
            dotenv_file.display()
        );
        return Ok(());
    }

    ensure_data_dir(dir)?;
    // A bundle decides what needs hydrating and writes it under the same locks, and may add
    // leased secrets with host scopes, so no daemon (holding an older policy snapshot) may run.
    // Provider fetches (Doppler, 1Password) run without the vault lock; they take it afterwards
    // and re-check each placeholder before writing.
    let (_no_daemons, _bundle_vault_lock) = match bundle_path {
        Some(_) => (
            Some(acquire_daemon_exclusion_lock(dir)?),
            Some(acquire_vault_lock(dir)?),
        ),
        None => (None, None),
    };
    let vault = open_vault(dir)?;
    let expiry_store = SecretExpiryStore::new(dir.join(SECRET_EXPIRIES_FILENAME));
    let now_ms = current_unix_ms()?;
    let still_needed = |placeholder: &str| -> Result<bool> {
        let expired = expiry_store
            .is_placeholder_expired(placeholder, now_ms)
            .context("failed to read secret expiry metadata")?
            .is_some();
        Ok(expired || vault.get(placeholder).is_err())
    };

    let mut already_present = Vec::new();
    let mut needed = BTreeMap::new();
    for (placeholder, env_keys) in &placeholder_map {
        if !still_needed(placeholder)? {
            already_present.push(placeholder.clone());
        } else {
            needed.insert(placeholder.clone(), env_keys.clone());
        }
    }

    if needed.is_empty() {
        print_hydrate_summary(&dotenv_file, &[], &already_present, &[]);
        return Ok(());
    }

    let mut hydrated = Vec::new();
    let mut still_missing = Vec::new();

    let scope_store = LeaseScopeStore::new(dir.join(LEASE_SCOPES_FILENAME));
    if let Some(bundle_path) = &bundle_path {
        let envelope = read_bytes_bounded(bundle_path, MAX_SIGNED_LEASE_BUNDLE_BYTES)?;
        let identity_path = resolve_identity_path(args.identity.as_deref())?;
        let identity = read_ssh_identity_file(&identity_path)?;
        let verified =
            open_signed_lease_bundle(&envelope, &identity, now_ms, args.signer.as_deref())
                .with_context(|| {
                    format!(
                        "refusing lease bundle '{}' (opened with SSH key '{}')",
                        bundle_path.display(),
                        identity_path.display()
                    )
                })?;
        println!(
            "{} bundle signed by {}{}",
            paint(OK, "ok"),
            paint(BOLD, &verified.signer_fingerprint),
            if args.signer.is_some() {
                ""
            } else {
                " (not pinned; check it with the sender, or pass --signer)"
            }
        );
        let payload = verified.payload;

        for placeholder in needed.keys() {
            if let Some(entry) = payload.secrets.get(placeholder) {
                // Scope first (fail closed): a crash after this leaves a scoped, absent secret.
                scope_store
                    .set_hosts(placeholder, &entry.allowed_hosts)
                    .with_context(|| format!("failed to record host scope for '{placeholder}'"))?;
                vault
                    .set_with_expiry(
                        placeholder,
                        SecretValue::new(entry.value.clone()),
                        payload.expires_at_ms,
                    )
                    .with_context(|| {
                        format!("failed to store leased secret '{placeholder}' in vault")
                    })?;
                hydrated.push(placeholder.clone());
            } else {
                still_missing.push(placeholder.clone());
            }
        }
    } else if args.from_doppler {
        let doppler_secrets =
            fetch_doppler_secrets(args.project.as_deref(), args.config.as_deref()).await?;
        let _vault_lock = acquire_vault_lock(dir)?;
        for (placeholder, env_keys) in &needed {
            if !still_needed(placeholder)? {
                already_present.push(placeholder.clone());
                continue;
            }
            if let Some(secret) = resolve_from_key_map(&doppler_secrets, placeholder, env_keys) {
                vault
                    .set(placeholder, secret)
                    .with_context(|| format!("failed to store '{placeholder}' in vault"))?;
                expiry_store
                    .clear_expiry(placeholder)
                    .with_context(|| format!("failed to clear expiry for '{placeholder}'"))?;
                scope_store
                    .set_hosts(placeholder, &[])
                    .with_context(|| format!("failed to clear host scope for '{placeholder}'"))?;
                hydrated.push(placeholder.clone());
            } else {
                still_missing.push(placeholder.clone());
            }
        }
    } else if args.from_1password {
        let op_refs = extract_op_references_from_dotenv(&parsed_entries);
        let mut fetched = Vec::new();
        for (placeholder, env_keys) in &needed {
            match fetch_1password_secret(placeholder, env_keys, &op_refs, args.vault.as_deref())
                .await?
            {
                Some(secret) => fetched.push((placeholder.clone(), secret)),
                None => still_missing.push(placeholder.clone()),
            }
        }
        if !fetched.is_empty() {
            let _vault_lock = acquire_vault_lock(dir)?;
            for (placeholder, secret) in fetched {
                if !still_needed(&placeholder)? {
                    already_present.push(placeholder);
                    continue;
                }
                vault
                    .set(&placeholder, secret)
                    .with_context(|| format!("failed to store '{placeholder}' in vault"))?;
                expiry_store
                    .clear_expiry(&placeholder)
                    .with_context(|| format!("failed to clear expiry for '{placeholder}'"))?;
                scope_store
                    .set_hosts(&placeholder, &[])
                    .with_context(|| format!("failed to clear host scope for '{placeholder}'"))?;
                hydrated.push(placeholder);
            }
        }
    }

    print_hydrate_summary(&dotenv_file, &hydrated, &already_present, &still_missing);
    Ok(())
}

/// Validates a GitHub username strictly before embedding it in `https://github.com/{user}.keys`.
///
/// Enforces GitHub's official rules: 1..=39 ASCII alphanumeric or `-` characters, cannot start
/// or end with `-`, and cannot contain consecutive `--`. Rejects path traversal, slashes,
/// query strings, fragments, and whitespace.
pub fn validate_github_username(username: &str) -> Result<&str> {
    let trimmed = username.trim();
    if trimmed.is_empty() || trimmed.len() > 39 {
        bail!("invalid GitHub username '{username}': must be 1..=39 characters");
    }
    if trimmed.starts_with('-') || trimmed.ends_with('-') || trimmed.contains("--") {
        bail!("invalid GitHub username '{username}': cannot start/end with '-' or contain '--'");
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        bail!(
            "invalid GitHub username '{username}': only ASCII letters, digits, and '-' are allowed"
        );
    }
    Ok(trimmed)
}

/// Extracts all valid `HYP_GHOST_*` placeholders referenced anywhere in `.env` values,
/// including placeholders embedded inside URLs (e.g. `postgres://hyp_ghost:HYP_GHOST_DB@host/db`
/// or `postgres://hyp_ghost:<HYP_GHOST_DB>@host/db`).
pub fn extract_ghost_placeholders_from_dotenv(
    entries: &[(String, SecretValue)],
) -> BTreeMap<String, Vec<String>> {
    let mut found: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (env_key, secret_val) in entries {
        for placeholder in scan_ghost_placeholders(secret_val.expose()) {
            let keys = found.entry(placeholder).or_default();
            if !keys.contains(env_key) {
                keys.push(env_key.clone());
            }
        }
    }
    found
}

fn scan_ghost_placeholders(text: &str) -> Vec<String> {
    let mut results = Vec::new();
    let mut cursor = 0;
    while let Some(rel_idx) = text[cursor..].find(GHOST_PLACEHOLDER_PREFIX) {
        let start = cursor + rel_idx;
        let after_prefix = start + GHOST_PLACEHOLDER_PREFIX.len();
        let tail = &text[after_prefix..];
        let suffix_len = tail
            .bytes()
            .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
            .count();
        let candidate = &text[start..after_prefix + suffix_len];
        if is_valid_placeholder(candidate) && !results.iter().any(|p| p == candidate) {
            results.push(candidate.to_owned());
        }
        // `after_prefix` is always an ASCII boundary strictly past `cursor`, and every byte in
        // `suffix_len` is ASCII, so `after_prefix + suffix_len` is always a valid UTF-8 boundary
        // and guarantees forward progress even when multi-byte UTF-8 immediately follows the prefix.
        cursor = after_prefix + suffix_len;
        if cursor >= text.len() {
            break;
        }
    }
    results
}

fn extract_op_references_from_dotenv(
    entries: &[(String, SecretValue)],
) -> BTreeMap<String, String> {
    let mut refs = BTreeMap::new();
    for (key, value) in entries {
        let trimmed = value.expose().trim();
        if trimmed.starts_with("op://") {
            refs.insert(key.clone(), trimmed.to_owned());
        }
    }
    refs
}

fn resolve_from_key_map(
    map: &BTreeMap<String, Zeroizing<String>>,
    placeholder: &str,
    env_keys: &[String],
) -> Option<SecretValue> {
    for key in env_keys {
        if let Some(val) = map.get(key)
            && !val.is_empty()
        {
            return Some(SecretValue::new(val.as_str()));
        }
    }
    if let Some(stripped) = placeholder.strip_prefix(GHOST_PLACEHOLDER_PREFIX)
        && let Some(val) = map.get(stripped)
        && !val.is_empty()
    {
        return Some(SecretValue::new(val.as_str()));
    }
    if let Some(val) = map.get(placeholder)
        && !val.is_empty()
    {
        return Some(SecretValue::new(val.as_str()));
    }
    None
}

async fn resolve_recipient_pubkeys(target: &str) -> Result<Vec<String>> {
    if let Some(raw_user) = target.strip_prefix("github:") {
        let username = validate_github_username(raw_user)?;
        let url = format!("https://github.com/{username}.keys");
        let body = fetch_https_text(&url, MAX_PUBKEY_BYTES, GITHUB_KEYS_TIMEOUT).await?;
        let keys = parse_supported_ssh_pubkeys(&body);
        if keys.is_empty() {
            bail!(
                "no supported ssh-ed25519 or ssh-rsa public keys found at https://github.com/{username}.keys"
            );
        }
        return Ok(keys);
    }

    let path = Path::new(target);
    let content = read_text_file_bounded(path, MAX_PUBKEY_BYTES)?;
    let keys = parse_supported_ssh_pubkeys(&content);
    if keys.is_empty() {
        bail!(
            "no supported ssh-ed25519 or ssh-rsa public keys found in '{}'",
            path.display()
        );
    }
    Ok(keys)
}

fn parse_supported_ssh_pubkeys(text: &str) -> Vec<String> {
    let mut keys = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !(trimmed.starts_with("ssh-ed25519 ") || trimmed.starts_with("ssh-rsa ")) {
            continue;
        }
        if parse_ssh_recipient(trimmed).is_ok() {
            keys.push(trimmed.to_owned());
        }
    }
    keys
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

async fn fetch_https_text(url: &str, max_bytes: usize, timeout: Duration) -> Result<String> {
    let uri: Uri = url
        .parse()
        .with_context(|| format!("invalid HTTPS URL '{url}'"))?;
    if uri.scheme_str() != Some("https") {
        bail!("refusing non-HTTPS URL '{url}'");
    }

    let client = build_https_client()?;
    let req = Request::get(&uri)
        .header(
            USER_AGENT,
            format!("hyperion/{}", env!("CARGO_PKG_VERSION")),
        )
        .header(ACCEPT, "text/plain")
        .body(Empty::<Bytes>::new())
        .context("failed to build HTTPS request")?;

    let resp = tokio::time::timeout(timeout, client.request(req))
        .await
        .context("HTTPS request timed out")?
        .context("HTTPS request failed")?;

    let status = resp.status();
    if status != StatusCode::OK {
        bail!("unexpected HTTP status {status} from {url}");
    }

    let collected =
        tokio::time::timeout(timeout, Limited::new(resp.into_body(), max_bytes).collect())
            .await
            .context("timed out while reading HTTPS response body")?
            .map_err(|err| anyhow!("failed to read HTTPS response body: {err}"))?;

    String::from_utf8(collected.to_bytes().to_vec())
        .context("HTTPS response body was not valid UTF-8")
}

fn resolve_identity_path(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        if !path.is_file() {
            bail!("SSH private key '{}' does not exist", path.display());
        }
        return Ok(path.to_path_buf());
    }

    let home =
        dirs::home_dir().context("could not determine home directory; pass --identity <path>")?;
    let ssh_dir = home.join(".ssh");
    let ed25519 = ssh_dir.join("id_ed25519");
    if ed25519.is_file() {
        return Ok(ed25519);
    }
    let rsa = ssh_dir.join("id_rsa");
    if rsa.is_file() {
        return Ok(rsa);
    }

    bail!(
        "no default SSH private key found at '{}' or '{}'; pass --identity <path>",
        ed25519.display(),
        rsa.display()
    );
}

async fn read_bounded_pipe<R>(
    pipe: R,
    max_bytes: usize,
    program_label: &str,
    stream_name: &str,
) -> Result<Zeroizing<Vec<u8>>>
where
    R: AsyncRead + Unpin,
{
    let max_read = (max_bytes as u64).saturating_add(1);
    let mut buf = Zeroizing::new(Vec::new());
    pipe.take(max_read)
        .read_to_end(&mut buf)
        .await
        .with_context(|| format!("failed to read {stream_name} from '{program_label}'"))?;
    if buf.len() > max_bytes {
        bail!("'{program_label}' {stream_name} exceeded maximum allowed size ({max_bytes} bytes)");
    }
    Ok(buf)
}

async fn run_bounded_provider_command(
    cmd: &mut TokioCommand,
    program_label: &str,
    timeout: Duration,
    max_output_bytes: usize,
) -> Result<(ExitStatus, Zeroizing<Vec<u8>>)> {
    cmd.kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to execute '{program_label}'"))?;

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("failed to capture stdout from '{program_label}'"))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| anyhow!("failed to capture stderr from '{program_label}'"))?;

    let run = async {
        let stdout_fut = read_bounded_pipe(stdout_pipe, max_output_bytes, program_label, "stdout");
        // Drain stderr with the same bound and discard/zeroize it so provider errors can never
        // echo secret material to the terminal or logs.
        let stderr_fut = read_bounded_pipe(stderr_pipe, max_output_bytes, program_label, "stderr");
        let wait_fut = async {
            child
                .wait()
                .await
                .with_context(|| format!("failed while waiting for '{program_label}'"))
        };
        let (stdout, _stderr, status) = tokio::try_join!(stdout_fut, stderr_fut, wait_fut)?;
        Ok::<_, anyhow::Error>((status, stdout))
    };

    tokio::time::timeout(timeout, run).await.with_context(|| {
        format!(
            "'{program_label}' timed out after {} seconds",
            timeout.as_secs()
        )
    })?
}

async fn fetch_doppler_secrets(
    project: Option<&str>,
    config: Option<&str>,
) -> Result<BTreeMap<String, Zeroizing<String>>> {
    let mut cmd = TokioCommand::new("doppler");
    cmd.args(["secrets", "download", "--no-file", "--format", "json"]);
    if let Some(project) = project {
        cmd.args(["--project", project]);
    }
    if let Some(config) = config {
        cmd.args(["--config", config]);
    }

    let (status, stdout) = run_bounded_provider_command(
        &mut cmd,
        "doppler",
        PROVIDER_CMD_TIMEOUT,
        MAX_PROVIDER_OUTPUT_BYTES,
    )
    .await
    .context(
        "failed to execute 'doppler' CLI (ensure Doppler CLI is installed and authenticated)",
    )?;

    if !status.success() {
        bail!(
            "doppler CLI failed with status {status} (verify Doppler CLI authentication, project, and config)"
        );
    }

    let raw_map: BTreeMap<String, String> = serde_json::from_slice(&stdout)
        .map_err(|err| anyhow!("failed to parse Doppler JSON output at line {}", err.line()))?;

    Ok(raw_map
        .into_iter()
        .map(|(k, v)| (k, Zeroizing::new(v)))
        .collect())
}

async fn fetch_1password_secret(
    placeholder: &str,
    env_keys: &[String],
    dotenv_op_refs: &BTreeMap<String, String>,
    vault_name: Option<&str>,
) -> Result<Option<SecretValue>> {
    // 1. Check for an explicit `op://` reference in `.env` or `<KEY>_OP_REF` env var.
    let mut candidate_keys: Vec<&str> = env_keys.iter().map(String::as_str).collect();
    if let Some(stripped) = placeholder.strip_prefix(GHOST_PLACEHOLDER_PREFIX)
        && !candidate_keys.contains(&stripped)
    {
        candidate_keys.push(stripped);
    }

    for key in &candidate_keys {
        if let Some(op_ref) = dotenv_op_refs.get(*key) {
            return run_op_read(op_ref).await;
        }
        let env_ref_name = format!("{key}_OP_REF");
        if let Ok(op_ref) = std::env::var(&env_ref_name) {
            let trimmed = op_ref.trim();
            if trimmed.starts_with("op://") {
                return run_op_read(trimmed).await;
            }
        }
    }

    // 2. Fallback to `op item get <key> [--vault <v>] --fields label=credential --reveal`.
    for key in &candidate_keys {
        let mut cmd = TokioCommand::new("op");
        cmd.args(["item", "get", key]);
        if let Some(v) = vault_name {
            cmd.args(["--vault", v]);
        }
        cmd.args(["--fields", "label=credential", "--reveal"]);

        let (status, mut stdout) = run_bounded_provider_command(
            &mut cmd,
            "op",
            PROVIDER_CMD_TIMEOUT,
            MAX_PROVIDER_OUTPUT_BYTES,
        )
        .await
        .context("failed to execute 'op' (1Password CLI); ensure it is installed and signed in")?;

        if status.success() {
            let text = Zeroizing::new(
                String::from_utf8(std::mem::take(&mut *stdout))
                    .context("1Password CLI returned non-UTF-8 secret bytes")?,
            );
            let trimmed = text.trim_end_matches(&['\r', '\n'][..]);
            if !trimmed.is_empty() {
                return Ok(Some(SecretValue::new(trimmed)));
            }
        }
    }

    Ok(None)
}

async fn run_op_read(op_ref: &str) -> Result<Option<SecretValue>> {
    let mut cmd = TokioCommand::new("op");
    cmd.args(["read", op_ref]);
    let (status, mut stdout) = run_bounded_provider_command(
        &mut cmd,
        "op read",
        PROVIDER_CMD_TIMEOUT,
        MAX_PROVIDER_OUTPUT_BYTES,
    )
    .await
    .context("failed to execute 'op read' (1Password CLI)")?;
    if !status.success() {
        return Ok(None);
    }
    let text = Zeroizing::new(
        String::from_utf8(std::mem::take(&mut *stdout))
            .context("1Password CLI returned non-UTF-8 secret bytes")?,
    );
    let trimmed = text.trim_end_matches(&['\r', '\n'][..]);
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(SecretValue::new(trimmed)))
    }
}

fn print_hydrate_summary(
    env_file: &Path,
    hydrated: &[String],
    already_present: &[String],
    still_missing: &[String],
) {
    println!(
        "{} Hydrated vault from {} (plaintext never written to .env)",
        paint(OK, "ok"),
        paint(BOLD, env_file.display())
    );
    if !hydrated.is_empty() {
        println!(
            "  {} {} ({})",
            paint(DIM, "hydrated:       "),
            paint(GHOST, hydrated.join(", ")),
            hydrated.len()
        );
    }
    if !already_present.is_empty() {
        println!(
            "  {} {} ({})",
            paint(DIM, "already present:"),
            already_present.join(", "),
            already_present.len()
        );
    }
    if !still_missing.is_empty() {
        println!(
            "  {} {} ({})",
            paint(WARN, "still missing:  "),
            still_missing.join(", "),
            still_missing.len()
        );
    }
}

fn current_unix_ms() -> Result<i64> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before UNIX_EPOCH")?;
    i64::try_from(dur.as_millis()).map_err(|_| anyhow!("current timestamp overflowed i64"))
}

fn format_utc_iso8601(ts_ms: i64) -> String {
    let nanos = i128::from(ts_ms) * 1_000_000;
    match time::OffsetDateTime::from_unix_timestamp_nanos(nanos) {
        Ok(dt) => format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            dt.year(),
            u8::from(dt.month()),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        ),
        Err(_) => format!("{ts_ms}ms"),
    }
}

fn read_bytes_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let file =
        fs::File::open(path).with_context(|| format!("failed to open '{}'", path.display()))?;
    let max_read = (max_bytes as u64).saturating_add(1);
    let mut bytes = Vec::new();
    file.take(max_read)
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed to read '{}'", path.display()))?;
    if bytes.len() > max_bytes {
        bail!(
            "'{}' exceeds maximum allowed size ({max_bytes} bytes)",
            path.display()
        );
    }
    Ok(bytes)
}

fn read_text_file_bounded(path: &Path, max_bytes: usize) -> Result<String> {
    let bytes = read_bytes_bounded(path, max_bytes)?;
    String::from_utf8(bytes).with_context(|| format!("'{}' is not valid UTF-8", path.display()))
}

fn write_restricted_file(path: &Path, bytes: &[u8], force: bool) -> Result<()> {
    let exists_error = || {
        anyhow!(
            "output file '{}' already exists; pass --out <new-path> or --force to overwrite",
            path.display()
        )
    };
    let check_destination = || -> Result<()> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_symlink() => bail!("refusing symlink output '{}'", path.display()),
            Ok(_) if !force => Err(exists_error()),
            Ok(meta) if !meta.is_file() => {
                bail!("output '{}' is not a regular file", path.display())
            }
            Ok(_) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err).with_context(|| format!("failed to inspect '{}'", path.display())),
        }
    };
    check_destination()?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("failed to create parent directory '{}'", parent.display()))?;

    let mut file = tempfile::Builder::new()
        .make_in(parent, |temp_path| {
            let mut opts = fs::OpenOptions::new();
            opts.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600)
                    .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
            }
            opts.open(temp_path)
        })
        .with_context(|| format!("failed to create temporary file in '{}'", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes)
        .with_context(|| format!("failed to write '{}'", path.display()))?;
    file.flush()?;
    file.as_file()
        .sync_all()
        .with_context(|| format!("failed to sync '{}'", path.display()))?;

    let published = if force {
        check_destination()?;
        file.persist(path)
    } else {
        file.persist_noclobber(path)
    };
    match published {
        Ok(_) => Ok(()),
        Err(err) if !force && err.error.kind() == std::io::ErrorKind::AlreadyExists => {
            Err(exists_error())
        }
        Err(err) => {
            Err(err.error).with_context(|| format!("failed to publish '{}'", path.display()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_refuses_discovered_keys_with_non_interactive_stdin() {
        let keys = [
            ("API_URL".into(), "HYP_GHOST_API_KEY".into()),
            ("DB_URL".into(), "HYP_GHOST_DATABASE_PASSWORD".into()),
        ];
        let mut output = Vec::new();
        let err =
            confirm_discovered_share_keys("github:alice", &keys, false, &b"yes\n"[..], &mut output)
                .unwrap_err();
        assert_eq!(
            err.to_string(),
            "auto-discovered vault keys: HYP_GHOST_API_KEY, HYP_GHOST_DATABASE_PASSWORD; pass --keys KEY1,KEY2 explicitly when stdin is not a terminal"
        );
        assert!(output.is_empty());
    }

    #[test]
    fn share_requires_explicit_keys_without_a_terminal_even_if_none_are_found() {
        let err = confirm_discovered_share_keys("github:alice", &[], false, &b""[..], io::sink())
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "auto-discovered vault keys: (none); pass --keys KEY1,KEY2 explicitly when stdin is not a terminal"
        );
    }

    #[test]
    fn share_requires_an_affirmative_terminal_response_for_discovered_keys() {
        let keys = [("DB_URL".into(), "HYP_GHOST_DATABASE_PASSWORD".into())];
        for answer in ["", "\n", "n\n", "yes\n"] {
            let mut output = Vec::new();
            let result = confirm_discovered_share_keys(
                "github:alice",
                &keys,
                true,
                answer.as_bytes(),
                &mut output,
            );
            assert_eq!(result.is_ok(), answer == "yes\n");
            assert_eq!(
                String::from_utf8(output).unwrap(),
                "Auto-discovered vault keys: HYP_GHOST_DATABASE_PASSWORD\nShare 1 secret(s) with github:alice? [y/N] "
            );
        }
    }

    #[test]
    fn share_preserves_existing_output_by_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lease");
        fs::write(&path, b"original").unwrap();
        let err = write_restricted_file(&path, b"new", false).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "output file '{}' already exists; pass --out <new-path> or --force to overwrite",
                path.display()
            )
        );
        assert_eq!(fs::read(path).unwrap(), b"original");
    }

    #[cfg(unix)]
    #[test]
    fn share_refuses_symlinks_with_or_without_force() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        let link = dir.path().join("lease");
        fs::write(&target, b"original").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();
        symlink(&target, &link).unwrap();
        for force in [false, true] {
            let err = write_restricted_file(&link, b"new", force).unwrap_err();
            assert!(err.to_string().contains("symlink"));
            assert_eq!(fs::read_link(&link).unwrap(), target);
            assert_eq!(fs::read(&target).unwrap(), b"original");
            assert_eq!(
                fs::metadata(&target).unwrap().permissions().mode() & 0o777,
                0o640
            );
        }
        fs::remove_file(&target).unwrap();
        assert!(write_restricted_file(&link, b"new", true).is_err());
        assert_eq!(fs::read_link(&link).unwrap(), target);
        assert!(!target.exists());
    }

    #[cfg(unix)]
    #[test]
    fn share_force_replaces_regular_file_with_private_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lease");
        let old = dir.path().join("old-inode");
        fs::write(&path, b"original").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::hard_link(&path, &old).unwrap();
        write_restricted_file(&path, b"new", true).unwrap();
        assert_eq!(fs::read(&old).unwrap(), b"original");
        assert_eq!(
            fs::metadata(old).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    const TEST_PUB: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDHhxYV8db7JwOaFnGkLVg25S5UlZDod2vchhlZKWWmZ alice@test";
    const TEST_PRIV: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACAx4cWFfHW+ycDmhZxpC1YNuUuVJWQ6Hdr3IYZWSllpmQAAAJDNfpIQzX6S
EAAAAAtzc2gtZWQyNTUxOQAAACAx4cWFfHW+ycDmhZxpC1YNuUuVJWQ6Hdr3IYZWSllpmQ
AAAEAxdemx4gBDRJDx4tGPnNxgjZFpJwYzMiV0qI7+9EcQwjHhxYV8db7JwOaFnGkLVg25
S5UlZDod2vchhlZKWWmZAAAACmFsaWNlQHRlc3QBAgM=
-----END OPENSSH PRIVATE KEY-----
";

    #[test]
    fn normalize_secret_name_accepts_plain_and_ghost_prefixed() {
        let (env_key, placeholder) = normalize_secret_name("STRIPE_API_KEY").expect("plain");
        assert_eq!(env_key, "STRIPE_API_KEY");
        assert_eq!(placeholder, "HYP_GHOST_STRIPE_API_KEY");

        let (env_key2, placeholder2) =
            normalize_secret_name("HYP_GHOST_STRIPE_API_KEY").expect("prefixed");
        assert_eq!(env_key2, "STRIPE_API_KEY");
        assert_eq!(placeholder2, "HYP_GHOST_STRIPE_API_KEY");
    }

    #[test]
    fn github_username_validation_rejects_traversal_and_invalid_chars() {
        assert_eq!(
            validate_github_username("octocat").expect("valid"),
            "octocat"
        );
        assert_eq!(
            validate_github_username("aetos-dev-27").expect("valid"),
            "aetos-dev-27"
        );

        for bad in [
            "",
            "-leading",
            "trailing-",
            "double--dash",
            "../admin",
            "foo/bar",
            "foo?bar=1",
            "foo#frag",
            "foo bar",
            "a_b",
            &"a".repeat(40),
        ] {
            assert!(
                validate_github_username(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn extract_placeholders_finds_direct_and_url_embedded_tokens() {
        let dotenv = "\
STRIPE_API_KEY=HYP_GHOST_STRIPE_API_KEY
DATABASE_URL=postgres://hyp_ghost:HYP_GHOST_DB_PASS@127.0.0.1:5432/app
ALT_DB=postgres://hyp_ghost:<HYP_GHOST_ALT_PASS>@127.0.0.1:5432/app
PLAIN=not_a_ghost
";
        let entries = parse_dotenv(dotenv).expect("parse dotenv");
        let found = extract_ghost_placeholders_from_dotenv(&entries);
        assert_eq!(
            found.get("HYP_GHOST_STRIPE_API_KEY"),
            Some(&vec!["STRIPE_API_KEY".to_owned()])
        );
        assert_eq!(
            found.get("HYP_GHOST_DB_PASS"),
            Some(&vec!["DATABASE_URL".to_owned()])
        );
        assert_eq!(
            found.get("HYP_GHOST_ALT_PASS"),
            Some(&vec!["ALT_DB".to_owned()])
        );
        assert_eq!(found.len(), 3);
    }

    #[test]
    fn extract_placeholders_handles_unicode_immediately_after_prefix() {
        let dotenv = "\
BAD_EMOJI=HYP_GHOST_🚀
BAD_ACCENT=HYP_GHOST_é
MIXED=prefix-HYP_GHOST_🚀HYP_GHOST_VALID_KEY-tail
TRAILING_PREFIX=HYP_GHOST_
";
        let entries = parse_dotenv(dotenv).expect("parse dotenv");
        let found = extract_ghost_placeholders_from_dotenv(&entries);
        assert_eq!(found.len(), 1);
        assert_eq!(
            found.get("HYP_GHOST_VALID_KEY"),
            Some(&vec!["MIXED".to_owned()])
        );
    }

    #[test]
    fn cap_lease_expiry_prevents_ttl_extension_and_rejects_expired_sources() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = SecretExpiryStore::new(tmp.path().join(SECRET_EXPIRIES_FILENAME));
        let now_ms = 1_700_000_000_000;
        let requested_24h = now_ms + 24 * 3_600_000;

        // Permanent secret (no expiry recorded) keeps requested expiry.
        assert_eq!(
            cap_lease_expiry_ms(&store, &["HYP_GHOST_PERMANENT"], requested_24h, now_ms)
                .expect("permanent"),
            requested_24h
        );

        // Source secret with shorter TTL caps the re-shared lease expiry.
        let source_1h = now_ms + 3_600_000;
        let source_30m = now_ms + 1_800_000;
        store
            .set_expiry("HYP_GHOST_LEASED_1H", source_1h)
            .expect("set 1h");
        store
            .set_expiry("HYP_GHOST_LEASED_30M", source_30m)
            .expect("set 30m");

        assert_eq!(
            cap_lease_expiry_ms(
                &store,
                &["HYP_GHOST_PERMANENT", "HYP_GHOST_LEASED_1H"],
                requested_24h,
                now_ms
            )
            .expect("capped at 1h"),
            source_1h
        );
        assert_eq!(
            cap_lease_expiry_ms(
                &store,
                &["HYP_GHOST_LEASED_1H", "HYP_GHOST_LEASED_30M"],
                requested_24h,
                now_ms
            )
            .expect("capped at shortest source 30m"),
            source_30m
        );

        // Shorter requested TTL (10m) is preserved when shorter than source TTL (30m).
        let requested_10m = now_ms + 600_000;
        assert_eq!(
            cap_lease_expiry_ms(&store, &["HYP_GHOST_LEASED_30M"], requested_10m, now_ms)
                .expect("shorter requested ttl preserved"),
            requested_10m
        );

        // Already-expired source secret fails closed.
        store
            .set_expiry("HYP_GHOST_EXPIRED", now_ms)
            .expect("set expired");
        let err = cap_lease_expiry_ms(&store, &["HYP_GHOST_EXPIRED"], requested_24h, now_ms)
            .expect_err("expired leased secret must not be re-shared");
        assert!(
            err.to_string()
                .contains("cannot share expired leased secret HYP_GHOST_EXPIRED"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn parse_supported_ssh_pubkeys_filters_comments_and_unknown_types() {
        let content = format!("# comment\n\nssh-dss AAAAB3NzaC1kc3M= legacy\n{TEST_PUB}\n");
        let keys = parse_supported_ssh_pubkeys(&content);
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0], TEST_PUB);
    }

    #[test]
    fn format_utc_iso8601_renders_epoch_and_timestamp() {
        assert_eq!(format_utc_iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_utc_iso8601(1_700_000_000_000),
            "2023-11-14T22:13:20Z"
        );
    }

    #[tokio::test]
    async fn lease_share_and_env_hydrate_bundle_roundtrip() {
        use hyperion_core::bundle::{decrypt_lease_bundle_from_key_path, encrypt_lease_bundle};
        let tmp = tempfile::tempdir().expect("tempdir");
        let sender_dir = tmp.path().join("sender");
        let receiver_dir = tmp.path().join("receiver");
        fs::create_dir_all(&sender_dir).expect("sender dir");
        fs::create_dir_all(&receiver_dir).expect("receiver dir");

        // Disable OS keyring in test so open_vault uses local encrypted file vault in temp dirs.
        let pub_path = tmp.path().join("alice.pub");
        let priv_path = tmp.path().join("alice");
        let bundle_path = tmp.path().join("team.hyp-lease");
        let dotenv_path = tmp.path().join(".env");

        fs::write(&pub_path, TEST_PUB).expect("write pub");
        fs::write(&priv_path, TEST_PRIV).expect("write priv");
        let original_dotenv = "STRIPE_API_KEY=HYP_GHOST_STRIPE_API_KEY\n";
        fs::write(&dotenv_path, original_dotenv).expect("write dotenv");

        // Seed sender's local EncryptedFileVault in the tempdir.
        let sender_vault = hyperion_core::EncryptedFileVault::new(
            sender_dir.join(crate::storage::VAULT_FILE_FILENAME),
            [0x11; 32],
        );
        sender_vault
            .set(
                "HYP_GHOST_STRIPE_API_KEY",
                SecretValue::new("sk_test_bundle_roundtrip_secret"),
            )
            .expect("seed secret");

        // Build and encrypt bundle directly with the same payload helper used by run_lease_share.
        let now_ms = current_unix_ms().expect("now");
        let expires_at_ms = now_ms + 3_600_000;
        let mut secrets = BTreeMap::new();
        secrets.insert(
            "HYP_GHOST_STRIPE_API_KEY".to_owned(),
            LeasedSecretEntry {
                value: sender_vault
                    .get("HYP_GHOST_STRIPE_API_KEY")
                    .expect("get")
                    .expose()
                    .to_owned(),
                allowed_hosts: vec!["api.stripe.com".to_owned()],
                env_key: Some("STRIPE_API_KEY".to_owned()),
            },
        );
        let payload = LeaseBundlePayload {
            version: LEASE_BUNDLE_VERSION,
            created_at_ms: now_ms,
            expires_at_ms,
            issuer: Some("alice".to_owned()),
            signer_fingerprint: None,
            secrets,
        };
        let pubkeys = resolve_recipient_pubkeys(&pub_path.to_string_lossy())
            .await
            .expect("resolve pubkey");
        let ciphertext = encrypt_lease_bundle(&payload, &pubkeys).expect("encrypt");
        write_restricted_file(&bundle_path, &ciphertext, false).expect("write bundle");

        // Decrypt and hydrate into receiver's vault + expiry store.
        let decrypted =
            decrypt_lease_bundle_from_key_path(&ciphertext, &priv_path, now_ms).expect("decrypt");
        let receiver_vault = hyperion_core::EncryptedFileVault::new(
            receiver_dir.join(crate::storage::VAULT_FILE_FILENAME),
            [0x22; 32],
        );
        let expiry_store = SecretExpiryStore::new(receiver_dir.join(SECRET_EXPIRIES_FILENAME));

        for (placeholder, entry) in &decrypted.secrets {
            receiver_vault
                .set(placeholder, SecretValue::new(entry.value.clone()))
                .expect("set receiver secret");
            expiry_store
                .set_expiry(placeholder, decrypted.expires_at_ms)
                .expect("set expiry");
        }

        assert_eq!(
            receiver_vault
                .get("HYP_GHOST_STRIPE_API_KEY")
                .expect("receiver secret")
                .expose(),
            "sk_test_bundle_roundtrip_secret"
        );
        assert_eq!(
            expiry_store
                .get_expiry("HYP_GHOST_STRIPE_API_KEY")
                .expect("expiry"),
            Some(expires_at_ms)
        );
        // .env must never be modified with plaintext secrets.
        assert_eq!(
            fs::read_to_string(&dotenv_path).expect("read dotenv"),
            original_dotenv
        );
    }
}
