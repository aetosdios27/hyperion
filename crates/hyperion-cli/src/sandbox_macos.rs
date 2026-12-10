//! Deny-by-default Seatbelt policy for the macOS strict sandbox.

use std::collections::BTreeSet;
#[cfg(any(test, target_os = "macos"))]
use std::fs;
#[cfg(any(test, target_os = "macos"))]
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::sandbox::{SENSITIVE_CONFIG_ENTRIES, SENSITIVE_HOME_ENTRIES};

const SYSTEM_READ_ROOTS: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/System",
    "/Library/Apple",
    "/Library/Frameworks",
    "/opt/homebrew",
    "/private/etc",
    "/private/var/db/dyld",
];

const SYSTEM_READ_ONLY_ROOTS: &[&str] = &[
    "/Library/Developer/CommandLineTools",
    "/Applications/Xcode.app",
    "/private/var/db/xcode_select_link",
    "/private/var/select",
    "/private/var/db/timezone",
];
const TEMP_ROOTS: &[&str] = &["/tmp", "/private/tmp", "/private/var/tmp"];
const WRITABLE_DEVICES: &[&str] = &["/dev/null", "/dev/tty", "/dev/zero", "/dev/dtracehelper"];
const DARWIN_TIOCSTI: u32 = 0x8001_7472;
const HOME_HIDDEN: &[&str] = &["Library"];
const SYSTEM_HIDDEN: &[&str] = &["/Library/Keychains", "/opt/homebrew/var", "/usr/local/var"];
const HOME_READ_ONLY: &[&str] = &[".zshrc", ".bashrc", ".local/bin", ".config"];
const WORKSPACE_READ_ONLY: &[&str] = &[".claude", ".mcp.json"];
const GIT_READ_ONLY: &[&str] = &["commondir", "config", "config.worktree", "hooks", "modules"];
const DATA_VOLUME: &str = "/System/Volumes/Data";
const SECURITY_SERVICES: &[&str] = &[
    "com.apple.SecurityServer",
    "com.apple.securityd",
    "com.apple.secd",
    "com.apple.security.agent",
];

/// Absolute macOS paths. The launcher supplies canonical write roots and resolves
/// aliases of protected paths before handing the inputs to the pure profile builder.
pub struct MacosSeatbeltSpec<'a> {
    pub cwd: &'a Path,
    pub home: &'a Path,
    pub data_dir: &'a Path,
    pub temp_dir: &'a Path,
    pub xdg_config_home: Option<&'a Path>,
    pub env_files: &'a [PathBuf],
    pub hidden_aliases: &'a [PathBuf],
    pub read_only_paths: &'a [PathBuf],
    pub listener_addrs: &'a [SocketAddr],
    /// The slave allocated for this interactive run, if any.
    pub pty_slave_path: Option<&'a Path>,
}

fn sbpl_string(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Interpret paths as POSIX paths even when testing the profile on Windows.
fn posix_path(path: &Path) -> Result<&str> {
    let value = path
        .to_str()
        .context("strict sandbox: Seatbelt path is not valid UTF-8")?;
    if value.chars().any(char::is_control) {
        bail!("strict sandbox: Seatbelt path contains a control character");
    }
    if !value.starts_with('/')
        || value[1..]
            .split('/')
            .any(|part| matches!(part, "" | "." | ".."))
    {
        bail!("strict sandbox: Seatbelt path must be absolute and normalized: {value}");
    }
    Ok(value)
}

fn protect_config(hidden: &mut BTreeSet<String>, directory: &str) {
    hidden.extend(
        SENSITIVE_CONFIG_ENTRIES
            .iter()
            .map(|entry| format!("{directory}/{entry}")),
    );
}

fn guard_writable_root(root: &str, home: &str) -> Result<()> {
    if root == home
        || home
            .strip_prefix(root)
            .is_some_and(|suffix| suffix.starts_with('/'))
    {
        bail!(
            "strict sandbox: refusing write access to {root} because it equals or contains $HOME ({home}). Check the project directory and TMPDIR."
        );
    }
    Ok(())
}

fn ancestors(path: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(path.rsplit_once('/').map(|(parent, _)| parent), |path| {
        path.rsplit_once('/').map(|(parent, _)| parent)
    })
    .map(|path| if path.is_empty() { "/" } else { path })
}

fn add_filter_rules(
    profile: &mut String,
    operation: &str,
    filter: &str,
    paths: impl IntoIterator<Item = impl AsRef<str>>,
) {
    for path in paths {
        profile.push_str(&format!(
            "({operation} ({filter} {}))\n",
            sbpl_string(path.as_ref())
        ));
    }
}

/// Renders a Seatbelt profile without reading the filesystem or process environment.
pub fn build_seatbelt_profile(spec: &MacosSeatbeltSpec<'_>) -> Result<String> {
    let home = posix_path(spec.home)?;
    let cwd = posix_path(spec.cwd)?;
    let tmp = posix_path(spec.temp_dir)?;
    let writable: BTreeSet<&str> = [cwd, tmp]
        .into_iter()
        .chain(TEMP_ROOTS.iter().copied())
        .collect();
    for root in &writable {
        guard_writable_root(root, home)?;
        if *root == "/dev" || root.starts_with("/dev/") {
            bail!("strict sandbox: cannot use a device path as a writable root ({root})");
        }
        if *root == DATA_VOLUME
            || root
                .strip_prefix(DATA_VOLUME)
                .is_some_and(|suffix| suffix.starts_with('/'))
        {
            bail!(
                "strict sandbox: use the normal filesystem path rather than an APFS Data volume path ({root})"
            );
        }
    }

    let mut profile = String::from(
        r#"(version 1)
(deny default)
(allow process-exec)
(allow process-fork)
(allow process-info* (target same-sandbox))
(allow signal (target same-sandbox))
(allow system-fcntl)
(allow sysctl-read)
(deny sysctl-read (sysctl-name-prefix "kern.proc"))
(allow mach-lookup
  (global-name "com.apple.logd")
  (global-name "com.apple.system.logger")
  (global-name "com.apple.system.opendirectoryd.libinfo"))
(allow file-ioctl (literal "/dev/tty"))
(allow file-read-data (literal "/"))
(allow file-read-metadata (literal "/etc") (literal "/var") (literal "/tmp"))
(deny network-outbound)
"#,
    );
    let mut listeners = BTreeSet::new();
    for address in spec.listener_addrs {
        let protocol = match address.ip() {
            IpAddr::V4(ip) if ip == Ipv4Addr::LOCALHOST => "tcp4",
            IpAddr::V6(ip) if ip == Ipv6Addr::LOCALHOST => "tcp6",
            _ => bail!("strict sandbox: Seatbelt requires loopback listeners; got {address}"),
        };
        if address.port() == 0 {
            bail!("strict sandbox: Seatbelt cannot allow port 0");
        }
        listeners.insert((protocol, address.port()));
    }
    // SBPL's localhost token represents the local host. IP literals are rejected by its
    // compiler. Use the listener's TCP family so UDP and the other family stay blocked.
    for (protocol, port) in listeners {
        profile.push_str(&format!(
            "(allow network-outbound (remote {protocol} \"localhost:{port}\"))\n"
        ));
    }
    let readable = SYSTEM_READ_ROOTS
        .iter()
        .chain(SYSTEM_READ_ONLY_ROOTS)
        .copied()
        .chain([home])
        .chain(writable.iter().copied());
    add_filter_rules(
        &mut profile,
        "allow file-read* file-test-existence file-map-executable",
        "subpath",
        readable.clone(),
    );
    let parents: BTreeSet<_> = readable.flat_map(ancestors).chain(["/dev"]).collect();
    add_filter_rules(
        &mut profile,
        "allow file-read-metadata file-test-existence",
        "literal",
        parents,
    );
    add_filter_rules(
        &mut profile,
        "allow file-read* file-test-existence",
        "literal",
        WRITABLE_DEVICES
            .iter()
            .copied()
            .chain(["/dev/random", "/dev/urandom"]),
    );
    add_filter_rules(
        &mut profile,
        "allow file-read* file-test-existence",
        "subpath",
        ["/dev/fd"],
    );
    if let Some(path) = spec.pty_slave_path {
        add_filter_rules(
            &mut profile,
            "allow file-read* file-test-existence file-write-data file-ioctl",
            "literal",
            [posix_path(path)?],
        );
    }
    add_filter_rules(&mut profile, "allow file-write*", "subpath", writable);
    add_filter_rules(
        &mut profile,
        "allow file-write*",
        "literal",
        WRITABLE_DEVICES,
    );

    // /System's recursive read grant must not expose the entire APFS Data volume.
    add_filter_rules(
        &mut profile,
        "deny file-read* file-read-metadata file-test-existence file-map-executable file-write*",
        "subpath",
        [DATA_VOLUME],
    );
    add_filter_rules(&mut profile, "deny file-write*", "literal", [home]);
    let mut read_only: BTreeSet<String> = HOME_READ_ONLY
        .iter()
        .map(|entry| format!("{home}/{entry}"))
        .chain(
            WORKSPACE_READ_ONLY
                .iter()
                .map(|entry| format!("{cwd}/{entry}")),
        )
        .chain(
            GIT_READ_ONLY
                .iter()
                .map(|entry| format!("{cwd}/.git/{entry}")),
        )
        .chain(SYSTEM_READ_ONLY_ROOTS.iter().map(|path| (*path).to_owned()))
        .collect();
    for path in spec.read_only_paths {
        read_only.insert(posix_path(path)?.to_owned());
    }
    add_filter_rules(
        &mut profile,
        "deny file-write* file-write-unlink file-link",
        "subpath",
        &read_only,
    );

    let mut hidden: BTreeSet<String> = SENSITIVE_HOME_ENTRIES
        .iter()
        .chain(HOME_HIDDEN)
        .map(|entry| format!("{home}/{entry}"))
        .chain(SYSTEM_HIDDEN.iter().map(|path| (*path).to_owned()))
        .collect();
    hidden.insert(posix_path(spec.data_dir)?.to_owned());
    for path in spec.env_files.iter().chain(spec.hidden_aliases) {
        hidden.insert(posix_path(path)?.to_owned());
    }
    protect_config(&mut hidden, &format!("{home}/.config"));
    if let Some(xdg) = spec.xdg_config_home {
        protect_config(&mut hidden, posix_path(xdg)?);
    }
    const HIDE: &str = "deny file-read* file-read-metadata file-test-existence file-write* file-map-executable process-exec file-link";
    add_filter_rules(&mut profile, HIDE, "subpath", &hidden);
    // Moving an ancestor would move its children out from under their path-based rules.
    let mut protected_parents: BTreeSet<_> = hidden
        .iter()
        .chain(&read_only)
        .flat_map(|path| ancestors(path))
        .collect();
    protected_parents.insert(home);
    add_filter_rules(
        &mut profile,
        "deny file-write-unlink",
        "literal",
        protected_parents,
    );
    add_filter_rules(
        &mut profile,
        "deny mach-lookup",
        "global-name",
        SECURITY_SERVICES,
    );
    // Block input injection into the caller's terminal and fcntls that mutate
    // files through read-only descriptors (F_MAKECOMPRESSED, F_TRANSFEREXTENTS).
    profile.push_str(&format!(
        "(deny file-ioctl (ioctl-command {DARWIN_TIOCSTI}))\n(deny system-fcntl (fcntl-command 80))\n(deny system-fcntl (fcntl-command 110))\n"
    ));
    Ok(profile)
}

// Keep rules for paths that do not exist yet, even under a symlinked parent.
#[cfg(any(test, target_os = "macos"))]
fn resolve_path(path: &Path) -> Result<PathBuf> {
    let mut ancestor = path;
    loop {
        match ancestor.canonicalize() {
            Ok(resolved) if path == ancestor => return Ok(resolved),
            Ok(resolved) => return Ok(resolved.join(path.strip_prefix(ancestor)?)),
            Err(err) if err.kind() == ErrorKind::NotFound && !ancestor.is_symlink() => {
                ancestor = ancestor.parent().with_context(|| {
                    format!("strict sandbox: cannot resolve {}", path.display())
                })?;
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("strict sandbox: cannot resolve {}", path.display()));
            }
        }
    }
}

#[cfg(any(test, target_os = "macos"))]
fn resolve_workspace_read_only_paths(cwd: &Path, paths: &mut Vec<PathBuf>) -> Result<()> {
    for entry in WORKSPACE_READ_ONLY {
        paths.push(resolve_path(&cwd.join(entry))?);
    }
    let dot_git = cwd.join(".git");
    let gitdir = match fs::metadata(&dot_git) {
        Ok(metadata) if metadata.is_dir() => resolve_path(&dot_git)?,
        Ok(metadata) if metadata.is_file() => {
            let pointer = resolve_path(&dot_git)?;
            let contents = fs::read_to_string(&pointer)
                .with_context(|| format!("strict sandbox: cannot read {}", dot_git.display()))?;
            let location = contents
                .trim_end_matches(['\r', '\n'])
                .strip_prefix("gitdir: ")
                .filter(|path| !path.is_empty())
                .with_context(|| format!("strict sandbox: invalid {}", dot_git.display()))?;
            let gitdir = cwd.join(location).canonicalize().with_context(|| {
                format!(
                    "strict sandbox: cannot resolve gitdir in {}",
                    dot_git.display()
                )
            })?;
            paths.extend([dot_git, pointer]);
            gitdir
        }
        Ok(_) => bail!(
            "strict sandbox: unexpected file type for {}",
            dot_git.display()
        ),
        Err(err) if err.kind() == ErrorKind::NotFound && !dot_git.is_symlink() => return Ok(()),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("strict sandbox: cannot inspect {}", dot_git.display()));
        }
    };

    // A linked worktree keeps its local config in gitdir, and the repository's
    // shared config, hooks and submodule metadata in the common directory.
    let commondir_file = gitdir.join("commondir");
    let common = match fs::metadata(&commondir_file) {
        Ok(metadata) if metadata.is_file() => {
            let contents = fs::read_to_string(&commondir_file).with_context(|| {
                format!("strict sandbox: cannot read {}", commondir_file.display())
            })?;
            let location = contents.trim_end_matches(['\r', '\n']);
            if location.is_empty() {
                bail!("strict sandbox: empty {}", commondir_file.display());
            }
            let common = gitdir.join(location).canonicalize().with_context(|| {
                format!(
                    "strict sandbox: cannot resolve {}",
                    commondir_file.display()
                )
            })?;
            Some(common)
        }
        Ok(_) => bail!(
            "strict sandbox: unexpected file type for {}",
            commondir_file.display()
        ),
        Err(err) if err.kind() == ErrorKind::NotFound && !commondir_file.is_symlink() => None,
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "strict sandbox: cannot inspect {}",
                    commondir_file.display()
                )
            });
        }
    };
    for directory in std::iter::once(gitdir).chain(common) {
        for entry in GIT_READ_ONLY {
            let path = directory.join(entry);
            paths.push(resolve_path(&path)?);
            paths.push(path);
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
mod launch {
    use std::process::{Command, Stdio};

    use super::*;

    pub(crate) const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

    // Call this before starting async workers so the inherited descriptor table
    // cannot change while it is being enumerated.
    pub(crate) fn protect_inherited_descriptors() -> Result<()> {
        use nix::fcntl::{FcntlArg, FdFlag, fcntl};

        let entries = fs::read_dir("/dev/fd").context("strict sandbox: cannot list descriptors")?;
        for entry in entries {
            let fd = entry?
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<i32>().ok())
                .context("strict sandbox: unexpected /dev/fd entry")?;
            if fd > 2 {
                fcntl(fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))
                    .with_context(|| format!("strict sandbox: cannot protect descriptor {fd}"))?;
            }
        }
        Ok(())
    }

    pub(crate) fn check_stdio() -> Result<()> {
        use std::io::{stderr, stdin, stdout};
        use std::os::fd::AsFd;

        use rustix::fs::{FileType, fstat};

        let (stdin, stdout, stderr) = (stdin(), stdout(), stderr());
        for (n, fd) in [stdin.as_fd(), stdout.as_fd(), stderr.as_fd()]
            .into_iter()
            .enumerate()
        {
            let stat = match fstat(fd) {
                Ok(stat) => stat,
                Err(rustix::io::Errno::BADF) => continue,
                Err(err) => return Err(err).context("strict sandbox: cannot inspect stdio"),
            };
            // An already-open file or socket can confer access that Seatbelt
            // would deny to a new open or connection.
            let why = match FileType::from_raw_mode(stat.st_mode) {
                FileType::CharacterDevice | FileType::Fifo => continue,
                FileType::Socket => "a socket",
                FileType::RegularFile => "a file (macOS needs a terminal or pipe)",
                _ => "neither a terminal nor a pipe",
            };
            bail!("{}", crate::sandbox::stdio_refusal_message(n, why));
        }
        Ok(())
    }

    pub(crate) fn probe_support() -> Result<()> {
        if !Path::new(SANDBOX_EXEC).is_file() {
            bail!("macOS Seatbelt requires {SANDBOX_EXEC}, which is missing");
        }
        if rustix::process::geteuid().is_root() {
            bail!("--strict on macOS must run as an unprivileged user");
        }
        let output = Command::new(SANDBOX_EXEC)
            .args([
                "-p",
                "(version 1) (deny default) (allow process-exec file-read* file-map-executable)",
                "--",
                "/usr/bin/true",
            ])
            .env_clear()
            .stdin(Stdio::null())
            .output()
            .context("cannot run the macOS Seatbelt probe")?;
        if !output.status.success() {
            bail!(
                "macOS Seatbelt probe failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(())
    }

    fn resolve_1password(roots: &mut Vec<PathBuf>, home: &Path) -> Result<()> {
        let app_support = home.join("Library/Application Support");
        let entries = match fs::read_dir(&app_support) {
            Ok(entries) => entries,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(err).context("strict sandbox: cannot inspect Application Support");
            }
        };
        for entry in entries {
            let entry =
                entry.context("strict sandbox: cannot inspect Application Support entry")?;
            if entry
                .file_name()
                .to_string_lossy()
                .get(..9)
                .is_some_and(|name| name.eq_ignore_ascii_case("1Password"))
            {
                roots.push(resolve_path(&entry.path())?);
            }
        }
        Ok(())
    }

    pub(crate) fn wrap_command(
        data_dir: &Path,
        policy_path: Option<&Path>,
        env_files: &[PathBuf],
        listener_addrs: &[SocketAddr],
        ca_dir: &Path,
        pty_slave_path: Option<&Path>,
        (program, args): (&str, &[String]),
    ) -> Result<Vec<String>> {
        let cwd = std::env::current_dir()
            .and_then(|cwd| cwd.canonicalize())
            .context("strict sandbox: cannot resolve the workspace directory")?;
        let home = std::env::var_os("HOME")
            .filter(|home| Path::new(home).is_absolute())
            .context("strict sandbox: HOME must be an absolute directory")?;
        let home = PathBuf::from(home)
            .canonicalize()
            .context("strict sandbox: cannot resolve HOME")?;
        let temp_dir = std::env::temp_dir()
            .canonicalize()
            .context("strict sandbox: cannot resolve TMPDIR")?;
        let data_dir = data_dir
            .canonicalize()
            .context("strict sandbox: cannot resolve the Hyperion data directory")?;
        let xdg = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .map(|path| path.components().collect::<PathBuf>());
        let config = home.join(".config");
        let mut loaded_env_paths = Vec::new();
        for path in env_files {
            let resolved = path.canonicalize().with_context(|| {
                format!(
                    "strict sandbox: cannot resolve loaded env file {}",
                    path.display()
                )
            })?;
            loaded_env_paths.push(resolved);
            // Include the original filename for lstat of a symlink to an env file.
            if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
                loaded_env_paths.push(cwd.join(parent).canonicalize()?.join(name));
            }
        }
        let mut hidden_aliases = Vec::new();
        // Preserve protection for existing Keychains and Group Containers aliases
        // that may resolve outside the newly hidden Library directory.
        for path in SENSITIVE_HOME_ENTRIES
            .iter()
            .chain(HOME_HIDDEN)
            .chain(["Library/Keychains", "Library/Group Containers"].iter())
            .map(|entry| home.join(entry))
            .chain(SYSTEM_HIDDEN.iter().map(PathBuf::from))
        {
            hidden_aliases.push(resolve_path(&path)?);
        }
        for dir in std::iter::once(&config).chain(xdg.as_ref()) {
            let resolved = resolve_path(dir)?;
            for entry in SENSITIVE_CONFIG_ENTRIES {
                hidden_aliases.push(resolve_path(&resolved.join(entry))?);
                hidden_aliases.push(resolved.join(entry));
            }
        }
        resolve_1password(&mut hidden_aliases, &home)?;
        let mut read_only_paths = HOME_READ_ONLY
            .iter()
            .map(|entry| resolve_path(&home.join(entry)))
            .collect::<Result<Vec<_>>>()?;
        resolve_workspace_read_only_paths(&cwd, &mut read_only_paths)?;
        read_only_paths.push(ca_dir.to_owned());
        if let Some(path) = policy_path {
            use std::os::unix::fs::MetadataExt;
            let policy = path
                .canonicalize()
                .context("strict sandbox: cannot resolve policy")?;
            if policy.metadata()?.nlink() > 1 {
                bail!("strict sandbox: loaded policy has multiple hard links");
            }
            hidden_aliases.push(policy);
        }
        let profile = build_seatbelt_profile(&MacosSeatbeltSpec {
            cwd: &cwd,
            home: &home,
            data_dir: &data_dir,
            temp_dir: &temp_dir,
            xdg_config_home: xdg.as_deref(),
            env_files: &loaded_env_paths,
            hidden_aliases: &hidden_aliases,
            read_only_paths: &read_only_paths,
            listener_addrs,
            pty_slave_path,
        })?;

        // Ask Seatbelt to compile and install the final profile before starting the
        // agent. A rejection is a Hyperion setup error, not the agent's exit status.
        let output = Command::new(SANDBOX_EXEC)
            .args(["-p", &profile, "--", "/usr/bin/true"])
            .env_clear()
            .stdin(Stdio::null())
            .output()
            .context("cannot validate the macOS Seatbelt profile")?;
        if !output.status.success() {
            bail!(
                "macOS Seatbelt rejected the strict profile: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let mut wrapped_args = vec![
            "-p".to_owned(),
            profile,
            "--".to_owned(),
            program.to_owned(),
        ];
        wrapped_args.extend_from_slice(args);
        Ok(wrapped_args)
    }

    // No loader configuration from the assembled agent environment may reach the
    // launcher, which loads before Seatbelt enters force.
    pub(crate) fn launcher_env_remove(key: &std::ffi::OsStr) -> bool {
        let key = key.as_encoded_bytes();
        [b"DYLD_".as_slice(), b"LD_", b"_DYLD_", b"__XPC_DYLD_"]
            .iter()
            .any(|prefix| key.starts_with(prefix))
    }
}

#[cfg(target_os = "macos")]
pub(crate) use launch::{
    SANDBOX_EXEC, check_stdio, launcher_env_remove, probe_support, protect_inherited_descriptors,
    wrap_command,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> MacosSeatbeltSpec<'static> {
        MacosSeatbeltSpec {
            cwd: Path::new("/Users/alice/project"),
            home: Path::new("/Users/alice"),
            data_dir: Path::new("/private/var/hyperion"),
            temp_dir: Path::new("/private/var/folders/t/T"),
            xdg_config_home: Some(Path::new("/Users/alice/config")),
            env_files: &[],
            hidden_aliases: &[],
            read_only_paths: &[],
            listener_addrs: &[],
            pty_slave_path: None,
        }
    }

    #[test]
    fn escapes_quotes_and_backslashes_in_paths() {
        let cwd = Path::new(r#"/Users/alice/a\"b"#);
        let profile =
            build_seatbelt_profile(&MacosSeatbeltSpec { cwd, ..fixture() }).expect("profile");
        assert!(profile.contains(r#"(allow file-write* (subpath "/Users/alice/a\\\"b"))"#));
    }

    #[test]
    fn rejects_nul_and_other_control_characters() {
        for control in ['\0', '\n', '\r', '\t', '\u{7f}', '\u{85}'] {
            let path = format!("/Users/alice/bad{control}path");
            let env_files = [PathBuf::from(path)];
            let error = build_seatbelt_profile(&MacosSeatbeltSpec {
                env_files: &env_files,
                ..fixture()
            })
            .expect_err("reject malformed path");
            assert!(error.to_string().contains("control character"));
        }
    }

    #[test]
    #[cfg(any(unix, windows))]
    fn rejects_non_utf8_paths() {
        #[cfg(unix)]
        let cwd = {
            use std::os::unix::ffi::OsStrExt;

            PathBuf::from(std::ffi::OsStr::from_bytes(b"/Users/alice/\xff"))
        };
        #[cfg(windows)]
        let cwd = {
            use std::os::windows::ffi::OsStringExt;

            let mut wide: Vec<_> = "/Users/alice/".encode_utf16().collect();
            wide.push(0xd800);
            PathBuf::from(std::ffi::OsString::from_wide(&wide))
        };
        let error = build_seatbelt_profile(&MacosSeatbeltSpec {
            cwd: &cwd,
            ..fixture()
        })
        .expect_err("reject non-UTF-8 path");
        assert!(error.to_string().contains("not valid UTF-8"));
    }

    #[test]
    fn refuses_home_and_ancestors_as_writable_roots() {
        for cwd in ["/", "/Users", "/Users/alice", "/System/Volumes/Data/Users"] {
            assert!(
                build_seatbelt_profile(&MacosSeatbeltSpec {
                    cwd: Path::new(cwd),
                    ..fixture()
                })
                .is_err(),
                "accepted {cwd}"
            );
        }
        assert!(
            build_seatbelt_profile(&MacosSeatbeltSpec {
                temp_dir: Path::new("/Users"),
                ..fixture()
            })
            .is_err()
        );
        assert!(
            build_seatbelt_profile(&MacosSeatbeltSpec {
                cwd: Path::new("/Users/alice/project/../.."),
                ..fixture()
            })
            .is_err()
        );
        assert!(
            build_seatbelt_profile(&MacosSeatbeltSpec {
                cwd: Path::new("/Users/alic"),
                ..fixture()
            })
            .is_ok()
        );
    }

    #[test]
    fn only_allows_safe_devices_and_the_allocated_pty() {
        let profile = build_seatbelt_profile(&fixture()).expect("profile");
        for device in [
            "/dev/null",
            "/dev/zero",
            "/dev/random",
            "/dev/urandom",
            "/dev/tty",
            "/dev/dtracehelper",
        ] {
            assert!(profile.contains(&format!(
                "(allow file-read* file-test-existence (literal \"{device}\"))"
            )));
        }
        assert!(profile.contains(r#"(allow file-read* file-test-existence (subpath "/dev/fd"))"#));
        assert!(!profile.contains(r#"(subpath "/dev")"#));
        assert!(!profile.contains("/dev/ttys"));
        assert!(
            build_seatbelt_profile(&MacosSeatbeltSpec {
                cwd: Path::new("/dev"),
                ..fixture()
            })
            .is_err()
        );

        let profile = build_seatbelt_profile(&MacosSeatbeltSpec {
            pty_slave_path: Some(Path::new("/dev/ttys017")),
            ..fixture()
        })
        .expect("profile with PTY");
        let tty_rules: Vec<_> = profile
            .lines()
            .filter(|line| line.contains("/dev/ttys"))
            .collect();
        assert_eq!(
            tty_rules,
            [
                r#"(allow file-read* file-test-existence file-write-data file-ioctl (literal "/dev/ttys017"))"#
            ]
        );
    }

    #[test]
    fn permits_system_toolchains_and_same_sandbox_signals() {
        let profile = build_seatbelt_profile(&fixture()).expect("profile");
        for path in [
            "/Library/Developer/CommandLineTools",
            "/Applications/Xcode.app",
            "/private/var/db/xcode_select_link",
            "/private/var/select",
            "/private/var/db/timezone",
        ] {
            assert!(profile.contains(&format!(
                "(allow file-read* file-test-existence file-map-executable (subpath \"{path}\"))"
            )));
            assert!(profile.contains(&format!(
                "(deny file-write* file-write-unlink file-link (subpath \"{path}\"))"
            )));
        }
        assert!(profile.contains(
            r#"(allow file-read-metadata (literal "/etc") (literal "/var") (literal "/tmp"))"#
        ));
        assert!(profile.contains("(allow signal (target same-sandbox))"));
        assert!(!profile.contains("(allow signal (target self))"));
        assert!(profile.contains("(allow sysctl-read)"));
        assert!(profile.contains(r#"(deny sysctl-read (sysctl-name-prefix "kern.proc"))"#));
        assert!(profile.contains(r#"(global-name "com.apple.system.logger")"#));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn wraps_a_run_whose_env_file_was_a_pipe() {
        use std::os::fd::AsRawFd;
        let (reader, writer) = std::io::pipe().expect("pipe");
        drop(writer);
        let pipe = PathBuf::from(format!("/dev/fd/{}", reader.as_raw_fd()));
        let data = tempfile::tempdir().expect("data dir");
        let ca = tempfile::tempdir().expect("ca dir");
        let env_files =
            crate::commands::strict_env_files(data.path(), &[pipe]).expect("select masks");
        launch::wrap_command(
            data.path(),
            None,
            &env_files,
            &[],
            ca.path(),
            None,
            ("/usr/bin/true", &[]),
        )
        .expect("Seatbelt accepts the profile");
    }

    #[test]
    fn hides_credentials_env_files_and_resolved_aliases() {
        let env_files = [
            PathBuf::from("/Users/alice/project/.env"),
            PathBuf::from("/Users/alice/elsewhere/custom.env"),
        ];
        let hidden_aliases = [PathBuf::from("/Users/alice/dotfiles/gh")];
        let profile = build_seatbelt_profile(&MacosSeatbeltSpec {
            env_files: &env_files,
            hidden_aliases: &hidden_aliases,
            ..fixture()
        })
        .expect("profile");
        assert!(profile.starts_with("(version 1)\n(deny default)\n"));

        let paths = SENSITIVE_HOME_ENTRIES
            .iter()
            .map(|entry| format!("/Users/alice/{entry}"))
            .chain(SENSITIVE_CONFIG_ENTRIES.iter().flat_map(|entry| {
                [
                    format!("/Users/alice/.config/{entry}"),
                    format!("/Users/alice/config/{entry}"),
                ]
            }))
            .chain(
                [
                    "/private/var/hyperion",
                    "/Users/alice/Library",
                    "/Library/Keychains",
                    "/opt/homebrew/var",
                    "/usr/local/var",
                    "/Users/alice/project/.env",
                    "/Users/alice/elsewhere/custom.env",
                    "/Users/alice/dotfiles/gh",
                ]
                .map(str::to_owned),
            );
        for path in paths {
            assert!(
                profile
                    .lines()
                    .any(|rule| rule.starts_with("(deny file-read* ")
                        && rule.contains("file-read-metadata")
                        && rule.contains("file-write*")
                        && rule.contains(&format!("(subpath \"{path}\")"))),
                "missing deny for {path}"
            );
        }
        for service in [
            "com.apple.SecurityServer",
            "com.apple.securityd",
            "com.apple.secd",
            "com.apple.security.agent",
        ] {
            assert!(profile.contains(&format!("(deny mach-lookup (global-name \"{service}\"))")));
            assert_eq!(profile.matches(service).count(), 1);
        }
        assert!(profile.contains(r#"(deny file-write-unlink (literal "/Users/alice/project"))"#));
    }

    #[test]
    fn only_grants_writes_to_workspace_temp_and_safe_devices() {
        let profile = build_seatbelt_profile(&fixture()).expect("profile");
        let grants: BTreeSet<_> = profile
            .lines()
            .filter(|line| line.starts_with("(allow file-write"))
            .collect();
        assert_eq!(
            grants,
            BTreeSet::from([
                r#"(allow file-write* (subpath "/Users/alice/project"))"#,
                r#"(allow file-write* (subpath "/tmp"))"#,
                r#"(allow file-write* (subpath "/private/tmp"))"#,
                r#"(allow file-write* (subpath "/private/var/tmp"))"#,
                r#"(allow file-write* (subpath "/private/var/folders/t/T"))"#,
                r#"(allow file-write* (literal "/dev/null"))"#,
                r#"(allow file-write* (literal "/dev/tty"))"#,
                r#"(allow file-write* (literal "/dev/zero"))"#,
                r#"(allow file-write* (literal "/dev/dtracehelper"))"#,
            ])
        );
        assert!(profile.contains(r#"(deny file-write* (literal "/Users/alice"))"#));
        for path in [".local/bin", ".zshrc", ".bashrc", ".config"] {
            assert!(profile.contains(&format!(
                "(deny file-write* file-write-unlink file-link (subpath \"/Users/alice/{path}\"))"
            )));
        }
    }

    #[test]
    fn protects_project_control_files_from_writes() {
        let read_only_paths = [
            PathBuf::from("/Users/alice/repo/.git/config"),
            PathBuf::from("/Users/alice/repo/.git/hooks"),
        ];
        let profile = build_seatbelt_profile(&MacosSeatbeltSpec {
            read_only_paths: &read_only_paths,
            ..fixture()
        })
        .expect("profile");
        for path in [
            "/Users/alice/project/.git/config",
            "/Users/alice/project/.git/config.worktree",
            "/Users/alice/project/.git/hooks",
            "/Users/alice/project/.git/modules",
            "/Users/alice/project/.claude",
            "/Users/alice/project/.mcp.json",
            "/Users/alice/repo/.git/config",
            "/Users/alice/repo/.git/hooks",
        ] {
            assert!(profile.contains(&format!(
                "(deny file-write* file-write-unlink file-link (subpath \"{path}\"))"
            )));
        }
        assert!(
            profile.contains(r#"(deny file-write-unlink (literal "/Users/alice/project/.git"))"#)
        );
    }

    #[test]
    fn resolves_linked_worktree_and_common_git_paths() {
        let root = tempfile::tempdir().expect("test dir");
        let root = root.path().canonicalize().expect("absolute dir");
        let cwd = root.join("worktree");
        let common = root.join("repo/.git");
        let gitdir = common.join("worktrees/worktree");
        fs::create_dir(&cwd).expect("worktree dir");
        fs::create_dir_all(&gitdir).expect("gitdir");
        fs::write(
            cwd.join(".git"),
            "gitdir: ../repo/.git/worktrees/worktree\n",
        )
        .expect("pointer");
        fs::write(gitdir.join("commondir"), "../..\n").expect("common pointer");

        let mut paths = Vec::new();
        resolve_workspace_read_only_paths(&cwd, &mut paths).expect("resolve write denies");
        for path in [
            cwd.join(".git"),
            gitdir.join("commondir"),
            gitdir.join("config.worktree"),
            common.join("config"),
            common.join("hooks"),
            common.join("modules"),
        ] {
            assert!(paths.contains(&path), "missing {:?}", path);
        }
    }

    #[test]
    fn only_grants_outbound_tcp_to_bound_loopback_ports() {
        let listener_addrs = [
            "127.0.0.1:18080".parse().expect("HTTP"),
            "127.0.0.1:15432".parse().expect("Postgres"),
            "127.0.0.1:16379".parse().expect("Redis"),
            "[::1]:13306".parse().expect("optional database"),
            "127.0.0.1:18080".parse().expect("duplicate HTTP"),
        ];
        let profile = build_seatbelt_profile(&MacosSeatbeltSpec {
            listener_addrs: &listener_addrs,
            ..fixture()
        })
        .expect("profile");

        let rules: Vec<_> = profile
            .lines()
            .filter(|line| line.contains("network-outbound"))
            .collect();
        assert_eq!(
            rules,
            [
                "(deny network-outbound)",
                r#"(allow network-outbound (remote tcp4 "localhost:15432"))"#,
                r#"(allow network-outbound (remote tcp4 "localhost:16379"))"#,
                r#"(allow network-outbound (remote tcp4 "localhost:18080"))"#,
                r#"(allow network-outbound (remote tcp6 "localhost:13306"))"#,
            ]
        );
        for invalid in ["0.0.0.0:8080", "192.0.2.1:8080", "127.0.0.1:0"] {
            let addresses = [invalid.parse().expect("address")];
            assert!(
                build_seatbelt_profile(&MacosSeatbeltSpec {
                    listener_addrs: &addresses,
                    ..fixture()
                })
                .is_err(),
                "accepted {invalid}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn resolves_credential_paths_with_symlinked_config() {
        use std::fs;
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().expect("test dir");
        let dotfiles = root.path().join("dotfiles");
        let config = root.path().join(".config");
        fs::create_dir(&dotfiles).expect("dotfiles dir");
        symlink(&dotfiles, &config).expect("config symlink");
        assert_eq!(
            resolve_path(&config.join("gh")).expect("resolve if missing"),
            dotfiles.canonicalize().expect("absolute dir").join("gh")
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn seatbelt_enforces_profile_on_macos() {
        use std::fs;
        use std::net::TcpListener;
        use std::os::unix::net::UnixListener;
        use std::process::Command;

        let root = tempfile::tempdir_in(std::env::current_dir().expect("cwd")).expect("test dir");
        let root_path = root.path().canonicalize().expect("absolute dir");
        let home = root_path.join("home");
        let cwd = home.join("project");
        let data_dir = home.join(".hyperion");
        let temp_dir = root_path.join("temp");
        for dir in [
            &cwd,
            &data_dir,
            &temp_dir,
            &cwd.join(".git/hooks"),
            &home.join(".ssh"),
            &home.join("Library/Application Support/Firefox"),
        ] {
            fs::create_dir_all(dir).expect("fixture directory");
        }
        let dotenv = cwd.join(r#"quoted"\private.env"#);
        for path in [
            &dotenv,
            &cwd.join("hyperion.toml"),
            &data_dir.join("key"),
            &home.join(".ssh/id"),
            &home.join("Library/Application Support/Firefox/key"),
            &cwd.join(".git/config"),
        ] {
            fs::write(path, "secret").expect("fixture file");
        }
        let allowed = TcpListener::bind("127.0.0.1:0").expect("allowed listener");
        let allowed_v6 = TcpListener::bind("[::1]:0").expect("allowed IPv6 listener");
        let blocked = TcpListener::bind("127.0.0.1:0").expect("blocked listener");
        let socket_dir = tempfile::tempdir_in("/private/tmp").expect("socket dir");
        let socket_path = socket_dir.path().join("blocked.sock");
        let _unix = UnixListener::bind(&socket_path).expect("Unix listener");
        let allowed_addr = allowed.local_addr().expect("allowed address");
        let allowed_v6_addr = allowed_v6.local_addr().expect("allowed IPv6 address");
        let (_pty, slave) = crate::pty::open_seatbelt_pty().expect("run PTY");
        let (_other_pty, other_slave) = crate::pty::open_seatbelt_pty().expect("other PTY");
        let profile = build_seatbelt_profile(&MacosSeatbeltSpec {
            cwd: &cwd,
            home: &home,
            data_dir: &data_dir,
            temp_dir: &temp_dir,
            hidden_aliases: &[cwd.join("hyperion.toml")],
            env_files: std::slice::from_ref(&dotenv),
            listener_addrs: &[allowed_addr, allowed_v6_addr],
            pty_slave_path: Some(&slave),
            ..fixture()
        })
        .expect("profile");
        let output = Command::new(SANDBOX_EXEC)
            .current_dir(&cwd)
            .args(["-p", &profile, "--", "/bin/sh", "-exc"])
            .arg(
                r#"
                /usr/bin/touch ./workspace-write "$2/temp-write"
                /bin/echo ok >/dev/null
                for secret in ./hyperion.toml "$1/.hyperion/key" "$1/.ssh/id" "$1/Library/Application Support/Firefox/key" "$3"; do
                    if /bin/cat "$secret" || /usr/bin/stat "$secret" || /usr/bin/touch "$secret"; then
                        echo "accessible secret: $secret" >&2
                        exit 1
                    fi
                done
                if /usr/bin/touch "$1/.zshrc"; then
                    exit 1
                fi
                /bin/cat .git/config
                if /usr/bin/touch .git/config ||
                    /usr/bin/touch .git/hooks/pre-commit ||
                    /bin/rm .git/config ||
                    /bin/ln .git/config ./config-link; then
                    exit 1
                fi
                /bin/echo ok >"$8"
                /bin/stty -f "$8" -g
                if /usr/bin/stat "$9" || /bin/stty -f "$9" -g; then
                    exit 1
                fi
                /bin/sleep 2 &
                child=$!
                kill "$child"
                wait "$child" || true
                /usr/bin/nc -n -z -w 2 127.0.0.1 "$4"
                /usr/bin/nc -6 -n -z -w 2 ::1 "$5"
                if /usr/bin/nc -n -z -w 2 127.0.0.1 "$6" || /usr/bin/nc -U -w 2 "$7" </dev/null; then
                    exit 1
                fi
                "#,
            )
            .arg("seatbelt-test")
            .args([home.as_path(), temp_dir.as_path(), dotenv.as_path()])
            .arg(allowed_addr.port().to_string())
            .arg(allowed_v6_addr.port().to_string())
            .arg(blocked.local_addr().expect("blocked address").port().to_string())
            .arg(socket_path)
            .args([slave, other_slave])
            .env_clear()
            .output()
            .expect("launch Seatbelt");
        if !output.status.success() {
            let sandbox_log = Command::new("/usr/bin/log")
                .args([
                    "show",
                    "--last",
                    "30s",
                    "--style",
                    "compact",
                    "--predicate",
                    r#"subsystem == "com.apple.sandbox.reporting""#,
                ])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
                .unwrap_or_else(|e| format!("failed to query sandbox log: {e}"));
            panic!(
                "Seatbelt test failed ({:?}):\nstdout:\n{}\nstderr:\n{}\nsandbox log:\n{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
                sandbox_log,
            );
        }
    }
}
