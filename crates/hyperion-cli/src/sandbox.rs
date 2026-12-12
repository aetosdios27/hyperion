//! `hyperion run --strict` (v0.4): a kernel-enforced sandbox around the agent child so it cannot
//! bypass Hyperion.
//!
//! The child must not be able to (1) open TCP connections anywhere but this run's own loopback
//! listeners (MITM proxy + Ghost listeners) — so ignoring `HTTP_PROXY` fails — or (2) read the
//! Hyperion data dir (vault, CA key, ledger, lease scopes, control tokens) or write the policy.
//!
//! # Design (Linux, no `unsafe`)
//!
//! `pre_exec` is unsafe, so the parent never touches the child between `fork` and `exec`.
//! Instead it spawns *itself* as `hyperion __sandbox-exec <plan> -- <cmd>`. That helper
//! computes the filesystem grants, applies a Landlock ruleset to itself (plus `no_new_privs`)
//! and `exec`s the real command, which inherits the domain irrevocably. Any failure before the
//! `exec` exits with [`SANDBOX_SETUP_FAILED_EXIT`]: the real command never runs unconfined.
//!
//! Landlock is allow-list based, so "everything except the data dir" is expressed by walking
//! from `/` down each protected path: every ancestor directory gets a narrow grant (list-only
//! when a hidden path lies beneath it), and every sibling entry gets full access. Each grant
//! is re-checked against the path the kernel actually opened (via `/proc/self/fd`), so a
//! symlink such as `~/x -> ~/.hyperion` can never widen access to a protected path.
//!
//! Network: the outer `__sandbox-exec` supervisor first moves into a private user + network
//! namespace (only `lo`), so no external address is routable, and re-exposes this run's
//! listeners there on the same loopback ports via UNIX-socket forwarders
//! (`sandbox_net`, `sandbox_relay`). It then runs `__sandbox-exec-inner`, which applies the
//! rules below and execs the agent. Landlock's TCP rule matches ports only, not addresses,
//! so on its own it is defence in depth inside the namespace.
//!
//! The vault's OS keyring backend is the kernel keyring (keyutils; no Secret Service in this
//! build), which Landlock does not mediate, so `keyctl`/`add_key`/`request_key` are denied
//! with a seccomp filter. Inherited descriptors are marked close-on-exec and protected files
//! with extra hard links are refused, since Landlock checks paths, not inodes or open fds.
//!
//! Minimum: Landlock ABI v4 (TCP connect rules). Newer ABIs are used when present and
//! reported: v6 scopes (no signals to Hyperion, no abstract UNIX sockets), v9 path UNIX
//! socket blocking (D-Bus keyring, docker.sock) and v10 UDP blocking (DNS/QUIC egress).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};

/// Hidden internal subcommand the parent re-execs to apply the sandbox before the real `exec`.
pub const SANDBOX_EXEC_SUBCOMMAND: &str = "__sandbox-exec";
/// Hidden internal subcommand run *inside* the isolated namespace by `__sandbox-exec`: it
/// applies Landlock + seccomp to itself and execs the agent.
pub const SANDBOX_INNER_SUBCOMMAND: &str = "__sandbox-exec-inner";
/// Hidden internal subcommand run inside the isolated namespace: binds `127.0.0.1:<port>`
/// for each allowed port and relays to `<forward dir>/<port>.sock`.
pub const SANDBOX_FORWARD_SUBCOMMAND: &str = "__sandbox-forward";
/// Exit code of `__sandbox-exec` when the sandbox could not be applied (command never ran).
pub const SANDBOX_SETUP_FAILED_EXIT: u8 = 125;
/// Exit code of `__sandbox-exec` when the sandbox applied but `exec` of the command failed.
pub const SANDBOX_EXEC_FAILED_EXIT: u8 = 127;

/// Upper bound on allowed loopback TCP ports in one plan.
pub const MAX_ALLOWED_PORTS: usize = 256;
/// Upper bound on protected (hidden / read-only) paths in one plan.
pub const MAX_PROTECTED_PATHS: usize = 128;
/// Upper bound on writable root paths in one plan.
pub const MAX_WRITABLE_PATHS: usize = 64;
/// Upper bound on entries read from any single ancestor directory while building grants.
pub const MAX_DIR_ENTRIES: usize = 16_384;
/// Upper bound on the total number of filesystem grants (kernel rule count).
pub const MAX_FS_GRANTS: usize = 65_536;
/// Upper bound on the encoded argument count of `__sandbox-exec` before `--`.
const MAX_PLAN_ARGS: usize =
    2 * (2 * MAX_ALLOWED_PORTS + 2 * MAX_PROTECTED_PATHS + MAX_WRITABLE_PATHS + 4);

const ARG_ALLOW_PORT: &str = "--allow-tcp-port";
const ARG_HIDE: &str = "--hide";
const ARG_READ_ONLY: &str = "--read-only";
const ARG_WRITABLE: &str = "--writable";
const ARG_HOME_DIR: &str = "--home-dir";
const ARG_FORWARD_DIR: &str = "--forward-dir";
const ARG_SUPERVISOR_PID: &str = "--supervisor-pid";
const ARG_FORWARD: &str = "--forward";
const ARG_AGENT_ENV: &str = "--agent-env";
const ARG_MASK: &str = "--mask";

/// Top-level entries under `$HOME` that hold credentials or sensitive configuration and are
/// omitted (never readable) in `--strict` mode.
pub const SENSITIVE_HOME_ENTRIES: &[&str] = &[
    ".hyperion",
    ".ssh",
    ".aws",
    ".gnupg",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".kube",
    ".docker",
    ".git-credentials",
    ".cargo",
    ".azure",
    ".gcloud",
    ".boto",
    ".s3cfg",
    ".vault-token",
    ".env",
    ".env.local",
];

/// Entries under `$HOME/.config` that hold credentials or sensitive configuration and are
/// omitted (never readable) in `--strict` mode.
pub const SENSITIVE_CONFIG_ENTRIES: &[&str] = &[
    "gh",
    "gcloud",
    "aws",
    "op",
    "1Password",
    "hub",
    "sops",
    "hyperion",
];

/// What the sandboxed child may do with a protected path (and everything beneath it).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PathAccess {
    /// No read, write, exec or create access at all.
    Hidden,
    /// Read/execute only: no write, truncate, create, remove or rename.
    ReadOnly,
}

/// Everything `__sandbox-exec` needs: which loopback ports the child may connect to and
/// which paths it must not read (or write).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StrictPlan {
    pub allow_tcp_ports: BTreeSet<u16>,
    pub protected: BTreeMap<PathBuf, PathAccess>,
    /// Explicit directories/devices granted read+write access (cwd, temp dirs, safe `/dev/*`).
    /// Everything else outside `protected` is at most read-only; `$HOME` is never writable.
    pub writable: BTreeSet<PathBuf>,
    /// User home directory (`$HOME`), whose sensitive credential entries are omitted from grants
    /// and which is never permitted in `writable`.
    pub home_dir: Option<PathBuf>,
    /// Directory holding `<port>.sock` UNIX sockets that reach the real listeners.
    pub forward_dir: Option<PathBuf>,
    /// Pid of the outer supervisor (inner process only).
    pub supervisor_pid: Option<u32>,
    /// Exact listener addresses re-exposed inside the namespace (each also allows its port).
    pub forwards: BTreeSet<std::net::SocketAddr>,
    /// Private file carrying the agent's environment; applied only at the final exec.
    pub agent_env: Option<PathBuf>,
    /// Files masked with a read-only `/dev/null` bind mount in the sandbox's private mount
    /// namespace (loaded policy, dotenv and explicit env files): unreadable, while their
    /// directory stays usable.
    pub masked: BTreeSet<PathBuf>,
}

impl StrictPlan {
    /// Adds a TCP port the child may connect to. Port 0 is meaningless and rejected.
    pub fn allow_port(&mut self, port: u16) -> Result<()> {
        if port == 0 {
            bail!("strict sandbox: refusing to allow TCP port 0");
        }
        self.allow_tcp_ports.insert(port);
        if self.allow_tcp_ports.len() > MAX_ALLOWED_PORTS {
            bail!("strict sandbox: more than {MAX_ALLOWED_PORTS} allowed TCP ports");
        }
        Ok(())
    }

    /// Re-exposes the listener at `addr` inside the namespace. Only loopback or unspecified
    /// addresses can be represented there (the namespace has nothing but `lo`).
    pub fn add_forward(&mut self, addr: std::net::SocketAddr) -> Result<()> {
        if !(addr.ip().is_loopback() || addr.ip().is_unspecified()) {
            bail!(
                "strict sandbox: listener {addr} is neither loopback nor unspecified and cannot \
                 be re-exposed inside the sandbox"
            );
        }
        self.allow_port(addr.port())?;
        self.forwards.insert(addr);
        if self.forwards.len() > MAX_ALLOWED_PORTS {
            bail!("strict sandbox: more than {MAX_ALLOWED_PORTS} forwarded listeners");
        }
        Ok(())
    }

    /// Protects `path`. When a path is protected twice the stricter access wins.
    pub fn protect(&mut self, path: impl Into<PathBuf>, access: PathAccess) -> Result<()> {
        let path = path.into();
        if !path.is_absolute() {
            bail!(
                "strict sandbox: protected path {} must be absolute",
                path.display()
            );
        }
        if path.parent().is_none() {
            bail!("strict sandbox: refusing to protect the filesystem root");
        }
        let entry = self.protected.entry(path).or_insert(access);
        *entry = (*entry).min(access);
        if self.protected.len() > MAX_PROTECTED_PATHS {
            bail!("strict sandbox: more than {MAX_PROTECTED_PATHS} protected paths");
        }
        Ok(())
    }

    /// Grants read+write access to `path` (must be absolute and not the filesystem root).
    pub fn allow_write(&mut self, path: impl Into<PathBuf>) -> Result<()> {
        let path = path.into();
        if !path.is_absolute() || path.parent().is_none() {
            bail!(
                "strict sandbox: writable path {} must be absolute and not the root",
                path.display()
            );
        }
        self.writable.insert(path);
        if self.writable.len() > MAX_WRITABLE_PATHS {
            bail!("strict sandbox: more than {MAX_WRITABLE_PATHS} writable paths");
        }
        Ok(())
    }

    /// Masks the file at `path` (absolute) inside the sandbox.
    pub fn mask(&mut self, path: impl Into<PathBuf>) -> Result<()> {
        let path = path.into();
        if !path.is_absolute() || path.parent().is_none() {
            bail!(
                "strict sandbox: masked path {} must be absolute and not the root",
                path.display()
            );
        }
        self.masked.insert(path);
        if self.masked.len() > MAX_PROTECTED_PATHS {
            bail!(
                "strict sandbox: more than {MAX_PROTECTED_PATHS} masked files. \
                 Run from a smaller project directory or pass fewer --env-file paths"
            );
        }
        Ok(())
    }

    /// Encodes the plan as `__sandbox-exec` arguments (without the subcommand or `--`).
    /// Paths must be valid UTF-8 so the plan can travel through the PTY spawner's `&[String]`.
    pub fn to_args(&self) -> Result<Vec<String>> {
        let mut out = Vec::new();
        if let Some(dir) = &self.forward_dir {
            let Some(s) = dir.to_str() else {
                bail!("strict sandbox: forward dir is not valid UTF-8");
            };
            out.push(ARG_FORWARD_DIR.to_owned());
            out.push(s.to_owned());
        }
        if let Some(home) = &self.home_dir {
            let Some(s) = home.to_str() else {
                bail!("strict sandbox: home dir is not valid UTF-8");
            };
            out.push(ARG_HOME_DIR.to_owned());
            out.push(s.to_owned());
        }
        if let Some(pid) = self.supervisor_pid {
            out.push(ARG_SUPERVISOR_PID.to_owned());
            out.push(pid.to_string());
        }
        if let Some(env) = &self.agent_env {
            let Some(s) = env.to_str() else {
                bail!("strict sandbox: agent env path is not valid UTF-8");
            };
            out.push(ARG_AGENT_ENV.to_owned());
            out.push(s.to_owned());
        }
        for addr in &self.forwards {
            out.push(ARG_FORWARD.to_owned());
            out.push(addr.to_string());
        }
        for port in &self.allow_tcp_ports {
            out.push(ARG_ALLOW_PORT.to_owned());
            out.push(port.to_string());
        }
        for path in &self.writable {
            let Some(s) = path.to_str() else {
                bail!("strict sandbox: writable path is not valid UTF-8");
            };
            out.push(ARG_WRITABLE.to_owned());
            out.push(s.to_owned());
        }
        for path in &self.masked {
            let Some(s) = path.to_str() else {
                bail!("strict sandbox: masked path is not valid UTF-8");
            };
            out.push(ARG_MASK.to_owned());
            out.push(s.to_owned());
        }
        for (path, access) in &self.protected {
            let flag = match access {
                PathAccess::Hidden => ARG_HIDE,
                PathAccess::ReadOnly => ARG_READ_ONLY,
            };
            let Some(s) = path.to_str() else {
                bail!("strict sandbox: protected path is not valid UTF-8");
            };
            out.push(flag.to_owned());
            out.push(s.to_owned());
        }
        Ok(out)
    }

    /// Wraps `program args...` so it runs as `<exe> __sandbox-exec <plan> -- program args...`.
    pub fn wrap_command(
        &self,
        hyperion_exe: &Path,
        program: &str,
        args: &[String],
    ) -> Result<(String, Vec<String>)> {
        let Some(exe) = hyperion_exe.to_str() else {
            bail!("strict sandbox: hyperion executable path is not valid UTF-8");
        };
        let mut wrapped = vec![SANDBOX_EXEC_SUBCOMMAND.to_owned()];
        wrapped.extend(self.to_args()?);
        wrapped.push("--".to_owned());
        wrapped.push(program.to_owned());
        wrapped.extend(args.iter().cloned());
        Ok((exe.to_owned(), wrapped))
    }
}

/// Marker attached to every parent-side `--strict` setup failure so `run_main` exits with
/// [`SANDBOX_SETUP_FAILED_EXIT`] instead of the generic failure code.
#[derive(Debug)]
pub struct StrictSetupError;

impl std::fmt::Display for StrictSetupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("--strict sandbox setup failed; the command was not started")
    }
}

impl std::error::Error for StrictSetupError {}

/// `true` when `err` is (or wraps) a strict sandbox setup failure.
pub fn is_strict_setup_error(err: &anyhow::Error) -> bool {
    err.downcast_ref::<StrictSetupError>().is_some()
        || err.chain().any(|e| e.is::<StrictSetupError>())
}

/// Inputs for the plan of one `hyperion run --strict` session.
pub struct RunPlanInputs<'a> {
    pub data_dir: &'a Path,
    /// The MITM proxy and every Ghost listener address of this run, exactly as bound.
    pub listener_addrs: &'a [std::net::SocketAddr],
    /// CA files the child needs (read-only) for TLS through the proxy.
    pub ca_paths: &'a [&'a Path],
    /// The policy file actually loaded for this run, if any.
    pub policy_path: Option<&'a Path>,
    /// Per-run directory of `<port>.sock` relays (under the hidden data dir).
    pub forward_dir: Option<&'a Path>,
    /// Discovered dotenv files and explicit `--env-file` paths to hide.
    pub env_files: &'a [PathBuf],
    /// Private file carrying the agent environment (inside the forward dir).
    pub agent_env: Option<&'a Path>,
    /// Current working directory (project workspace) granted read+write access.
    /// When `None`, resolves `std::env::current_dir()`.
    pub cwd: Option<&'a Path>,
    /// User home directory (`$HOME`), never writable and whose sensitive entries are omitted.
    /// When `None`, resolves `std::env::var_os("HOME")`.
    pub home_dir: Option<&'a Path>,
}

/// Safe device nodes granted read+write access inside `--strict`.
const WRITABLE_DEV_NODES: &[&str] = &["/dev/null", "/dev/tty", "/dev/zero", "/dev/urandom"];

/// Ensures `path` is neither `$HOME` nor an ancestor of `$HOME` (e.g. `/` or `/home`).
fn check_writable_not_home(writable: &Path, home: Option<&Path>) -> Result<()> {
    let Some(home) = home else {
        return Ok(());
    };
    let w = std::fs::canonicalize(writable).unwrap_or_else(|_| writable.to_path_buf());
    let h = std::fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    if h.starts_with(&w) {
        bail!(
            "strict sandbox: refusing to grant write access to $HOME (path {} equals or contains {}); \
             cd into a project directory before running `hyp run --strict`",
            w.display(),
            h.display()
        );
    }
    Ok(())
}

/// Builds the strict plan for a run: hide the data dir (except the CA certs), hide the
/// loaded policy wherever it lives, restrict write
/// access strictly to `cwd`, temp dirs, and safe `/dev/*` nodes (never `$HOME`), hide sensitive
/// `$HOME` credential files, and allow TCP connect only to this run's listeners.
pub fn build_run_plan(inputs: &RunPlanInputs<'_>) -> Result<StrictPlan> {
    let mut plan = StrictPlan::default();
    for addr in inputs.listener_addrs {
        plan.add_forward(*addr)?;
    }
    let data_dir = absolutize(inputs.data_dir)?;
    plan.protect(&data_dir, PathAccess::Hidden)?;
    for ca in inputs.ca_paths {
        plan.protect(absolutize(ca)?, PathAccess::ReadOnly)?;
    }
    if let Some(policy) = inputs.policy_path {
        let policy = absolutize(policy)?;
        if policy.starts_with(&data_dir) {
            plan.protect(policy, PathAccess::Hidden)?;
        } else {
            // A mount mask keeps a repo-local policy private without restricting its siblings.
            plan.mask(policy)?;
        }
    }
    if let Some(dir) = inputs.forward_dir {
        let dir = absolutize(dir)?;
        // Normally already inside the hidden data dir; hide it explicitly regardless.
        plan.protect(dir.clone(), PathAccess::Hidden)?;
        plan.forward_dir = Some(dir);
    }
    for env_file in inputs.env_files {
        plan.mask(absolutize(env_file)?)?;
    }
    if let Some(env) = inputs.agent_env {
        plan.agent_env = Some(absolutize(env)?);
    }

    let home = match inputs.home_dir {
        Some(h) => Some(absolutize(h)?),
        None => std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .map(|p| absolutize(&p))
            .transpose()?,
    };
    let cwd = match inputs.cwd {
        Some(c) => absolutize(c)?,
        None => {
            std::env::current_dir().context("strict sandbox: cannot resolve the current dir")?
        }
    };
    check_writable_not_home(&cwd, home.as_deref())?;
    plan.allow_write(cwd)?;

    // Temp directories: only include existing dirs that do not equal or contain `$HOME`.
    let temp_candidates = [
        PathBuf::from("/tmp"),
        PathBuf::from("/var/tmp"),
        std::env::temp_dir(),
    ];
    for candidate in temp_candidates {
        if candidate.is_absolute()
            && candidate.parent().is_some()
            && candidate.exists()
            && check_writable_not_home(&candidate, home.as_deref()).is_ok()
        {
            plan.allow_write(candidate)?;
        }
    }
    for dev in WRITABLE_DEV_NODES {
        let p = Path::new(dev);
        if p.exists() {
            plan.allow_write(p)?;
        }
    }
    plan.home_dir = home;
    Ok(plan)
}

fn absolutize(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    let cwd = std::env::current_dir().context("strict sandbox: cannot resolve the current dir")?;
    Ok(cwd.join(path))
}

/// Parses the arguments after `__sandbox-exec` into a plan and the command to exec.
///
/// Strict: unknown flags, missing values, bad ports, relative paths, a missing `--` or an
/// empty command are all errors (the caller then refuses to run the command).
pub fn parse_sandbox_exec_args(args: &[OsString]) -> Result<(StrictPlan, Vec<OsString>)> {
    let mut plan = StrictPlan::default();
    let mut i = 0usize;
    loop {
        let Some(flag) = args.get(i) else {
            bail!("strict sandbox: missing `--` before the command");
        };
        if i > MAX_PLAN_ARGS {
            bail!("strict sandbox: too many sandbox arguments");
        }
        if flag == "--" {
            i += 1;
            break;
        }
        let Some(flag) = flag.to_str() else {
            bail!("strict sandbox: sandbox flag is not valid UTF-8");
        };
        let Some(value) = args.get(i + 1) else {
            bail!("strict sandbox: missing value for {flag}");
        };
        match flag {
            ARG_ALLOW_PORT => {
                let port = value
                    .to_str()
                    .and_then(|v| v.parse::<u16>().ok())
                    .context("strict sandbox: invalid TCP port")?;
                plan.allow_port(port)?;
            }
            ARG_HIDE | ARG_READ_ONLY => {
                let access = if flag == ARG_HIDE {
                    PathAccess::Hidden
                } else {
                    PathAccess::ReadOnly
                };
                plan.protect(PathBuf::from(value), access)?;
            }
            ARG_WRITABLE => {
                plan.allow_write(PathBuf::from(value))?;
            }
            ARG_HOME_DIR => {
                let dir = PathBuf::from(value);
                if !dir.is_absolute() || dir.parent().is_none() || plan.home_dir.is_some() {
                    bail!("strict sandbox: invalid or repeated home dir");
                }
                plan.home_dir = Some(dir);
            }
            ARG_FORWARD_DIR => {
                let dir = PathBuf::from(value);
                if !dir.is_absolute() || plan.forward_dir.is_some() {
                    bail!("strict sandbox: invalid or repeated forward dir");
                }
                plan.forward_dir = Some(dir);
            }
            ARG_FORWARD => {
                let addr = value
                    .to_str()
                    .and_then(|v| v.parse::<std::net::SocketAddr>().ok())
                    .context("strict sandbox: invalid forward address")?;
                plan.add_forward(addr)?;
            }
            ARG_AGENT_ENV => {
                let path = PathBuf::from(value);
                if !path.is_absolute() || plan.agent_env.is_some() {
                    bail!("strict sandbox: invalid or repeated agent env path");
                }
                plan.agent_env = Some(path);
            }
            ARG_MASK => plan.mask(PathBuf::from(value))?,
            ARG_SUPERVISOR_PID => {
                let pid = value
                    .to_str()
                    .and_then(|v| v.parse::<u32>().ok())
                    .filter(|p| *p > 1)
                    .context("strict sandbox: invalid supervisor pid")?;
                plan.supervisor_pid = Some(pid);
            }
            other => bail!("strict sandbox: unknown sandbox flag {other:?}"),
        }
        i += 2;
    }
    let cmd: Vec<OsString> = args.get(i..).unwrap_or_default().to_vec();
    if cmd.is_empty() {
        bail!("strict sandbox: no command to execute after `--`");
    }
    Ok((plan, cmd))
}

/// Access granted on one filesystem object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Grant {
    /// Read, list and execute.
    Read,
    /// Everything (except connecting to path UNIX sockets; see module docs).
    Full,
}

/// One filesystem grant: `grant` on `path` and everything beneath it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FsGrant {
    pub path: PathBuf,
    pub grant: Grant,
}

/// Access level in the unified filesystem policy tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FsLevel {
    /// No read, write, exec or create access at all.
    Hidden,
    /// Read/list/execute only.
    ReadOnly,
    /// Read, write, create, remove, execute (no path UNIX sockets).
    ReadWrite,
}

impl From<PathAccess> for FsLevel {
    fn from(access: PathAccess) -> Self {
        match access {
            PathAccess::Hidden => Self::Hidden,
            PathAccess::ReadOnly => Self::ReadOnly,
        }
    }
}

fn fs_level_to_grant(level: FsLevel) -> Option<Grant> {
    match level {
        FsLevel::Hidden => None,
        FsLevel::ReadOnly => Some(Grant::Read),
        FsLevel::ReadWrite => Some(Grant::Full),
    }
}

/// Returns `true` when `path` lies at or beneath a sensitive credential/config entry of `home`.
pub fn is_sensitive_home_path(home: &Path, path: &Path) -> bool {
    let Ok(rel) = path.strip_prefix(home) else {
        return false;
    };
    let mut comps = rel.components();
    let Some(Component::Normal(first)) = comps.next() else {
        return false;
    };
    let Some(first_str) = first.to_str() else {
        return false;
    };
    if SENSITIVE_HOME_ENTRIES.contains(&first_str) {
        return true;
    }
    if first_str == ".config"
        && let Some(Component::Normal(second)) = comps.next()
        && let Some(second_str) = second.to_str()
        && SENSITIVE_CONFIG_ENTRIES.contains(&second_str)
    {
        return true;
    }
    false
}

fn xdg_config_home_from_env() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

fn push_sensitive_if_exists(path: &Path, hidden: &mut Vec<PathBuf>) {
    if std::fs::symlink_metadata(path).is_err() {
        return;
    }
    if let Ok(real) = std::fs::canonicalize(path)
        && real.parent().is_some()
    {
        hidden.push(real);
    }
    if path.parent().is_some() {
        hidden.push(path.to_path_buf());
    }
}

fn probe_sensitive_config_dir(config_dir: &Path, hidden: &mut Vec<PathBuf>) {
    let mut dirs_to_probe = Vec::with_capacity(2);
    if let Ok(canon) = std::fs::canonicalize(config_dir)
        && canon.is_dir()
    {
        dirs_to_probe.push(canon);
    }
    if std::fs::metadata(config_dir).is_ok_and(|m| m.is_dir())
        && !dirs_to_probe.iter().any(|d| d == config_dir)
    {
        dirs_to_probe.push(config_dir.to_path_buf());
    }
    for dir in dirs_to_probe {
        for cfg_name in SENSITIVE_CONFIG_ENTRIES {
            let cfg_path = dir.join(cfg_name);
            push_sensitive_if_exists(&cfg_path, hidden);
        }
    }
}

/// Enumerates existing sensitive credential/config entries under `home`, `home/.config`
/// (following symlinked dotfiles directories), and an optional `XDG_CONFIG_HOME` override
/// by probing every known entry directly so large directories never truncate coverage.
pub fn collect_sensitive_home_paths_with_xdg(
    home: &Path,
    xdg_config_home: Option<&Path>,
) -> Vec<PathBuf> {
    let mut hidden = Vec::new();
    for name in SENSITIVE_HOME_ENTRIES {
        let path = home.join(name);
        push_sensitive_if_exists(&path, &mut hidden);
    }

    probe_sensitive_config_dir(&home.join(".config"), &mut hidden);
    if let Some(xdg) = xdg_config_home
        && xdg.is_absolute()
    {
        probe_sensitive_config_dir(xdg, &mut hidden);
    }

    hidden.sort();
    hidden.dedup();
    hidden
}

/// Enumerates existing sensitive credential/config entries under `home` (and `home/.config` /
/// `$XDG_CONFIG_HOME`) that must be omitted from `--strict` Landlock grants.
pub fn collect_sensitive_home_paths(home: &Path) -> Vec<PathBuf> {
    collect_sensitive_home_paths_with_xdg(home, xdg_config_home_from_env().as_deref())
}

/// Builds the unified canonical filesystem level map for `--strict`:
/// - Filesystem root `/` defaults to read-only (`Grant::Read`).
/// - Only explicitly allowed `writable` roots receive `FsLevel::ReadWrite` (never `$HOME`).
/// - Existing sensitive `$HOME` credential/config entries (including `$XDG_CONFIG_HOME` and
///   symlinked `~/.config`) receive `FsLevel::Hidden`.
/// - Hyperion's `protected` paths (`data_dir`, `ca_paths`, `policy_path`, `forward_dir`) apply
///   last and always take precedence over `writable`.
pub fn build_fs_rules(
    protected: &BTreeMap<PathBuf, PathAccess>,
    writable: &BTreeSet<PathBuf>,
    home_dir: Option<&Path>,
) -> Result<BTreeMap<PathBuf, FsLevel>> {
    build_fs_rules_with_xdg(
        protected,
        writable,
        home_dir,
        xdg_config_home_from_env().as_deref(),
    )
}

/// Like [`build_fs_rules`], with an explicit optional `XDG_CONFIG_HOME` directory.
pub fn build_fs_rules_with_xdg(
    protected: &BTreeMap<PathBuf, PathAccess>,
    writable: &BTreeSet<PathBuf>,
    home_dir: Option<&Path>,
    xdg_config_home: Option<&Path>,
) -> Result<BTreeMap<PathBuf, FsLevel>> {
    let canon_home = home_dir.and_then(|h| std::fs::canonicalize(h).ok());
    let mut rules: BTreeMap<PathBuf, FsLevel> = BTreeMap::new();

    for path in writable {
        check_writable_not_home(path, canon_home.as_deref().or(home_dir))?;
        let Ok(real) = std::fs::canonicalize(path) else {
            continue;
        };
        if real.parent().is_none() || !real.is_absolute() {
            bail!("strict sandbox: refusing to grant write access to the filesystem root");
        }
        check_writable_not_home(&real, canon_home.as_deref().or(home_dir))?;
        rules.insert(real, FsLevel::ReadWrite);
    }

    if let Some(ref home) = canon_home {
        for sensitive in collect_sensitive_home_paths_with_xdg(home, xdg_config_home) {
            rules.insert(sensitive, FsLevel::Hidden);
        }
    } else if let Some(xdg) = xdg_config_home
        && xdg.is_absolute()
    {
        let mut hidden = Vec::new();
        probe_sensitive_config_dir(xdg, &mut hidden);
        hidden.sort();
        hidden.dedup();
        for sensitive in hidden {
            rules.insert(sensitive, FsLevel::Hidden);
        }
    }

    for (path, access) in protected {
        let level = FsLevel::from(*access);
        rules
            .entry(path.clone())
            .and_modify(|existing| *existing = (*existing).min(level))
            .or_insert(level);
    }

    Ok(rules)
}

/// Effective level of a path: `None` = hidden, otherwise the maximal grant.
fn level_of_fs(rules: &BTreeMap<PathBuf, FsLevel>, path: &Path) -> Option<Grant> {
    for ancestor in path.ancestors() {
        if let Some(level) = rules.get(ancestor) {
            return fs_level_to_grant(*level);
        }
    }
    // Fail-closed default: anything not explicitly granted `ReadWrite` is read-only.
    Some(Grant::Read)
}

/// `true` when `path` is a strict ancestor of at least one rule path.
fn is_fs_rule_ancestor(rules: &BTreeMap<PathBuf, FsLevel>, path: &Path) -> bool {
    rules.keys().any(|p| p != path && p.starts_with(path))
}

/// Whether granting `grant` on the object whose real path is `real` would expose a protected
/// or read-only path beyond its allowed access.
pub fn grant_is_safe_for_levels(
    rules: &BTreeMap<PathBuf, FsLevel>,
    real: &Path,
    grant: Grant,
) -> bool {
    if level_of_fs(rules, real).is_none_or(|lvl| lvl < grant) {
        return false;
    }
    !rules.iter().any(|(p, level)| {
        p.starts_with(real) && fs_level_to_grant(*level).is_none_or(|l| l < grant)
    })
}

/// Whether granting `grant` on the object whose real path is `real` would expose a protected
/// path beyond its allowed access (legacy `PathAccess` wrapper, where root defaults to `Read`).
pub fn grant_is_safe(rules: &BTreeMap<PathBuf, PathAccess>, real: &Path, grant: Grant) -> bool {
    let fs_rules: BTreeMap<PathBuf, FsLevel> = rules
        .iter()
        .map(|(p, a)| (p.clone(), FsLevel::from(*a)))
        .collect();
    grant_is_safe_for_levels(&fs_rules, real, grant)
}

/// Canonicalizes protected paths. Every protected path is mandatory: a path that does not
/// resolve (including `NotFound`) aborts, as do the filesystem root and non-absolute results.
pub fn canonicalize_rules(
    protected: &BTreeMap<PathBuf, PathAccess>,
) -> Result<BTreeMap<PathBuf, PathAccess>> {
    let mut out: BTreeMap<PathBuf, PathAccess> = BTreeMap::new();
    for (path, access) in protected {
        let real = match std::fs::canonicalize(path) {
            Ok(real) => real,
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "strict sandbox: cannot resolve protected path {}",
                        path.display()
                    )
                });
            }
        };
        if real.parent().is_none() || !real.is_absolute() {
            bail!("strict sandbox: refusing to protect the filesystem root");
        }
        let entry = out.entry(real).or_insert(*access);
        *entry = (*entry).min(*access);
    }
    Ok(out)
}

/// Callback abstraction over "open this path and tell me what the kernel really opened".
/// Production uses `O_PATH` + `/proc/self/fd`; tests may use canonicalize.
pub trait Resolver {
    type Handle;
    /// Opens `path` (following symlinks) and returns the handle plus its real path.
    fn open(&mut self, path: &Path) -> std::io::Result<(Self::Handle, PathBuf, bool)>;
}

/// Computes the filesystem grants for `rules` (already canonical `FsLevel` map), opening each
/// granted object through `resolver`. Grants whose real target fails [`grant_is_safe_for_levels`]
/// are dropped. Root `/` defaults to `Grant::Read` (never writable unless explicitly `ReadWrite`).
pub fn compute_fs_grants_for_levels<R: Resolver>(
    rules: &BTreeMap<PathBuf, FsLevel>,
    resolver: &mut R,
) -> Result<Vec<(R::Handle, FsGrant, bool)>> {
    let mut out = Vec::new();
    if rules.is_empty() {
        push_grant(rules, resolver, Path::new("/"), Grant::Read, &mut out)?;
        return Ok(out);
    }
    visit_dir(rules, resolver, Path::new("/"), Some(Grant::Read), &mut out)?;
    Ok(out)
}

/// Computes the filesystem grants for `rules` (already canonical `PathAccess` map), opening each
/// granted object through `resolver`.
pub fn compute_fs_grants<R: Resolver>(
    rules: &BTreeMap<PathBuf, PathAccess>,
    resolver: &mut R,
) -> Result<Vec<(R::Handle, FsGrant, bool)>> {
    let fs_rules: BTreeMap<PathBuf, FsLevel> = rules
        .iter()
        .map(|(p, a)| (p.clone(), FsLevel::from(*a)))
        .collect();
    compute_fs_grants_for_levels(&fs_rules, resolver)
}

fn push_grant<R: Resolver>(
    rules: &BTreeMap<PathBuf, FsLevel>,
    resolver: &mut R,
    path: &Path,
    grant: Grant,
    out: &mut Vec<(R::Handle, FsGrant, bool)>,
) -> Result<()> {
    let (handle, real, is_dir) = match resolver.open(path) {
        Ok(opened) => opened,
        // Dangling symlinks, races and permission errors: grant nothing (fail closed).
        Err(_) => return Ok(()),
    };
    if !grant_is_safe_for_levels(rules, &real, grant) {
        return Ok(());
    }
    if out.len() >= MAX_FS_GRANTS {
        bail!("strict sandbox: more than {MAX_FS_GRANTS} filesystem grants");
    }
    out.push((handle, FsGrant { path: real, grant }, is_dir));
    Ok(())
}

fn visit_dir<R: Resolver>(
    rules: &BTreeMap<PathBuf, FsLevel>,
    resolver: &mut R,
    dir: &Path,
    level: Option<Grant>,
    out: &mut Vec<(R::Handle, FsGrant, bool)>,
) -> Result<()> {
    // Grant on the ancestor directory itself. Landlock rights are recursive, so an ancestor
    // of a hidden path gets nothing at all (not even ReadDir, which would list the hidden
    // directory); its siblings carry the grants instead.
    if let Some(level) = level {
        let hidden_beneath = rules
            .iter()
            .any(|(p, a)| p != dir && p.starts_with(dir) && *a == FsLevel::Hidden);
        if !hidden_beneath {
            push_grant(rules, resolver, dir, level.min(Grant::Read), out)?;
        }
    }

    if level.is_none() {
        // Inside a hidden region only the explicit (looser) rules beneath matter: walk just
        // the components leading to them instead of listing the hidden directory.
        let mut children: BTreeSet<PathBuf> = BTreeSet::new();
        for p in rules.keys() {
            if p != dir
                && let Ok(rest) = p.strip_prefix(dir)
                && let Some(Component::Normal(first)) = rest.components().next()
            {
                children.insert(dir.join(first));
            }
        }
        for child in children {
            visit_entry(rules, resolver, &child, level, out)?;
        }
        return Ok(());
    }

    let entries = std::fs::read_dir(dir)
        .with_context(|| format!("strict sandbox: cannot list {}", dir.display()))?;
    let mut names = Vec::new();
    for entry in entries {
        let entry =
            entry.with_context(|| format!("strict sandbox: cannot list {}", dir.display()))?;
        names.push(entry.path());
        if names.len() > MAX_DIR_ENTRIES {
            bail!(
                "strict sandbox: {} has more than {MAX_DIR_ENTRIES} entries",
                dir.display()
            );
        }
    }
    names.sort();
    for child in names {
        visit_entry(rules, resolver, &child, level, out)?;
    }
    Ok(())
}

fn visit_entry<R: Resolver>(
    rules: &BTreeMap<PathBuf, FsLevel>,
    resolver: &mut R,
    child: &Path,
    parent_level: Option<Grant>,
    out: &mut Vec<(R::Handle, FsGrant, bool)>,
) -> Result<()> {
    let level = match rules.get(child) {
        Some(access) => fs_level_to_grant(*access),
        None => parent_level,
    };
    // Rule paths are canonical, so only real directories (never symlinks) are walked into.
    let is_real_dir = std::fs::symlink_metadata(child).is_ok_and(|m| m.file_type().is_dir());
    if is_fs_rule_ancestor(rules, child) && is_real_dir {
        return visit_dir(rules, resolver, child, level, out);
    }
    match level {
        Some(grant) => push_grant(rules, resolver, child, grant, out),
        None => Ok(()),
    }
}

/// Kernel support for the strict sandbox, as probed on the running system.
#[cfg(not(target_os = "macos"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StrictSupport {
    /// Highest Landlock ABI this build can use on this kernel (>= 4 when supported).
    pub abi: u8,
}

#[cfg(target_os = "macos")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StrictSupport;

#[cfg(not(target_os = "macos"))]
impl StrictSupport {
    /// v6+: signals to and abstract UNIX sockets outside the sandbox are blocked.
    pub fn scopes(&self) -> bool {
        self.abi >= 6
    }
    /// v9+: connecting to path UNIX sockets (D-Bus, docker.sock) is blocked.
    pub fn unix_sockets(&self) -> bool {
        self.abi >= 9
    }
    /// v10+: all UDP (DNS, QUIC) is blocked.
    pub fn udp(&self) -> bool {
        self.abi >= 10
    }

    /// What `--strict` cannot offer on this kernel. These are usability limits, not escape
    /// routes: the private network/PID namespaces and the seccomp socket-family allowlist
    /// close what older Landlock ABIs leave open.
    pub fn limitations(&self) -> Vec<&'static str> {
        let mut limits = Vec::new();
        if !self.unix_sockets() {
            limits.push(
                "Unix-domain sockets are blocked (Landlock ABI 9 is needed to allow them \
                 safely), so ssh-agent, the docker CLI and the like do not work inside",
            );
        }
        limits
    }

    /// One-line human summary.
    pub fn describe(&self) -> String {
        let unix = if self.unix_sockets() {
            "Unix sockets mediated"
        } else {
            "Unix sockets blocked"
        };
        format!(
            "strict sandbox supported (Landlock ABI {}: filesystem, TCP, {unix}; seccomp: \
             keyrings, socket families, io_uring)",
            self.abi
        )
    }
}

/// What an inherited stdin/stdout/stderr descriptor refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StdioKind {
    Socket,
    File,
    Directory,
    /// Pipes, ttys, character devices such as /dev/null.
    Other,
}

/// Why a stdio descriptor must not reach the agent, if it must not: sockets (an open
/// channel out of the namespaces) and files/dirs inside protected paths (Landlock does
/// not revoke open descriptors).
pub fn stdio_refusal(
    kind: StdioKind,
    path: Option<&Path>,
    rules: &BTreeMap<PathBuf, PathAccess>,
) -> Option<&'static str> {
    match kind {
        StdioKind::Socket => Some("a socket"),
        StdioKind::Other => None,
        StdioKind::File | StdioKind::Directory => match path {
            None => Some("a file that cannot be identified"),
            Some(p) if rules.keys().any(|r| p.starts_with(r)) => {
                Some("a file inside a protected path")
            }
            Some(_) => None,
        },
    }
}

/// The refusal for a stdio descriptor (`fd` 0, 1 or 2) that is `why`, with the way out.
pub fn stdio_refusal_message(fd: usize, why: &str) -> String {
    let (name, remedy) = match fd {
        0 => (
            "stdin",
            "If the command needs no input, add `</dev/null`; to feed it input, pipe it in \
             (`cat | hyp run --strict -- …`)",
        ),
        1 => ("stdout", "Pipe the output instead (append `| cat`)"),
        _ => ("stderr", "Pipe the output instead (append `2>&1 | cat`)"),
    };
    format!(
        "strict sandbox: {name} is {why}; the agent could bypass the sandbox through it. {remedy}"
    )
}

/// Test hook: when set to a truthy value, the kernel is treated as unable to enforce
/// `--strict`. It can only make Hyperion refuse more, never enforce less.
pub const SIMULATE_UNSUPPORTED_ENV: &str = "HYPERION_STRICT_SIMULATE_UNSUPPORTED";

/// Probes the kernel. `Err` (with a reason) when `--strict` cannot be enforced here.
pub fn probe_support() -> Result<StrictSupport> {
    if std::env::var(SIMULATE_UNSUPPORTED_ENV)
        .is_ok_and(|v| matches!(v.trim(), "1" | "true" | "yes" | "on"))
    {
        #[cfg(target_os = "linux")]
        bail!("Landlock support disabled by {SIMULATE_UNSUPPORTED_ENV}");
        #[cfg(not(target_os = "linux"))]
        bail!("strict sandbox support disabled by {SIMULATE_UNSUPPORTED_ENV}");
    }
    #[cfg(target_os = "macos")]
    {
        crate::sandbox_macos::probe_support().map(|()| StrictSupport)
    }
    #[cfg(not(target_os = "macos"))]
    {
        imp::probe_support()
    }
}

/// Dispatches the hidden sandbox subcommands; `None` when `sub` is not one of them.
pub fn internal_main(sub: &std::ffi::OsStr, args: &[OsString]) -> Option<ExitCode> {
    if sub == SANDBOX_EXEC_SUBCOMMAND {
        Some(sandbox_exec_main(args))
    } else if sub == SANDBOX_INNER_SUBCOMMAND {
        Some(sandbox_inner_main(args))
    } else if sub == SANDBOX_FORWARD_SUBCOMMAND {
        Some(sandbox_forward_main(args))
    } else if sub == crate::sandbox_net::PROBE_NETNS_SUBCOMMAND {
        Some(crate::sandbox_net::probe_netns_main())
    } else {
        None
    }
}

/// Entry point of the hidden `__sandbox-exec` subcommand (the outer supervisor). It moves
/// into a fresh user + network namespace, starts the loopback forwarders, then runs
/// `__sandbox-exec-inner` (Landlock + seccomp + exec) and mirrors its exit status.
pub fn sandbox_exec_main(args: &[OsString]) -> ExitCode {
    let (plan, cmd) = match parse_sandbox_exec_args(args) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("hyperion: {err:#}");
            return ExitCode::from(SANDBOX_SETUP_FAILED_EXIT);
        }
    };
    if plan.supervisor_pid.is_some() {
        eprintln!("hyperion: --supervisor-pid is internal to the inner sandbox");
        return ExitCode::from(SANDBOX_SETUP_FAILED_EXIT);
    }
    match imp::supervise(&plan, &cmd) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("hyperion: refusing to run the command unsandboxed: {err:#}");
            ExitCode::from(SANDBOX_SETUP_FAILED_EXIT)
        }
    }
}

/// Arguments of `__sandbox-forward`, which runs as PID 1 of the sandbox PID namespace: the
/// socket dir and the exact listener addresses to re-expose (possibly none).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ForwardArgs {
    pub dir: Option<PathBuf>,
    pub forwards: BTreeSet<std::net::SocketAddr>,
}

impl ForwardArgs {
    pub fn to_args(&self) -> Result<Vec<String>> {
        let mut out = Vec::new();
        if let Some(dir) = &self.dir {
            let Some(dir) = dir.to_str() else {
                bail!("strict sandbox: forward dir is not valid UTF-8");
            };
            out.push(ARG_FORWARD_DIR.to_owned());
            out.push(dir.to_owned());
        }
        for addr in &self.forwards {
            out.push(ARG_FORWARD.to_owned());
            out.push(addr.to_string());
        }
        Ok(out)
    }
}

/// Strict parser for `__sandbox-forward` arguments.
pub fn parse_forward_args(args: &[OsString]) -> Result<ForwardArgs> {
    if args.iter().any(|a| a == "--") {
        bail!("strict sandbox: the forwarder takes no command");
    }
    let mut tail: Vec<OsString> = args.to_vec();
    tail.push("--".into());
    tail.push("forward".into());
    let (plan, _) = parse_sandbox_exec_args(&tail)?;
    if !plan.protected.is_empty()
        || !plan.writable.is_empty()
        || plan.home_dir.is_some()
        || plan.supervisor_pid.is_some()
        || plan.agent_env.is_some()
    {
        bail!("strict sandbox: the forwarder takes only --forward-dir and --forward");
    }
    let forwarded_ports: BTreeSet<u16> = plan.forwards.iter().map(|a| a.port()).collect();
    if forwarded_ports != plan.allow_tcp_ports {
        bail!("strict sandbox: the forwarder takes no bare ports");
    }
    if !plan.forwards.is_empty() && plan.forward_dir.is_none() {
        bail!("strict sandbox: forwarding needs --forward-dir");
    }
    Ok(ForwardArgs {
        dir: plan.forward_dir,
        forwards: plan.forwards,
    })
}

/// Entry point of `__sandbox-forward` (PID 1 of the sandbox PID namespace): binds every
/// forwarded address, reaps orphans, prints `ready`, and exits when its supervisor closes
/// stdin. Its exit makes the kernel kill everything left in the namespace.
pub fn sandbox_forward_main(args: &[OsString]) -> ExitCode {
    match parse_forward_args(args).and_then(|fwd| imp::run_forwarder(&fwd)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("hyperion: {err:#}");
            ExitCode::from(SANDBOX_SETUP_FAILED_EXIT)
        }
    }
}

/// Entry point of `__sandbox-exec-inner`: loads the agent environment from its private
/// file, applies Landlock + seccomp to itself and execs the command with that environment.
/// Never returns on success (the process image is replaced).
pub fn sandbox_inner_main(args: &[OsString]) -> ExitCode {
    let (plan, cmd) = match parse_sandbox_exec_args(args) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("hyperion: {err:#}");
            return ExitCode::from(SANDBOX_SETUP_FAILED_EXIT);
        }
    };
    let env = imp::check_inside_sandbox_namespaces(plan.supervisor_pid)
        .and_then(|()| take_agent_env(plan.agent_env.as_deref()));
    let env = match env {
        Ok(env) => env,
        Err(err) => {
            eprintln!("hyperion: refusing to run the command unsandboxed: {err:#}");
            return ExitCode::from(SANDBOX_SETUP_FAILED_EXIT);
        }
    };
    let xdg_config_home = env
        .iter()
        .find(|(k, _)| k == "XDG_CONFIG_HOME")
        .map(|(_, v)| PathBuf::from(v))
        .filter(|p| p.is_absolute())
        .or_else(xdg_config_home_from_env);
    if let Err(err) = imp::apply(&plan, xdg_config_home.as_deref()) {
        eprintln!("hyperion: refusing to run the command unsandboxed: {err:#}");
        return ExitCode::from(SANDBOX_SETUP_FAILED_EXIT);
    }
    let err = imp::exec(&cmd, &env);
    eprintln!(
        "hyperion: failed to execute {:?} inside the strict sandbox: {err}",
        cmd.first()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default()
    );
    ExitCode::from(SANDBOX_EXEC_FAILED_EXIT)
}

/// A fresh 0700 directory for the agent environment file on an in-memory filesystem
/// (`$XDG_RUNTIME_DIR`, else `/dev/shm`): the environment may hold real secrets and must
/// never reach a disk. `Err` (refuse) when neither is a verified private tmpfs/ramfs.
pub fn private_runtime_dir() -> Result<tempfile::TempDir> {
    imp::private_runtime_dir()
}

/// Name of the fixed per-user directory (in `$XDG_RUNTIME_DIR` or `/dev/shm`) holding
/// every run's env handoff; masked inside each sandbox.
pub const HANDOFF_BASE_NAME: &str = "hyperion-strict";

/// Why `--strict` must refuse a privileged caller, if it must: as root (or with an
/// effective CAP_SYS_ADMIN) the agent could undo the namespaces and mounts it relies on.
/// `status` is the text of `/proc/self/status`.
pub fn privileged_reason(euid: u32, status: &str) -> Option<&'static str> {
    const CAP_SYS_ADMIN: u32 = 21;
    if euid == 0 {
        return Some("it is running as root (uid 0)");
    }
    let cap_eff = status
        .lines()
        .find_map(|l| l.strip_prefix("CapEff:"))
        .map(str::trim);
    match cap_eff.and_then(|hex| u64::from_str_radix(hex, 16).ok()) {
        Some(caps) if caps & (1 << CAP_SYS_ADMIN) == 0 => None,
        Some(_) => Some("it holds CAP_SYS_ADMIN"),
        None => Some("its capabilities cannot be determined"),
    }
}

/// Refuses `--strict` for privileged callers (fail closed).
pub fn check_unprivileged() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let euid = rustix::process::geteuid().as_raw();
        if let Some(why) = privileged_reason(euid, &status) {
            bail!("--strict refuses to run because {why}; run it as an unprivileged user");
        }
    }
    Ok(())
}

/// Upper bound on the agent environment file.
pub const MAX_AGENT_ENV_BYTES: usize = 4 * 1024 * 1024;
/// Upper bound on agent environment entries.
pub const MAX_AGENT_ENV_VARS: usize = 16_384;
/// The fixed `PATH` every strict helper runs with.
pub const HELPER_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// The complete, trusted environment of every strict helper (supervisor, forwarder, inner):
/// a fixed `PATH` plus the (refuse-only) test hooks. Nothing from the agent environment —
/// no `LD_*`, `GLIBC_TUNABLES`, … — ever reaches a helper.
pub fn helper_env() -> Vec<(OsString, OsString)> {
    let mut env = vec![(OsString::from("PATH"), OsString::from(HELPER_PATH))];
    for hook in [
        SIMULATE_UNSUPPORTED_ENV,
        crate::sandbox_net::SIMULATE_NO_USERNS_ENV,
    ] {
        if let Some(v) = std::env::var_os(hook) {
            env.push((OsString::from(hook), v));
        }
    }
    env
}

/// Encodes an environment as `key\0value\0…` (bounded).
#[cfg(unix)]
pub fn encode_agent_env(vars: impl IntoIterator<Item = (OsString, OsString)>) -> Result<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    let mut out = Vec::new();
    for (n, (k, v)) in vars.into_iter().enumerate() {
        let (k, v) = (k.as_bytes(), v.as_bytes());
        if n >= MAX_AGENT_ENV_VARS {
            bail!("strict sandbox: more than {MAX_AGENT_ENV_VARS} environment variables");
        }
        if k.is_empty() || k.contains(&b'=') || k.contains(&0) || v.contains(&0) {
            bail!("strict sandbox: invalid environment variable name or value");
        }
        out.extend_from_slice(k);
        out.push(0);
        out.extend_from_slice(v);
        out.push(0);
        if out.len() > MAX_AGENT_ENV_BYTES {
            bail!("strict sandbox: environment larger than {MAX_AGENT_ENV_BYTES} bytes");
        }
    }
    Ok(out)
}

/// Decodes [`encode_agent_env`] output, rejecting anything malformed.
#[cfg(unix)]
pub fn decode_agent_env(raw: &[u8]) -> Result<Vec<(OsString, OsString)>> {
    use std::os::unix::ffi::OsStrExt;
    if raw.len() > MAX_AGENT_ENV_BYTES {
        bail!("strict sandbox: agent environment too large");
    }
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let Some(body) = raw.strip_suffix(&[0]) else {
        bail!("strict sandbox: malformed agent environment");
    };
    let fields: Vec<&[u8]> = body.split(|b| *b == 0).collect();
    if !fields.len().is_multiple_of(2) || fields.len() / 2 > MAX_AGENT_ENV_VARS {
        bail!("strict sandbox: malformed agent environment");
    }
    let mut out = Vec::with_capacity(fields.len() / 2);
    for pair in fields.chunks(2) {
        let (k, v) = (pair[0], pair[1]);
        if k.is_empty() || k.contains(&b'=') {
            bail!("strict sandbox: malformed agent environment");
        }
        out.push((
            std::ffi::OsStr::from_bytes(k).to_owned(),
            std::ffi::OsStr::from_bytes(v).to_owned(),
        ));
    }
    Ok(out)
}

/// Writes the agent environment to a new 0600 file (never overwriting).
#[cfg(unix)]
pub fn write_agent_env(
    path: &Path,
    vars: impl IntoIterator<Item = (OsString, OsString)>,
) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let data = encode_agent_env(vars)?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("strict sandbox: cannot create {}", path.display()))?;
    file.write_all(&data)
        .with_context(|| format!("strict sandbox: cannot write {}", path.display()))?;
    Ok(())
}

/// Reads and deletes the agent environment file (inner sandbox, before Landlock).
#[cfg(unix)]
fn take_agent_env(path: Option<&Path>) -> Result<Vec<(OsString, OsString)>> {
    let Some(path) = path else {
        bail!("strict sandbox: the inner sandbox needs --agent-env");
    };
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("strict sandbox: cannot read {}", path.display()))?;
    if !meta.is_file() || meta.len() > MAX_AGENT_ENV_BYTES as u64 {
        bail!("strict sandbox: invalid agent environment file");
    }
    let raw = std::fs::read(path)
        .with_context(|| format!("strict sandbox: cannot read {}", path.display()))?;
    let _ = std::fs::remove_file(path);
    // Leave the (sandbox-private) handoff dir empty: drop this run's now-empty subdir.
    if let Some(dir) = path.parent() {
        let _ = std::fs::remove_dir(dir);
    }
    decode_agent_env(&raw)
}

#[cfg(not(unix))]
pub fn write_agent_env(
    _path: &Path,
    _vars: impl IntoIterator<Item = (OsString, OsString)>,
) -> Result<()> {
    bail!("--strict is unsupported on this platform")
}

#[cfg(not(unix))]
fn take_agent_env(_path: Option<&Path>) -> Result<Vec<(OsString, OsString)>> {
    bail!("--strict is unsupported on this platform")
}

#[cfg(target_os = "linux")]
mod imp {
    use std::ffi::OsString;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};

    use anyhow::{Result, anyhow, bail};
    use landlock::{
        ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, NetPort, PathBeneath,
        Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope,
    };
    use rustix::thread::{CapabilitySet, CapabilitySets};

    use super::{Grant, Resolver, StrictPlan, StrictSupport};

    const PROBE_ORDER: [(ABI, u8); 7] = [
        (ABI::V10, 10),
        (ABI::V9, 9),
        (ABI::V8, 8),
        (ABI::V7, 7),
        (ABI::V6, 6),
        (ABI::V5, 5),
        (ABI::V4, 4),
    ];

    fn abi_for(level: u8) -> ABI {
        PROBE_ORDER
            .iter()
            .find(|(_, n)| *n == level)
            .map_or(ABI::V4, |(abi, _)| *abi)
    }

    fn handled_fs(abi: ABI) -> BitFlags<AccessFs> {
        AccessFs::from_all(abi)
    }

    fn handled_net(abi: ABI) -> BitFlags<AccessNet> {
        // Bind is left unhandled so local dev servers still work; only egress is restricted.
        let mut net: BitFlags<AccessNet> = AccessNet::ConnectTcp.into();
        if abi >= ABI::V10 {
            net |= AccessNet::BindUdp | AccessNet::ConnectSendUdp;
        }
        net
    }

    fn ruleset_for(abi: ABI) -> Result<Ruleset, landlock::RulesetError> {
        let mut ruleset = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(handled_fs(abi))?
            .handle_access(handled_net(abi))?;
        if abi >= ABI::V6 {
            ruleset = ruleset.scope(Scope::from_all(ABI::V6))?;
        }
        Ok(ruleset)
    }

    pub(super) fn probe_support() -> Result<StrictSupport> {
        for (abi, level) in PROBE_ORDER {
            if ruleset_for(abi).and_then(|r| r.create()).is_ok() {
                return Ok(StrictSupport { abi: level });
            }
        }
        bail!("Landlock with TCP network rules (ABI 4, Linux 6.7+) is not available on this kernel")
    }

    struct ProcResolver;

    impl Resolver for ProcResolver {
        type Handle = OwnedFd;

        fn open(&mut self, path: &Path) -> std::io::Result<(OwnedFd, PathBuf, bool)> {
            use rustix::fs::{FileType, Mode, OFlags};
            let fd: OwnedFd =
                rustix::fs::open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())?;
            // What the kernel actually opened, after every symlink: TOCTOU-free.
            let real = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))?;
            if !real.is_absolute() {
                // Pipes, sockets, or anonymous inodes (e.g. /dev/stdin -> pipe:[...]) cannot
                // be added as Landlock PathBeneath rules (kernel returns EBADFD).
                return Err(std::io::Error::other("non-filesystem descriptor"));
            }
            let file_type = rustix::fs::fstat(&fd).map(|st| FileType::from_raw_mode(st.st_mode))?;
            if matches!(file_type, FileType::Socket | FileType::Fifo) {
                return Err(std::io::Error::other("non-landlockable file type"));
            }
            Ok((fd, real, file_type.is_dir()))
        }
    }

    pub(super) fn apply(plan: &StrictPlan, xdg_config_home: Option<&Path>) -> Result<()> {
        let support = super::probe_support()?;
        let abi = abi_for(support.abi);
        // Landlock never revokes descriptors that are already open: none may cross the exec.
        mark_inherited_fds_cloexec()?;
        let rules = super::canonicalize_rules(&plan.protected)?;
        let mut writable = plan.writable.clone();
        if writable.is_empty() {
            for candidate in [
                PathBuf::from("/tmp"),
                PathBuf::from("/var/tmp"),
                std::env::temp_dir(),
            ] {
                if candidate.is_absolute()
                    && candidate.parent().is_some()
                    && candidate.exists()
                    && super::check_writable_not_home(&candidate, plan.home_dir.as_deref()).is_ok()
                {
                    writable.insert(candidate);
                }
            }
            for dev in super::WRITABLE_DEV_NODES {
                let p = Path::new(dev);
                if p.exists() {
                    writable.insert(p.to_path_buf());
                }
            }
        }
        let fs_rules = super::build_fs_rules_with_xdg(
            &rules,
            &writable,
            plan.home_dir.as_deref(),
            xdg_config_home,
        )?;
        // Run hard-link and stdio checks against the complete protected set (Hyperion's own
        // protected paths PLUS discovered home/config credential protections).
        let mut complete_protected = rules.clone();
        for (path, level) in &fs_rules {
            let access = match level {
                super::FsLevel::Hidden => super::PathAccess::Hidden,
                super::FsLevel::ReadOnly => super::PathAccess::ReadOnly,
                super::FsLevel::ReadWrite => continue,
            };
            complete_protected
                .entry(path.clone())
                .and_modify(|existing| *existing = (*existing).min(access))
                .or_insert(access);
        }
        check_no_hard_links(&complete_protected)?;
        let mut stdio_rules = complete_protected;
        for path in &plan.masked {
            if let Ok(real) = std::fs::canonicalize(path) {
                stdio_rules.insert(real, super::PathAccess::Hidden);
            }
            stdio_rules.insert(path.clone(), super::PathAccess::Hidden);
        }
        check_stdio(&stdio_rules)?;
        let grants = super::compute_fs_grants_for_levels(&fs_rules, &mut ProcResolver)?;

        let all = handled_fs(abi);
        // Connecting to path UNIX sockets is never granted (keyring/docker bypass).
        let full = all & !BitFlags::<AccessFs>::from(AccessFs::ResolveUnix);
        let read = AccessFs::from_read(abi);
        let file_mask = AccessFs::from_file(abi);

        let mut created = ruleset_for(abi)
            .and_then(|r| r.create())
            .map_err(|e| anyhow!("strict sandbox: cannot create Landlock ruleset: {e}"))?;
        for (fd, grant, is_dir) in grants {
            let mut access = match grant.grant {
                Grant::Full => full,
                Grant::Read => read,
            };
            if !is_dir {
                access &= file_mask;
            }
            if access.is_empty() {
                continue;
            }
            created = created
                .add_rule(PathBeneath::new(fd, access))
                .map_err(|e| anyhow!("strict sandbox: cannot add filesystem rule: {e}"))?;
        }
        for port in &plan.allow_tcp_ports {
            created = created
                .add_rule(NetPort::new(*port, AccessNet::ConnectTcp))
                .map_err(|e| anyhow!("strict sandbox: cannot add TCP rule: {e}"))?;
        }
        let status = created
            .no_new_privs(true)
            .restrict_self()
            .map_err(|e| anyhow!("strict sandbox: cannot enforce Landlock ruleset: {e}"))?;
        if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
            bail!("strict sandbox: Landlock ruleset only partially enforced");
        }
        // Landlock mediates neither keyrings, socket families nor io_uring: seccomp does.
        install_seccomp(support.unix_sockets())
    }

    /// Syscalls that reach kernel keyrings (session, user, persistent).
    pub(super) fn keyring_syscalls() -> Vec<i64> {
        with_x32(&[libc::SYS_keyctl, libc::SYS_add_key, libc::SYS_request_key])
    }

    /// x32 shares AUDIT_ARCH_X86_64; its syscall numbers carry __X32_SYSCALL_BIT.
    #[cfg(target_arch = "x86_64")]
    fn with_x32(nrs: &[i64]) -> Vec<i64> {
        const X32: i64 = 0x4000_0000;
        nrs.iter()
            .copied()
            .chain(nrs.iter().map(|nr| nr | X32))
            .collect()
    }

    #[cfg(not(target_arch = "x86_64"))]
    fn with_x32(nrs: &[i64]) -> Vec<i64> {
        nrs.to_vec()
    }

    /// Mount-topology and namespace syscalls: the agent has no business with them (defence
    /// in depth over the namespaces and masks).
    pub(super) fn namespace_syscalls() -> Vec<i64> {
        with_x32(&[
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_move_mount,
            libc::SYS_open_tree,
            libc::SYS_fsmount,
            libc::SYS_fsopen,
            libc::SYS_fsconfig,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_pivot_root,
        ])
    }

    /// io_uring bypasses both seccomp and (for sockets) the family allowlist: always denied.
    pub(super) fn io_uring_syscalls() -> Vec<i64> {
        with_x32(&[
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
        ])
    }

    /// The seccomp filter of the strict sandbox, EPERM on match:
    /// - kernel keyrings (the vault's OS keyring backend is keyutils);
    /// - io_uring;
    /// - `socket()` outside AF_INET, AF_INET6, AF_NETLINK/NETLINK_ROUTE and — only when
    ///   Landlock ABI 9 mediates pathname sockets — AF_UNIX (no AF_VSOCK, AF_PACKET, …);
    /// - `socketpair()` outside AF_UNIX.
    pub(super) fn seccomp_rules(
        allow_unix_sockets: bool,
    ) -> Result<std::collections::BTreeMap<i64, Vec<seccompiler::SeccompRule>>> {
        use seccompiler::{SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompRule};
        let cond = |arg: u8, op: SeccompCmpOp, value: i32| {
            SeccompCondition::new(
                arg,
                SeccompCmpArgLen::Dword,
                op,
                u64::from(value.unsigned_abs()),
            )
            .map_err(|e| anyhow!("strict sandbox: invalid seccomp condition: {e}"))
        };
        let rule = |conds: Vec<SeccompCondition>| {
            SeccompRule::new(conds)
                .map_err(|e| anyhow!("strict sandbox: invalid seccomp rule: {e}"))
        };
        let mut rules = std::collections::BTreeMap::new();
        for nr in keyring_syscalls()
            .into_iter()
            .chain(io_uring_syscalls())
            .chain(namespace_syscalls())
        {
            rules.insert(nr, Vec::new());
        }
        let mut allowed = vec![libc::AF_INET, libc::AF_INET6, libc::AF_NETLINK];
        if allow_unix_sockets {
            allowed.push(libc::AF_UNIX);
        }
        let other_family = rule(
            allowed
                .iter()
                .map(|family| cond(0, SeccompCmpOp::Ne, *family))
                .collect::<Result<_>>()?,
        )?;
        let other_netlink = rule(vec![
            cond(0, SeccompCmpOp::Eq, libc::AF_NETLINK)?,
            cond(2, SeccompCmpOp::Ne, libc::NETLINK_ROUTE)?,
        ])?;
        for nr in with_x32(&[libc::SYS_socket]) {
            rules.insert(nr, vec![other_family.clone(), other_netlink.clone()]);
        }
        let pair_not_unix = rule(vec![cond(0, SeccompCmpOp::Ne, libc::AF_UNIX)?])?;
        for nr in with_x32(&[libc::SYS_socketpair]) {
            rules.insert(nr, vec![pair_not_unix.clone()]);
        }
        Ok(rules)
    }

    fn install_seccomp(allow_unix_sockets: bool) -> Result<()> {
        use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch};
        let arch = TargetArch::try_from(std::env::consts::ARCH).map_err(|e| {
            anyhow!("strict sandbox: seccomp is unsupported on this architecture: {e}")
        })?;
        let errno = u32::try_from(libc::EPERM).map_err(|_| anyhow!("invalid errno"))?;
        let filter = SeccompFilter::new(
            seccomp_rules(allow_unix_sockets)?,
            SeccompAction::Allow,
            SeccompAction::Errno(errno),
            arch,
        )
        .map_err(|e| anyhow!("strict sandbox: cannot build seccomp filter: {e}"))?;
        let program = BpfProgram::try_from(filter)
            .map_err(|e| anyhow!("strict sandbox: cannot compile seccomp filter: {e}"))?;
        seccompiler::apply_filter(&program)
            .map_err(|e| anyhow!("strict sandbox: cannot install seccomp filter: {e}"))
    }

    /// Refuses to hand the agent a socket, or a file/dir inside a protected path, as
    /// stdin/stdout/stderr: Landlock never revokes access through an already-open descriptor.
    fn check_stdio(rules: &std::collections::BTreeMap<PathBuf, super::PathAccess>) -> Result<()> {
        use rustix::fs::FileType;
        use std::os::fd::AsFd;
        let (stdin, stdout, stderr) = (std::io::stdin(), std::io::stdout(), std::io::stderr());
        for (n, fd) in [(0, stdin.as_fd()), (1, stdout.as_fd()), (2, stderr.as_fd())] {
            let st = match rustix::fs::fstat(fd) {
                Ok(st) => st,
                Err(rustix::io::Errno::BADF) => continue, // closed: nothing is inherited
                Err(e) => bail!("strict sandbox: cannot inspect descriptor {n}: {e}"),
            };
            let kind = match FileType::from_raw_mode(st.st_mode) {
                FileType::Socket => super::StdioKind::Socket,
                FileType::RegularFile => super::StdioKind::File,
                FileType::Directory => super::StdioKind::Directory,
                _ => super::StdioKind::Other,
            };
            let path = std::fs::read_link(format!("/proc/self/fd/{n}")).ok();
            if let Some(why) = super::stdio_refusal(kind, path.as_deref(), rules) {
                bail!("{}", super::stdio_refusal_message(n, why));
            }
        }
        Ok(())
    }

    /// Marks every descriptor above stderr close-on-exec (fail closed if `/proc` is missing).
    fn mark_inherited_fds_cloexec() -> Result<()> {
        use nix::fcntl::{FcntlArg, FdFlag, fcntl};
        let entries = std::fs::read_dir("/proc/self/fd")
            .map_err(|e| anyhow!("strict sandbox: cannot enumerate open descriptors: {e}"))?;
        let mut fds = Vec::new();
        for entry in entries {
            let entry =
                entry.map_err(|e| anyhow!("strict sandbox: cannot enumerate descriptors: {e}"))?;
            let fd = entry
                .file_name()
                .to_str()
                .and_then(|n| n.parse::<i32>().ok())
                .ok_or_else(|| anyhow!("strict sandbox: unexpected /proc/self/fd entry"))?;
            if fd > 2 {
                fds.push(fd);
            }
            if fds.len() > super::MAX_DIR_ENTRIES {
                bail!("strict sandbox: too many open descriptors");
            }
        }
        for fd in fds {
            match fcntl(fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC)) {
                Ok(_) => {}
                // The read_dir handle itself, already closed.
                Err(nix::errno::Errno::EBADF) => {}
                Err(e) => bail!("strict sandbox: cannot mark descriptor {fd} close-on-exec: {e}"),
            }
        }
        Ok(())
    }

    /// Upper bound on files inspected under protected directories for hard links.
    const MAX_LINK_SCAN: usize = 16_384;

    /// Landlock rules follow paths, but a hard link is the same inode under another path:
    /// refuse when any protected regular file (or one beneath a protected dir) has nlink > 1.
    pub(super) fn check_no_hard_links(
        rules: &std::collections::BTreeMap<PathBuf, super::PathAccess>,
    ) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let mut stack: Vec<PathBuf> = rules.keys().cloned().collect();
        let mut seen = 0usize;
        while let Some(path) = stack.pop() {
            seen += 1;
            if seen > MAX_LINK_SCAN {
                bail!("strict sandbox: too many files under protected paths to verify");
            }
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|e| anyhow!("strict sandbox: cannot inspect {}: {e}", path.display()))?;
            if meta.is_file() && meta.nlink() > 1 {
                bail!(
                    "strict sandbox: protected file {} has {} hard links; a link elsewhere \
                     would bypass the sandbox (remove the extra links)",
                    path.display(),
                    meta.nlink()
                );
            }
            if meta.is_dir() {
                let is_cargo_root = path.file_name() == Some(std::ffi::OsStr::new(".cargo"));
                let entries = std::fs::read_dir(&path)
                    .map_err(|e| anyhow!("strict sandbox: cannot list {}: {e}", path.display()))?;
                for entry in entries {
                    let entry = entry.map_err(|e| {
                        anyhow!("strict sandbox: cannot list {}: {e}", path.display())
                    })?;
                    // Skip non-credential Cargo crate caches and toolchain binaries (which can
                    // contain tens of thousands of source files or rustup hard links) while still
                    // checking `~/.cargo/credentials*` and `~/.cargo/config*`.
                    if is_cargo_root
                        && matches!(
                            entry.file_name().to_str(),
                            Some("registry" | "git" | "advisory-dbs" | "bin")
                        )
                    {
                        continue;
                    }
                    stack.push(entry.path());
                    if stack.len() > MAX_LINK_SCAN {
                        bail!("strict sandbox: too many files under protected paths to verify");
                    }
                }
            }
        }
        Ok(())
    }

    /// Binds `/dev/null` read-only over each masked file, in the private mount namespace
    /// [`crate::sandbox_net::isolate_network`] created (mounts there never propagate back).
    /// Any failure refuses the run.
    fn apply_masks(masked: &std::collections::BTreeSet<PathBuf>) -> Result<()> {
        use nix::mount::{MsFlags, mount};
        use nix::sys::statvfs::{FsFlags, statvfs};
        use std::os::unix::fs::MetadataExt;
        if masked.is_empty() {
            return Ok(());
        }
        // A read-only remount must keep the flags locked on /dev's mount by the parent
        // user namespace (nosuid, nodev, noexec, atime) or the kernel refuses it.
        let dev_flags = statvfs("/dev/null")
            .map_err(|e| anyhow!("strict sandbox: cannot inspect /dev/null: {e}"))?
            .flags();
        let mut remount = MsFlags::MS_BIND | MsFlags::MS_REMOUNT | MsFlags::MS_RDONLY;
        for (fs, ms) in [
            (FsFlags::ST_NOSUID, MsFlags::MS_NOSUID),
            (FsFlags::ST_NODEV, MsFlags::MS_NODEV),
            (FsFlags::ST_NOEXEC, MsFlags::MS_NOEXEC),
            (FsFlags::ST_NOATIME, MsFlags::MS_NOATIME),
            (FsFlags::ST_NODIRATIME, MsFlags::MS_NODIRATIME),
            (FsFlags::ST_RELATIME, MsFlags::MS_RELATIME),
        ] {
            if dev_flags.contains(fs) {
                remount |= ms;
            }
        }
        // Several dotenv names can resolve to the same file. Once masked, the
        // target appears as /dev/null and would fail the regular-file check.
        let mut masked_targets = std::collections::BTreeSet::new();
        for path in masked {
            let real = std::fs::canonicalize(path).map_err(|e| {
                anyhow!(
                    "strict sandbox: cannot resolve masked file {}: {e}",
                    path.display()
                )
            })?;
            if !masked_targets.insert(real.clone()) {
                continue;
            }
            let meta = std::fs::metadata(&real).map_err(|e| {
                anyhow!(
                    "strict sandbox: cannot inspect masked file {}: {e}",
                    real.display()
                )
            })?;
            if !meta.is_file() {
                bail!(
                    "strict sandbox: masked path {} is not a regular file",
                    real.display()
                );
            }
            if meta.nlink() > 1 {
                bail!(
                    "strict sandbox: protected file {} has {} hard links; a link elsewhere \
                     would bypass the sandbox (remove the extra links)",
                    real.display(),
                    meta.nlink()
                );
            }
            let fail = |e: nix::errno::Errno| {
                anyhow!("strict sandbox: cannot mask {}: {e}", real.display())
            };
            mount(
                Some("/dev/null"),
                &real,
                None::<&str>,
                MsFlags::MS_BIND,
                None::<&str>,
            )
            .map_err(fail)?;
            mount(None::<&str>, &real, None::<&str>, remount, None::<&str>).map_err(fail)?;
        }
        Ok(())
    }

    /// `true` on tmpfs or ramfs (never backed by a disk).
    pub(super) fn is_in_memory(base: &Path) -> Result<bool> {
        use nix::sys::statfs::{FsType, TMPFS_MAGIC, statfs};
        const RAMFS_MAGIC: u32 = 0x8584_58f6; // include/uapi/linux/magic.h
        let kind = statfs(base)
            .map_err(|e| anyhow!("cannot statfs: {e}"))?
            .filesystem_type();
        Ok(kind == TMPFS_MAGIC || kind == FsType(RAMFS_MAGIC.into()))
    }

    pub(super) fn check_runtime_base(base: &Path) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        if !base.is_absolute() {
            bail!("not an absolute path");
        }
        let meta = std::fs::metadata(base).map_err(|e| anyhow!("{e}"))?;
        if !meta.is_dir() {
            bail!("not a directory");
        }
        if !is_in_memory(base)? {
            bail!("not a tmpfs/ramfs");
        }
        let uid = rustix::process::getuid().as_raw();
        let mode = meta.mode() & 0o7777;
        let private = meta.uid() == uid && mode & 0o777 == 0o700;
        // /dev/shm: root-owned, world-writable but sticky; our 0700 subdir is the boundary.
        let sticky_shared = meta.uid() == 0 && mode == 0o1777;
        if !(private || sticky_shared) {
            bail!("not owned by this user with mode 0700 (nor a sticky root-owned 1777 dir)");
        }
        Ok(())
    }

    /// `<runtime>/hyperion-strict`: the one fixed directory every run's env handoff lives
    /// under, so the sandbox can mask all of them at once. Created 0700 if missing; an
    /// existing one must be a real directory owned by this uid with mode 0700.
    fn handoff_base(runtime: &Path) -> Result<PathBuf> {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        let base = runtime.join(super::HANDOFF_BASE_NAME);
        match std::fs::DirBuilder::new().mode(0o700).create(&base) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => bail!("strict sandbox: cannot create {}: {e}", base.display()),
        }
        let meta = std::fs::symlink_metadata(&base)
            .map_err(|e| anyhow!("strict sandbox: cannot inspect {}: {e}", base.display()))?;
        if !meta.is_dir()
            || meta.uid() != rustix::process::getuid().as_raw()
            || meta.mode() & 0o777 != 0o700
        {
            bail!(
                "strict sandbox: {} is not a private directory of this user",
                base.display()
            );
        }
        Ok(base)
    }

    /// Supervisor side (in the private mount namespace, before the inner starts): moves
    /// this run's env handoff onto a fresh private tmpfs mounted over the whole handoff
    /// base, so the agent can never see another concurrent run's handoff — and, once the
    /// inner has read and deleted its own file, sees an empty directory.
    fn isolate_handoff(agent_env: Option<&Path>) -> Result<()> {
        use nix::mount::{MsFlags, mount};
        use std::io::Write;
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        let Some(file) = agent_env else {
            bail!("strict sandbox: the sandbox needs --agent-env");
        };
        let run_dir = file.parent();
        let base = run_dir.and_then(Path::parent);
        let (Some(run_dir), Some(base)) = (run_dir, base) else {
            bail!("strict sandbox: invalid agent env path");
        };
        if base.file_name() != Some(std::ffi::OsStr::new(super::HANDOFF_BASE_NAME)) {
            bail!(
                "strict sandbox: the agent env must live under a {} directory",
                super::HANDOFF_BASE_NAME
            );
        }
        let meta = std::fs::symlink_metadata(file)
            .map_err(|e| anyhow!("strict sandbox: cannot read the agent env: {e}"))?;
        if !meta.is_file() || meta.len() > super::MAX_AGENT_ENV_BYTES as u64 {
            bail!("strict sandbox: invalid agent environment file");
        }
        let raw = zeroize::Zeroizing::new(
            std::fs::read(file)
                .map_err(|e| anyhow!("strict sandbox: cannot read the agent env: {e}"))?,
        );
        let _ = std::fs::remove_file(file);
        let size = format!("mode=0700,size={}", 2 * super::MAX_AGENT_ENV_BYTES);
        mount(
            Some("tmpfs"),
            base,
            Some("tmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            Some(size.as_str()),
        )
        .map_err(|e| anyhow!("strict sandbox: cannot mask the env handoff dir: {e}"))?;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(run_dir)
            .map_err(|e| anyhow!("strict sandbox: cannot stage the agent env: {e}"))?;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(file)
            .and_then(|mut f| f.write_all(&raw))
            .map_err(|e| anyhow!("strict sandbox: cannot stage the agent env: {e}"))
    }

    pub(super) fn private_runtime_dir() -> Result<tempfile::TempDir> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mut tried = Vec::new();
        let candidates = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .into_iter()
            .chain([PathBuf::from("/dev/shm")]);
        for base in candidates {
            if let Err(e) = check_runtime_base(&base) {
                tried.push(format!("{}: {e:#}", base.display()));
                continue;
            }
            let base = handoff_base(&base)?;
            let dir = tempfile::Builder::new()
                .prefix("run-")
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir_in(&base)
                .map_err(|e| anyhow!("strict sandbox: cannot create a runtime dir: {e}"))?;
            let meta = std::fs::symlink_metadata(dir.path())
                .map_err(|e| anyhow!("strict sandbox: cannot inspect the runtime dir: {e}"))?;
            if !meta.is_dir()
                || meta.uid() != rustix::process::getuid().as_raw()
                || meta.mode() & 0o777 != 0o700
            {
                bail!("strict sandbox: the runtime dir is not private");
            }
            return Ok(dir);
        }
        bail!(
            "strict sandbox: no private in-memory directory for the agent environment ({})",
            tried.join("; ")
        )
    }

    pub(super) fn exec(cmd: &[OsString], env: &[(OsString, OsString)]) -> std::io::Error {
        let Some((program, args)) = cmd.split_first() else {
            return std::io::Error::other("empty command");
        };
        // The agent environment applies only to the final exec: no helper ever ran with it.
        std::process::Command::new(program)
            .args(args)
            .env_clear()
            .envs(env.iter().map(|(k, v)| (k, v)))
            .exec()
    }

    /// Inner side: the supervisor lives outside the private PID namespace, so a visible
    /// parent (or being PID 1) means we were not started by it — or it already exited and
    /// we were re-parented to the namespace init.
    pub(super) fn check_inside_sandbox_namespaces(supervisor: Option<u32>) -> Result<()> {
        use rustix::process::{getpid, getppid};
        if supervisor.is_none() {
            bail!("strict sandbox: the inner sandbox must be started by its supervisor");
        }
        if getppid().is_some() || getpid().as_raw_nonzero().get() == 1 {
            bail!(
                "strict sandbox: the inner sandbox must run in the private PID namespace of a \
                 live supervisor"
            );
        }
        Ok(())
    }

    /// Clearing permitted and inheritable capabilities also clears the ambient set.
    fn set_setup_capabilities(caps: CapabilitySet) -> Result<()> {
        rustix::thread::set_capabilities(
            None,
            CapabilitySets {
                effective: caps,
                permitted: caps,
                inheritable: caps,
            },
        )
        .map_err(|e| anyhow!("strict sandbox: cannot set procfs mount capabilities: {e}"))
    }

    /// `__sandbox-forward`: PID 1 (init) of the sandbox PID namespace. Binds the forwarded
    /// addresses, reaps orphans, and exits once the supervisor closes its stdin — at which
    /// point the kernel kills every process left in the namespace.
    pub(super) fn run_forwarder(fwd: &super::ForwardArgs) -> Result<()> {
        use nix::mount::{MsFlags, mount};
        use std::io::{Read, Write};
        if rustix::process::getpid().as_raw_nonzero().get() != 1 {
            bail!("strict sandbox: the forwarder must be PID 1 of the sandbox namespace");
        }
        // procfs follows the mounting process's PID namespace. The supervisor is still
        // outside it, so mount here before signalling readiness to start the inner sandbox.
        let flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
        let mount_proc = |flags| mount(Some("proc"), "/proc", Some("proc"), flags, None::<&str>);
        // A read-only host procfs (common in containers) only admits a read-only mount.
        mount_proc(flags)
            .or_else(|e| match e {
                nix::errno::Errno::EPERM => mount_proc(flags | MsFlags::MS_RDONLY),
                other => Err(other),
            })
            .map_err(|e| anyhow!("strict sandbox: cannot mount private procfs on /proc: {e}"))?;
        set_setup_capabilities(CapabilitySet::empty())?;
        crate::sandbox_net::start_forwarders(fwd.dir.as_deref(), &fwd.forwards)?;
        std::thread::spawn(|| {
            loop {
                if rustix::process::wait(rustix::process::WaitOptions::empty()).is_err() {
                    // ECHILD: nothing to reap yet.
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
        });
        let mut out = std::io::stdout().lock();
        writeln!(out, "ready")
            .and_then(|()| out.flush())
            .map_err(|e| anyhow!("strict sandbox: forwarder cannot report readiness: {e}"))?;
        drop(out);
        let mut stdin = std::io::stdin().lock();
        let mut buf = [0u8; 64];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return Ok(()),
            }
        }
    }

    /// The `__sandbox-forward` child (namespace init). Killed when dropped; the wait is
    /// bounded because init only finishes exiting once every namespace member is reaped.
    struct Forwarder {
        child: std::process::Child,
        stdin: Option<std::process::ChildStdin>,
    }

    impl Forwarder {
        /// Closes its stdin (orderly shutdown) and waits, bounded. `true` when it exited
        /// cleanly, i.e. it had not died or failed on its own before.
        fn shutdown(&mut self, timeout: std::time::Duration) -> bool {
            self.stdin = None;
            match wait_bounded(&mut self.child, timeout) {
                Some(status) => status.success(),
                None => {
                    // Still serving: stop it ourselves; that is not a failure of the agent.
                    let _ = self.child.kill();
                    let _ = wait_bounded(&mut self.child, timeout);
                    true
                }
            }
        }
    }

    impl Drop for Forwarder {
        fn drop(&mut self) {
            self.stdin = None;
            let _ = self.child.kill();
            let _ = wait_bounded(&mut self.child, std::time::Duration::from_secs(2));
        }
    }

    fn wait_bounded(
        child: &mut std::process::Child,
        timeout: std::time::Duration,
    ) -> Option<std::process::ExitStatus> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return Some(status),
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                _ => return None,
            }
        }
    }

    /// Reads the forwarder's `ready` line without threads (the supervisor may not create
    /// any after `CLONE_NEWPID`), bounded by `timeout`.
    fn wait_for_ready(
        stdout: &mut std::process::ChildStdout,
        timeout: std::time::Duration,
    ) -> Result<()> {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};
        use std::io::Read;
        let deadline = std::time::Instant::now() + timeout;
        let mut line = Vec::new();
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                bail!("strict sandbox: the forwarder did not become ready in time");
            }
            let ts = Timespec {
                tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
                tv_nsec: i64::from(left.subsec_nanos()),
            };
            let mut fds = [PollFd::new(&*stdout, PollFlags::IN)];
            match poll(&mut fds, Some(&ts)) {
                Ok(0) | Err(rustix::io::Errno::INTR) => continue,
                Ok(_) => {}
                Err(e) => bail!("strict sandbox: cannot wait for the forwarder: {e}"),
            }
            let mut buf = [0u8; 16];
            let n = stdout
                .read(&mut buf)
                .map_err(|e| anyhow!("strict sandbox: cannot read from the forwarder: {e}"))?;
            if n == 0 {
                bail!("strict sandbox: the forwarder failed to start");
            }
            line.extend_from_slice(&buf[..n]);
            if line.contains(&b'\n') {
                return if line == b"ready\n" {
                    Ok(())
                } else {
                    bail!("strict sandbox: the forwarder failed to start")
                };
            }
            if line.len() > 64 {
                bail!("strict sandbox: unexpected output from the forwarder");
            }
        }
    }

    fn helper_command(exe: &Path, sub: &str) -> std::process::Command {
        let mut cmd = std::process::Command::new(exe);
        cmd.arg(sub).env_clear().envs(super::helper_env());
        cmd
    }

    /// Starts `__sandbox-forward` as the first process of the new PID namespace (its init),
    /// in its own process group, and waits (bounded) until every address is bound.
    fn spawn_forwarder(plan: &StrictPlan, exe: &Path) -> Result<Forwarder> {
        use std::process::Stdio;
        let args = super::ForwardArgs {
            dir: plan.forward_dir.clone(),
            forwards: plan.forwards.clone(),
        };
        // Our non-root UID loses capabilities on exec. Carry only the private user
        // namespace's mount capability across the forwarder exec, never the agent's.
        set_setup_capabilities(CapabilitySet::SYS_ADMIN)?;
        rustix::thread::configure_capability_in_ambient_set(CapabilitySet::SYS_ADMIN, true)
            .map_err(|e| anyhow!("strict sandbox: cannot retain procfs mount capability: {e}"))?;
        let mut child = helper_command(exe, super::SANDBOX_FORWARD_SUBCOMMAND)
            .args(args.to_args()?)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            // Its own group: terminal signals aimed at the agent never reach it.
            .process_group(0)
            .spawn()
            .map_err(|e| anyhow!("strict sandbox: cannot start the forwarder: {e}"))?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let forwarder = Forwarder { child, stdin };
        set_setup_capabilities(CapabilitySet::empty())?;
        let Some(mut stdout) = stdout else {
            bail!("strict sandbox: the forwarder has no output pipe");
        };
        wait_for_ready(&mut stdout, std::time::Duration::from_secs(10))?;
        Ok(forwarder)
    }

    /// Outer side: move into private user + network + PID namespaces, start the forwarder
    /// (namespace init), run the inner sandbox and mirror its exit status. Terminal signals
    /// (INT/QUIT) reach the agent's process group directly and are ignored here; TERM/HUP
    /// are forwarded. If the forwarder dies the namespace (agent included) dies with it and
    /// this fails (exit 125).
    pub(super) fn supervise(plan: &StrictPlan, cmd: &[OsString]) -> Result<std::process::ExitCode> {
        use std::os::unix::process::ExitStatusExt;
        use std::process::ExitCode;

        super::probe_support()?;
        super::check_unprivileged()?;
        // Must run single-threaded (user namespaces); after CLONE_NEWPID this process may not
        // create threads at all, so everything below is a thread-free poll loop.
        crate::sandbox_net::isolate_network()?;
        apply_masks(&plan.masked)?;
        isolate_handoff(plan.agent_env.as_deref())?;
        let exe = std::env::current_exe()
            .map_err(|e| anyhow!("strict sandbox: cannot locate the hyperion binary: {e}"))?;
        let mut forwarder = spawn_forwarder(plan, &exe)?;

        let mut inner = plan.clone();
        inner.supervisor_pid = Some(std::process::id());
        let mut signals = signal_hook::iterator::Signals::new([
            signal_hook::consts::SIGINT,
            signal_hook::consts::SIGQUIT,
            signal_hook::consts::SIGTERM,
            signal_hook::consts::SIGHUP,
        ])
        .map_err(|e| anyhow!("strict sandbox: cannot install signal handlers: {e}"))?;

        let mut child = helper_command(&exe, super::SANDBOX_INNER_SUBCOMMAND)
            .args(inner.to_args()?)
            .arg("--")
            .args(cmd)
            .spawn()
            .map_err(|e| anyhow!("strict sandbox: cannot start the inner sandbox: {e}"))?;
        let child_pid = i32::try_from(child.id())
            .map(nix::unistd::Pid::from_raw)
            .map_err(|_| anyhow!("strict sandbox: invalid child pid"))?;

        let mut forwarder_lost = false;
        let status = loop {
            for sig in signals.pending() {
                if (sig == signal_hook::consts::SIGTERM || sig == signal_hook::consts::SIGHUP)
                    && let Ok(sig) = nix::sys::signal::Signal::try_from(sig)
                {
                    let _ = nix::sys::signal::kill(child_pid, sig);
                }
            }
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {}
                Err(e) => bail!("strict sandbox: failed waiting for the agent: {e}"),
            }
            if !forwarder_lost && !matches!(forwarder.child.try_wait(), Ok(None)) {
                forwarder_lost = true;
                let _ = nix::sys::signal::kill(child_pid, nix::sys::signal::Signal::SIGKILL);
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        let clean = forwarder.shutdown(std::time::Duration::from_secs(5));
        if forwarder_lost || !clean {
            bail!("the sandbox forwarder exited unexpectedly; the agent was stopped");
        }
        let code = match (status.code(), status.signal()) {
            (Some(code), _) => code,
            (None, Some(sig)) => 128 + sig,
            (None, None) => 1,
        };
        Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)))
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::ffi::OsString;

    use anyhow::{Result, bail};

    use super::{StrictPlan, StrictSupport};

    pub(super) fn probe_support() -> Result<StrictSupport> {
        #[cfg(target_os = "macos")]
        bail!("Linux sandbox helper subcommands are unavailable on macOS");
        #[cfg(windows)]
        bail!(
            "--strict is unsupported on Windows; run Hyperion in WSL 2 with a Linux 6.7+ kernel and Landlock enabled"
        );
        #[cfg(not(any(target_os = "macos", windows)))]
        bail!("--strict requires Linux with Landlock ABI 4+ or macOS with Seatbelt");
    }

    pub(super) fn apply(
        _plan: &StrictPlan,
        _xdg_config_home: Option<&std::path::Path>,
    ) -> Result<()> {
        probe_support().map(|_| ())
    }

    pub(super) fn exec(_cmd: &[OsString], _env: &[(OsString, OsString)]) -> std::io::Error {
        std::io::Error::other("--strict is unsupported on this platform")
    }

    pub(super) fn check_inside_sandbox_namespaces(_supervisor: Option<u32>) -> Result<()> {
        probe_support().map(|_| ())
    }

    pub(super) fn run_forwarder(_fwd: &super::ForwardArgs) -> Result<()> {
        probe_support().map(|_| ())
    }

    pub(super) fn private_runtime_dir() -> Result<tempfile::TempDir> {
        probe_support()?;
        bail!("--strict is unsupported on this platform")
    }

    pub(super) fn supervise(
        _plan: &StrictPlan,
        _cmd: &[OsString],
    ) -> Result<std::process::ExitCode> {
        probe_support()?;
        bail!("--strict is unsupported on this platform")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    /// Test resolver: canonicalize stands in for `/proc/self/fd`.
    struct CanonResolver;

    impl Resolver for CanonResolver {
        type Handle = ();
        fn open(&mut self, path: &Path) -> std::io::Result<((), PathBuf, bool)> {
            let real = std::fs::canonicalize(path)?;
            let is_dir = std::fs::metadata(&real)?.is_dir();
            Ok(((), real, is_dir))
        }
    }

    fn grant_on(grants: &[FsGrant], path: &Path) -> Option<Grant> {
        grants.iter().find(|g| g.path == path).map(|g| g.grant)
    }

    #[test]
    fn plan_roundtrips_through_sandbox_exec_args() {
        let mut plan = StrictPlan::default();
        plan.allow_port(8787).expect("port");
        plan.allow_port(54321).expect("port");
        plan.protect("/home/u/.hyperion", PathAccess::Hidden)
            .expect("hide");
        plan.protect("/home/u/.hyperion/ca.pem", PathAccess::ReadOnly)
            .expect("ro");
        plan.forward_dir = Some(PathBuf::from("/home/u/.hyperion/fwd-abc"));
        plan.supervisor_pid = Some(4242);
        let (exe, args) = plan
            .wrap_command(
                Path::new("/usr/bin/hyperion"),
                "claude",
                &["--x".to_owned()],
            )
            .expect("wrap");
        assert_eq!(exe, "/usr/bin/hyperion");
        assert_eq!(args[0], SANDBOX_EXEC_SUBCOMMAND);
        let tail: Vec<OsString> = args[1..].iter().map(OsString::from).collect();
        let (parsed, cmd) = parse_sandbox_exec_args(&tail).expect("parse");
        assert_eq!(parsed, plan);
        assert_eq!(cmd, os(&["claude", "--x"]));
    }

    #[test]
    fn stricter_protection_wins() {
        let mut plan = StrictPlan::default();
        plan.protect("/a/b", PathAccess::ReadOnly).expect("ro");
        plan.protect("/a/b", PathAccess::Hidden).expect("hide");
        plan.protect("/a/b", PathAccess::ReadOnly).expect("ro");
        assert_eq!(
            plan.protected.get(Path::new("/a/b")),
            Some(&PathAccess::Hidden)
        );
    }

    #[test]
    fn malformed_sandbox_exec_args_are_rejected() {
        let cases: &[&[&str]] = &[
            &[],
            &["--allow-tcp-port", "80"],
            &["--allow-tcp-port", "0", "--", "true"],
            &["--allow-tcp-port", "65536", "--", "true"],
            &["--allow-tcp-port", "eighty", "--", "true"],
            &["--allow-tcp-port"],
            &["--hide", "relative/path", "--", "true"],
            &["--hide", "/", "--", "true"],
            &["--read-only"],
            &["--bogus", "x", "--", "true"],
            &["--"],
            &["true"],
            &["--forward-dir", "relative", "--", "true"],
            &["--forward-dir", "/a", "--forward-dir", "/b", "--", "true"],
            &["--supervisor-pid", "1", "--", "true"],
            &["--supervisor-pid", "x", "--", "true"],
        ];
        for case in cases {
            assert!(
                parse_sandbox_exec_args(&os(case)).is_err(),
                "must reject {case:?}"
            );
        }
    }

    #[test]
    fn plan_bounds_are_enforced() {
        let mut plan = StrictPlan::default();
        for port in 1..=MAX_ALLOWED_PORTS as u16 {
            plan.allow_port(port).expect("within bound");
        }
        assert!(plan.allow_port(60000).is_err());

        let mut plan = StrictPlan::default();
        for i in 0..MAX_PROTECTED_PATHS {
            plan.protect(format!("/p/{i}"), PathAccess::Hidden)
                .expect("within bound");
        }
        assert!(plan.protect("/p/overflow", PathAccess::Hidden).is_err());
    }

    #[test]
    fn run_plan_hides_data_dir_and_allows_only_listener_ports() {
        let plan = build_run_plan(&RunPlanInputs {
            data_dir: Path::new("/home/u/.hyperion"),
            listener_addrs: &[
                "127.0.0.1:40001".parse().expect("addr"),
                "[::1]:40002".parse().expect("addr"),
            ],
            ca_paths: &[
                Path::new("/home/u/.hyperion/ca.pem"),
                Path::new("/home/u/.hyperion/ca-bundle.pem"),
            ],
            policy_path: Some(Path::new("/home/u/.hyperion/hyperion.toml")),
            forward_dir: None,
            env_files: &[],
            agent_env: None,
            cwd: Some(Path::new("/home/u/project")),
            home_dir: Some(Path::new("/home/u")),
        })
        .expect("plan");
        assert_eq!(
            plan.allow_tcp_ports.iter().copied().collect::<Vec<_>>(),
            vec![40001, 40002]
        );
        assert_eq!(
            plan.protected.get(Path::new("/home/u/.hyperion")),
            Some(&PathAccess::Hidden)
        );
        assert_eq!(
            plan.protected
                .get(Path::new("/home/u/.hyperion/hyperion.toml")),
            Some(&PathAccess::Hidden)
        );
        assert_eq!(plan.protected.len(), 4);
        assert!(plan.writable.contains(Path::new("/home/u/project")));
        assert!(!plan.writable.contains(Path::new("/home/u")));
        assert_eq!(plan.home_dir.as_deref(), Some(Path::new("/home/u")));
    }

    #[test]
    fn grant_safety_rejects_widening_onto_protected_paths() {
        let mut rules = BTreeMap::new();
        rules.insert(PathBuf::from("/h/.hyperion"), FsLevel::Hidden);
        rules.insert(PathBuf::from("/h/.hyperion/ca.pem"), FsLevel::ReadOnly);
        rules.insert(PathBuf::from("/w"), FsLevel::ReadWrite);
        rules.insert(PathBuf::from("/w/hyperion.toml"), FsLevel::Hidden);
        rules.insert(PathBuf::from("/h/src"), FsLevel::ReadWrite);

        assert!(grant_is_safe_for_levels(
            &rules,
            Path::new("/h/src"),
            Grant::Full
        ));
        assert!(!grant_is_safe_for_levels(
            &rules,
            Path::new("/h/.bashrc"),
            Grant::Full
        ));
        assert!(grant_is_safe_for_levels(
            &rules,
            Path::new("/h/.bashrc"),
            Grant::Read
        ));
        assert!(!grant_is_safe_for_levels(
            &rules,
            Path::new("/h/.hyperion"),
            Grant::Read
        ));
        assert!(!grant_is_safe_for_levels(
            &rules,
            Path::new("/h/.hyperion/vault"),
            Grant::Read
        ));
        assert!(!grant_is_safe_for_levels(
            &rules,
            Path::new("/h"),
            Grant::Full
        ));
        assert!(!grant_is_safe_for_levels(
            &rules,
            Path::new("/h"),
            Grant::Read
        ));
        assert!(grant_is_safe_for_levels(
            &rules,
            Path::new("/h/.hyperion/ca.pem"),
            Grant::Read
        ));
        assert!(!grant_is_safe_for_levels(
            &rules,
            Path::new("/h/.hyperion/ca.pem"),
            Grant::Full
        ));
        assert!(!grant_is_safe_for_levels(
            &rules,
            Path::new("/w"),
            Grant::Read
        ));
        assert!(!grant_is_safe_for_levels(
            &rules,
            Path::new("/w"),
            Grant::Full
        ));
        assert!(!grant_is_safe_for_levels(
            &rules,
            Path::new("/w/hyperion.toml"),
            Grant::Full
        ));
    }

    #[test]
    fn fs_grants_hide_data_dir_and_keep_home_read_only_while_cwd_writable() {
        let tmp = tempfile::tempdir().expect("tmp");
        let root = std::fs::canonicalize(tmp.path()).expect("canon");
        let home = root.join("home");
        let data = home.join(".hyperion");
        let project = home.join("project");
        let local_bin = home.join(".local").join("bin");
        let ssh_dir = home.join(".ssh");
        let config_gh = home.join(".config").join("gh");
        let config_starship = home.join(".config").join("starship.toml");
        std::fs::create_dir_all(&data).expect("mkdir");
        std::fs::create_dir_all(&project).expect("mkdir");
        std::fs::create_dir_all(&local_bin).expect("mkdir");
        std::fs::create_dir_all(&ssh_dir).expect("mkdir");
        std::fs::create_dir_all(&config_gh).expect("mkdir");
        std::fs::write(data.join("vault.age"), "secret").expect("write");
        std::fs::write(data.join("ca.pem"), "cert").expect("write");
        std::fs::write(project.join("hyperion.toml"), "version = 1").expect("write");
        std::fs::write(project.join("main.rs"), "fn main() {}").expect("write");
        std::fs::write(home.join(".bashrc"), "").expect("write");
        std::fs::write(home.join(".netrc"), "machine api password secret").expect("write");
        std::fs::write(local_bin.join("hyp"), "#!/bin/sh").expect("write");
        std::fs::write(ssh_dir.join("id_ed25519"), "PRIVATE").expect("write");
        std::fs::write(config_gh.join("hosts.yml"), "oauth_token: ghp_xxx").expect("write");
        std::fs::write(&config_starship, "format = '$all'").expect("write");
        // A symlink pointing into the data dir or .bashrc must never widen access.
        #[cfg(unix)]
        std::os::unix::fs::symlink(&data, home.join("sneaky")).expect("symlink");
        #[cfg(unix)]
        std::os::unix::fs::symlink(data.join("vault.age"), project.join("v")).expect("symlink");
        #[cfg(unix)]
        std::os::unix::fs::symlink(home.join(".bashrc"), project.join("rc-link")).expect("symlink");

        let mut plan = StrictPlan::default();
        plan.protect(&data, PathAccess::Hidden).expect("hide");
        plan.protect(data.join("ca.pem"), PathAccess::ReadOnly)
            .expect("ro");
        plan.protect(project.join("hyperion.toml"), PathAccess::Hidden)
            .expect("hide");
        plan.allow_write(&project).expect("cwd writable");
        plan.home_dir = Some(home.clone());

        let protected = canonicalize_rules(&plan.protected).expect("rules");
        let fs_rules =
            build_fs_rules(&protected, &plan.writable, plan.home_dir.as_deref()).expect("fs_rules");
        let grants: Vec<FsGrant> = compute_fs_grants_for_levels(&fs_rules, &mut CanonResolver)
            .expect("grants")
            .into_iter()
            .map(|(_, g, _)| g)
            .collect();

        // Ancestors of hidden dirs get nothing: Landlock ReadDir would be recursive.
        assert_eq!(grant_on(&grants, Path::new("/")), None);
        assert_eq!(grant_on(&grants, &home), None);
        assert_eq!(grant_on(&grants, &root), None);
        assert_eq!(grant_on(&grants, &data), None);
        assert_eq!(grant_on(&grants, &data.join("vault.age")), None);
        assert_eq!(grant_on(&grants, &data.join("ca.pem")), Some(Grant::Read));

        // $HOME entries are NEVER writable: .bashrc and .local/bin get Read only.
        assert_eq!(grant_on(&grants, &home.join(".bashrc")), Some(Grant::Read));
        assert_eq!(grant_on(&grants, &home.join(".local")), Some(Grant::Read));
        // Symlink inside writable project pointing to ~/.bashrc must NOT get Grant::Full.
        assert_ne!(
            grant_on(&grants, &project.join("rc-link")),
            Some(Grant::Full)
        );

        // Sensitive $HOME and ~/.config entries are completely omitted (no Read or Full).
        assert_eq!(grant_on(&grants, &ssh_dir), None);
        assert_eq!(grant_on(&grants, &home.join(".netrc")), None);
        assert_eq!(grant_on(&grants, &config_gh), None);
        // Non-sensitive ~/.config entries remain readable (never writable).
        assert_eq!(grant_on(&grants, &config_starship), Some(Grant::Read));

        // Project workspace (cwd) is writable except its hidden hyperion.toml.
        assert_eq!(grant_on(&grants, &project), None);
        assert_eq!(
            grant_on(&grants, &project.join("main.rs")),
            Some(Grant::Full)
        );
        assert_eq!(grant_on(&grants, &project.join("hyperion.toml")), None);

        // No grant may land on, or contain, the hidden data dir except the CA cert.
        for g in &grants {
            assert!(
                !data.starts_with(&g.path),
                "grant {g:?} would expose the data dir"
            );
            if g.path.starts_with(&data) {
                assert_eq!(g.path, data.join("ca.pem"));
            }
            // Neither $HOME, ~/.local/bin, nor ~/.bashrc may ever have Grant::Full.
            if g.grant == Grant::Full {
                assert!(
                    !home.starts_with(&g.path),
                    "grant {g:?} makes $HOME writable"
                );
                assert_ne!(g.path, home.join(".bashrc"));
                assert_ne!(g.path, home.join(".local"));
                assert_ne!(g.path, local_bin);
            }
        }
    }

    #[test]
    fn strict_refuses_cwd_equal_to_or_containing_home() {
        let tmp = tempfile::tempdir().expect("tmp");
        let home = tmp.path().join("home");
        let data = home.join(".hyperion");
        std::fs::create_dir_all(&data).expect("mkdir");

        // cwd == $HOME must fail closed.
        let err = build_run_plan(&RunPlanInputs {
            data_dir: &data,
            listener_addrs: &[],
            ca_paths: &[],
            policy_path: None,
            forward_dir: None,
            env_files: &[],
            agent_env: None,
            cwd: Some(&home),
            home_dir: Some(&home),
        })
        .expect_err("cwd == $HOME must be refused");
        assert!(format!("{err:#}").contains("$HOME"), "{err:#}");

        // cwd == parent of $HOME must also fail closed.
        let err = build_run_plan(&RunPlanInputs {
            data_dir: &data,
            listener_addrs: &[],
            ca_paths: &[],
            policy_path: None,
            forward_dir: None,
            env_files: &[],
            agent_env: None,
            cwd: Some(tmp.path()),
            home_dir: Some(&home),
        })
        .expect_err("ancestor of $HOME must be refused");
        assert!(format!("{err:#}").contains("$HOME"), "{err:#}");
    }

    #[test]
    fn sensitive_home_blocklist_covers_all_required_paths() {
        let home = Path::new("/home/alice");
        for entry in [
            ".hyperion",
            ".ssh",
            ".aws",
            ".gnupg",
            ".npmrc",
            ".pypirc",
            ".netrc",
            ".kube",
            ".docker",
            ".git-credentials",
            ".cargo",
            ".azure",
            ".gcloud",
            ".boto",
            ".s3cfg",
            ".vault-token",
            ".env",
            ".env.local",
        ] {
            assert!(
                is_sensitive_home_path(home, &home.join(entry)),
                "must block ~/{entry}"
            );
            assert!(
                is_sensitive_home_path(home, &home.join(entry).join("nested")),
                "must block ~/{entry}/nested"
            );
        }
        for cfg in [
            "gh",
            "gcloud",
            "aws",
            "op",
            "1Password",
            "hub",
            "sops",
            "hyperion",
        ] {
            assert!(
                is_sensitive_home_path(home, &home.join(".config").join(cfg)),
                "must block ~/.config/{cfg}"
            );
        }
        assert!(!is_sensitive_home_path(home, &home.join(".bashrc")));
        assert!(!is_sensitive_home_path(home, &home.join("project")));
        assert!(!is_sensitive_home_path(
            home,
            &home.join(".config").join("starship.toml")
        ));
    }

    #[test]
    fn collect_sensitive_home_paths_hides_xdg_config_home_entries() {
        let tmp = tempfile::tempdir().expect("tmp");
        let root = std::fs::canonicalize(tmp.path()).expect("canon");
        let home = root.join("home");
        let xdg = root.join("custom-xdg");
        std::fs::create_dir_all(&home).expect("home");
        std::fs::create_dir_all(&xdg).expect("xdg");
        for entry in SENSITIVE_CONFIG_ENTRIES {
            std::fs::create_dir_all(xdg.join(entry)).expect("mkdir sensitive");
            std::fs::write(xdg.join(entry).join("secret.txt"), "top-secret").expect("write");
        }
        std::fs::write(xdg.join("starship.toml"), "format = '$all'").expect("write benign");

        let hidden = collect_sensitive_home_paths_with_xdg(&home, Some(&xdg));
        for entry in SENSITIVE_CONFIG_ENTRIES {
            assert!(
                hidden.contains(&xdg.join(entry)),
                "XDG_CONFIG_HOME/{entry} must be hidden; got {hidden:?}"
            );
        }
        assert!(!hidden.contains(&xdg.join("starship.toml")));

        let fs_rules =
            build_fs_rules_with_xdg(&BTreeMap::new(), &BTreeSet::new(), Some(&home), Some(&xdg))
                .expect("build_fs_rules_with_xdg");
        for entry in SENSITIVE_CONFIG_ENTRIES {
            assert_eq!(
                fs_rules.get(&xdg.join(entry)),
                Some(&FsLevel::Hidden),
                "XDG_CONFIG_HOME/{entry} must have FsLevel::Hidden"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn collect_sensitive_home_paths_follows_symlinked_dot_config() {
        let tmp = tempfile::tempdir().expect("tmp");
        let root = std::fs::canonicalize(tmp.path()).expect("canon");
        let home = root.join("home");
        let dotfiles_cfg = root.join("dotfiles").join("config");
        std::fs::create_dir_all(&home).expect("home");
        std::fs::create_dir_all(&dotfiles_cfg).expect("dotfiles");
        for entry in SENSITIVE_CONFIG_ENTRIES {
            std::fs::create_dir_all(dotfiles_cfg.join(entry)).expect("mkdir sensitive");
            std::fs::write(dotfiles_cfg.join(entry).join("creds"), "secret").expect("write");
        }
        std::fs::write(dotfiles_cfg.join("starship.toml"), "ok").expect("write benign");
        std::os::unix::fs::symlink(&dotfiles_cfg, home.join(".config")).expect("symlink .config");

        let hidden = collect_sensitive_home_paths_with_xdg(&home, None);
        for entry in SENSITIVE_CONFIG_ENTRIES {
            assert!(
                hidden.contains(&dotfiles_cfg.join(entry)),
                "canonical target for symlinked ~/.config/{entry} must be hidden; got {hidden:?}"
            );
            assert!(
                hidden.contains(&home.join(".config").join(entry)),
                "symlink path ~/.config/{entry} must be hidden; got {hidden:?}"
            );
        }
        assert!(!hidden.contains(&dotfiles_cfg.join("starship.toml")));

        let fs_rules =
            build_fs_rules_with_xdg(&BTreeMap::new(), &BTreeSet::new(), Some(&home), None)
                .expect("build_fs_rules_with_xdg");
        for entry in SENSITIVE_CONFIG_ENTRIES {
            assert_eq!(
                fs_rules.get(&dotfiles_cfg.join(entry)),
                Some(&FsLevel::Hidden),
                "canonical dotfiles target {entry} must be Hidden in fs_rules"
            );
        }
    }

    #[test]
    fn missing_protected_paths_abort_and_root_is_refused() {
        let mut rules = BTreeMap::new();
        rules.insert(
            PathBuf::from("/definitely/not/here/hyperion"),
            PathAccess::Hidden,
        );
        assert!(canonicalize_rules(&rules).is_err());

        let mut plan = StrictPlan::default();
        assert!(plan.protect("/", PathAccess::Hidden).is_err());
        assert!(plan.protect("relative", PathAccess::Hidden).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hard_links_to_protected_files_refuse() {
        let tmp = tempfile::tempdir().expect("tmp");
        let root = std::fs::canonicalize(tmp.path()).expect("canon");
        let data = root.join(".hyperion");
        let project = root.join("project");
        std::fs::create_dir_all(data.join("nested")).expect("mkdir");
        std::fs::create_dir_all(&project).expect("mkdir");
        std::fs::write(data.join("ca-key.pem"), "key").expect("write");
        std::fs::write(data.join("nested").join("scope.json"), "{}").expect("write");
        std::fs::write(project.join("hyperion.toml"), "version = 1").expect("write");

        let mut rules = BTreeMap::new();
        rules.insert(data.clone(), PathAccess::Hidden);
        rules.insert(project.join("hyperion.toml"), PathAccess::Hidden);
        imp::check_no_hard_links(&rules).expect("no links yet");

        // A hard link to the CA key under a fully granted sibling: same inode, other path.
        std::fs::hard_link(data.join("ca-key.pem"), project.join("key-copy")).expect("link");
        let err = imp::check_no_hard_links(&rules).expect_err("must refuse");
        assert!(format!("{err:#}").contains("hard links"), "{err:#}");
        std::fs::remove_file(project.join("key-copy")).expect("unlink");

        // Nested files and individually protected files are covered too.
        std::fs::hard_link(data.join("nested").join("scope.json"), project.join("s"))
            .expect("link");
        assert!(imp::check_no_hard_links(&rules).is_err());
        std::fs::remove_file(project.join("s")).expect("unlink");
        std::fs::hard_link(project.join("hyperion.toml"), project.join("p")).expect("link");
        assert!(imp::check_no_hard_links(&rules).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn keyring_syscalls_are_listed() {
        let nrs = imp::keyring_syscalls();
        for nr in [libc::SYS_keyctl, libc::SYS_add_key, libc::SYS_request_key] {
            assert!(nrs.contains(&nr));
        }
    }

    #[test]
    fn forward_args_roundtrip_and_reject_malformed() {
        let fwd = ForwardArgs {
            dir: Some(PathBuf::from("/home/u/.hyperion/fwd-x")),
            forwards: ["127.0.0.1:40001", "[::1]:40002"]
                .into_iter()
                .map(|a| a.parse().expect("addr"))
                .collect(),
        };
        let args: Vec<OsString> = fwd
            .to_args()
            .expect("args")
            .into_iter()
            .map(OsString::from)
            .collect();
        assert_eq!(parse_forward_args(&args).expect("parse"), fwd);
        // Nothing to forward is valid (the forwarder is still the namespace init).
        assert_eq!(
            parse_forward_args(&[]).expect("empty"),
            ForwardArgs::default()
        );
        for bad in [
            &["--forward", "127.0.0.1:1"][..],
            &["--forward-dir", "/d", "--allow-tcp-port", "1"],
            &["--forward-dir", "/d", "--supervisor-pid", "42"],
            &["--forward-dir", "/d", "--forward", "10.0.0.1:1"],
            &[
                "--forward-dir",
                "/d",
                "--forward",
                "127.0.0.1:1",
                "--hide",
                "/x",
            ],
            &["--forward-dir", "/d", "--forward", "127.0.0.1:1", "--", "x"],
        ] {
            assert!(parse_forward_args(&os(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn forward_socket_paths_are_bounded() {
        use crate::sandbox_net::{check_socket_path, forward_socket_path};
        let dir = Path::new("/home/u/.hyperion/fwd-x");
        let short = forward_socket_path(dir, "127.0.0.1:40001".parse().expect("addr"));
        assert_eq!(short, dir.join("127.0.0.1_40001.sock"));
        assert!(check_socket_path(&short).is_ok());
        let v6 = forward_socket_path(dir, "[::1]:40001".parse().expect("addr"));
        assert_eq!(v6, dir.join("___1__40001.sock"));
        let long = forward_socket_path(
            &PathBuf::from(format!("/{}", "d".repeat(120))),
            "127.0.0.1:1".parse().expect("addr"),
        );
        assert!(check_socket_path(&long).is_err());
    }

    #[test]
    fn forwards_must_be_loopback_and_are_dialled_exactly() {
        use crate::sandbox_net::dial_addr;
        let mut plan = StrictPlan::default();
        for ok in ["127.0.0.1:1", "[::1]:2", "0.0.0.0:3", "[::]:4"] {
            plan.add_forward(ok.parse().expect("addr")).expect(ok);
        }
        for bad in ["10.0.0.1:1", "192.168.1.2:2", "[2001:db8::1]:3"] {
            assert!(
                plan.add_forward(bad.parse().expect("addr")).is_err(),
                "{bad}"
            );
        }
        assert_eq!(
            dial_addr("[::1]:2".parse().expect("a")),
            "[::1]:2".parse().expect("a")
        );
        assert_eq!(
            dial_addr("[::]:4".parse().expect("a")),
            "[::1]:4".parse().expect("a")
        );
        assert_eq!(
            dial_addr("0.0.0.0:3".parse().expect("a")),
            "127.0.0.1:3".parse().expect("a")
        );
    }

    #[test]
    fn run_plan_masks_loaded_env_files_and_repo_policy() {
        let plan = build_run_plan(&RunPlanInputs {
            data_dir: Path::new("/home/u/.hyperion"),
            listener_addrs: &[],
            ca_paths: &[],
            policy_path: Some(Path::new("/work/app/hyperion.toml")),
            forward_dir: None,
            env_files: &[
                PathBuf::from("/work/app/.env"),
                PathBuf::from("/srv/prod.env"),
            ],
            agent_env: Some(Path::new("/home/u/.hyperion/fwd-x/agent.env")),
            cwd: Some(Path::new("/work/app")),
            home_dir: Some(Path::new("/home/u")),
        })
        .expect("plan");
        for path in ["/work/app/.env", "/srv/prod.env", "/work/app/hyperion.toml"] {
            // Masked by a bind mount, not Landlock: the project root stays fully usable.
            assert!(plan.masked.contains(Path::new(path)), "{path}");
            assert!(!plan.protected.contains_key(Path::new(path)), "{path}");
        }
        assert!(StrictPlan::default().mask("relative/.env").is_err());
        assert_eq!(
            plan.agent_env.as_deref(),
            Some(Path::new("/home/u/.hyperion/fwd-x/agent.env"))
        );
        let (args, cmd) = parse_sandbox_exec_args(
            &plan
                .to_args()
                .expect("args")
                .into_iter()
                .map(OsString::from)
                .chain(["--".into(), "agent".into()])
                .collect::<Vec<_>>(),
        )
        .expect("roundtrip");
        assert_eq!(args, plan);
        assert_eq!(cmd, vec![OsString::from("agent")]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn agent_env_roundtrips_and_helpers_get_only_a_fixed_env() {
        let env = vec![
            (OsString::from("LD_PRELOAD"), OsString::from("/tmp/evil.so")),
            (OsString::from("EMPTY"), OsString::new()),
            (
                OsString::from("HTTPS_PROXY"),
                OsString::from("http://127.0.0.1:1"),
            ),
        ];
        let raw = encode_agent_env(env.clone()).expect("encode");
        assert_eq!(decode_agent_env(&raw).expect("decode"), env);
        assert_eq!(decode_agent_env(b"").expect("empty"), Vec::new());
        for bad in [&b"K\0V"[..], b"K\0", b"\0V\0", b"A=B\0V\0", b"K\0V\0X\0"] {
            assert!(decode_agent_env(bad).is_err(), "{bad:?}");
        }
        for bad in [("A=B", "v"), ("", "v")] {
            assert!(encode_agent_env([(bad.0.into(), bad.1.into())]).is_err());
        }

        let helper = helper_env();
        assert_eq!(
            helper[0],
            (OsString::from("PATH"), OsString::from(HELPER_PATH))
        );
        assert!(
            helper.iter().all(|(k, _)| k == "PATH"
                || k.to_string_lossy().starts_with("HYPERION_STRICT_SIMULATE_"))
        );

        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("agent.env");
        write_agent_env(&path, env.clone()).expect("write");
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert!(
            write_agent_env(&path, env.clone()).is_err(),
            "never overwrites"
        );
        assert_eq!(take_agent_env(Some(&path)).expect("take"), env);
        assert!(!path.exists(), "deleted once read");
        assert!(take_agent_env(Some(&path)).is_err());
        assert!(take_agent_env(None).is_err());
    }

    #[test]
    fn stdio_refuses_sockets_and_protected_files() {
        let mut rules = BTreeMap::new();
        rules.insert(PathBuf::from("/home/u/.hyperion"), PathAccess::Hidden);
        let inside = Some(Path::new("/home/u/.hyperion/vault.db"));
        let outside = Some(Path::new("/tmp/out.log"));
        assert!(stdio_refusal(StdioKind::Socket, None, &rules).is_some());
        assert!(stdio_refusal(StdioKind::File, inside, &rules).is_some());
        assert!(
            stdio_refusal(
                StdioKind::Directory,
                Some(Path::new("/home/u/.hyperion")),
                &rules
            )
            .is_some()
        );
        assert!(stdio_refusal(StdioKind::File, None, &rules).is_some());
        assert!(stdio_refusal(StdioKind::File, outside, &rules).is_none());
        assert!(stdio_refusal(StdioKind::Other, inside, &rules).is_none());
        assert!(
            stdio_refusal(
                StdioKind::File,
                Some(Path::new("/home/u/.hyperion2/x")),
                &rules
            )
            .is_none()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn seccomp_allowlists_socket_families_and_denies_io_uring() {
        let strict = imp::seccomp_rules(false).expect("rules");
        let with_unix = imp::seccomp_rules(true).expect("rules");
        for nr in imp::io_uring_syscalls() {
            assert_eq!(
                strict.get(&nr).map(Vec::len),
                Some(0),
                "io_uring {nr} unconditional"
            );
        }
        // socket(): "other family" + "non-route netlink" rules.
        assert_eq!(strict.get(&libc::SYS_socket).map(Vec::len), Some(2));
        assert_eq!(strict.get(&libc::SYS_socketpair).map(Vec::len), Some(1));
        assert_ne!(
            strict.get(&libc::SYS_socket),
            with_unix.get(&libc::SYS_socket)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn agent_env_dir_is_private_and_in_memory() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let disk = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).expect("disk dir");
        std::fs::set_permissions(disk.path(), std::fs::Permissions::from_mode(0o700))
            .expect("chmod");
        // A private dir on a disk filesystem is refused (unless the tree lives on tmpfs).
        if !imp::is_in_memory(disk.path()).expect("statfs") {
            assert!(imp::check_runtime_base(disk.path()).is_err());
        }
        match private_runtime_dir() {
            Ok(dir) => {
                assert!(imp::is_in_memory(dir.path()).expect("statfs"));
                let meta = std::fs::metadata(dir.path()).expect("meta");
                assert_eq!(meta.mode() & 0o777, 0o700);
            }
            Err(err) => eprintln!("SKIP: no in-memory runtime dir here: {err:#}"),
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn privileged_callers_are_refused() {
        let status = |cap: &str| format!("Name:\thyperion\nCapEff:\t{cap}\n");
        assert!(privileged_reason(1000, &status("0000000000000000")).is_none());
        assert!(privileged_reason(0, &status("0000000000000000")).is_some());
        assert!(privileged_reason(1000, &status("0000000000200000")).is_some());
        assert!(privileged_reason(1000, &status("000001ffffffffff")).is_some());
        assert!(
            privileged_reason(1000, "Name:\thyperion\n").is_some(),
            "unknown caps"
        );
        assert!(privileged_reason(1000, &status("zz")).is_some());
        // The test runner itself is unprivileged.
        if rustix::process::geteuid().as_raw() != 0 {
            assert!(check_unprivileged().is_ok());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn seccomp_denies_mount_and_namespace_syscalls() {
        let rules = imp::seccomp_rules(true).expect("rules");
        for nr in [
            libc::SYS_mount,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_fsopen,
        ] {
            assert_eq!(rules.get(&nr).map(Vec::len), Some(0), "{nr} unconditional");
        }
    }

    #[test]
    fn netlink_acks_are_checked() {
        use crate::sandbox_net::parse_netlink_ack;
        let ack = |code: i32, seq: u32, ty: u16| {
            let mut m = Vec::new();
            m.extend_from_slice(&36u32.to_ne_bytes());
            m.extend_from_slice(&ty.to_ne_bytes());
            m.extend_from_slice(&0u16.to_ne_bytes());
            m.extend_from_slice(&seq.to_ne_bytes());
            m.extend_from_slice(&0u32.to_ne_bytes());
            m.extend_from_slice(&code.to_ne_bytes());
            m.extend_from_slice(&[0u8; 16]);
            m
        };
        assert!(parse_netlink_ack(&ack(0, 1, 2), 1, 0).is_ok());
        assert!(
            parse_netlink_ack(&ack(0, 1, 2), 1, 4242).is_err(),
            "not from the kernel"
        );
        assert!(parse_netlink_ack(&ack(0, 7, 2), 1, 0).is_err(), "wrong seq");
        assert!(
            parse_netlink_ack(&ack(0, 1, 16), 1, 0).is_err(),
            "not an ACK"
        );
        assert!(parse_netlink_ack(&ack(-1, 1, 2), 1, 0).is_err(), "EPERM");
        assert!(
            parse_netlink_ack(&ack(0, 1, 2)[..12], 1, 0).is_err(),
            "short"
        );
    }

    #[test]
    fn run_plan_hides_the_forward_dir() {
        let plan = build_run_plan(&RunPlanInputs {
            data_dir: Path::new("/home/u/.hyperion"),
            listener_addrs: &["127.0.0.1:40001".parse().expect("addr")],
            ca_paths: &[],
            policy_path: None,
            forward_dir: Some(Path::new("/home/u/.hyperion/fwd-x")),
            env_files: &[],
            agent_env: None,
            cwd: Some(Path::new("/home/u/project")),
            home_dir: Some(Path::new("/home/u")),
        })
        .expect("plan");
        assert_eq!(
            plan.forward_dir.as_deref(),
            Some(Path::new("/home/u/.hyperion/fwd-x"))
        );
        assert_eq!(
            plan.protected.get(Path::new("/home/u/.hyperion/fwd-x")),
            Some(&PathAccess::Hidden)
        );
    }

    #[test]
    #[cfg(not(target_os = "macos"))]
    fn support_reports_gaps_honestly() {
        let v4 = StrictSupport { abi: 4 };
        assert_eq!(v4.limitations().len(), 1);
        assert!(v4.describe().contains("Unix sockets blocked"));
        let v9 = StrictSupport { abi: 9 };
        assert!(v9.limitations().is_empty());
        assert!(v9.describe().contains("Unix sockets mediated"));
    }

    #[test]
    fn simulated_unsupported_kernel_refuses() {
        // `set_var` is unsafe in edition 2024, so exercise the env hook in a child process.
        let out = std::process::Command::new(std::env::current_exe().expect("exe"))
            .args(["--exact", "sandbox::tests::probe_child", "--nocapture"])
            .env(SIMULATE_UNSUPPORTED_ENV, "1")
            .env("HYP_SANDBOX_PROBE_CHILD", "1")
            .output()
            .expect("run");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("PROBE=unsupported"), "{stdout}");
    }

    #[test]
    fn probe_child() {
        if std::env::var("HYP_SANDBOX_PROBE_CHILD").is_err() {
            return;
        }
        match probe_support() {
            Ok(_) => println!("PROBE=supported"),
            Err(_) => println!("PROBE=unsupported"),
        }
    }

    proptest::proptest! {
        #[test]
        fn parse_never_panics(args in proptest::collection::vec(".{0,24}", 0..12)) {
            let args: Vec<OsString> = args.into_iter().map(OsString::from).collect();
            let _ = parse_sandbox_exec_args(&args);
        }

        #[test]
        fn valid_plans_roundtrip(
            ports in proptest::collection::btree_set(1u16.., 0..8),
            paths in proptest::collection::btree_map("[a-z]{1,8}(/[a-z]{1,8}){0,3}", proptest::bool::ANY, 0..8),
            cmd in proptest::collection::vec("[ -~]{0,16}", 1..4),
        ) {
            let mut plan = StrictPlan::default();
            for p in ports { plan.allow_port(p).expect("port"); }
            for (p, hidden) in paths {
                let access = if hidden { PathAccess::Hidden } else { PathAccess::ReadOnly };
                plan.protect(format!("/{p}"), access).expect("path");
            }
            let (_, wrapped) = plan
                .wrap_command(Path::new("/bin/hyperion"), &cmd[0], &cmd[1..])
                .expect("wrap");
            let tail: Vec<OsString> = wrapped[1..].iter().map(OsString::from).collect();
            let (parsed, parsed_cmd) = parse_sandbox_exec_args(&tail).expect("parse");
            proptest::prop_assert_eq!(parsed, plan);
            let expected: Vec<OsString> = cmd.iter().map(OsString::from).collect();
            proptest::prop_assert_eq!(parsed_cmd, expected);
        }
    }
}
