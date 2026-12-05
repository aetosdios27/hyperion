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
pub const MAX_PROTECTED_PATHS: usize = 64;
/// Upper bound on entries read from any single ancestor directory while building grants.
pub const MAX_DIR_ENTRIES: usize = 16_384;
/// Upper bound on the total number of filesystem grants (kernel rule count).
pub const MAX_FS_GRANTS: usize = 65_536;
/// Upper bound on the encoded argument count of `__sandbox-exec` before `--`.
const MAX_PLAN_ARGS: usize = 2 * (MAX_ALLOWED_PORTS + MAX_PROTECTED_PATHS);

const ARG_ALLOW_PORT: &str = "--allow-tcp-port";
const ARG_HIDE: &str = "--hide";
const ARG_READ_ONLY: &str = "--read-only";
const ARG_FORWARD_DIR: &str = "--forward-dir";
const ARG_SUPERVISOR_PID: &str = "--supervisor-pid";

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
    /// Directory holding `<port>.sock` UNIX sockets that reach the real listeners.
    pub forward_dir: Option<PathBuf>,
    /// Pid of the outer supervisor (inner process only); the agent dies with it.
    pub supervisor_pid: Option<u32>,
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
        if let Some(pid) = self.supervisor_pid {
            out.push(ARG_SUPERVISOR_PID.to_owned());
            out.push(pid.to_string());
        }
        for port in &self.allow_tcp_ports {
            out.push(ARG_ALLOW_PORT.to_owned());
            out.push(port.to_string());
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
    /// The MITM proxy port and every Ghost listener port of this run.
    pub listener_ports: &'a [u16],
    /// CA files the child needs (read-only) for TLS through the proxy.
    pub ca_paths: &'a [&'a Path],
    /// The policy file actually loaded for this run, if any.
    pub policy_path: Option<&'a Path>,
    /// Per-run directory of `<port>.sock` relays (under the hidden data dir).
    pub forward_dir: Option<&'a Path>,
}

/// Builds the strict plan for a run: hide the data dir (except the CA certs and the loaded
/// policy, which stay read-only), make the policy read-only wherever it lives, and allow
/// TCP connect only to this run's listeners.
pub fn build_run_plan(inputs: &RunPlanInputs<'_>) -> Result<StrictPlan> {
    let mut plan = StrictPlan::default();
    for port in inputs.listener_ports {
        plan.allow_port(*port)?;
    }
    let data_dir = absolutize(inputs.data_dir)?;
    plan.protect(data_dir, PathAccess::Hidden)?;
    for ca in inputs.ca_paths {
        plan.protect(absolutize(ca)?, PathAccess::ReadOnly)?;
    }
    if let Some(policy) = inputs.policy_path {
        plan.protect(absolutize(policy)?, PathAccess::ReadOnly)?;
    }
    if let Some(dir) = inputs.forward_dir {
        let dir = absolutize(dir)?;
        // Normally already inside the hidden data dir; hide it explicitly regardless.
        plan.protect(dir.clone(), PathAccess::Hidden)?;
        plan.forward_dir = Some(dir);
    }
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
            ARG_FORWARD_DIR => {
                let dir = PathBuf::from(value);
                if !dir.is_absolute() || plan.forward_dir.is_some() {
                    bail!("strict sandbox: invalid or repeated forward dir");
                }
                plan.forward_dir = Some(dir);
            }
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

/// Effective level of a path: `None` = hidden, otherwise the maximal grant.
fn level_of(rules: &BTreeMap<PathBuf, PathAccess>, path: &Path) -> Option<Grant> {
    for ancestor in path.ancestors() {
        if let Some(access) = rules.get(ancestor) {
            return access_to_grant(*access);
        }
    }
    Some(Grant::Full)
}

fn access_to_grant(access: PathAccess) -> Option<Grant> {
    match access {
        PathAccess::Hidden => None,
        PathAccess::ReadOnly => Some(Grant::Read),
    }
}

/// `true` when `path` is a strict ancestor of at least one rule path.
fn is_rule_ancestor(rules: &BTreeMap<PathBuf, PathAccess>, path: &Path) -> bool {
    rules.keys().any(|p| p != path && p.starts_with(path))
}

/// Whether granting `grant` on the object whose real path is `real` would expose a protected
/// path beyond its allowed access.
pub fn grant_is_safe(rules: &BTreeMap<PathBuf, PathAccess>, real: &Path, grant: Grant) -> bool {
    if level_of(rules, real).is_none_or(|lvl| lvl < grant) {
        return false;
    }
    !rules.iter().any(|(p, access)| {
        p.starts_with(real) && access_to_grant(*access).is_none_or(|l| l < grant)
    })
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

/// Computes the filesystem grants for `rules` (already canonical), opening each granted
/// object through `resolver`. Grants whose real target fails [`grant_is_safe`] are dropped.
pub fn compute_fs_grants<R: Resolver>(
    rules: &BTreeMap<PathBuf, PathAccess>,
    resolver: &mut R,
) -> Result<Vec<(R::Handle, FsGrant, bool)>> {
    let mut out = Vec::new();
    if rules.is_empty() {
        push_grant(rules, resolver, Path::new("/"), Grant::Full, &mut out)?;
        return Ok(out);
    }
    visit_dir(rules, resolver, Path::new("/"), Some(Grant::Full), &mut out)?;
    Ok(out)
}

fn push_grant<R: Resolver>(
    rules: &BTreeMap<PathBuf, PathAccess>,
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
    if !grant_is_safe(rules, &real, grant) {
        return Ok(());
    }
    if out.len() >= MAX_FS_GRANTS {
        bail!("strict sandbox: more than {MAX_FS_GRANTS} filesystem grants");
    }
    out.push((handle, FsGrant { path: real, grant }, is_dir));
    Ok(())
}

fn visit_dir<R: Resolver>(
    rules: &BTreeMap<PathBuf, PathAccess>,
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
            .any(|(p, a)| p != dir && p.starts_with(dir) && *a == PathAccess::Hidden);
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
    rules: &BTreeMap<PathBuf, PathAccess>,
    resolver: &mut R,
    child: &Path,
    parent_level: Option<Grant>,
    out: &mut Vec<(R::Handle, FsGrant, bool)>,
) -> Result<()> {
    let level = match rules.get(child) {
        Some(access) => access_to_grant(*access),
        None => parent_level,
    };
    // Rule paths are canonical, so only real directories (never symlinks) are walked into.
    let is_real_dir = std::fs::symlink_metadata(child).is_ok_and(|m| m.file_type().is_dir());
    if is_rule_ancestor(rules, child) && is_real_dir {
        return visit_dir(rules, resolver, child, level, out);
    }
    match level {
        Some(grant) => push_grant(rules, resolver, child, grant, out),
        None => Ok(()),
    }
}

/// Kernel support for the strict sandbox, as probed on the running system.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StrictSupport {
    /// Highest Landlock ABI this build can use on this kernel (>= 4 when supported).
    pub abi: u8,
}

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

    /// Residual escape routes on this kernel, for an honest warning.
    pub fn open_gaps(&self) -> Vec<&'static str> {
        let mut gaps = Vec::new();
        if !self.scopes() {
            gaps.push("abstract UNIX sockets and signals (needs Landlock ABI 6)");
        }
        if !self.unix_sockets() {
            gaps.push("path UNIX sockets such as D-Bus or docker.sock (needs ABI 9)");
        }
        if !self.udp() {
            gaps.push("UDP egress such as DNS or QUIC (needs ABI 10)");
        }
        gaps
    }

    /// One-line human summary.
    pub fn describe(&self) -> String {
        let gaps = self.open_gaps();
        if gaps.is_empty() {
            format!(
                "strict sandbox supported (Landlock ABI {}: TCP, filesystem, UNIX sockets, UDP, scopes)",
                self.abi
            )
        } else {
            format!(
                "strict sandbox supported (Landlock ABI {}) but cannot block: {}",
                self.abi,
                gaps.join("; ")
            )
        }
    }
}

/// Test hook: when set to a truthy value, the kernel is treated as unable to enforce
/// `--strict`. It can only make Hyperion refuse more, never enforce less.
pub const SIMULATE_UNSUPPORTED_ENV: &str = "HYPERION_STRICT_SIMULATE_UNSUPPORTED";

/// Probes the kernel. `Err` (with a reason) when `--strict` cannot be enforced here.
pub fn probe_support() -> Result<StrictSupport> {
    if std::env::var(SIMULATE_UNSUPPORTED_ENV)
        .is_ok_and(|v| matches!(v.trim(), "1" | "true" | "yes" | "on"))
    {
        bail!("Landlock support disabled by {SIMULATE_UNSUPPORTED_ENV}");
    }
    imp::probe_support()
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

/// Arguments of `__sandbox-forward`: the socket dir, the supervisor pid and the ports.
#[derive(Debug, PartialEq, Eq)]
pub struct ForwardArgs {
    pub dir: PathBuf,
    pub supervisor_pid: u32,
    pub ports: BTreeSet<u16>,
}

impl ForwardArgs {
    pub fn to_args(&self) -> Result<Vec<String>> {
        let Some(dir) = self.dir.to_str() else {
            bail!("strict sandbox: forward dir is not valid UTF-8");
        };
        let mut out = vec![
            ARG_FORWARD_DIR.to_owned(),
            dir.to_owned(),
            ARG_SUPERVISOR_PID.to_owned(),
            self.supervisor_pid.to_string(),
        ];
        for port in &self.ports {
            out.push(ARG_ALLOW_PORT.to_owned());
            out.push(port.to_string());
        }
        Ok(out)
    }
}

/// Strict parser for `__sandbox-forward` arguments (all three are required).
pub fn parse_forward_args(args: &[OsString]) -> Result<ForwardArgs> {
    if args.iter().any(|a| a == "--") {
        bail!("strict sandbox: the forwarder takes no command");
    }
    let mut tail: Vec<OsString> = args.to_vec();
    tail.push("--".into());
    tail.push("forward".into());
    let (plan, _) = parse_sandbox_exec_args(&tail)?;
    if !plan.protected.is_empty() {
        bail!("strict sandbox: the forwarder takes no path rules");
    }
    let dir = plan
        .forward_dir
        .context("strict sandbox: the forwarder needs --forward-dir")?;
    let supervisor_pid = plan
        .supervisor_pid
        .context("strict sandbox: the forwarder needs --supervisor-pid")?;
    if plan.allow_tcp_ports.is_empty() {
        bail!("strict sandbox: the forwarder needs at least one port");
    }
    Ok(ForwardArgs {
        dir,
        supervisor_pid,
        ports: plan.allow_tcp_ports,
    })
}

/// Entry point of `__sandbox-forward`: dies with its supervisor, binds every port, prints
/// `ready` once listening, then relays until killed.
pub fn sandbox_forward_main(args: &[OsString]) -> ExitCode {
    use std::io::Write;
    let result = parse_forward_args(args).and_then(|fwd| {
        imp::bind_to_supervisor(Some(fwd.supervisor_pid))?;
        imp::start_forwarders(&fwd)?;
        Ok(())
    });
    if let Err(err) = result {
        eprintln!("hyperion: {err:#}");
        return ExitCode::from(SANDBOX_SETUP_FAILED_EXIT);
    }
    let mut out = std::io::stdout();
    if writeln!(out, "ready").and_then(|()| out.flush()).is_err() {
        return ExitCode::from(SANDBOX_SETUP_FAILED_EXIT);
    }
    loop {
        std::thread::park();
    }
}

/// Entry point of `__sandbox-exec-inner`: applies Landlock + seccomp to itself and execs
/// the command. Never returns on success (the process image is replaced).
pub fn sandbox_inner_main(args: &[OsString]) -> ExitCode {
    let (plan, cmd) = match parse_sandbox_exec_args(args) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("hyperion: {err:#}");
            return ExitCode::from(SANDBOX_SETUP_FAILED_EXIT);
        }
    };
    if let Err(err) = imp::bind_to_supervisor(plan.supervisor_pid) {
        eprintln!("hyperion: refusing to run the command unsandboxed: {err:#}");
        return ExitCode::from(SANDBOX_SETUP_FAILED_EXIT);
    }
    if let Err(err) = imp::apply(&plan) {
        eprintln!("hyperion: refusing to run the command unsandboxed: {err:#}");
        return ExitCode::from(SANDBOX_SETUP_FAILED_EXIT);
    }
    let err = imp::exec(&cmd);
    eprintln!(
        "hyperion: failed to execute {:?} inside the strict sandbox: {err}",
        cmd.first()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default()
    );
    ExitCode::from(SANDBOX_EXEC_FAILED_EXIT)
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
            use rustix::fs::{Mode, OFlags};
            let fd: OwnedFd =
                rustix::fs::open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())?;
            // What the kernel actually opened, after every symlink: TOCTOU-free.
            let real = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))?;
            let is_dir = rustix::fs::fstat(&fd)
                .map(|st| rustix::fs::FileType::from_raw_mode(st.st_mode).is_dir())?;
            Ok((fd, real, is_dir))
        }
    }

    pub(super) fn apply(plan: &StrictPlan) -> Result<()> {
        let support = super::probe_support()?;
        let abi = abi_for(support.abi);
        // Landlock never revokes descriptors that are already open: none may cross the exec.
        mark_inherited_fds_cloexec()?;
        let rules = super::canonicalize_rules(&plan.protected)?;
        check_no_hard_links(&rules)?;
        let grants = super::compute_fs_grants(&rules, &mut ProcResolver)?;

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
        // The vault's OS keyring backend is the kernel keyring (keyutils): Landlock does not
        // mediate keyctl on any ABI, so the keyring syscalls are denied with seccomp.
        install_keyring_seccomp()
    }

    /// Syscalls that reach kernel keyrings (session, user, persistent).
    pub(super) fn keyring_syscalls() -> Vec<i64> {
        let mut nrs = vec![libc::SYS_keyctl, libc::SYS_add_key, libc::SYS_request_key];
        #[cfg(target_arch = "x86_64")]
        {
            // x32 shares AUDIT_ARCH_X86_64; its numbers carry __X32_SYSCALL_BIT.
            const X32: i64 = 0x4000_0000;
            nrs.extend([250 | X32, 248 | X32, 249 | X32]);
        }
        nrs
    }

    fn install_keyring_seccomp() -> Result<()> {
        use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch};
        let arch = TargetArch::try_from(std::env::consts::ARCH).map_err(|e| {
            anyhow!("strict sandbox: seccomp is unsupported on this architecture: {e}")
        })?;
        let rules = keyring_syscalls()
            .into_iter()
            .map(|nr| (nr, Vec::new()))
            .collect();
        let errno = u32::try_from(libc::EPERM).map_err(|_| anyhow!("invalid errno"))?;
        let filter = SeccompFilter::new(
            rules,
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
                let entries = std::fs::read_dir(&path)
                    .map_err(|e| anyhow!("strict sandbox: cannot list {}: {e}", path.display()))?;
                for entry in entries {
                    let entry = entry.map_err(|e| {
                        anyhow!("strict sandbox: cannot list {}: {e}", path.display())
                    })?;
                    stack.push(entry.path());
                    if stack.len() > MAX_LINK_SCAN {
                        bail!("strict sandbox: too many files under protected paths to verify");
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn exec(cmd: &[OsString]) -> std::io::Error {
        let Some((program, args)) = cmd.split_first() else {
            return std::io::Error::other("empty command");
        };
        std::process::Command::new(program).args(args).exec()
    }

    /// Inner side: die with the supervisor (and refuse if it is already gone).
    pub(super) fn bind_to_supervisor(supervisor: Option<u32>) -> Result<()> {
        use rustix::process::{Signal, getppid, set_parent_process_death_signal};
        let Some(expected) = supervisor else {
            bail!("strict sandbox: the inner sandbox must be started by its supervisor");
        };
        set_parent_process_death_signal(Some(Signal::KILL))
            .map_err(|e| anyhow!("strict sandbox: cannot set parent-death signal: {e}"))?;
        let parent = getppid().map(|p| p.as_raw_nonzero().get());
        if parent.and_then(|p| u32::try_from(p).ok()) != Some(expected) {
            bail!("strict sandbox: supervisor exited before the sandbox started");
        }
        Ok(())
    }

    pub(super) fn start_forwarders(fwd: &super::ForwardArgs) -> Result<()> {
        crate::sandbox_net::start_forwarders(Some(&fwd.dir), &fwd.ports)
    }

    /// The `__sandbox-forward` child; killed and reaped when dropped (no orphan).
    struct Forwarder(std::process::Child);

    impl Drop for Forwarder {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// Starts `__sandbox-forward` inside the (already isolated) namespace and waits, bounded,
    /// until every port is bound. `None` when there is nothing to forward.
    fn spawn_forwarder(plan: &StrictPlan) -> Result<Option<Forwarder>> {
        use std::io::BufRead;
        use std::process::Stdio;
        if plan.allow_tcp_ports.is_empty() {
            return Ok(None);
        }
        let Some(dir) = plan.forward_dir.clone() else {
            bail!("strict sandbox: allowed ports require a forward directory");
        };
        let args = super::ForwardArgs {
            dir,
            supervisor_pid: std::process::id(),
            ports: plan.allow_tcp_ports.clone(),
        };
        let exe = std::env::current_exe()
            .map_err(|e| anyhow!("strict sandbox: cannot locate the hyperion binary: {e}"))?;
        let mut child = std::process::Command::new(exe)
            .arg(super::SANDBOX_FORWARD_SUBCOMMAND)
            .args(args.to_args()?)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| anyhow!("strict sandbox: cannot start the forwarder: {e}"))?;
        let stdout = child.stdout.take();
        let forwarder = Forwarder(child);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            if let Some(out) = stdout {
                let _ = std::io::BufReader::new(out).read_line(&mut line);
            }
            let _ = tx.send(line);
        });
        match rx.recv_timeout(std::time::Duration::from_secs(10)) {
            Ok(line) if line.trim() == "ready" => Ok(Some(forwarder)),
            Ok(_) => bail!("strict sandbox: the forwarder failed to start"),
            Err(_) => bail!("strict sandbox: the forwarder did not become ready in time"),
        }
    }

    /// Outer side: isolate the network, start forwarders, run the inner sandbox, mirror its
    /// exit status. Terminal signals (INT/QUIT) reach the agent's process group directly and
    /// are ignored here; TERM/HUP are forwarded to the agent.
    pub(super) fn supervise(plan: &StrictPlan, cmd: &[OsString]) -> Result<std::process::ExitCode> {
        use std::os::unix::process::ExitStatusExt;
        use std::process::ExitCode;

        super::probe_support()?;
        // Must run while single-threaded (user namespaces), i.e. before any thread below.
        crate::sandbox_net::isolate_network()?;
        let _forwarder = spawn_forwarder(plan)?;

        let mut inner = plan.clone();
        inner.supervisor_pid = Some(std::process::id());
        let exe = std::env::current_exe()
            .map_err(|e| anyhow!("strict sandbox: cannot locate the hyperion binary: {e}"))?;

        let mut signals = signal_hook::iterator::Signals::new([
            signal_hook::consts::SIGINT,
            signal_hook::consts::SIGQUIT,
            signal_hook::consts::SIGTERM,
            signal_hook::consts::SIGHUP,
        ])
        .map_err(|e| anyhow!("strict sandbox: cannot install signal handlers: {e}"))?;

        let mut child = std::process::Command::new(exe)
            .arg(super::SANDBOX_INNER_SUBCOMMAND)
            .args(inner.to_args()?)
            .arg("--")
            .args(cmd)
            .spawn()
            .map_err(|e| anyhow!("strict sandbox: cannot start the inner sandbox: {e}"))?;
        let child_pid = i32::try_from(child.id())
            .map(nix::unistd::Pid::from_raw)
            .map_err(|_| anyhow!("strict sandbox: invalid child pid"))?;
        std::thread::spawn(move || {
            for sig in signals.forever() {
                if (sig == signal_hook::consts::SIGTERM || sig == signal_hook::consts::SIGHUP)
                    && let Ok(sig) = nix::sys::signal::Signal::try_from(sig)
                {
                    let _ = nix::sys::signal::kill(child_pid, sig);
                }
            }
        });

        let status = child
            .wait()
            .map_err(|e| anyhow!("strict sandbox: failed waiting for the agent: {e}"))?;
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
        bail!("--strict is unsupported on this platform (Linux with Landlock ABI 4+ only)")
    }

    pub(super) fn apply(_plan: &StrictPlan) -> Result<()> {
        super::probe_support().map(|_| ())
    }

    pub(super) fn exec(_cmd: &[OsString]) -> std::io::Error {
        std::io::Error::other("--strict is unsupported on this platform")
    }

    pub(super) fn bind_to_supervisor(_supervisor: Option<u32>) -> Result<()> {
        super::probe_support().map(|_| ())
    }

    pub(super) fn start_forwarders(_fwd: &super::ForwardArgs) -> Result<()> {
        super::probe_support().map(|_| ())
    }

    pub(super) fn supervise(
        _plan: &StrictPlan,
        _cmd: &[OsString],
    ) -> Result<std::process::ExitCode> {
        super::probe_support()?;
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

    fn grants_for(rules: &BTreeMap<PathBuf, PathAccess>) -> Vec<FsGrant> {
        compute_fs_grants(rules, &mut CanonResolver)
            .expect("grants")
            .into_iter()
            .map(|(_, g, _)| g)
            .collect()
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
            listener_ports: &[40001, 40002],
            ca_paths: &[
                Path::new("/home/u/.hyperion/ca.pem"),
                Path::new("/home/u/.hyperion/ca-bundle.pem"),
            ],
            policy_path: Some(Path::new("/home/u/.hyperion/hyperion.toml")),
            forward_dir: None,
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
            Some(&PathAccess::ReadOnly)
        );
        assert_eq!(plan.protected.len(), 4);
    }

    #[test]
    fn grant_safety_rejects_widening_onto_protected_paths() {
        let mut rules = BTreeMap::new();
        rules.insert(PathBuf::from("/h/.hyperion"), PathAccess::Hidden);
        rules.insert(PathBuf::from("/h/.hyperion/ca.pem"), PathAccess::ReadOnly);
        rules.insert(PathBuf::from("/w/hyperion.toml"), PathAccess::ReadOnly);

        assert!(grant_is_safe(&rules, Path::new("/h/src"), Grant::Full));
        assert!(!grant_is_safe(
            &rules,
            Path::new("/h/.hyperion"),
            Grant::Read
        ));
        assert!(!grant_is_safe(
            &rules,
            Path::new("/h/.hyperion/vault"),
            Grant::Read
        ));
        assert!(!grant_is_safe(&rules, Path::new("/h"), Grant::Full));
        assert!(!grant_is_safe(&rules, Path::new("/h"), Grant::Read));
        assert!(grant_is_safe(
            &rules,
            Path::new("/h/.hyperion/ca.pem"),
            Grant::Read
        ));
        assert!(!grant_is_safe(
            &rules,
            Path::new("/h/.hyperion/ca.pem"),
            Grant::Full
        ));
        assert!(grant_is_safe(&rules, Path::new("/w"), Grant::Read));
        assert!(!grant_is_safe(&rules, Path::new("/w"), Grant::Full));
        assert!(!grant_is_safe(
            &rules,
            Path::new("/w/hyperion.toml"),
            Grant::Full
        ));
    }

    #[test]
    fn fs_grants_hide_data_dir_but_keep_siblings_usable() {
        let tmp = tempfile::tempdir().expect("tmp");
        let root = std::fs::canonicalize(tmp.path()).expect("canon");
        let home = root.join("home");
        let data = home.join(".hyperion");
        let project = home.join("project");
        std::fs::create_dir_all(&data).expect("mkdir");
        std::fs::create_dir_all(&project).expect("mkdir");
        std::fs::write(data.join("vault.age"), "secret").expect("write");
        std::fs::write(data.join("ca.pem"), "cert").expect("write");
        std::fs::write(project.join("hyperion.toml"), "version = 1").expect("write");
        std::fs::write(project.join("main.rs"), "fn main() {}").expect("write");
        std::fs::write(home.join(".bashrc"), "").expect("write");
        // A symlink pointing into the data dir must never receive a grant.
        #[cfg(unix)]
        std::os::unix::fs::symlink(&data, home.join("sneaky")).expect("symlink");
        #[cfg(unix)]
        std::os::unix::fs::symlink(data.join("vault.age"), project.join("v")).expect("symlink");

        let mut plan = StrictPlan::default();
        plan.protect(&data, PathAccess::Hidden).expect("hide");
        plan.protect(data.join("ca.pem"), PathAccess::ReadOnly)
            .expect("ro");
        plan.protect(project.join("hyperion.toml"), PathAccess::ReadOnly)
            .expect("ro");
        let rules = canonicalize_rules(&plan.protected).expect("rules");
        let grants = grants_for(&rules);

        // Ancestors of the hidden dir get nothing: Landlock ReadDir would be recursive.
        assert_eq!(grant_on(&grants, Path::new("/")), None);
        assert_eq!(grant_on(&grants, &home), None);
        assert_eq!(grant_on(&grants, &root), None);
        assert_eq!(grant_on(&grants, &data), None);
        assert_eq!(grant_on(&grants, &data.join("vault.age")), None);
        assert_eq!(grant_on(&grants, &data.join("ca.pem")), Some(Grant::Read));
        assert_eq!(grant_on(&grants, &home.join(".bashrc")), Some(Grant::Full));
        assert_eq!(grant_on(&grants, &project), Some(Grant::Read));
        assert_eq!(
            grant_on(&grants, &project.join("main.rs")),
            Some(Grant::Full)
        );
        assert_eq!(
            grant_on(&grants, &project.join("hyperion.toml")),
            Some(Grant::Read)
        );
        // No grant may land on, or contain, the hidden data dir except the CA cert.
        for g in &grants {
            assert!(
                !data.starts_with(&g.path),
                "grant {g:?} would expose the data dir"
            );
            if g.path.starts_with(&data) {
                assert_eq!(g.path, data.join("ca.pem"));
            }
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
        rules.insert(project.join("hyperion.toml"), PathAccess::ReadOnly);
        imp::check_no_hard_links(&rules).expect("no links yet");

        // A hard link to the CA key under a fully granted sibling: same inode, other path.
        std::fs::hard_link(data.join("ca-key.pem"), project.join("key-copy")).expect("link");
        let err = imp::check_no_hard_links(&rules).expect_err("must refuse");
        assert!(format!("{err:#}").contains("hard links"), "{err:#}");
        std::fs::remove_file(project.join("key-copy")).expect("unlink");

        // Nested files and read-only files are covered too.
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
            dir: PathBuf::from("/home/u/.hyperion/fwd-x"),
            supervisor_pid: 4242,
            ports: [40001u16, 40002].into_iter().collect(),
        };
        let args: Vec<OsString> = fwd
            .to_args()
            .expect("args")
            .into_iter()
            .map(OsString::from)
            .collect();
        assert_eq!(parse_forward_args(&args).expect("parse"), fwd);
        for bad in [
            &["--forward-dir", "/d", "--supervisor-pid", "42"][..],
            &["--supervisor-pid", "42", "--allow-tcp-port", "1"],
            &["--forward-dir", "/d", "--allow-tcp-port", "1"],
            &[
                "--forward-dir",
                "/d",
                "--supervisor-pid",
                "42",
                "--allow-tcp-port",
                "1",
                "--hide",
                "/x",
            ],
            &[
                "--forward-dir",
                "/d",
                "--supervisor-pid",
                "42",
                "--allow-tcp-port",
                "1",
                "--",
                "x",
            ],
        ] {
            assert!(parse_forward_args(&os(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn forward_socket_paths_are_bounded() {
        use crate::sandbox_net::{check_socket_path, forward_socket_path};
        let short = forward_socket_path(Path::new("/home/u/.hyperion/fwd-x"), 40001);
        assert_eq!(short, PathBuf::from("/home/u/.hyperion/fwd-x/40001.sock"));
        assert!(check_socket_path(&short).is_ok());
        let long = forward_socket_path(&PathBuf::from(format!("/{}", "d".repeat(120))), 1);
        assert!(check_socket_path(&long).is_err());
    }

    #[test]
    fn run_plan_hides_the_forward_dir() {
        let plan = build_run_plan(&RunPlanInputs {
            data_dir: Path::new("/home/u/.hyperion"),
            listener_ports: &[40001],
            ca_paths: &[],
            policy_path: None,
            forward_dir: Some(Path::new("/home/u/.hyperion/fwd-x")),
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
    fn support_reports_gaps_honestly() {
        let v4 = StrictSupport { abi: 4 };
        assert_eq!(v4.open_gaps().len(), 3);
        assert!(v4.describe().contains("cannot block"));
        let v9 = StrictSupport { abi: 9 };
        assert_eq!(v9.open_gaps().len(), 1);
        let v10 = StrictSupport { abi: 10 };
        assert!(v10.open_gaps().is_empty());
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
