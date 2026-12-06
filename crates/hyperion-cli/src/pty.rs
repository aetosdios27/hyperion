//! Interactive PTY wrapper for `hyp run` with inline approval drawers.
//!
//! When `hyperion run` runs on an interactive TTY (and not inside tmux), the child command is
//! hosted inside a `portable-pty` pseudoterminal. When a policy rule freezes an outbound request,
//! Hyperion pauses child stdin/stdout forwarding while the approval drawer is open,
//! prints the receipt, and resumes child I/O.

use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode, size as terminal_size};
use hyperion_core::{PROXY_ENV_VARS, SecretValue, WsServerEvent};
use hyperion_proxy::EscalationCoordinator;
use portable_pty::{CommandBuilder, PtyPair, PtySize, native_pty_system};
use tokio::sync::broadcast;

use crate::commands::{
    ADDITIVE_CA_CERT_ENV_VARS, NO_PROXY_ENV_VARS, NODE_USE_ENV_PROXY_ENV,
    REPLACEMENT_CA_BUNDLE_ENV_VARS, STRIPPED_CHILD_ENV_VARS,
};
use crate::prompt::{extract_token_from_capability_path, format_receipt, run_prompt_in_process};
use crate::term;

/// Configuration for running a child command inside an interactive PTY with approval overlays.
pub struct PtyRunConfig<'a> {
    pub program: &'a str,
    pub args: &'a [String],
    pub proxy_url: &'a str,
    pub no_proxy: &'a str,
    pub ca_cert_path: &'a Path,
    pub ca_bundle_path: &'a Path,
    /// Non-secret `.env` config passed to the child as plaintext.
    pub config_env: &'a [(String, SecretValue)],
    /// Env var to `HYP_GHOST_*` placeholder; the child never sees the real secret.
    pub secret_env_bindings: &'a [(String, String)],
    /// Variables removed from the child's environment (v0.4 AWS broker credential sources).
    pub env_remove: &'a [&'a str],
    pub coordinator: Arc<EscalationCoordinator>,
    pub(crate) dashboard: Option<&'a crate::commands::RunningDaemon>,
    /// v0.4: per-run ssh-agent proxy socket, when enabled.
    pub ssh_auth_sock: Option<&'a Path>,
    /// v0.4 `--strict`: the private file the assembled agent environment moves to; the
    /// spawned sandbox helper itself then gets only its fixed, trusted environment.
    pub strict_env_file: Option<&'a Path>,
    #[cfg(target_os = "macos")]
    pub seatbelt_pty: Option<PtyPair>,
}

/// Coordinates pausing raw stdin/stdout forwarding while the alternate-screen permission card
/// owns the terminal.
struct OverlayGate {
    paused: AtomicBool,
    stopped: AtomicBool,
    lock: Mutex<()>,
    cv: Condvar,
    stdin_busy: Mutex<()>,
    stdout_busy: Mutex<()>,
    buffered_output: Mutex<Vec<u8>>,
}

impl OverlayGate {
    fn new() -> Self {
        Self {
            paused: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            lock: Mutex::new(()),
            cv: Condvar::new(),
            stdin_busy: Mutex::new(()),
            stdout_busy: Mutex::new(()),
            buffered_output: Mutex::new(Vec::new()),
        }
    }

    fn pause(&self) {
        self.paused.store(true, Ordering::Release);
        // Wait for any in-flight stdin/stdout I/O step to finish so crossterm owns the TTY alone.
        let _in = self.stdin_busy.lock();
        let _out = self.stdout_busy.lock();
    }

    fn resume(&self) {
        let _busy = self.stdout_busy.lock();
        // Flush any child output that arrived while the overlay was displayed.
        if let Ok(mut buf) = self.buffered_output.lock()
            && !buf.is_empty()
        {
            let mut stdout = io::stdout();
            let _ = stdout.write_all(&buf);
            let _ = stdout.flush();
            buf.clear();
        }
        let _waiters = self.lock.lock();
        self.paused.store(false, Ordering::Release);
        self.cv.notify_all();
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        let _waiters = self.lock.lock();
        self.paused.store(false, Ordering::Release);
        self.cv.notify_all();
    }

    fn wait_while_paused(&self) {
        if !self.paused.load(Ordering::Acquire) {
            return;
        }
        if let Ok(mut guard) = self.lock.lock() {
            while self.paused.load(Ordering::Acquire) && !self.stopped.load(Ordering::Acquire) {
                match self.cv.wait(guard) {
                    Ok(g) => guard = g,
                    Err(poisoned) => guard = poisoned.into_inner(),
                }
            }
        }
    }
}

pub(crate) struct RawModeGuard;

impl RawModeGuard {
    pub(crate) fn enter() -> Result<Self> {
        enable_raw_mode().context("failed to enable raw mode for PTY session")?;
        Ok(Self)
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
    }
}

fn current_pty_size() -> PtySize {
    let (cols, rows) = terminal_size().unwrap_or((80, 24));
    PtySize {
        rows: rows.max(1),
        cols: cols.max(1),
        pixel_width: 0,
        pixel_height: 0,
    }
}

fn open_pty() -> Result<PtyPair> {
    native_pty_system()
        .openpty(current_pty_size())
        .map_err(|err| anyhow::anyhow!("failed to open PTY: {err}"))
}

#[cfg(target_os = "macos")]
pub(crate) fn open_seatbelt_pty() -> Result<(PtyPair, std::path::PathBuf)> {
    use std::fs::File;
    use std::os::unix::ffi::OsStrExt;

    let pair = open_pty()?;
    let master_fd = pair
        .master
        .as_raw_fd()
        .context("PTY has no master descriptor")?;
    // Darwin's /dev/fd duplicates the descriptor. portable-pty exposes a raw fd,
    // while rustix's ptsname needs a descriptor that implements AsFd.
    let master =
        File::open(format!("/dev/fd/{master_fd}")).context("cannot duplicate PTY master")?;
    let slave = rustix::pty::ptsname(&master, Vec::new()).context("cannot identify PTY slave")?;
    let path = Path::new(std::ffi::OsStr::from_bytes(slave.as_bytes())).to_owned();
    Ok((pair, path))
}

/// Runs the child command inside a PTY, forwarding I/O and window resizes, and displaying
/// the native terminal permission card on the alternate screen whenever an escalation freezes.
pub async fn run_child_in_pty(config: PtyRunConfig<'_>) -> Result<(ExitCode, Option<i32>)> {
    #[cfg(target_os = "macos")]
    let strict_seatbelt = config.seatbelt_pty.is_some();
    #[cfg(target_os = "macos")]
    let pair = match config.seatbelt_pty {
        Some(pair) => pair,
        None => open_pty()?,
    };
    #[cfg(not(target_os = "macos"))]
    let pair = open_pty()?;
    let mut cmd = CommandBuilder::new(config.program);
    cmd.args(config.args);
    cmd.env_remove(hyperion_core::NOTIFY_SIGNING_SECRET_KEY);
    for (key, _) in std::env::vars_os() {
        if key
            .to_string_lossy()
            .eq_ignore_ascii_case(hyperion_core::NOTIFY_SIGNING_SECRET_KEY)
        {
            cmd.env_remove(&key);
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        cmd.cwd(cwd);
    }
    for (env_var, value) in config.config_env {
        if !crate::storage::is_hyperion_managed_env_var(env_var) {
            cmd.env(env_var, value.expose());
        }
    }
    for (env_var, placeholder) in config.secret_env_bindings {
        if !crate::storage::is_hyperion_managed_env_var(env_var) {
            cmd.env(env_var, placeholder);
        }
    }
    for var in STRIPPED_CHILD_ENV_VARS {
        cmd.env_remove(var);
    }
    for var in config.env_remove {
        cmd.env_remove(var);
    }
    for var in PROXY_ENV_VARS {
        cmd.env(var, config.proxy_url);
    }
    cmd.env(NODE_USE_ENV_PROXY_ENV, "1");
    cmd.env("HYPERION_ACTIVE", "1");
    for var in NO_PROXY_ENV_VARS {
        cmd.env(var, config.no_proxy);
    }
    for var in REPLACEMENT_CA_BUNDLE_ENV_VARS {
        cmd.env(var, config.ca_bundle_path);
    }
    for var in ADDITIVE_CA_CERT_ENV_VARS {
        cmd.env(var, config.ca_cert_path);
    }
    if let Some(sock) = config.ssh_auth_sock {
        cmd.env(crate::ssh_agent_cmd::SSH_AUTH_SOCK_ENV, sock);
    } else {
        cmd.env_remove(crate::ssh_agent_cmd::SSH_AUTH_SOCK_ENV);
    }

    #[cfg(target_os = "macos")]
    if strict_seatbelt {
        let remove: Vec<_> = cmd
            .iter_full_env_as_str()
            .map(|(key, _)| key)
            .chain(config.config_env.iter().map(|(key, _)| key.as_str()))
            .chain(
                config
                    .secret_env_bindings
                    .iter()
                    .map(|(key, _)| key.as_str()),
            )
            .filter(|key| crate::sandbox_macos::launcher_env_remove(key.as_ref()))
            .map(str::to_owned)
            .collect();
        for key in remove {
            cmd.env_remove(key);
        }
        // iter_full_env_as_str skips values that are not valid UTF-8.
        for (key, _) in std::env::vars_os() {
            if crate::sandbox_macos::launcher_env_remove(&key) {
                cmd.env_remove(key);
            }
        }
    }
    if let Some(env_file) = config.strict_env_file {
        let env: Vec<(std::ffi::OsString, std::ffi::OsString)> = cmd
            .iter_full_env_as_str()
            .map(|(k, v)| (k.into(), v.into()))
            .collect();
        crate::sandbox::write_agent_env(env_file, env)?;
        cmd.env_clear();
        for (key, value) in crate::sandbox::helper_env() {
            cmd.env(key, value);
        }
    }

    let mut events_rx = config.coordinator.subscribe();
    let mut child = pair
        .slave
        .spawn_command(cmd)
        .map_err(|err| anyhow::anyhow!("failed to spawn '{}' in PTY: {err}", config.program))?;
    drop(pair.slave);

    let mut pty_reader = pair
        .master
        .try_clone_reader()
        .map_err(|err| anyhow::anyhow!("failed to clone PTY reader: {err}"))?;
    let mut pty_writer = pair
        .master
        .take_writer()
        .map_err(|err| anyhow::anyhow!("failed to take PTY writer: {err}"))?;

    let _raw_guard = RawModeGuard::enter()?;
    let gate = Arc::new(OverlayGate::new());

    // Thread 1: PTY master -> stdout (buffers while overlay is active).
    let out_gate = Arc::clone(&gate);
    let out_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match pty_reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let Ok(_busy) = out_gate.stdout_busy.lock() else {
                        break;
                    };
                    if out_gate.paused.load(Ordering::Acquire) {
                        if let Ok(mut pending) = out_gate.buffered_output.lock() {
                            let remaining = 1_048_576usize.saturating_sub(pending.len());
                            pending.extend_from_slice(&buf[..n.min(remaining)]);
                        }
                    } else {
                        let mut stdout = io::stdout();
                        if stdout.write_all(&buf[..n]).is_err() {
                            break;
                        }
                        let _ = stdout.flush();
                    }
                }
                Err(_) => break,
            }
        }
    });

    // Thread 2: stdin -> PTY master (pauses cleanly while overlay owns stdin).
    let in_gate = Arc::clone(&gate);
    let (dashboard_tx, mut dashboard_rx) = tokio::sync::mpsc::channel(1);
    let dashboard_key = config.dashboard.is_some();
    let in_thread = std::thread::spawn(move || {
        forward_stdin_loop(
            &in_gate,
            &mut pty_writer,
            dashboard_key.then_some(dashboard_tx),
        );
    });

    // Task 3: forward SIGWINCH to PTY master on Unix.
    let master_for_resize = Arc::new(Mutex::new(pair.master));
    let resize_task = spawn_resize_watcher(Arc::clone(&master_for_resize));

    // Task 4: wait for child exit in a blocking thread.
    let (child_exit_tx, mut child_exit_rx) = tokio::sync::oneshot::channel::<Option<i32>>();
    let child_wait_thread = std::thread::spawn(move || {
        let code = match child.wait() {
            Ok(status) => i32::try_from(status.exit_code()).ok(),
            Err(_) => None,
        };
        let _ = child_exit_tx.send(code);
    });

    // Main async loop: listen for child exit, operator shortcuts, and frozen escalations.
    let raw_code = loop {
        tokio::select! {
            res = &mut child_exit_rx => {
                break res.ok().flatten();
            }
            Some(()) = dashboard_rx.recv() => {
                if let Some(daemon) = config.dashboard {
                    daemon.open_dashboard();
                }
            }
            ev = events_rx.recv() => {
                match ev {
                    Ok(WsServerEvent::EscalationCreated { escalation }) => {
                        let overlay_rx = config.coordinator.subscribe();
                        if let Some(cap_path) = escalation.capability_path.as_deref()
                            && let Some(token) = extract_token_from_capability_path(cap_path)
                            && let Ok(detail) = config.coordinator.get_detail(
                                &escalation.id,
                                &token,
                                term::now_ms(),
                            )
                            && !detail.status.is_terminal()
                        {
                            gate.pause();
                            let _ = disable_raw_mode();

                            let outcome = run_prompt_in_process(
                                &detail,
                                Arc::clone(&config.coordinator),
                                token,
                                overlay_rx,
                                config.dashboard,
                            )
                            .await;
                            let receipt = format_receipt(
                                &detail,
                                outcome.ok(),
                                term::now_ms(),
                                usize::from(current_pty_size().cols),
                            );
                            // The prompt guard cleared the drawer. Commit a single
                            // normal output line before allowing buffered child output through.
                            anstream::eprintln!("\r{receipt}");

                            let _ = enable_raw_mode();
                            gate.resume();

                            // Nudge a lightweight SIGWINCH so diff-based TUIs (e.g. Claude Code /
                            // Ink) immediately repaint their bottom chrome where the inline drawer
                            // sat. Sleep briefly between the two resizes so Linux doesn't coalesce
                            // both SIGWINCH signals into one no-op (rows == rows) notification.
                            let current = current_pty_size();
                            if current.rows > 2 {
                                let nudge = PtySize {
                                    rows: current.rows - 1,
                                    ..current
                                };
                                if let Ok(master) = master_for_resize.lock() {
                                    let _ = master.resize(nudge);
                                }
                                tokio::time::sleep(Duration::from_millis(30)).await;
                                if let Ok(master) = master_for_resize.lock() {
                                    let _ = master.resize(current);
                                }
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) | Ok(_) => {}
                }
            }
        }
    };

    gate.stop();
    if let Some(task) = resize_task {
        task.abort();
    }
    let _ = child_wait_thread.join();
    // Drop the PTY master so the reader thread sees EOF and exits cleanly.
    drop(master_for_resize);
    let _ = out_thread.join();
    let _ = in_thread.join();

    let exit_code = match raw_code {
        Some(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        None => ExitCode::from(1),
    };
    Ok((exit_code, raw_code))
}

#[cfg(unix)]
fn forward_stdin_loop(
    gate: &OverlayGate,
    pty_writer: &mut Box<dyn Write + Send>,
    dashboard_tx: Option<tokio::sync::mpsc::Sender<()>>,
) {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};

    let stdin = io::stdin();
    let mut buf = [0u8; 1024];
    let poll_timeout = Timespec {
        tv_sec: 0,
        tv_nsec: 40_000_000, // 40ms
    };

    while !gate.stopped.load(Ordering::Acquire) {
        gate.wait_while_paused();
        if gate.stopped.load(Ordering::Acquire) {
            break;
        }

        let mut fds = [PollFd::new(&stdin, PollFlags::IN)];
        match poll(&mut fds, Some(&poll_timeout)) {
            Ok(0) => continue,
            Ok(_) => {
                let revents = fds[0].revents();
                if revents.contains(PollFlags::HUP) || revents.contains(PollFlags::ERR) {
                    break;
                }
                if !revents.contains(PollFlags::IN) {
                    continue;
                }
                if gate.paused.load(Ordering::Acquire) {
                    continue;
                }
                let Ok(_busy) = gate.stdin_busy.lock() else {
                    break;
                };
                if gate.paused.load(Ordering::Acquire) || gate.stopped.load(Ordering::Acquire) {
                    continue;
                }
                match rustix::io::read(&stdin, &mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if forward_input(pty_writer, &buf[..n], dashboard_tx.as_ref()).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

#[cfg(not(unix))]
fn forward_stdin_loop(
    gate: &OverlayGate,
    pty_writer: &mut Box<dyn Write + Send>,
    dashboard_tx: Option<tokio::sync::mpsc::Sender<()>>,
) {
    use std::io::Read;

    let stdin = io::stdin();
    let mut buf = [0u8; 1024];
    while !gate.stopped.load(Ordering::Acquire) {
        gate.wait_while_paused();
        if gate.stopped.load(Ordering::Acquire) {
            break;
        }
        let Ok(_busy) = gate.stdin_busy.lock() else {
            break;
        };
        match stdin.lock().read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if forward_input(pty_writer, &buf[..n], dashboard_tx.as_ref()).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

fn forward_input(
    writer: &mut dyn Write,
    bytes: &[u8],
    dashboard_tx: Option<&tokio::sync::mpsc::Sender<()>>,
) -> io::Result<()> {
    // Intercept a standalone Ctrl+]. Leave escape sequences and pastes intact.
    if bytes == b"\x1d"
        && let Some(tx) = dashboard_tx
    {
        let _ = tx.try_send(());
        return Ok(());
    }
    writer.write_all(bytes)?;
    writer.flush()
}

#[cfg(unix)]
fn spawn_resize_watcher(
    master: Arc<Mutex<Box<dyn portable_pty::MasterPty + Send>>>,
) -> Option<tokio::task::JoinHandle<()>> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut sigwinch = signal(SignalKind::window_change()).ok()?;
    Some(tokio::spawn(async move {
        while sigwinch.recv().await.is_some() {
            if let Ok(m) = master.lock() {
                let _ = m.resize(current_pty_size());
            }
        }
    }))
}

#[cfg(not(unix))]
fn spawn_resize_watcher(
    _master: Arc<Mutex<Box<dyn portable_pty::MasterPty + Send>>>,
) -> Option<tokio::task::JoinHandle<()>> {
    None
}
