//! Terminal presentation for the CLI: styles, banners, the live request feed, the
//! end-of-session summary, hidden secret prompts, and error hints.
//!
//! Everything is written through `anstream`, which strips styling automatically when the
//! stream is not a terminal or `NO_COLOR` is set, so piped output stays plain text.

use std::fmt::{self, Display};
use std::io::{self, BufRead, IsTerminal, Write};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use anstyle::{AnsiColor, Style};
use hyperion_core::{
    AuditEvent, EscalationStatus, EscalationSummary, GHOST_PLACEHOLDER_PREFIX, PolicyAction,
    WsServerEvent,
};
use hyperion_proxy::{LEASE_AUDIT_RULE_ID, LeaseRejectReason};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------------------
// Styles
// ---------------------------------------------------------------------------------------

pub const ACCENT: Style = Style::new()
    .fg_color(Some(anstyle::Color::Ansi(AnsiColor::Magenta)))
    .bold();
pub const DIM: Style = Style::new().dimmed();
pub const BOLD: Style = Style::new().bold();
pub const OK: Style = Style::new().fg_color(Some(anstyle::Color::Ansi(AnsiColor::Green)));
pub const WARN: Style = Style::new().fg_color(Some(anstyle::Color::Ansi(AnsiColor::Yellow)));
pub const WARN_BOLD: Style = WARN.bold();
pub const ERR: Style = Style::new().fg_color(Some(anstyle::Color::Ansi(AnsiColor::Red)));
pub const ERR_BOLD: Style = ERR.bold();
pub const GHOST: Style = Style::new().fg_color(Some(anstyle::Color::Ansi(AnsiColor::Cyan)));
pub const LINK: Style = Style::new()
    .fg_color(Some(anstyle::Color::Ansi(AnsiColor::Blue)))
    .underline();

/// Wraps `text` in `style`, resetting afterwards.
pub fn paint(style: Style, text: impl Display) -> String {
    format!("{style}{text}{style:#}")
}

/// Error text the proxy records for a plain policy deny.
const POLICY_DENY_MESSAGE: &str = "request denied by Hyperion policy";
const SYM_OK: &str = "✓";
const SYM_DENY: &str = "✗";
const SYM_FROZEN: &str = "⏸";
const SYM_WARN: &str = "!";

/// `hyperion  <title>` header line.
pub fn header(title: &str) -> String {
    format!("  {}  {}", paint(BOLD, "hyperion"), title)
}

/// Aligned `key  value` row used in banners.
pub fn kv(key: &str, value: impl Display) -> String {
    format!("    {}  {value}", paint(DIM, format!("{key:<10}")))
}

pub fn rule() -> String {
    paint(DIM, format!("  {}", "─".repeat(rule_width())))
}

pub fn success(msg: impl Display) -> String {
    format!("  {} {msg}", paint(OK, SYM_OK))
}

/// Displays `path` with the home directory shortened to `~`.
pub fn tilde(path: &std::path::Path) -> String {
    if let Some(home) = dirs::home_dir()
        && let Ok(rest) = path.strip_prefix(&home)
    {
        return format!("~/{}", rest.display());
    }
    path.display().to_string()
}

/// Short display name for a Ghost placeholder (`HYP_GHOST_DEMO` -> `DEMO`).
pub fn ghost_name(placeholder: &str) -> &str {
    placeholder
        .strip_prefix(GHOST_PLACEHOLDER_PREFIX)
        .unwrap_or(placeholder)
}

// ---------------------------------------------------------------------------------------
// Errors with hints
// ---------------------------------------------------------------------------------------

/// A user-facing error with an actionable next step, printed as a `hint` line.
#[derive(Debug)]
pub struct Hint {
    message: String,
    hint: String,
}

impl Hint {
    pub fn new(message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            hint: hint.into(),
        }
    }
}

impl Display for Hint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Hint {}

/// Prints an error chain as `✗ message`, `caused by` lines, and an optional `hint`.
pub fn print_error(err: &anyhow::Error) {
    anstream::eprintln!("  {} {}", paint(ERR_BOLD, SYM_DENY), paint(BOLD, err));
    for cause in err.chain().skip(1) {
        anstream::eprintln!("    {} {cause}", paint(DIM, "caused by"));
    }
    // A `Hint` attached via `.context(..)` is only reachable through `downcast_ref` on the
    // anyhow error itself; one at the root of the chain is found by walking the chain.
    let hint = err
        .downcast_ref::<Hint>()
        .or_else(|| err.chain().find_map(|e| e.downcast_ref::<Hint>()));
    if let Some(hint) = hint {
        anstream::eprintln!("    {}      {}", paint(GHOST, "hint"), hint.hint);
    }
}

// ---------------------------------------------------------------------------------------
// Time & duration formatting
// ---------------------------------------------------------------------------------------

static LOCAL_OFFSET: OnceLock<time::UtcOffset> = OnceLock::new();

/// Captures the local UTC offset. Must run before the async runtime spawns threads: on
/// Unix the `time` crate refuses to read it from a multi-threaded process.
pub fn init_local_offset() {
    let offset = time::UtcOffset::current_local_offset().unwrap_or(time::UtcOffset::UTC);
    let _ = LOCAL_OFFSET.set(offset);
}

fn local(ts_ms: u64) -> time::OffsetDateTime {
    let offset = LOCAL_OFFSET.get().copied().unwrap_or(time::UtcOffset::UTC);
    let nanos = i128::from(ts_ms).saturating_mul(1_000_000);
    time::OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
        .to_offset(offset)
}

/// `HH:MM:SS` in local time.
pub fn clock(ts_ms: u64) -> String {
    let t = local(ts_ms);
    format!("{:02}:{:02}:{:02}", t.hour(), t.minute(), t.second())
}

/// Audit-table timestamp: `14:02:11` today, `yesterday 14:02`, or `Nov 30 14:02`.
pub fn audit_time(ts_ms: u64, now_ms: u64) -> String {
    let t = local(ts_ms);
    let today = local(now_ms).date();
    if t.date() == today {
        clock(ts_ms)
    } else if today.previous_day() == Some(t.date()) {
        format!("yesterday {:02}:{:02}", t.hour(), t.minute())
    } else {
        let month = t.month().to_string();
        let short: String = month.chars().take(3).collect();
        format!("{short} {:>2} {:02}:{:02}", t.day(), t.hour(), t.minute())
    }
}

/// `312ms`, `1.03s`, `2m 05s`.
pub fn duration_ms(ms: u64) -> String {
    if ms < 1_000 {
        format!("{ms}ms")
    } else if ms < 60_000 {
        format!("{:.2}s", ms as f64 / 1_000.0)
    } else {
        format!("{}m {:02}s", ms / 60_000, (ms % 60_000) / 1_000)
    }
}

/// `45s`, `2m`, `2m 30s`, `1h 5m`.
pub fn duration_secs(secs: u64) -> String {
    match secs {
        s if s < 60 => format!("{s}s"),
        s if s < 3_600 && s % 60 == 0 => format!("{}m", s / 60),
        s if s < 3_600 => format!("{}m {}s", s / 60, s % 60),
        s => format!("{}h {}m", s / 3_600, (s % 3_600) / 60),
    }
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------------------
// Terminal capabilities
// ---------------------------------------------------------------------------------------

fn term_width() -> usize {
    #[cfg(unix)]
    {
        if let Ok(ws) = rustix::termios::tcgetwinsize(io::stderr())
            && ws.ws_col > 0
        {
            return usize::from(ws.ws_col);
        }
    }
    100
}

fn rule_width() -> usize {
    term_width().saturating_sub(4).clamp(20, 72)
}

/// True when the wrapped agent has taken over the terminal (raw / non-canonical mode, as
/// full-screen TUIs like Claude Code do). Hyperion then stays silent so it never garbles
/// the agent's screen.
pub fn agent_owns_terminal() -> bool {
    #[cfg(unix)]
    {
        use rustix::termios::{LocalModes, isatty, tcgetattr};
        let stdin = io::stdin();
        if !isatty(&stdin) {
            return false;
        }
        match tcgetattr(&stdin) {
            Ok(t) => !t.local_modes.contains(LocalModes::ICANON),
            Err(_) => false,
        }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Reads one line from stdin without echoing it when stdin is a terminal.
///
/// Uses an RAII guard on Unix so original terminal echo settings are restored even on
/// early errors or unwinds, and stores the secret in `Zeroizing<String>`.
pub fn read_hidden_line() -> io::Result<Zeroizing<String>> {
    let mut line = Zeroizing::new(String::new());
    #[cfg(unix)]
    {
        use rustix::termios::{LocalModes, OptionalActions, Termios, isatty, tcgetattr, tcsetattr};

        struct TermiosGuard(Termios);
        impl Drop for TermiosGuard {
            fn drop(&mut self) {
                let _ = tcsetattr(io::stdin(), OptionalActions::Now, &self.0);
            }
        }

        let stdin = io::stdin();
        if isatty(&stdin) {
            let original = tcgetattr(&stdin)?;
            let mut silent = original.clone();
            silent.local_modes.remove(LocalModes::ECHO);
            silent.local_modes.insert(LocalModes::ECHONL);
            tcsetattr(&stdin, OptionalActions::Now, &silent)?;
            let _guard = TermiosGuard(original);
            stdin.lock().read_line(&mut line)?;
            return Ok(line);
        }
    }
    io::stdin().lock().read_line(&mut line)?;
    Ok(line)
}

/// Strips control characters and caps length so untrusted HTTP request paths cannot
/// inject newlines or shell/AppleScript control sequences into desktop notifications.
fn sanitize_notification_text(raw: &str) -> String {
    const MAX_LEN: usize = 200;
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_LEN)
        .collect();
    cleaned.trim().to_owned()
}

/// Best-effort desktop notification (no-op when unavailable or not on a terminal).
///
/// SECURITY: Never pass capability URLs or `?token=...` into desktop notifications;
/// `argv` is visible in `/proc/<pid>/cmdline` and notification daemons persist history.
fn notify_desktop(title: &str, body: &str) {
    if !io::stderr().is_terminal() {
        return;
    }
    let title = sanitize_notification_text(title);
    let body = sanitize_notification_text(body);
    #[cfg(target_os = "linux")]
    let cmd = {
        let mut cmd = std::process::Command::new("notify-send");
        cmd.args(["--app-name=Hyperion", "--urgency=critical", &title, &body]);
        cmd
    };
    #[cfg(target_os = "macos")]
    let cmd = {
        let escape = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
        let mut cmd = std::process::Command::new("osascript");
        cmd.args([
            "-e",
            &format!(
                "display notification \"{}\" with title \"{}\"",
                escape(&body),
                escape(&title)
            ),
        ]);
        cmd
    };
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let mut cmd = cmd;
        if let Ok(mut child) = cmd
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            // Reap the child process off the async executor so it never becomes a zombie.
            drop(tokio::task::spawn_blocking(move || {
                let _ = child.wait();
            }));
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (title, body);
    }
}

fn bell() {
    let mut err = io::stderr();
    let _ = err.write_all(b"\x07");
    let _ = err.flush();
}

// ---------------------------------------------------------------------------------------
// Live feed
// ---------------------------------------------------------------------------------------

/// Running totals for the end-of-session summary.
#[derive(Debug, Default, Clone)]
pub struct SessionStats {
    pub requests: u64,
    pub passed: u64,
    pub denied: u64,
    pub held_approved: u64,
    pub held_denied: u64,
    pub timed_out: u64,
    pub held_cancelled: u64,
    pub held_pending: u64,
    pub failed: u64,
    pub ghost_swaps: u64,
    pub tunnels_refused: u64,
}

/// Background task rendering live proxy events and collecting session stats.
pub struct Feed {
    stats: Arc<Mutex<SessionStats>>,
    task: JoinHandle<()>,
}

impl Feed {
    /// `base_url` prefixes escalation capability paths (dashboard, relay or tunnel URL).
    pub fn spawn(rx: broadcast::Receiver<WsServerEvent>, base_url: String) -> Self {
        Self::spawn_with_options(rx, base_url, true)
    }

    /// `base_url` prefixes escalation capability paths (dashboard, relay or tunnel URL).
    /// When `auto_popup` is `true`, frozen escalations trigger the desktop permission card
    /// popup launcher.
    pub fn spawn_with_options(
        rx: broadcast::Receiver<WsServerEvent>,
        base_url: String,
        auto_popup: bool,
    ) -> Self {
        let surface = if auto_popup {
            crate::popup::ResolvedSurface::Browser
        } else {
            crate::popup::ResolvedSurface::None
        };
        Self::spawn_with_surface(
            rx,
            base_url.clone(),
            base_url,
            surface,
            std::env::temp_dir(),
        )
    }

    /// `base_url` prefixes printed escalation capability links (dashboard, relay or tunnel URL),
    /// while `control_url` is always the localhost control plane used by `hyperion prompt`.
    pub fn spawn_with_surface(
        mut rx: broadcast::Receiver<WsServerEvent>,
        base_url: String,
        control_url: String,
        surface: crate::popup::ResolvedSurface,
        data_dir: std::path::PathBuf,
    ) -> Self {
        let stats = Arc::new(Mutex::new(SessionStats::default()));
        let task_stats = Arc::clone(&stats);
        let task = tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(event) => handle_event(
                        &event,
                        &base_url,
                        &control_url,
                        surface,
                        &data_dir,
                        &task_stats,
                    ),
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        if surface != crate::popup::ResolvedSurface::Terminal
                            && !agent_owns_terminal()
                        {
                            anstream::eprintln!(
                                "  {} {}",
                                paint(WARN, SYM_WARN),
                                paint(DIM, format!("{skipped} live events skipped (feed lagged)"))
                            );
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        });
        Self { stats, task }
    }

    /// Lets the feed drain events still in flight (bounded), then stops it.
    pub async fn finish(mut self, drain: Duration) -> SessionStats {
        if tokio::time::timeout(drain, &mut self.task).await.is_err() {
            self.task.abort();
        }
        self.stats.lock().map(|s| s.clone()).unwrap_or_default()
    }
}

fn handle_event(
    event: &WsServerEvent,
    base_url: &str,
    control_url: &str,
    surface: crate::popup::ResolvedSurface,
    data_dir: &std::path::Path,
    stats: &Mutex<SessionStats>,
) {
    let line = match event {
        WsServerEvent::AuditEvent { event } => {
            let Ok(mut s) = stats.lock() else { return };
            render_audit(event, &mut s)
        }
        WsServerEvent::EscalationCreated { escalation } => {
            // The PTY owns escalation output even while switching terminal modes.
            if surface == crate::popup::ResolvedSurface::Terminal {
                return;
            }
            let url = escalation_url(base_url, escalation);
            // Only ring the bell or fire an OS desktop notification when Hyperion is running
            // detached (floating/browser). When a native host surface (inline PTY drawer, tmux
            // popup, or silent/MCP-managed ADE surface) is active, stay completely quiet so
            // external OS toasts never clutter the host UI.
            if matches!(
                surface,
                crate::popup::ResolvedSurface::Floating | crate::popup::ResolvedSurface::Browser
            ) {
                bell();
                // Never include the signed capability URL/token in desktop notifications (argv is
                // visible in /proc/<pid>/cmdline and notification daemons persist history).
                notify_desktop(
                    "Hyperion: request frozen",
                    &format!(
                        "{} {}{} needs a decision — check Hyperion terminal or dashboard",
                        escalation.method,
                        display_host(&escalation.host),
                        escalation.path
                    ),
                );
            }
            let token = escalation
                .capability_path
                .as_deref()
                .and_then(crate::prompt::extract_token_from_capability_path);
            crate::popup::dispatch_external_surface(
                surface,
                data_dir,
                &escalation.id,
                control_url,
                token.as_deref().map(String::as_str),
                &url,
            );
            Some(render_frozen(escalation, &url))
        }
        _ => None,
    };
    if let Some(line) = line
        && surface != crate::popup::ResolvedSurface::Terminal
        && !agent_owns_terminal()
    {
        anstream::eprintln!("{line}");
    }
}

fn escalation_url(base_url: &str, escalation: &EscalationSummary) -> String {
    match &escalation.capability_path {
        Some(path) => format!("{base_url}{path}"),
        None => format!("{base_url}/escalate/{}", escalation.id),
    }
}

fn display_host(host: &str) -> &str {
    host.strip_suffix(":443")
        .or_else(|| host.strip_suffix(":80"))
        .unwrap_or(host)
}

/// Fits a target into a terminal column while retaining its beginning and end.
pub(crate) fn middle_truncate(text: &str, width: usize) -> String {
    use unicode_width::{UnicodeWidthChar as _, UnicodeWidthStr as _};

    if text.width() <= width {
        return text.to_owned();
    }
    if width <= 1 {
        return if width == 0 { "" } else { "…" }.to_owned();
    }

    let tail_budget = (width - 1) / 2;
    let mut tail_len = 0;
    let mut tail_width = 0;
    for ch in text.chars().rev() {
        let cells = ch.width().unwrap_or(0);
        if tail_width + cells > tail_budget {
            break;
        }
        tail_len += ch.len_utf8();
        tail_width += cells;
    }
    let mut tail = &text[text.len() - tail_len..];
    if let Some(start) = tail.find('/')
        && tail.len() - start > tail.len() / 2
    {
        tail = &tail[start..];
        tail_width = tail.width();
    }
    let mut head = String::new();
    let mut head_width = 0;
    for ch in text[..text.len() - tail.len()].chars() {
        let cells = ch.width().unwrap_or(0);
        if head_width + cells + 1 + tail_width > width {
            break;
        }
        head.push(ch);
        head_width += cells;
    }
    if tail.starts_with('/')
        && !text[head.len()..].starts_with('/')
        && let Some((parent, _)) = head.rsplit_once('/')
        && !parent.is_empty()
        && !parent.ends_with('/')
    {
        head.truncate(parent.len() + 1);
    }
    let mut truncated = format!("{head}…{tail}");
    // Some emoji presentation sequences occupy more cells than their scalar widths.
    while truncated.width() > width && head.pop().is_some() {
        truncated = format!("{head}…{tail}");
    }
    truncated
}

fn target_cell_with_width(host: &str, path: &str, cols: usize) -> String {
    let width = cols.saturating_sub(58).clamp(18, 56);
    let full = format!("{}{path}", display_host(host));
    let count = full.chars().count();
    if count <= width {
        format!("{full:<width$}")
    } else {
        let keep: String = full.chars().take(width.saturating_sub(1)).collect();
        format!("{keep}…")
    }
}

fn line_prefix_with_width(
    ts_ms: u64,
    symbol: String,
    method: &str,
    host: &str,
    path: &str,
    cols: usize,
) -> String {
    format!(
        "  {}  {}  {}  {}",
        paint(DIM, clock(ts_ms)),
        symbol,
        paint(BOLD, format!("{method:<6}")),
        target_cell_with_width(host, path, cols)
    )
}

fn status_cell(code: Option<u16>) -> String {
    match code {
        Some(c) if c < 300 => paint(OK, c),
        Some(c) if c < 400 => paint(DIM, c),
        Some(c) if c < 500 => paint(WARN, c),
        Some(c) => paint(ERR, c),
        None => paint(DIM, "—"),
    }
}

fn ghosts_cell(placeholders: &[String]) -> String {
    if placeholders.is_empty() {
        return String::new();
    }
    let names: Vec<&str> = placeholders.iter().map(|p| ghost_name(p)).collect();
    format!("  {}", paint(GHOST, format!("⇄ {}", names.join(" "))))
}

fn latency_cell(ms: Option<u64>) -> String {
    ms.map(|ms| format!("  {}", paint(DIM, duration_ms(ms))))
        .unwrap_or_default()
}

fn render_audit(ev: &AuditEvent, s: &mut SessionStats) -> Option<String> {
    render_audit_with_width(ev, s, term_width())
}

fn render_audit_with_width(ev: &AuditEvent, s: &mut SessionStats, cols: usize) -> Option<String> {
    if ev.method == "CONNECT" {
        // Tunnels are plumbing; only a refused one is worth a line.
        if ev.action != PolicyAction::Deny {
            return None;
        }
        s.tunnels_refused += 1;
        return Some(format!(
            "  {}  {}  {}  {}  {}",
            paint(DIM, clock(ev.ts_ms)),
            paint(ERR, SYM_DENY),
            paint(BOLD, "TUNNEL"),
            target_cell_with_width(&ev.host, "", cols),
            paint(ERR, "refused · not TLS or HTTP")
        ));
    }

    s.requests += 1;
    let tail = format!(
        "{}{}",
        latency_cell(ev.latency_ms),
        ghosts_cell(&ev.ghost_placeholders)
    );

    // Before the escalation branch: a lease revoked mid-freeze denies an approved request.
    if ev.action == PolicyAction::Deny && ev.rule_id.as_deref() == Some(LEASE_AUDIT_RULE_ID) {
        if ev.escalation_id.is_some() || ev.escalation_status.is_some() {
            s.held_denied += 1;
        } else {
            s.denied += 1;
        }
        let reason = ev
            .error
            .as_deref()
            .and_then(LeaseRejectReason::from_audit_message)
            .map_or("denied", LeaseRejectReason::message);
        return Some(format!(
            "{}  {}  {}{}",
            line_prefix_with_width(
                ev.ts_ms,
                paint(ERR, SYM_DENY),
                &ev.method,
                &ev.host,
                &ev.path,
                cols
            ),
            status_cell(ev.status_code),
            paint(ERR, format!("lease · {reason}")),
            ghosts_cell(&ev.ghost_placeholders)
        ));
    }

    if let Some(esc) = ev.escalation_status {
        let (sym, verdict) = match esc {
            EscalationStatus::Approved | EscalationStatus::EditedAndApproved => {
                s.held_approved += 1;
                s.ghost_swaps += ev.ghost_placeholders.len() as u64;
                let word = if esc == EscalationStatus::Approved {
                    "approved"
                } else {
                    "edited & approved"
                };
                (
                    paint(OK, SYM_OK),
                    format!("{} {}", paint(OK, word), paint(DIM, "→")),
                )
            }
            EscalationStatus::Denied => {
                s.held_denied += 1;
                (paint(ERR, SYM_DENY), paint(ERR, "denied by reviewer"))
            }
            EscalationStatus::TimedOut => {
                s.timed_out += 1;
                (paint(ERR, SYM_DENY), paint(ERR, "timed out · no decision"))
            }
            EscalationStatus::Cancelled => {
                s.held_cancelled += 1;
                (
                    paint(ERR, SYM_DENY),
                    paint(WARN, "cancelled · agent disconnected"),
                )
            }
            EscalationStatus::Pending => {
                s.held_pending += 1;
                (paint(WARN, SYM_FROZEN), paint(WARN, "pending"))
            }
        };
        let status = if matches!(
            esc,
            EscalationStatus::Approved | EscalationStatus::EditedAndApproved
        ) {
            format!(" {}", status_cell(ev.status_code))
        } else {
            String::new()
        };
        return Some(format!(
            "{}  {verdict}{status}{tail}",
            line_prefix_with_width(ev.ts_ms, sym, &ev.method, &ev.host, &ev.path, cols)
        ));
    }

    if ev.action == PolicyAction::Allow
        && (ev.error.is_none() || matches!(ev.status_code, Some(502 | 504)))
    {
        // An upstream failure can follow a successful substitution, including on a
        // WebSocket upgrade. Count the injected ghosts from the in-flight audit event.
        s.ghost_swaps += ev.ghost_placeholders.len() as u64;
    }

    match ev.action {
        PolicyAction::Deny => {
            s.denied += 1;
            let reason = match (&ev.rule_id, ev.error.as_deref()) {
                (Some(rule), _) => format!("denied by policy · {rule}"),
                (None, None | Some(POLICY_DENY_MESSAGE)) => {
                    "denied by policy · unmatched default".to_owned()
                }
                (None, Some(err)) => err.to_owned(),
            };
            // Policy denies are instant; a latency column would only be noise.
            Some(format!(
                "{}  {}  {}{}",
                line_prefix_with_width(
                    ev.ts_ms,
                    paint(ERR, SYM_DENY),
                    &ev.method,
                    &ev.host,
                    &ev.path,
                    cols
                ),
                status_cell(ev.status_code),
                paint(ERR, reason),
                ghosts_cell(&ev.ghost_placeholders)
            ))
        }
        PolicyAction::Freeze => {
            // Freeze that failed before an escalation existed (e.g. queue full).
            s.denied += 1;
            Some(format!(
                "{}  {}  {}{tail}",
                line_prefix_with_width(
                    ev.ts_ms,
                    paint(ERR, SYM_DENY),
                    &ev.method,
                    &ev.host,
                    &ev.path,
                    cols
                ),
                status_cell(ev.status_code),
                paint(ERR, ev.error.as_deref().unwrap_or("escalation failed"))
            ))
        }
        PolicyAction::Allow => match &ev.error {
            Some(err) => {
                s.failed += 1;
                Some(format!(
                    "{}  {}  {}{tail}",
                    line_prefix_with_width(
                        ev.ts_ms,
                        paint(WARN, SYM_WARN),
                        &ev.method,
                        &ev.host,
                        &ev.path,
                        cols
                    ),
                    status_cell(ev.status_code),
                    paint(WARN, err)
                ))
            }
            None => {
                s.passed += 1;
                Some(format!(
                    "{}  {}{tail}",
                    line_prefix_with_width(
                        ev.ts_ms,
                        paint(OK, SYM_OK),
                        &ev.method,
                        &ev.host,
                        &ev.path,
                        cols
                    ),
                    status_cell(ev.status_code)
                ))
            }
        },
    }
}

fn render_frozen(esc: &EscalationSummary, url: &str) -> String {
    let rule = esc
        .rule_id
        .as_deref()
        .map(|r| format!(" · {r}"))
        .unwrap_or_default();
    let expires = esc
        .expires_at_ms
        .saturating_sub(esc.created_at_ms)
        .div_ceil(1_000);
    format!(
        "{}  {}{}\n               {} {}  {}\n               {}",
        line_prefix_with_width(
            esc.created_at_ms,
            paint(WARN_BOLD, SYM_FROZEN),
            &esc.method,
            &esc.host,
            &esc.path,
            term_width()
        ),
        paint(WARN_BOLD, "FROZEN"),
        paint(WARN, rule),
        paint(WARN, "↳"),
        paint(BOLD, "awaiting your decision"),
        paint(DIM, format!("expires in {}", duration_secs(expires))),
        paint(LINK, url),
    )
}

/// How a session ended, for the summary header.
pub enum SessionEnd {
    /// `hyperion run`: the wrapped command exited (`None` = interrupted) after `elapsed`.
    Run {
        exit_code: Option<i32>,
        elapsed: Duration,
    },
    /// `hyperion up` was stopped after `elapsed`.
    Daemon { elapsed: Duration },
}

/// End-of-session summary block for `hyperion run` / `hyperion up`.
pub fn session_summary(stats: &SessionStats, end: &SessionEnd) -> String {
    let (title, status, elapsed) = match end {
        SessionEnd::Run { exit_code, elapsed } => (
            "session ended",
            match exit_code {
                Some(0) => paint(OK, "exit 0"),
                Some(code) => paint(ERR, format!("exit {code}")),
                None => paint(WARN, "interrupted"),
            },
            *elapsed,
        ),
        SessionEnd::Daemon { elapsed } => ("stopped", String::new(), *elapsed),
    };
    let mut out = format!(
        "{}\n  {}  {}{}\n",
        rule(),
        paint(BOLD, title),
        if status.is_empty() {
            String::new()
        } else {
            format!("{status}  ")
        },
        paint(
            DIM,
            duration_ms(u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        )
    );

    if stats.requests == 0 && stats.tunnels_refused == 0 {
        out.push_str(&format!("    {}\n", paint(DIM, "no outbound requests")));
        return out;
    }

    let sep = paint(DIM, " · ");
    let mut parts = vec![format!(
        "{} {}",
        paint(BOLD, stats.requests),
        if stats.requests == 1 {
            "request"
        } else {
            "requests"
        }
    )];
    parts.push(format!("{} passed", paint(OK, stats.passed)));
    for (count, label, style) in [
        (stats.held_approved, "held → approved", OK),
        (stats.held_denied, "held → denied", ERR),
        (stats.timed_out, "held → timed out", ERR),
        (stats.held_cancelled, "held → cancelled", WARN),
        (stats.held_pending, "held → pending", WARN),
        (stats.denied, "denied", ERR),
        (stats.failed, "failed", WARN),
    ] {
        if count > 0 {
            parts.push(format!("{} {label}", paint(style, count)));
        }
    }
    if stats.tunnels_refused > 0 {
        parts.push(format!(
            "{} tunnels refused",
            paint(ERR, stats.tunnels_refused)
        ));
    }
    if stats.ghost_swaps > 0 {
        parts.push(format!(
            "{} {}",
            paint(GHOST, stats.ghost_swaps),
            if stats.ghost_swaps == 1 {
                "swap"
            } else {
                "swaps"
            }
        ));
    }
    out.push_str(&format!("    {}\n", parts.join(&sep)));
    out.push_str(&format!(
        "    {} {}  {}\n",
        paint(DIM, "→"),
        paint(BOLD, "hyp audit"),
        paint(DIM, "for the full trail")
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn audit(action: PolicyAction, method: &str, status: Option<u16>) -> AuditEvent {
        AuditEvent {
            id: "req_1".to_owned(),
            ts_ms: 1_700_000_000_000,
            method: method.to_owned(),
            host: "api.example.com:443".to_owned(),
            path: "/v1/things".to_owned(),
            action,
            rule_id: None,
            ghost_placeholders: vec!["HYP_GHOST_DEMO".to_owned()],
            status_code: status,
            escalation_id: None,
            escalation_status: None,
            latency_ms: Some(1_234),
            error: None,
            lease_id: None,
        }
    }

    #[test]
    fn durations_format_humanely() {
        assert_eq!(duration_ms(312), "312ms");
        assert_eq!(duration_ms(1_030), "1.03s");
        assert_eq!(duration_ms(125_000), "2m 05s");
        assert_eq!(duration_secs(45), "45s");
        assert_eq!(duration_secs(120), "2m");
        assert_eq!(duration_secs(150), "2m 30s");
        assert_eq!(duration_secs(3_900), "1h 5m");
    }

    #[test]
    fn ghost_names_and_hosts_are_shortened() {
        assert_eq!(ghost_name("HYP_GHOST_DEMO"), "DEMO");
        assert_eq!(ghost_name("OTHER"), "OTHER");
        assert_eq!(display_host("httpbin.org:443"), "httpbin.org");
        assert_eq!(display_host("localhost:8080"), "localhost:8080");
    }

    #[test]
    fn audit_target_middle_truncation_keeps_the_host_and_path_tail() {
        use unicode_width::UnicodeWidthStr as _;

        let target = "api.github.com/repos/aetosdios27/hyp-demo-target";
        let shortened = middle_truncate(target, 40);
        assert_eq!(shortened, "api.github.com/repos/…/hyp-demo-target");
        assert!(shortened.width() <= 40);
        assert_eq!(middle_truncate("short", 40), "short");
        assert_eq!(middle_truncate("漢漢漢", 5), "漢…漢");
    }

    #[test]
    fn stats_track_each_outcome() {
        let mut s = SessionStats::default();
        assert!(render_audit(&audit(PolicyAction::Allow, "GET", Some(200)), &mut s).is_some());
        assert!(render_audit(&audit(PolicyAction::Deny, "POST", Some(403)), &mut s).is_some());

        let mut approved = audit(PolicyAction::Freeze, "POST", Some(200));
        approved.escalation_status = Some(EscalationStatus::Approved);
        assert!(render_audit(&approved, &mut s).is_some());

        let mut cancelled = audit(PolicyAction::Freeze, "POST", None);
        cancelled.escalation_status = Some(EscalationStatus::Cancelled);
        assert!(render_audit(&cancelled, &mut s).is_some());

        // Allowed CONNECT tunnels are not rendered or counted; refused ones are.
        assert!(render_audit(&audit(PolicyAction::Allow, "CONNECT", None), &mut s).is_none());
        assert!(render_audit(&audit(PolicyAction::Deny, "CONNECT", None), &mut s).is_some());

        assert_eq!(s.requests, 4);
        assert_eq!(s.passed, 1);
        assert_eq!(s.held_approved, 1);
        assert_eq!(s.denied, 1);
        assert_eq!(s.held_cancelled, 1);
        assert_eq!(s.ghost_swaps, 2);
        assert_eq!(s.tunnels_refused, 1);
    }

    #[test]
    fn stats_count_ghost_swaps_on_failed_websocket_handshakes() {
        let mut stats = SessionStats::default();
        let mut failed = audit(PolicyAction::Allow, "GET", Some(502));
        failed.error = Some("WebSocket handshake failed".to_owned());
        render_audit(&failed, &mut stats);
        assert_eq!(stats.failed, 1);
        assert_eq!(stats.ghost_swaps, 1);

        let mut denied = audit(PolicyAction::Allow, "GET", Some(403));
        denied.error = Some("ghost substitution failed closed".to_owned());
        render_audit(&denied, &mut stats);
        assert_eq!(
            stats.ghost_swaps, 1,
            "a substitution error never injected the placeholder"
        );
    }

    #[test]
    fn rendered_lines_never_contain_raw_placeholder_prefix_noise() {
        let mut s = SessionStats::default();
        let line =
            render_audit_with_width(&audit(PolicyAction::Allow, "GET", Some(200)), &mut s, 100)
                .expect("rendered");
        assert!(line.contains("⇄ DEMO"));
        assert!(line.contains("api.example.com/v1/things"));
        assert!(!line.contains(":443"));

        // Narrow terminals (<=80 cols) truncate the target cell cleanly with an ellipsis.
        let narrow =
            render_audit_with_width(&audit(PolicyAction::Allow, "GET", Some(200)), &mut s, 80)
                .expect("rendered narrow");
        assert!(narrow.contains("⇄ DEMO"));
        assert!(narrow.contains('…'));
    }

    #[test]
    fn lease_denials_render_as_lease_even_after_an_approved_freeze() {
        let mut s = SessionStats::default();
        let mut ev = audit(PolicyAction::Deny, "POST", Some(403));
        ev.rule_id = Some(LEASE_AUDIT_RULE_ID.to_owned());
        ev.error = Some(
            hyperion_proxy::LeaseRejection {
                lease_id: Some("lease_1".to_owned()),
                reason: LeaseRejectReason::ScopeMismatch,
            }
            .audit_message(),
        );
        ev.lease_id = Some("lease_1".to_owned());
        let line = render_audit_with_width(&ev, &mut s, 100).expect("rendered");
        assert!(line.contains("lease · request is outside the capability lease's scopes"));
        assert!(!line.contains("denied by policy"));

        ev.escalation_status = Some(EscalationStatus::Approved);
        let line = render_audit_with_width(&ev, &mut s, 100).expect("rendered");
        assert!(line.contains("lease ·"), "{line}");
        assert!(!line.contains("approved"), "{line}");
        assert_eq!(s.denied, 1);
        assert_eq!(s.held_denied, 1);
        assert_eq!(s.held_approved, 0);
    }

    #[test]
    fn notification_text_strips_control_chars_and_bounds_length() {
        let raw = "POST api.example.com/v1/charges\n\"injected\"\t\x07";
        let clean = sanitize_notification_text(raw);
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\t'));
        assert!(!clean.contains('\x07'));

        let long = "a".repeat(500);
        assert_eq!(sanitize_notification_text(&long).chars().count(), 200);
    }

    #[test]
    fn summary_mentions_counts_and_audit_hint() {
        let stats = SessionStats {
            requests: 5,
            passed: 2,
            denied: 1,
            held_approved: 1,
            timed_out: 1,
            ghost_swaps: 2,
            ..SessionStats::default()
        };
        let text = session_summary(
            &stats,
            &SessionEnd::Run {
                exit_code: Some(0),
                elapsed: Duration::from_secs(38),
            },
        );
        assert!(text.contains(" requests"));
        assert!(text.contains(" passed"));
        assert!(text.contains(" held → approved"));
        assert!(text.contains(" held → timed out"));
        assert!(text.contains(" denied"));
        assert!(text.contains(" swaps"));
        assert!(text.contains("hyp audit"));

        let empty = session_summary(
            &SessionStats::default(),
            &SessionEnd::Daemon {
                elapsed: Duration::from_secs(1),
            },
        );
        assert!(empty.contains("no outbound requests"));
    }

    #[test]
    fn hint_attached_as_context_is_found() {
        let err = anyhow::Error::new(io::Error::other("secret not found")).context(Hint::new(
            "secret X is not in the vault",
            "hyp secret set X",
        ));
        assert!(err.downcast_ref::<Hint>().is_some());
    }

    #[test]
    fn home_paths_are_shortened() {
        if let Some(home) = dirs::home_dir() {
            let p = home.join(".hyperion").join("ca.pem");
            assert_eq!(
                tilde(&p),
                format!(
                    "~{}",
                    p.display()
                        .to_string()
                        .trim_start_matches(&home.display().to_string())
                )
            );
        }
        assert_eq!(tilde(std::path::Path::new("/etc/hosts")), "/etc/hosts");
    }

    #[test]
    fn hint_is_found_anywhere_in_error_chain() {
        let err = anyhow::Error::new(Hint::new("secret X missing", "hyp secret set X"))
            .context("while starting session");
        assert!(err.chain().find_map(|e| e.downcast_ref::<Hint>()).is_some());
    }

    #[test]
    fn header_and_frozen_stay_clean_without_dot_grid_noise() {
        let hdr = header("ready");
        assert!(hdr.contains("hyperion"));
        assert!(hdr.contains("ready"));
        assert!(!hdr.contains("●·●"));

        let esc = EscalationSummary {
            id: "esc_1".to_owned(),
            created_at_ms: 1_700_000_000_000,
            expires_at_ms: 1_700_000_300_000,
            method: "POST".to_owned(),
            host: "api.stripe.com:443".to_owned(),
            path: "/v1/charges".to_owned(),
            rule_id: Some("freeze_charges".to_owned()),
            rule_description: None,
            ghost_placeholders: vec![],
            status: EscalationStatus::Pending,
            capability_path: Some("/escalate/esc_1?token=test".to_owned()),
        };
        let frozen_line = render_frozen(&esc, "http://127.0.0.1:43120/escalate/esc_1?token=test");
        assert!(!frozen_line.contains("●·●"));
        assert!(frozen_line.contains("FROZEN"));
        assert!(frozen_line.contains("awaiting your decision"));
    }
}
