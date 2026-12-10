//! Terminal presentation for the CLI: styles, banners, the live request feed, the
//! end-of-session summary, hidden secret prompts, and error hints.
//!
//! Everything is written through `anstream`, which strips styling automatically when the
//! stream is not a terminal or `NO_COLOR` is set, so piped output stays plain text.

use std::fmt::{self, Display};
use std::io::{self, BufRead, IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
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
// Not U+23F8: terminals draw it two cells wide as an emoji, which wraps fitted lines.
pub(crate) const SYM_FROZEN: &str = "‖";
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

pub(crate) fn term_width() -> usize {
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

/// Width the startup banner must fit in. Unlimited when stderr is not a terminal, so logs
/// and pipes keep one line per row.
pub(crate) fn banner_width() -> usize {
    if io::stderr().is_terminal() {
        term_width()
    } else {
        usize::MAX
    }
}

fn rule_width() -> usize {
    term_width().saturating_sub(4).clamp(20, 72)
}

/// Set while Hyperion itself holds the keyboard in raw mode (see [`OperatorKeys`]).
static OPERATOR_KEYS: AtomicBool = AtomicBool::new(false);

/// Raw keyboard input for the `o` shortcut of `hyp up` and `hyp gateway`, which have no
/// child that could own the screen. Output processing stays on, so everything written
/// meanwhile (feed rows, warnings, logs) still ends its lines with `\r\n`.
pub(crate) struct OperatorKeys(Option<crate::pty::RawModeGuard>);

impl OperatorKeys {
    pub(crate) fn enter() -> anyhow::Result<Self> {
        // Marked first so the feed never mistakes our raw mode for an agent's.
        OPERATOR_KEYS.store(true, Ordering::SeqCst);
        let mut keys = Self(None);
        keys.0 = Some(crate::pty::RawModeGuard::enter()?);
        #[cfg(unix)]
        {
            use rustix::termios::{OptionalActions, OutputModes, tcgetattr, tcsetattr};
            let stdin = io::stdin();
            let mut modes = tcgetattr(&stdin)?;
            modes.output_modes |= OutputModes::OPOST | OutputModes::ONLCR;
            tcsetattr(&stdin, OptionalActions::Now, &modes)?;
        }
        Ok(keys)
    }
}

impl Drop for OperatorKeys {
    fn drop(&mut self) {
        // Restore the terminal before clearing the mark.
        self.0.take();
        OPERATOR_KEYS.store(false, Ordering::SeqCst);
    }
}

/// True when the wrapped agent has taken over the terminal (raw / non-canonical mode, as
/// full-screen TUIs like Claude Code do). Hyperion then stays silent so it never garbles
/// the agent's screen.
pub fn agent_owns_terminal() -> bool {
    if OPERATOR_KEYS.load(Ordering::SeqCst) {
        return false;
    }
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
            false,
        )
    }

    /// `base_url` prefixes escalation capability links (dashboard, relay or tunnel URL), while
    /// `control_url` is always the localhost control plane used by `hyperion prompt`. The links
    /// carry a live approval token, so they are printed only when `verbose` is set.
    pub fn spawn_with_surface(
        mut rx: broadcast::Receiver<WsServerEvent>,
        base_url: String,
        control_url: String,
        surface: crate::popup::ResolvedSurface,
        data_dir: std::path::PathBuf,
        verbose: bool,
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
                        verbose,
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
    verbose: bool,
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
            // Ring the terminal bell for detached approval surfaces.
            if matches!(
                surface,
                crate::popup::ResolvedSurface::Floating | crate::popup::ResolvedSurface::Browser
            ) {
                bell();
            }
            let token = escalation
                .capability_path
                .as_deref()
                .and_then(crate::prompt::extract_token_from_capability_path);
            let opened = crate::popup::dispatch_external_surface(
                surface,
                data_dir,
                &escalation.id,
                control_url,
                token.as_deref().map(String::as_str),
                &url,
            );
            let access = if verbose {
                ApprovalAccess::Link(&url)
            } else if opened {
                ApprovalAccess::Opened(surface)
            } else {
                ApprovalAccess::Hidden
            };
            Some(render_frozen(escalation, &access, term_width()))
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

/// A styled column after the target. `lead` joins it to the previous column and is dropped
/// when the cell starts a continuation line.
pub(crate) struct Cell {
    lead: &'static str,
    /// Style of `lead` when it differs from the cell's.
    lead_style: Option<Style>,
    text: String,
    style: Style,
    droppable: bool,
}

impl Cell {
    pub(crate) fn new(style: Style, text: impl Into<String>) -> Self {
        Self {
            lead: "  ",
            lead_style: None,
            text: text.into(),
            style,
            droppable: false,
        }
    }

    pub(crate) fn lead(mut self, lead: &'static str) -> Self {
        self.lead = lead;
        self
    }

    /// Joins the previous cell with the banner's dim ` · `.
    pub(crate) fn dotted(mut self) -> Self {
        self.lead_style = Some(DIM);
        self.lead(" · ")
    }

    fn droppable(mut self) -> Self {
        self.droppable = true;
        self
    }
}

/// Narrower terminals drop the timestamp so the target keeps the room.
const TIMESTAMP_MIN_COLS: usize = 80;

/// Lays out one feed row in at most `cols` display cells. Columns give way in order: padding,
/// timestamp, droppable cells, then the rest move to continuation lines. The target is only
/// truncated when it cannot fit on a line of its own.
fn feed_row(
    ts_ms: u64,
    symbol: (Style, &str),
    method: &str,
    host: &str,
    path: &str,
    cells: &[Cell],
    cols: usize,
) -> String {
    use unicode_width::UnicodeWidthStr as _;

    let target = format!("{}{path}", display_host(host));
    let pad = cols.saturating_sub(58).clamp(18, 56);
    let head = |stamp: bool, target: &str, pad: usize| {
        let time = if stamp {
            format!("{}  ", paint(DIM, clock(ts_ms)))
        } else {
            String::new()
        };
        let fill = " ".repeat(pad.saturating_sub(target.width()));
        format!(
            "  {time}{}  {}  {target}{fill}",
            paint(symbol.0, symbol.1),
            paint(BOLD, format!("{method:<6}")),
        )
    };
    // Columns before the method (indent, optional timestamp, symbol), then before the target.
    let lead_width = |stamp: bool| if stamp { 15 } else { 5 };
    let head_width = |stamp: bool| lead_width(stamp) + method.width().max(6) + 2;

    let stamp = cols >= TIMESTAMP_MIN_COLS;
    for (stamp, pad, keep_all) in [
        (stamp, pad, true),
        (stamp, 0, true),
        (false, 0, true),
        (false, 0, false),
    ] {
        let kept = cells.iter().filter(|c| keep_all || !c.droppable);
        let width = head_width(stamp)
            + target.width().max(pad)
            + kept
                .clone()
                .map(|c| c.lead.width() + c.text.width())
                .sum::<usize>();
        if width <= cols {
            let mut line = head(stamp, &target, pad);
            for cell in kept {
                line.push_str(&paint(cell.style, format!("{}{}", cell.lead, cell.text)));
            }
            return line;
        }
    }

    let stamp = stamp && head_width(true) + target.width() <= cols;
    let target = middle_truncate(&target, cols.saturating_sub(head_width(stamp)));
    let mut lines = vec![head(stamp, &target, 0)];
    lines.extend(wrap_cells(cells, lead_width(stamp), cols));
    lines.join("\n")
}

/// Packs `cells` into lines indented by `indent` and at most `cols` wide, wrapping long text
/// at spaces (or mid-word when a single word is wider than the line).
fn wrap_cells(cells: &[Cell], indent: usize, cols: usize) -> Vec<String> {
    use unicode_width::{UnicodeWidthChar as _, UnicodeWidthStr as _};

    let room = cols.saturating_sub(indent).max(2);
    let mut lines = Vec::new();
    let mut line = String::new();
    let mut used = 0;
    for cell in cells {
        let width = cell.lead.width() + cell.text.width();
        if used > 0 && used + width <= room {
            match cell.lead_style {
                Some(style) => {
                    line.push_str(&paint(style, cell.lead));
                    line.push_str(&paint(cell.style, &cell.text));
                }
                None => line.push_str(&paint(cell.style, format!("{}{}", cell.lead, cell.text))),
            }
            used += width;
            continue;
        }
        if used > 0 {
            lines.push(std::mem::take(&mut line));
        }
        let mut chunk = String::new();
        let mut chunk_width = 0;
        for word in cell.text.split_whitespace() {
            let gap = usize::from(!chunk.is_empty());
            if !chunk.is_empty() && chunk_width + gap + word.width() > room {
                lines.push(paint(cell.style, std::mem::take(&mut chunk)));
                chunk_width = 0;
            } else if gap == 1 {
                chunk.push(' ');
                chunk_width += 1;
            }
            for ch in word.chars().filter(|ch| !ch.is_control()) {
                let w = ch.width().unwrap_or(0);
                if chunk_width + w > room {
                    lines.push(paint(cell.style, std::mem::take(&mut chunk)));
                    chunk_width = 0;
                }
                chunk.push(ch);
                chunk_width += w;
            }
        }
        line = paint(cell.style, chunk);
        used = chunk_width;
    }
    if used > 0 {
        lines.push(line);
    }
    let indent = " ".repeat(indent);
    lines.into_iter().map(|l| format!("{indent}{l}")).collect()
}

/// Column where `kv` values start.
const KV_VALUE_COL: usize = 16;

/// The one-line startup banner, continued on indented lines when it exceeds `cols`.
pub(crate) fn compact_banner(parts: &[String], cols: usize) -> String {
    let cells: Vec<Cell> = parts
        .iter()
        .enumerate()
        .map(|(i, part)| {
            let style = if i == 0 { BOLD } else { Style::new() };
            Cell::new(style, part.as_str()).lead(" · ")
        })
        .collect();
    let mut lines = wrap_cells(&cells, 2, cols);
    if let Some(first) = lines.first_mut() {
        *first = first.trim_start().to_owned();
    }
    lines.join("\n")
}

/// A `kv` banner row that continues under its value column when it exceeds `cols`.
pub(crate) fn kv_cells(key: &str, cells: &[Cell], cols: usize) -> String {
    let mut lines = wrap_cells(cells, KV_VALUE_COL, cols);
    if let Some(first) = lines.first_mut() {
        *first = kv(key, first.trim_start());
    }
    lines.join("\n")
}

/// An address or path row with an optional note. The value is never split, so it stays
/// copyable; a note that does not fit moves underneath it.
pub(crate) fn kv_note(
    key: &str,
    value: &str,
    style: Style,
    note: Option<&str>,
    cols: usize,
) -> String {
    use unicode_width::UnicodeWidthStr as _;

    let row = kv(key, paint(style, value));
    let Some(note) = note else {
        return row;
    };
    if KV_VALUE_COL + value.width() + 3 + note.width() <= cols {
        return format!("{row} {}", paint(DIM, format!("· {note}")));
    }
    let mut lines = vec![row];
    lines.extend(wrap_cells(&[Cell::new(DIM, note)], KV_VALUE_COL, cols));
    lines.join("\n")
}

fn status_cell(code: Option<u16>) -> Cell {
    match code {
        Some(c) if c < 300 => Cell::new(OK, c.to_string()),
        Some(c) if c < 400 => Cell::new(DIM, c.to_string()),
        Some(c) if c < 500 => Cell::new(WARN, c.to_string()),
        Some(c) => Cell::new(ERR, c.to_string()),
        None => Cell::new(DIM, "—"),
    }
}

fn ghosts_cell(placeholders: &[String]) -> Option<Cell> {
    if placeholders.is_empty() {
        return None;
    }
    let names: Vec<&str> = placeholders.iter().map(|p| ghost_name(p)).collect();
    // Not U+21C4, which some terminal fonts draw two cells wide.
    Some(Cell::new(GHOST, format!("↦ {}", names.join(" "))))
}

fn latency_cell(ms: Option<u64>) -> Option<Cell> {
    ms.map(|ms| Cell::new(DIM, duration_ms(ms)).droppable())
}

fn render_audit(ev: &AuditEvent, s: &mut SessionStats) -> Option<String> {
    render_audit_with_width(ev, s, term_width())
}

fn render_audit_with_width(ev: &AuditEvent, s: &mut SessionStats, cols: usize) -> Option<String> {
    let row = |style: Style, symbol: &str, path: &str, cells: Vec<Cell>| {
        let method = if ev.method == "CONNECT" {
            "TUNNEL"
        } else {
            &ev.method
        };
        Some(feed_row(
            ev.ts_ms,
            (style, symbol),
            method,
            &ev.host,
            path,
            &cells,
            cols,
        ))
    };

    if ev.method == "CONNECT" {
        // Tunnels are plumbing; only a refused one is worth a line.
        if ev.action != PolicyAction::Deny {
            return None;
        }
        s.tunnels_refused += 1;
        let refused = Cell::new(ERR, "refused · not TLS or HTTP");
        return row(ERR, SYM_DENY, "", vec![refused]);
    }

    s.requests += 1;
    let tail = latency_cell(ev.latency_ms)
        .into_iter()
        .chain(ghosts_cell(&ev.ghost_placeholders));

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
        let mut cells = vec![
            status_cell(ev.status_code),
            Cell::new(ERR, format!("lease · {reason}")),
        ];
        cells.extend(ghosts_cell(&ev.ghost_placeholders));
        return row(ERR, SYM_DENY, &ev.path, cells);
    }

    if let Some(esc) = ev.escalation_status {
        let (style, symbol, mut cells) = match esc {
            EscalationStatus::Approved | EscalationStatus::EditedAndApproved => {
                s.held_approved += 1;
                s.ghost_swaps += ev.ghost_placeholders.len() as u64;
                let word = if esc == EscalationStatus::Approved {
                    "approved"
                } else {
                    "edited & approved"
                };
                let cells = vec![
                    Cell::new(OK, word),
                    Cell::new(DIM, "→").lead(" "),
                    status_cell(ev.status_code).lead(" "),
                ];
                (OK, SYM_OK, cells)
            }
            EscalationStatus::Denied => {
                s.held_denied += 1;
                (ERR, SYM_DENY, vec![Cell::new(ERR, "denied by reviewer")])
            }
            EscalationStatus::TimedOut => {
                s.timed_out += 1;
                (
                    ERR,
                    SYM_DENY,
                    vec![Cell::new(ERR, "timed out · no decision")],
                )
            }
            EscalationStatus::Cancelled => {
                s.held_cancelled += 1;
                (
                    ERR,
                    SYM_DENY,
                    vec![Cell::new(WARN, "cancelled · agent disconnected")],
                )
            }
            EscalationStatus::Pending => {
                s.held_pending += 1;
                (WARN, SYM_FROZEN, vec![Cell::new(WARN, "pending")])
            }
        };
        cells.extend(tail);
        return row(style, symbol, &ev.path, cells);
    }

    if ev.action == PolicyAction::Allow
        && (ev.error.is_none() || matches!(ev.status_code, Some(502 | 504)))
    {
        // An upstream failure can follow a successful substitution, including on a
        // WebSocket upgrade. Count the injected ghosts from the in-flight audit event.
        s.ghost_swaps += ev.ghost_placeholders.len() as u64;
    }

    let mut cells = vec![status_cell(ev.status_code)];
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
            cells.push(Cell::new(ERR, reason));
            // Policy denies are instant; a latency column would only be noise.
            cells.extend(ghosts_cell(&ev.ghost_placeholders));
            row(ERR, SYM_DENY, &ev.path, cells)
        }
        PolicyAction::Freeze => {
            // Freeze that failed before an escalation existed (e.g. queue full).
            s.denied += 1;
            let err = ev.error.as_deref().unwrap_or("escalation failed");
            cells.push(Cell::new(ERR, err));
            cells.extend(tail);
            row(ERR, SYM_DENY, &ev.path, cells)
        }
        PolicyAction::Allow => match &ev.error {
            Some(err) => {
                s.failed += 1;
                cells.push(Cell::new(WARN, err));
                cells.extend(tail);
                row(WARN, SYM_WARN, &ev.path, cells)
            }
            None => {
                s.passed += 1;
                cells.extend(tail);
                row(OK, SYM_OK, &ev.path, cells)
            }
        },
    }
}

/// How the operator reaches a frozen request's approval card.
enum ApprovalAccess<'a> {
    /// `--verbose`: print the capability link, token included.
    Link(&'a str),
    /// An external surface was launched for it.
    Opened(crate::popup::ResolvedSurface),
    /// Nothing was opened (popups disabled, headless, or the launcher failed).
    Hidden,
}

fn render_frozen(esc: &EscalationSummary, access: &ApprovalAccess<'_>, cols: usize) -> String {
    use crate::popup::ResolvedSurface;

    let mut cells = vec![Cell::new(WARN_BOLD, "FROZEN")];
    if let Some(rule) = &esc.rule_id {
        cells.push(Cell::new(WARN, rule).lead(" · "));
    }
    let expires = esc
        .expires_at_ms
        .saturating_sub(esc.created_at_ms)
        .div_ceil(1_000);
    let mut out = feed_row(
        esc.created_at_ms,
        (WARN_BOLD, SYM_FROZEN),
        &esc.method,
        &esc.host,
        &esc.path,
        &cells,
        cols,
    );
    let indent = if cols >= TIMESTAMP_MIN_COLS { 15 } else { 5 };
    let waiting = [
        Cell::new(WARN, "↳"),
        Cell::new(BOLD, "awaiting your decision").lead(" "),
        Cell::new(DIM, format!("expires in {}", duration_secs(expires))),
    ];
    let hint = match access {
        ApprovalAccess::Link(_) => None,
        ApprovalAccess::Opened(ResolvedSurface::Tmux) => {
            Some("answer in the tmux popup · -v prints the link")
        }
        ApprovalAccess::Opened(ResolvedSurface::Floating) => {
            Some("card opened in a window · -v prints the link")
        }
        ApprovalAccess::Opened(_) => Some("card sent to your browser · -v prints the link"),
        ApprovalAccess::Hidden => Some("no popup · restart with -v to print approval links"),
    };
    let mut id = vec![Cell::new(DIM, &esc.id)];
    id.extend(hint.map(|hint| Cell::new(DIM, hint).lead(" · ")));
    for line in wrap_cells(&waiting, indent, cols)
        .into_iter()
        .chain(wrap_cells(&id, indent + 2, cols))
    {
        out.push('\n');
        out.push_str(&line);
    }
    if let ApprovalAccess::Link(url) = access {
        // Never wrapped or truncated: it has to stay copyable.
        out.push_str(&format!("\n{}{}", " ".repeat(indent + 2), paint(LINK, url)));
    }
    out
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

    /// Display width of each rendered line, ANSI styling removed.
    fn rendered_widths(text: &str) -> Vec<usize> {
        use unicode_width::UnicodeWidthStr as _;
        anstream::adapter::strip_str(text)
            .to_string()
            .lines()
            .map(|line| line.width())
            .collect()
    }

    #[test]
    fn compact_banner_never_exceeds_the_terminal() {
        let banners: [&[&str]; 3] = [
            &[
                "◆ hyperion",
                "default preset",
                "2 ghosts (OPENAI_API_KEY, ANTHROPIC_API_KEY)",
                "Ctrl+]: dashboard",
            ],
            &[
                "◆ hyperion",
                "gateway http://[fd7a:115c:a1e0:ab12:4843:cd96:6258:1234]:65535",
                "preset: github, stripe, openai, anthropic",
                "o: dashboard",
            ],
            &[
                "◆ hyperion",
                "5 ghosts (A_VERY_LONG_ENVIRONMENT_VARIABLE_NAME_THAT_CANNOT_FIT_ON_ONE_NARROW_LINE, B, +3 more)",
                "Ctrl+]: dashboard",
            ],
        ];
        for parts in banners {
            let parts: Vec<String> = parts.iter().map(|p| (*p).to_owned()).collect();
            for cols in [60, 105] {
                let banner = compact_banner(&parts, cols);
                let widths = rendered_widths(&banner);
                assert!(widths.iter().all(|w| *w <= cols), "{cols}: {banner}");
                assert!(banner.contains("dashboard"), "{banner}");
            }
            let unlimited = compact_banner(&parts, usize::MAX);
            assert_eq!(unlimited.lines().count(), 1, "pipes keep one line");
        }
    }

    #[test]
    fn compact_banner_keeps_the_shortcut_whole() {
        let parts = [
            "◆ hyperion",
            "2 ghosts (OPENAI_API_KEY, ANTHROPIC_API_KEY)",
            "Ctrl+]: dashboard",
        ]
        .map(str::to_owned);
        let plain = anstream::adapter::strip_str(&compact_banner(&parts, 60)).to_string();
        assert_eq!(
            plain,
            "◆ hyperion · 2 ghosts (OPENAI_API_KEY, ANTHROPIC_API_KEY)\n  Ctrl+]: dashboard"
        );
    }

    #[test]
    fn verbose_banner_rows_never_exceed_the_terminal() {
        let policy = [
            Cell::new(Style::new(), middle_truncate(&"~/deep/".repeat(30), 44)),
            Cell::new(Style::new(), "default preset").dotted(),
            Cell::new(Style::new(), "12 rules").dotted(),
            Cell::new(WARN, "unmatched → freeze").dotted(),
        ];
        for cols in [60, 105] {
            for row in [
                kv_cells("policy", &policy, cols),
                kv_note(
                    "data plane",
                    "http://127.0.0.1:8787",
                    Style::new(),
                    Some("lease-authenticated proxy only"),
                    cols,
                ),
            ] {
                let widths = rendered_widths(&row);
                assert!(widths.iter().all(|w| *w <= cols), "{cols}: {row}");
            }
        }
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
        assert!(line.contains("↦ DEMO"));
        assert!(line.contains("api.example.com/v1/things"));
        assert!(!line.contains(":443"));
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
                detail: None,
            }
            .audit_message(),
        );
        ev.lease_id = Some("lease_1".to_owned());
        let line = render_audit_with_width(&ev, &mut s, 200).expect("rendered");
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
        let frozen_line = render_frozen(&esc, &ApprovalAccess::Hidden, 105);
        assert!(!frozen_line.contains("●·●"));
        assert!(frozen_line.contains("FROZEN"));
        assert!(frozen_line.contains("awaiting your decision"));
    }

    const FAKE_ID: &str = "esc_0123456789abcdef0123456789abcdef";
    const FAKE_TOKEN: &str = "not-a-real-token.for-tests-only";
    const LONG_HOST: &str =
        "a-very-long-internal-service-name.eu-central-1.prod.example-corp.internal:8443";

    fn visible(line: &str) -> String {
        anstream::adapter::strip_str(line).to_string()
    }

    fn assert_fits(rendered: &str, cols: usize) {
        use unicode_width::UnicodeWidthStr as _;
        for line in visible(rendered).lines() {
            assert!(line.width() <= cols, "{} > {cols}: {line:?}", line.width());
        }
    }

    fn sql_summary(host: &str) -> EscalationSummary {
        EscalationSummary {
            id: FAKE_ID.to_owned(),
            created_at_ms: 1_700_000_000_000,
            expires_at_ms: 1_700_000_300_000,
            method: "SQL".to_owned(),
            host: host.to_owned(),
            path: "/appdb/drop_table".to_owned(),
            rule_id: Some("pg-destructive-drop-table".to_owned()),
            rule_description: None,
            ghost_placeholders: vec!["HYP_GHOST_DATABASE_URL".to_owned()],
            status: EscalationStatus::Pending,
            capability_path: Some(format!("/escalate/{FAKE_ID}?token={FAKE_TOKEN}")),
        }
    }

    #[test]
    fn feed_lines_fit_the_terminal_and_hide_the_capability_token() {
        use crate::popup::ResolvedSurface;

        for cols in [60, 80, 105, 140] {
            for host in ["127.0.0.1:55432", LONG_HOST] {
                for access in [
                    ApprovalAccess::Hidden,
                    ApprovalAccess::Opened(ResolvedSurface::Tmux),
                    ApprovalAccess::Opened(ResolvedSurface::Floating),
                    ApprovalAccess::Opened(ResolvedSurface::Browser),
                ] {
                    let frozen = render_frozen(&sql_summary(host), &access, cols);
                    assert_fits(&frozen, cols);
                    let text = visible(&frozen);
                    assert!(!text.contains(FAKE_TOKEN) && !text.contains("token="));
                    assert!(!text.contains("http://"));
                    assert!(text.contains(FAKE_ID));
                    assert!(text.contains("pg-destructive-drop-table"));
                    assert!(text.contains("-v"));
                    if host != LONG_HOST {
                        assert!(
                            text.contains("127.0.0.1:55432/appdb/drop_table"),
                            "{cols}: {text}"
                        );
                    }
                }

                let mut denied = audit(PolicyAction::Freeze, "SQL", None);
                denied.host = host.to_owned();
                denied.path = "/appdb/drop_table".to_owned();
                denied.escalation_status = Some(EscalationStatus::Denied);
                denied.ghost_placeholders = vec!["HYP_GHOST_DATABASE_URL".to_owned()];
                let line = render_audit_with_width(&denied, &mut SessionStats::default(), cols)
                    .expect("rendered");
                assert_fits(&line, cols);
                let text = visible(&line);
                assert!(text.contains("denied by reviewer"), "{cols}: {text}");
                assert!(text.contains("DATABASE_URL"), "{cols}: {text}");
                assert!(text.contains("drop_table"), "{cols}: {text}");
            }
        }
    }

    #[test]
    fn long_reasons_and_errors_wrap_inside_the_terminal() {
        for cols in [60, 80, 105, 140] {
            let mut failed = audit(PolicyAction::Allow, "OPTIONS", Some(502));
            failed.host = LONG_HOST.to_owned();
            failed.path = format!("/{}", "segment/".repeat(40));
            failed.error = Some(format!("upstream failed:\n\u{1b}[2J{}", "漢".repeat(200)));
            let line = render_audit_with_width(&failed, &mut SessionStats::default(), cols)
                .expect("rendered");
            assert_fits(&line, cols);
            assert!(!line.contains("\u{1b}[2J"));

            let refused = audit(PolicyAction::Deny, "CONNECT", None);
            let line = render_audit_with_width(&refused, &mut SessionStats::default(), cols)
                .expect("rendered");
            assert_fits(&line, cols);
        }
    }

    #[test]
    fn verbose_freeze_prints_the_whole_link() {
        let url = format!("http://127.0.0.1:43120/escalate/{FAKE_ID}?token={FAKE_TOKEN}");
        let esc = sql_summary("127.0.0.1:55432");
        let frozen = render_frozen(&esc, &ApprovalAccess::Link(&url), 60);
        assert!(visible(&frozen).lines().any(|line| line.trim() == url));
    }
}
