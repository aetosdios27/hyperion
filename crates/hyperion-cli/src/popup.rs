//! Native-to-source approval surface detection and fail-safe dispatcher for frozen escalations.
//!
//! Resolves the best approval surface automatically (`--surface auto`, default):
//! 1. `tmux` — when `$TMUX` is set, opens a centered `tmux display-popup` running `hyperion prompt`.
//! 2. `terminal` — when `hyperion run` is attached to an interactive TTY (and not inside tmux),
//!    hands off to the in-process PTY alternate-screen overlay.
//! 3. `floating` — on Hyprland (`HYPRLAND_INSTANCE_SIGNATURE` set) with a supported terminal
//!    emulator (`ghostty`, `foot`, `alacritty`, `kitty`) on `PATH`, spawns a floating centered
//!    mini-terminal running `hyperion prompt`.
//! 4. `browser` — frameless Chromium `--app=` window (or `xdg-open` / `open`) when explicitly
//!    requested or when no native terminal surface is available on a graphical desktop.
//! 5. `none` — strict no-op when `--no-popup` / `HYPERION_NO_POPUP=1` / `--surface none` is set
//!    or on headless servers / CI environments.

use std::ffi::OsStr;
use std::path::Path;
use std::process::{Command, Stdio};

use clap::ValueEnum;

use crate::prompt::write_ephemeral_token_file;

/// Environment variable that disables automatic permission card popups.
pub const NO_POPUP_ENV: &str = "HYPERION_NO_POPUP";

/// Environment variable selecting the approval surface (`auto`, `terminal`, `tmux`, `floating`,
/// `browser`, `none`).
pub const SURFACE_ENV: &str = "HYPERION_SURFACE";

/// Environment variable specifying an explicit popup browser/command binary (used for
/// custom browsers or deterministic tests).
pub const POPUP_BIN_ENV: &str = "HYPERION_POPUP_BIN";

/// Chromium-based browsers checked on Linux `PATH` for frameless `--app=` card mode.
const LINUX_CHROMIUM_BINS: &[&str] = &[
    "chromium",
    "google-chrome",
    "google-chrome-stable",
    "brave",
    "brave-browser",
];

/// Terminal emulators checked on `PATH` for Hyprland floating mini-terminal prompts.
const FLOATING_TERMINAL_BINS: &[&str] = &["ghostty", "foot", "alacritty", "kitty"];

const POPUP_WINDOW_SIZE_ARG: &str = "--window-size=480,680";
const POPUP_NEW_WINDOW_ARG: &str = "--new-window";

/// User-selectable approval surface (`--surface` / `HYPERION_SURFACE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
#[value(rename_all = "lowercase")]
pub enum ApprovalSurface {
    /// Auto-detect the most native surface (tmux -> PTY terminal -> Hyprland floating -> browser).
    #[default]
    Auto,
    /// In-process inline PTY drawer (interactive `hyp run` only).
    Terminal,
    /// Centered `tmux display-popup` running `hyperion prompt`.
    Tmux,
    /// Floating centered mini-terminal on Hyprland running `hyperion prompt`.
    Floating,
    /// Frameless browser popup (`--app=<url>`) or OS URL opener.
    Browser,
    /// Never spawn any approval popup or overlay.
    None,
}

/// Concrete approval surface after resolving [`ApprovalSurface::Auto`] against the runtime
/// environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedSurface {
    Terminal,
    Tmux,
    Floating,
    Browser,
    None,
}

impl ResolvedSurface {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Terminal => "terminal",
            Self::Tmux => "tmux",
            Self::Floating => "floating",
            Self::Browser => "browser",
            Self::None => "none",
        }
    }
}

/// Snapshot of runtime environment capabilities used for pure, unit-testable surface resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SurfaceContext {
    pub no_popup: bool,
    pub in_tmux: bool,
    pub supports_pty_overlay: bool,
    /// True when executing inside a non-interactive ADE/agent tool runner (e.g. T3 Code,
    /// Antigravity, Cursor) whose shell allocates a hidden PTY and handles approvals natively
    /// via MCP/composer cards rather than external popups or PTY overlays.
    pub inside_ade_runner: bool,
    pub hyprland: bool,
    pub has_terminal_emulator: bool,
    pub has_graphical_session: bool,
}

impl SurfaceContext {
    /// Probes the current process environment to build a [`SurfaceContext`].
    pub fn detect(no_popup_flag: bool, supports_pty_overlay: bool) -> Self {
        let path_var = std::env::var_os("PATH");
        Self::detect_with(
            no_popup_flag,
            supports_pty_overlay,
            |key| std::env::var(key).ok(),
            |bin| find_executable_in_path(bin, path_var.as_deref()),
            std::env::consts::OS,
        )
    }

    pub fn detect_with<E, P>(
        no_popup_flag: bool,
        supports_pty_overlay: bool,
        env_var: E,
        mut find_in_path: P,
        target_os: &str,
    ) -> Self
    where
        E: Fn(&str) -> Option<String>,
        P: FnMut(&str) -> bool,
    {
        let no_popup = no_popup_flag || env_var(NO_POPUP_ENV).as_deref().is_some_and(is_truthy);
        let in_tmux = env_var("TMUX").is_some_and(|v| !v.trim().is_empty());
        let inside_ade_runner = [
            "T3CODE_CLI_PATH",
            "T3_ACP_MCP_ENDPOINT",
            "ANTIGRAVITY_AGENT",
            "CURSOR_AGENT",
        ]
        .iter()
        .any(|key| env_var(key).is_some_and(|v| !v.trim().is_empty()));
        let hyprland = target_os == "linux"
            && env_var("HYPRLAND_INSTANCE_SIGNATURE").is_some_and(|v| !v.trim().is_empty());
        let has_terminal_emulator =
            hyprland && FLOATING_TERMINAL_BINS.iter().any(|bin| find_in_path(bin));
        let has_graphical_session = match target_os {
            "linux" => {
                env_var("DISPLAY").is_some_and(|v| !v.is_empty())
                    || env_var("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
            }
            "macos" => true,
            _ => false,
        };

        Self {
            no_popup,
            in_tmux,
            supports_pty_overlay,
            inside_ade_runner,
            hyprland,
            has_terminal_emulator,
            has_graphical_session,
        }
    }
}

/// Resolves the active approval surface given a user preference and detected environment.
pub fn resolve_surface(requested: ApprovalSurface, ctx: &SurfaceContext) -> ResolvedSurface {
    if ctx.no_popup || requested == ApprovalSurface::None {
        return ResolvedSurface::None;
    }

    match requested {
        ApprovalSurface::None => ResolvedSurface::None,
        ApprovalSurface::Terminal => {
            if ctx.supports_pty_overlay {
                ResolvedSurface::Terminal
            } else {
                ResolvedSurface::None
            }
        }
        ApprovalSurface::Tmux => ResolvedSurface::Tmux,
        ApprovalSurface::Floating => ResolvedSurface::Floating,
        ApprovalSurface::Browser => ResolvedSurface::Browser,
        ApprovalSurface::Auto => {
            if ctx.inside_ade_runner {
                // Inside T3 Code / Antigravity / Cursor tool runners, stay silent so the host
                // ADE handles approval natively in its composer/MCP UI without external popups.
                ResolvedSurface::None
            } else if ctx.in_tmux {
                ResolvedSurface::Tmux
            } else if ctx.supports_pty_overlay {
                ResolvedSurface::Terminal
            } else if ctx.hyprland && ctx.has_terminal_emulator {
                ResolvedSurface::Floating
            } else if ctx.has_graphical_session {
                ResolvedSurface::Browser
            } else {
                ResolvedSurface::None
            }
        }
    }
}

/// Parameters required to build an external prompt command (`tmux`, `floating`, or `browser`).
#[derive(Debug, Clone, Copy)]
pub struct SurfaceCommandInput<'a> {
    pub hyperion_bin: &'a str,
    pub escalation_id: &'a str,
    pub control_url: &'a str,
    pub token_file: Option<&'a Path>,
    pub browser_url: &'a str,
    /// Width of the invoking terminal; tmux refuses a popup wider than its client.
    pub columns: usize,
}

/// Resolves the external program + arguments to spawn for `surface`, or `None` if no external
/// process should be spawned (for `Terminal`, `None`, or unavailable tools).
///
/// SECURITY: Never embeds raw capability tokens in `argv` for `tmux` or `floating` surfaces;
/// instead passes `--token-file <0600-path>` which `hyperion prompt` unlinks immediately on read.
pub fn resolve_surface_command(
    surface: ResolvedSurface,
    input: &SurfaceCommandInput<'_>,
) -> Option<(String, Vec<String>)> {
    let path_var = std::env::var_os("PATH");
    resolve_surface_command_with(
        surface,
        input,
        |key| std::env::var(key).ok(),
        |bin| find_executable_in_path(bin, path_var.as_deref()),
        std::env::consts::OS,
    )
}

pub fn resolve_surface_command_with<E, P>(
    surface: ResolvedSurface,
    input: &SurfaceCommandInput<'_>,
    env_var: E,
    mut find_in_path: P,
    target_os: &str,
) -> Option<(String, Vec<String>)>
where
    E: Fn(&str) -> Option<String>,
    P: FnMut(&str) -> bool,
{
    match surface {
        ResolvedSurface::None | ResolvedSurface::Terminal => None,
        ResolvedSurface::Tmux => {
            let token_file = input.token_file?;
            let token_file_str = token_file.to_string_lossy().into_owned();
            Some((
                "tmux".to_owned(),
                vec![
                    "display-popup".to_owned(),
                    "-E".to_owned(),
                    "-w".to_owned(),
                    input.columns.min(70).to_string(),
                    "-h".to_owned(),
                    "18".to_owned(),
                    "-T".to_owned(),
                    " hyperion ".to_owned(),
                    input.hyperion_bin.to_owned(),
                    "prompt".to_owned(),
                    input.escalation_id.to_owned(),
                    "--url".to_owned(),
                    input.control_url.to_owned(),
                    "--token-file".to_owned(),
                    token_file_str,
                ],
            ))
        }
        ResolvedSurface::Floating => {
            let token_file = input.token_file?;
            let terminal = FLOATING_TERMINAL_BINS
                .iter()
                .copied()
                .find(|bin| find_in_path(bin))?;
            let prompt_cmd = build_floating_terminal_exec_string(
                terminal,
                input.hyperion_bin,
                input.escalation_id,
                input.control_url,
                token_file,
            );
            Some((
                "hyprctl".to_owned(),
                vec![
                    "dispatch".to_owned(),
                    "exec".to_owned(),
                    format!("[float; center; size 600 380] {prompt_cmd}"),
                ],
            ))
        }
        ResolvedSurface::Browser => {
            resolve_popup_command_with(input.browser_url, env_var, find_in_path, target_os)
        }
    }
}

fn build_floating_terminal_exec_string(
    terminal: &str,
    hyperion_bin: &str,
    escalation_id: &str,
    control_url: &str,
    token_file: &Path,
) -> String {
    let prompt_args = format!(
        "{} prompt {} --url {} --token-file {}",
        shell_quote(hyperion_bin),
        shell_quote(escalation_id),
        shell_quote(control_url),
        shell_quote(&token_file.to_string_lossy()),
    );
    match terminal {
        "ghostty" | "alacritty" => format!("{terminal} -e {prompt_args}"),
        "foot" => format!("foot -- {prompt_args}"),
        "kitty" => format!("kitty {prompt_args}"),
        other => format!("{other} -e {prompt_args}"),
    }
}

fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_' | b':'))
    {
        return s.to_owned();
    }
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Best-effort, fail-safe dispatcher for external approval surfaces (`tmux`, `floating`,
/// `browser`). Writes a `0600` ephemeral token file in `<data_dir>/tmp/` when spawning
/// `hyperion prompt` so tokens never appear on process `argv`. Returns whether a launcher
/// process was started (not whether the operator can see it).
pub fn dispatch_external_surface(
    surface: ResolvedSurface,
    data_dir: &Path,
    escalation_id: &str,
    control_url: &str,
    capability_token: Option<&str>,
    browser_url: &str,
) -> bool {
    if matches!(surface, ResolvedSurface::None | ResolvedSurface::Terminal) {
        return false;
    }

    let token_file = match surface {
        ResolvedSurface::Tmux | ResolvedSurface::Floating => {
            let Some(token) = capability_token else {
                return false;
            };
            match write_ephemeral_token_file(data_dir, token) {
                Ok(path) => Some(path),
                Err(_) => return false,
            }
        }
        ResolvedSurface::Browser | ResolvedSurface::Terminal | ResolvedSurface::None => None,
    };

    let hyperion_bin = std::env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(ToOwned::to_owned))
        .unwrap_or_else(|| "hyperion".to_owned());

    let input = SurfaceCommandInput {
        hyperion_bin: &hyperion_bin,
        escalation_id,
        control_url,
        token_file: token_file.as_deref(),
        browser_url,
        columns: crate::term::term_width(),
    };

    let spawned = resolve_surface_command(surface, &input)
        .is_some_and(|(program, args)| spawn_popup_command(&program, &args));
    if !spawned && let Some(path) = token_file {
        let _ = std::fs::remove_file(path);
    }
    spawned
}

/// Resolves the command and arguments to launch the desktop browser permission card for `url`, or
/// returns `None` when popups are disabled or no graphical desktop session is available.
pub fn resolve_popup_command(url: &str) -> Option<(String, Vec<String>)> {
    let path_var = std::env::var_os("PATH");
    resolve_popup_command_with(
        url,
        |key| std::env::var(key).ok(),
        |bin| find_executable_in_path(bin, path_var.as_deref()),
        std::env::consts::OS,
    )
}

/// Best-effort, fail-safe launcher for the desktop browser permission card popup.
pub fn open_permission_card(url: &str) {
    if let Some((program, args)) = resolve_popup_command(url) {
        let _ = spawn_popup_command(&program, &args);
    }
}

fn resolve_popup_command_with<E, P>(
    url: &str,
    env_var: E,
    mut find_in_path: P,
    target_os: &str,
) -> Option<(String, Vec<String>)>
where
    E: Fn(&str) -> Option<String>,
    P: FnMut(&str) -> bool,
{
    if url.is_empty() {
        return None;
    }

    if let Some(disabled) = env_var(NO_POPUP_ENV)
        && is_truthy(&disabled)
    {
        return None;
    }

    if target_os == "linux" {
        let has_display = env_var("DISPLAY").is_some_and(|v| !v.is_empty());
        let has_wayland = env_var("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
        if !has_display && !has_wayland {
            return None;
        }
    }

    if let Some(custom_bin) = env_var(POPUP_BIN_ENV) {
        let bin = custom_bin.trim();
        if !bin.is_empty() {
            let args = if is_chromium_like(bin) {
                chromium_app_args(url)
            } else {
                vec![url.to_owned()]
            };
            return Some((bin.to_owned(), args));
        }
    }

    match target_os {
        "linux" => {
            for candidate in LINUX_CHROMIUM_BINS {
                if find_in_path(candidate) {
                    return Some(((*candidate).to_owned(), chromium_app_args(url)));
                }
            }
            Some(("xdg-open".to_owned(), vec![url.to_owned()]))
        }
        "macos" => Some(("open".to_owned(), vec![url.to_owned()])),
        _ => None,
    }
}

fn is_truthy(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn is_chromium_like(bin: &str) -> bool {
    let basename = Path::new(bin)
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or(bin)
        .to_ascii_lowercase();
    basename.contains("chrom") || basename.contains("brave")
}

fn chromium_app_args(url: &str) -> Vec<String> {
    vec![
        format!("--app={url}"),
        POPUP_WINDOW_SIZE_ARG.to_owned(),
        POPUP_NEW_WINDOW_ARG.to_owned(),
    ]
}

fn find_executable_in_path(name: &str, path_var: Option<&OsStr>) -> bool {
    let Some(path_var) = path_var else {
        return false;
    };
    for dir in std::env::split_paths(path_var) {
        if is_executable_file(&dir.join(name)) {
            return true;
        }
    }
    false
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn spawn_popup_command(program: &str, args: &[String]) -> bool {
    if let Ok(mut child) = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        // Reap the child off the async runtime so zero zombie processes are left behind.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            drop(handle.spawn_blocking(move || {
                let _ = child.wait();
            }));
        } else {
            drop(std::thread::spawn(move || {
                let _ = child.wait();
            }));
        }
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    use super::*;

    const SAMPLE_URL: &str = "http://127.0.0.1:43120/escalate/esc_42?token=abc123";

    fn env_from<'a>(pairs: &[(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        let map: HashMap<&str, &str> = pairs.iter().copied().collect();
        move |k: &str| map.get(k).map(|v| (*v).to_owned())
    }

    #[test]
    fn resolve_surface_auto_detection_priority() {
        // 1. tmux wins over interactive TTY and Hyprland
        let tmux_ctx = SurfaceContext::detect_with(
            false,
            true,
            env_from(&[
                ("TMUX", "/tmp/tmux-1000/default,123,0"),
                ("HYPRLAND_INSTANCE_SIGNATURE", "sig"),
                ("WAYLAND_DISPLAY", "wayland-1"),
            ]),
            |bin| bin == "ghostty",
            "linux",
        );
        assert_eq!(
            resolve_surface(ApprovalSurface::Auto, &tmux_ctx),
            ResolvedSurface::Tmux
        );

        // 2. interactive PTY TTY wins when not inside tmux
        let tty_ctx = SurfaceContext::detect_with(
            false,
            true,
            env_from(&[
                ("HYPRLAND_INSTANCE_SIGNATURE", "sig"),
                ("WAYLAND_DISPLAY", "wayland-1"),
            ]),
            |bin| bin == "ghostty",
            "linux",
        );
        assert_eq!(
            resolve_surface(ApprovalSurface::Auto, &tty_ctx),
            ResolvedSurface::Terminal
        );

        // 3. detached Hyprland with terminal emulator picks Floating
        let hypr_ctx = SurfaceContext::detect_with(
            false,
            false,
            env_from(&[
                ("HYPRLAND_INSTANCE_SIGNATURE", "sig"),
                ("WAYLAND_DISPLAY", "wayland-1"),
            ]),
            |bin| bin == "ghostty",
            "linux",
        );
        assert_eq!(
            resolve_surface(ApprovalSurface::Auto, &hypr_ctx),
            ResolvedSurface::Floating
        );

        // 4. detached Linux desktop without Hyprland falls back to Browser
        let desktop_ctx = SurfaceContext::detect_with(
            false,
            false,
            env_from(&[("DISPLAY", ":0")]),
            |_| false,
            "linux",
        );
        assert_eq!(
            resolve_surface(ApprovalSurface::Auto, &desktop_ctx),
            ResolvedSurface::Browser
        );

        // 5. headless Linux without TTY or display resolves to None
        let headless_ctx =
            SurfaceContext::detect_with(false, false, env_from(&[]), |_| false, "linux");
        assert_eq!(
            resolve_surface(ApprovalSurface::Auto, &headless_ctx),
            ResolvedSurface::None
        );

        // 6. HYPERION_NO_POPUP=1 always disables popups even with explicit --surface
        let no_popup_ctx = SurfaceContext::detect_with(
            false,
            true,
            env_from(&[(NO_POPUP_ENV, "1"), ("TMUX", "1")]),
            |_| true,
            "linux",
        );
        assert_eq!(
            resolve_surface(ApprovalSurface::Tmux, &no_popup_ctx),
            ResolvedSurface::None
        );
        assert_eq!(
            resolve_surface(ApprovalSurface::Auto, &no_popup_ctx),
            ResolvedSurface::None
        );

        // 7. Explicit overrides work when not disabled
        assert_eq!(
            resolve_surface(ApprovalSurface::Browser, &tmux_ctx),
            ResolvedSurface::Browser
        );
        assert_eq!(
            resolve_surface(ApprovalSurface::None, &tmux_ctx),
            ResolvedSurface::None
        );
    }

    #[test]
    fn resolve_surface_commands_never_leak_token_in_argv() {
        let token_path = PathBuf::from("/home/user/.hyperion/tmp/prompt-deadbeef.tok");
        let input = SurfaceCommandInput {
            hyperion_bin: "/usr/local/bin/hyperion",
            escalation_id: "esc_42",
            control_url: "http://127.0.0.1:8788",
            token_file: Some(&token_path),
            browser_url: SAMPLE_URL,
            columns: 60,
        };

        let (tmux_bin, tmux_args) = resolve_surface_command_with(
            ResolvedSurface::Tmux,
            &input,
            env_from(&[]),
            |_| true,
            "linux",
        )
        .expect("tmux command");
        assert_eq!(tmux_bin, "tmux");
        assert_eq!(tmux_args[0], "display-popup");
        assert_eq!(&tmux_args[2..4], ["-w", "60"], "no wider than the terminal");
        assert!(tmux_args.contains(&"--token-file".to_owned()));
        assert!(tmux_args.contains(&token_path.to_string_lossy().into_owned()));
        assert!(
            !tmux_args.iter().any(|a| a.contains("abc123")),
            "raw token must never appear in tmux argv"
        );

        let (hypr_bin, hypr_args) = resolve_surface_command_with(
            ResolvedSurface::Floating,
            &input,
            env_from(&[("HYPRLAND_INSTANCE_SIGNATURE", "sig")]),
            |bin| bin == "ghostty",
            "linux",
        )
        .expect("floating command");
        assert_eq!(hypr_bin, "hyprctl");
        assert_eq!(hypr_args[0], "dispatch");
        assert_eq!(hypr_args[1], "exec");
        assert!(hypr_args[2].starts_with("[float; center; size 600 380] ghostty -e "));
        assert!(hypr_args[2].contains("--token-file"));
        assert!(
            !hypr_args[2].contains("abc123"),
            "raw token must never appear in hyprctl argv"
        );

        assert!(
            resolve_surface_command_with(
                ResolvedSurface::Terminal,
                &input,
                env_from(&[]),
                |_| true,
                "linux",
            )
            .is_none()
        );
    }

    #[test]
    fn disabled_when_no_popup_env_is_set() {
        let cmd = resolve_popup_command_with(
            SAMPLE_URL,
            env_from(&[(NO_POPUP_ENV, "1"), ("DISPLAY", ":0")]),
            |_| true,
            "linux",
        );
        assert!(cmd.is_none());

        let cmd_macos = resolve_popup_command_with(
            SAMPLE_URL,
            env_from(&[(NO_POPUP_ENV, "true")]),
            |_| true,
            "macos",
        );
        assert!(cmd_macos.is_none());
    }

    #[test]
    fn disabled_on_headless_linux_without_display_or_wayland() {
        let cmd = resolve_popup_command_with(SAMPLE_URL, env_from(&[]), |_| true, "linux");
        assert!(cmd.is_none());

        let empty = resolve_popup_command_with(
            SAMPLE_URL,
            env_from(&[("DISPLAY", ""), ("WAYLAND_DISPLAY", "")]),
            |_| true,
            "linux",
        );
        assert!(empty.is_none());
    }

    #[test]
    fn linux_picks_chromium_family_in_app_mode_or_falls_back_to_xdg_open() {
        let chromium = resolve_popup_command_with(
            SAMPLE_URL,
            env_from(&[("DISPLAY", ":0")]),
            |bin| bin == "chromium",
            "linux",
        );
        assert_eq!(
            chromium,
            Some((
                "chromium".to_owned(),
                vec![
                    format!("--app={SAMPLE_URL}"),
                    "--window-size=480,680".to_owned(),
                    "--new-window".to_owned(),
                ]
            ))
        );

        let fallback = resolve_popup_command_with(
            SAMPLE_URL,
            env_from(&[("DISPLAY", ":1")]),
            |_| false,
            "linux",
        );
        assert_eq!(
            fallback,
            Some(("xdg-open".to_owned(), vec![SAMPLE_URL.to_owned()]))
        );
    }

    #[test]
    fn macos_uses_open() {
        let cmd = resolve_popup_command_with(SAMPLE_URL, env_from(&[]), |_| false, "macos");
        assert_eq!(cmd, Some(("open".to_owned(), vec![SAMPLE_URL.to_owned()])));
    }

    #[test]
    fn custom_popup_bin_passes_url_or_chromium_app_flags() {
        let plain = resolve_popup_command_with(
            SAMPLE_URL,
            env_from(&[("DISPLAY", ":0"), (POPUP_BIN_ENV, "/usr/local/bin/firefox")]),
            |_| false,
            "linux",
        );
        assert_eq!(
            plain,
            Some((
                "/usr/local/bin/firefox".to_owned(),
                vec![SAMPLE_URL.to_owned()]
            ))
        );

        let custom_chrome = resolve_popup_command_with(
            SAMPLE_URL,
            env_from(&[
                ("DISPLAY", ":0"),
                (POPUP_BIN_ENV, "/opt/custom/google-chrome-canary"),
            ]),
            |_| false,
            "linux",
        );
        assert_eq!(
            custom_chrome,
            Some((
                "/opt/custom/google-chrome-canary".to_owned(),
                vec![
                    format!("--app={SAMPLE_URL}"),
                    "--window-size=480,680".to_owned(),
                    "--new-window".to_owned(),
                ]
            ))
        );
    }

    #[cfg(unix)]
    fn write_executable_script(path: &Path, body: &str) {
        let mut staging = path.as_os_str().to_owned();
        staging.push(".body");
        let staging = PathBuf::from(staging);
        std::fs::write(&staging, body).expect("write script body");
        let status = Command::new("install")
            .args(["-m", "755"])
            .arg(&staging)
            .arg(path)
            .status()
            .expect("run install");
        assert!(status.success(), "install script to {}", path.display());
        std::fs::remove_file(&staging).expect("remove staging script");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn spawn_popup_invokes_fake_bin_with_url_and_reaps_process() {
        let temp = tempfile::tempdir().expect("tempdir");
        let args_file = temp.path().join("args.txt");
        let pid_file = temp.path().join("pid.txt");
        let fake_bin = temp.path().join("fake-popup.sh");

        write_executable_script(
            &fake_bin,
            &format!(
                "#!/bin/sh\n\
                 echo $$ > '{}'\n\
                 printf '%s\\n' \"$@\" > '{}'\n",
                pid_file.display(),
                args_file.display()
            ),
        );

        let bin_str = fake_bin.to_string_lossy().into_owned();
        let (program, args) = resolve_popup_command_with(
            SAMPLE_URL,
            env_from(&[("DISPLAY", ":0"), (POPUP_BIN_ENV, &bin_str)]),
            |_| false,
            "linux",
        )
        .expect("resolved custom popup bin");

        assert!(spawn_popup_command(&program, &args));

        let deadline = Instant::now() + Duration::from_secs(5);
        while !args_file.exists() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(args_file.exists(), "fake popup script did not write args");

        let recorded_args = std::fs::read_to_string(&args_file).expect("read args");
        assert_eq!(recorded_args.trim(), SAMPLE_URL);

        let pid = std::fs::read_to_string(&pid_file)
            .expect("read pid")
            .trim()
            .to_owned();
        let reap_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let alive = Command::new("kill")
                .args(["-0", &pid])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .expect("kill -0");
            if !alive.success() {
                break;
            }
            assert!(
                Instant::now() < reap_deadline,
                "popup child pid {pid} was not reaped in time"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}
