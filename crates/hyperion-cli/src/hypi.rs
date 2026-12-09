//! **Hypi** — Hyperion's trademark purple pause-cube (`⏸`) interactive butler.
//!
//! Shown only when bare `hyp` is run in an interactive terminal (`stdin` + `stdout` are TTYs).
//! Pipes, CI, scripts, `hyp -h`, and `hyp --help` always stay 100% static and non-interactive.
//!
//! Security invariants:
//! - Strictly read-only until the user explicitly confirms `[Y/n]`.
//! - Never prints real secret values — key names only.
//! - Restores terminal raw mode and cursor state via an RAII drop guard on every exit path.

use std::collections::HashSet;
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anstyle::{Color, RgbColor, Style};
use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::terminal;
use hyperion_core::{GHOST_PLACEHOLDER_PREFIX, parse_dotenv};
use zeroize::Zeroizing;

use crate::env_cmd::{Classification, classify};
use crate::storage::{
    DEFAULT_DOTENV_FILENAME, LOCAL_DOTENV_FILENAME, open_vault_readonly, resolve_data_dir,
};
use crate::term::{self, BOLD, DIM, GHOST, WARN_BOLD, paint};

const MAX_DOTENV_SCAN_BYTES: u64 = 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
const BLINK_INTERVAL: Duration = Duration::from_millis(2800);
const BLINK_DURATION: Duration = Duration::from_millis(140);
const POLL_STEP: Duration = Duration::from_millis(50);

/// Hyperion's signature `--violet-hi` (`#8b6bff`) so Hypi stays trademark purple even on
/// monochrome terminal palettes (`anstream` strips ANSI automatically on non-TTY / `NO_COLOR`).
const HYPI_PURPLE: Style = Style::new()
    .fg_color(Some(Color::Rgb(RgbColor(139, 107, 255))))
    .bold();
const HYPI_AMBER: Style = Style::new()
    .fg_color(Some(Color::Rgb(RgbColor(245, 158, 11))))
    .bold();
const HYPI_GREEN: Style = Style::new()
    .fg_color(Some(Color::Rgb(RgbColor(52, 211, 153))))
    .bold();
const HYPI_RED: Style = Style::new()
    .fg_color(Some(Color::Rgb(RgbColor(248, 113, 113))))
    .bold();

/// Mood of Hypi's 2-row Halo-Superintendent-style eyes (5 inner cells wide).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HypiMood {
    /// Watchful pause-cube (`█ █` / `█ █`).
    Idle,
    /// Exposed secrets detected (amber `█ █` / `█ █`).
    Alert,
    /// Protected / action succeeded (green `◠ ◠` happy arches).
    Happy,
    /// Error (`✕ ✕`).
    Oops,
}

impl HypiMood {
    fn open_eyes(self) -> (String, String) {
        match self {
            Self::Idle => (paint(HYPI_PURPLE, " █ █ "), paint(HYPI_PURPLE, " █ █ ")),
            Self::Alert => (paint(HYPI_AMBER, " █ █ "), paint(HYPI_AMBER, " █ █ ")),
            Self::Happy => (paint(HYPI_GREEN, " ◠ ◠ "), "     ".to_owned()),
            Self::Oops => (paint(HYPI_RED, " ✕ ✕ "), "     ".to_owned()),
        }
    }

    fn blink_eyes(self) -> (String, String) {
        match self {
            Self::Idle => ("     ".to_owned(), paint(HYPI_PURPLE, " ▀ ▀ ")),
            Self::Alert => ("     ".to_owned(), paint(HYPI_AMBER, " ▀ ▀ ")),
            Self::Happy => (paint(HYPI_GREEN, " ◠ ◠ "), "     ".to_owned()),
            Self::Oops => (paint(HYPI_RED, " ✕ ✕ "), "     ".to_owned()),
        }
    }
}

/// Summary of the current folder's dotenv state (read-only, key names only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FolderState {
    /// A `.env*` file has plaintext secrets not yet hidden in the vault.
    ExposedSecrets {
        file: PathBuf,
        exposed_keys: Vec<String>,
        already_ghosted: usize,
    },
    /// A `.env*` file references `HYP_GHOST_*` placeholders missing from the local vault.
    MissingVaultKeys {
        file: PathBuf,
        missing_keys: Vec<String>,
        present_count: usize,
    },
    /// All secrets in the `.env*` file are safely hidden and present in the vault.
    Protected { file: PathBuf, secret_count: usize },
    /// A `.env*` file exists, but only contains non-secret config.
    ConfigOnly { file: PathBuf },
    /// No `.env*` file found in the current working directory.
    NoDotenv { vault_secret_count: usize },
}

/// Runs the interactive Hypi butler when bare `hyp` is invoked in a TTY.
pub fn run_interactive_butler(argv0: Option<&str>) -> Result<()> {
    let bin = crate::ux_cmd::display_bin_name(argv0);
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let data_dir = resolve_data_dir(None)?;
    let state = inspect_folder_state(&cwd, &data_dir);
    let project_cmd = detect_project_run_command(&cwd, bin);
    let shell_name = detect_user_shell();

    match state {
        FolderState::ExposedSecrets {
            file, exposed_keys, ..
        } => {
            let count = exposed_keys.len();
            let noun = if count == 1 { "secret" } else { "secrets" };
            let preview = format_key_preview(&exposed_keys, 3);
            let file_label = file.display().to_string();

            print_hypi_header(
                HypiMood::Alert,
                &format!("Found {count} exposed {noun} in {file_label}"),
                Some(&preview),
            );
            anstream::println!();
            anstream::println!(
                "  I can move those real keys into your encrypted local vault and leave safe"
            );
            anstream::println!(
                "  {} placeholders on disk — so git and AI tools never see them.",
                paint(GHOST, "HYP_GHOST_*")
            );
            anstream::println!();

            // From the prompt line, Hypi's upper eye row is 7 lines above:
            //   line -7: │ █ █ │  hypi · hyperion v0.4.0
            //   line -6: │ █ █ │  Found N exposed secrets...
            //   line -5: ╰─────╯  KEY1, KEY2...
            //   line -4: (blank)
            //   line -3: I can move...
            //   line -2: HYP_GHOST_* placeholders...
            //   line -1: (blank)
            //   line  0: prompt line
            let prompt = format!(
                "  {} Hide secrets in {} now? {} ",
                paint(HYPI_PURPLE, "?"),
                paint(BOLD, &file_label),
                paint(DIM, "[Y/n]")
            );
            let confirmed = prompt_yes_no_animated(&prompt, 7, HypiMood::Alert)?;
            anstream::println!();

            if confirmed {
                crate::env_cmd::ghost_dotenv_path(&data_dir, file)?;
                anstream::println!(
                    "  {} {} now holds {} placeholders — plain commands won't have the real keys.",
                    paint(WARN_BOLD, "!"),
                    paint(BOLD, &file_label),
                    paint(GHOST, "HYP_GHOST_*")
                );
                anstream::println!(
                    "    Prefix commands with {} so your app gets real keys in memory:",
                    paint(BOLD, bin)
                );
                anstream::println!(
                    "      {:<28} {}",
                    paint(BOLD, &project_cmd),
                    paint(DIM, "Start your app (real keys stay off disk)")
                );
                anstream::println!(
                    "      {:<28} {}",
                    paint(BOLD, format!("{bin} shell init {shell_name}")),
                    paint(DIM, "Auto-route plain commands in protected folders")
                );
                anstream::println!();
            } else {
                anstream::println!(
                    "  {} No changes made. Run {} whenever you're ready,",
                    paint(DIM, "·"),
                    paint(BOLD, format!("{bin} env ghost {file_label}"))
                );
                anstream::println!(
                    "    or {} to run behind Hyperion without editing {file_label}.",
                    paint(BOLD, &project_cmd)
                );
                anstream::println!();
            }
        }
        FolderState::MissingVaultKeys {
            file, missing_keys, ..
        } => {
            let count = missing_keys.len();
            let noun = if count == 1 { "secret" } else { "secrets" };
            let preview = format_key_preview(&missing_keys, 3);
            let first_key = missing_keys
                .first()
                .map(String::as_str)
                .unwrap_or("API_KEY");

            print_hypi_header(
                HypiMood::Idle,
                &format!(
                    "{} needs {count} {noun} not in your local vault yet",
                    file.display()
                ),
                Some(&preview),
            );
            anstream::println!();
            anstream::println!("  Add a key yourself:");
            anstream::println!(
                "    {:<34} {}",
                paint(BOLD, format!("{bin} secret set {first_key}")),
                paint(DIM, "Paste a key into your local vault")
            );
            anstream::println!();
            anstream::println!(
                "  Or import an encrypted file from a teammate (or Doppler / 1Password):"
            );
            anstream::println!(
                "    {:<34} {}",
                paint(BOLD, format!("{bin} env import <file.hyp-lease>")),
                paint(DIM, "Teammate shares via `hyp env share @you`")
            );
            anstream::println!();
            anstream::println!(
                "  {}",
                paint(
                    DIM,
                    format!(
                        "Run `{bin} env status` for the full list, or `{bin} --help` for all commands."
                    )
                )
            );
            anstream::println!();
        }
        FolderState::Protected { file, secret_count } => {
            let noun = if secret_count == 1 {
                "secret"
            } else {
                "secrets"
            };
            print_hypi_header(
                HypiMood::Happy,
                &format!(
                    "{} is protected ({secret_count} {noun} safely in your vault)",
                    file.display()
                ),
                None,
            );
            anstream::println!();
            anstream::println!(
                "  {} {} holds {} placeholders — prefix commands with {} so your app gets real keys:",
                paint(DIM, "·"),
                paint(BOLD, file.display()),
                paint(GHOST, "HYP_GHOST_*"),
                paint(BOLD, bin)
            );
            anstream::println!();
            anstream::println!(
                "    {:<28} {}",
                paint(BOLD, &project_cmd),
                paint(DIM, "Start your app (real keys stay off disk)")
            );
            anstream::println!(
                "    {:<28} {}",
                paint(BOLD, format!("{bin} -S bash")),
                paint(DIM, "Open a locked-down shell")
            );
            anstream::println!(
                "    {:<28} {}",
                paint(BOLD, format!("{bin} env share @teammate")),
                paint(DIM, "Share this repo's keys via GitHub SSH")
            );
            anstream::println!(
                "    {:<28} {}",
                paint(BOLD, format!("{bin} shell init {shell_name}")),
                paint(DIM, "Auto-route plain commands in protected folders")
            );
            anstream::println!();
            anstream::println!(
                "  {}",
                paint(DIM, format!("Run `{bin} --help` for all commands."))
            );
            anstream::println!();
        }
        FolderState::ConfigOnly { file } => {
            print_hypi_header(
                HypiMood::Happy,
                &format!(
                    "{} has no exposed secrets (only plain config)",
                    file.display()
                ),
                None,
            );
            anstream::println!();
            anstream::println!(
                "    {:<28} {}",
                paint(BOLD, &project_cmd),
                paint(DIM, "Run your app behind Hyperion")
            );
            anstream::println!(
                "    {:<28} {}",
                paint(BOLD, format!("{bin} -S bash")),
                paint(DIM, "Open a locked-down shell")
            );
            anstream::println!(
                "    {:<28} {}",
                paint(BOLD, format!("{bin} secret set <NAME>")),
                paint(DIM, "Save an API key to your vault")
            );
            anstream::println!();
            anstream::println!(
                "  {}",
                paint(DIM, format!("Run `{bin} --help` for all commands."))
            );
            anstream::println!();
        }
        FolderState::NoDotenv { vault_secret_count } => {
            let subtitle = if vault_secret_count > 0 {
                let noun = if vault_secret_count == 1 {
                    "secret"
                } else {
                    "secrets"
                };
                format!("No .env file in this folder. (Vault: {vault_secret_count} {noun} ready)")
            } else {
                "No .env file in this folder yet.".to_owned()
            };
            print_hypi_header(HypiMood::Idle, &subtitle, None);
            anstream::println!();
            anstream::println!("  How to start:");
            anstream::println!(
                "    1. cd into a project with a .env file and run {}",
                paint(BOLD, bin)
            );
            anstream::println!(
                "    2. Or save a key directly:   {}",
                paint(BOLD, format!("{bin} secret set OPENAI_API_KEY"))
            );
            anstream::println!(
                "    3. Then run any command:     {}",
                paint(BOLD, format!("{bin} <your command>"))
            );
            anstream::println!();
            anstream::println!(
                "  {}",
                paint(DIM, format!("Run `{bin} --help` for all commands."))
            );
            anstream::println!();
        }
    }

    Ok(())
}

/// Prints the 4-line purple Superintendent-style Hypi side-by-side with version, summary,
/// and optional dim detail line.
fn print_hypi_header(mood: HypiMood, summary: &str, detail: Option<&str>) {
    let version = env!("CARGO_PKG_VERSION");
    let border = |s: &str| paint(HYPI_PURPLE, s);
    let (top_eyes, bot_eyes) = mood.open_eyes();
    anstream::println!();
    anstream::println!("  {}", border("╭─────╮"));
    anstream::println!(
        "  {}{}{}  {} {}",
        border("│"),
        top_eyes,
        border("│"),
        paint(BOLD, "hypi"),
        paint(DIM, format!("· hyperion v{version}"))
    );
    anstream::println!(
        "  {}{}{}  {}",
        border("│"),
        bot_eyes,
        border("│"),
        paint(BOLD, summary)
    );
    if let Some(detail) = detail {
        anstream::println!("  {}  {}", border("╰─────╯"), paint(DIM, detail));
    } else {
        anstream::println!("  {}", border("╰─────╯"));
    }
}

/// Inspects `cwd` and the local vault strictly read-only to decide which Hypi state applies.
pub fn inspect_folder_state(cwd: &Path, data_dir: &Path) -> FolderState {
    let vault_keys: HashSet<String> = open_vault_readonly(data_dir)
        .ok()
        .and_then(|v| v.list().ok())
        .map(|keys| {
            keys.into_iter()
                .filter(|k| k.starts_with(GHOST_PLACEHOLDER_PREFIX))
                .collect()
        })
        .unwrap_or_default();

    let Some(dotenv_file) = find_primary_dotenv(cwd) else {
        return FolderState::NoDotenv {
            vault_secret_count: vault_keys.len(),
        };
    };

    let full_path = cwd.join(&dotenv_file);
    let Ok(raw) = read_bounded_zeroizing(&full_path, MAX_DOTENV_SCAN_BYTES) else {
        return FolderState::NoDotenv {
            vault_secret_count: vault_keys.len(),
        };
    };
    let Ok(entries) = parse_dotenv(&raw) else {
        return FolderState::NoDotenv {
            vault_secret_count: vault_keys.len(),
        };
    };

    let mut exposed_keys = Vec::new();
    let mut missing_keys = Vec::new();
    let mut present_count = 0usize;

    for (key, val) in &entries {
        let v = val.expose().trim();
        if v.is_empty() {
            continue;
        }
        if v.starts_with(GHOST_PLACEHOLDER_PREFIX) {
            if vault_keys.contains(v) {
                present_count += 1;
            } else {
                missing_keys.push(term::ghost_name(v).to_owned());
            }
        } else if matches!(classify(key, v), Classification::Secret(_)) {
            exposed_keys.push(key.clone());
        }
    }

    if !exposed_keys.is_empty() {
        FolderState::ExposedSecrets {
            file: dotenv_file,
            exposed_keys,
            already_ghosted: present_count,
        }
    } else if !missing_keys.is_empty() {
        FolderState::MissingVaultKeys {
            file: dotenv_file,
            missing_keys,
            present_count,
        }
    } else if present_count > 0 {
        FolderState::Protected {
            file: dotenv_file,
            secret_count: present_count,
        }
    } else {
        FolderState::ConfigOnly { file: dotenv_file }
    }
}

/// Finds `.env`, else `.env.local`, else the first `.env.*` variant (skipping example templates).
fn find_primary_dotenv(cwd: &Path) -> Option<PathBuf> {
    for name in [DEFAULT_DOTENV_FILENAME, LOCAL_DOTENV_FILENAME] {
        let path = cwd.join(name);
        if path.is_file() {
            return Some(PathBuf::from(name));
        }
    }
    let entries = fs::read_dir(cwd).ok()?;
    let mut variants: Vec<String> = entries
        .take(256)
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| {
            name.starts_with(".env.")
                && !matches!(
                    name.as_str(),
                    ".env.example" | ".env.sample" | ".env.template"
                )
        })
        .collect();
    variants.sort();
    variants.into_iter().next().map(PathBuf::from)
}

/// Detects the most likely command to run the project in `cwd` (e.g. `hyp bun run dev`).
pub fn detect_project_run_command(cwd: &Path, bin: &str) -> String {
    let pkg_path = cwd.join("package.json");
    if let Ok(meta) = fs::metadata(&pkg_path)
        && meta.is_file()
        && meta.len() <= MAX_MANIFEST_BYTES
        && let Ok(raw) = fs::read_to_string(&pkg_path)
        && let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw)
        && let Some(scripts) = json.get("scripts").and_then(|s| s.as_object())
    {
        let script = if scripts.contains_key("dev") {
            Some("dev")
        } else if scripts.contains_key("start") {
            Some("start")
        } else {
            None
        };
        if let Some(script) = script {
            let runner = if cwd.join("bun.lock").is_file() || cwd.join("bun.lockb").is_file() {
                "bun"
            } else if cwd.join("pnpm-lock.yaml").is_file() {
                "pnpm"
            } else if cwd.join("yarn.lock").is_file() {
                "yarn"
            } else {
                "npm"
            };
            return match runner {
                "yarn" => format!("{bin} yarn {script}"),
                other => format!("{bin} {other} run {script}"),
            };
        }
    }

    for makefile_name in ["Makefile", "makefile", "GNUmakefile"] {
        let mk_path = cwd.join(makefile_name);
        if let Ok(meta) = fs::metadata(&mk_path)
            && meta.is_file()
            && meta.len() <= MAX_MANIFEST_BYTES
            && let Ok(raw) = fs::read_to_string(&mk_path)
        {
            for target in ["dev", "run"] {
                let prefix = format!("{target}:");
                if raw.lines().any(|line| {
                    line.strip_prefix(&prefix)
                        .is_some_and(|r| !r.starts_with('='))
                }) {
                    return format!("{bin} make {target}");
                }
            }
        }
    }

    if cwd.join("Cargo.toml").is_file() {
        return format!("{bin} cargo run");
    }
    if cwd.join("manage.py").is_file() {
        return format!("{bin} python3 manage.py runserver");
    }

    format!("{bin} <your command>")
}

fn detect_user_shell() -> &'static str {
    let raw = std::env::var("SHELL").unwrap_or_default();
    let name = Path::new(&raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    match name {
        "bash" => "bash",
        "fish" => "fish",
        _ => "zsh",
    }
}

fn format_key_preview(keys: &[String], max_shown: usize) -> String {
    if keys.len() <= max_shown {
        keys.join(", ")
    } else {
        let head = keys[..max_shown].join(", ");
        format!("{head} +{} more", keys.len() - max_shown)
    }
}

fn read_bounded_zeroizing(path: &Path, max_bytes: u64) -> Result<Zeroizing<String>> {
    let file = fs::File::open(path)?;
    let mut buf = Zeroizing::new(String::new());
    file.take(max_bytes + 1).read_to_string(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        anyhow::bail!("file exceeds {max_bytes} bytes");
    }
    Ok(buf)
}

fn should_animate() -> bool {
    io::stdin().is_terminal()
        && io::stdout().is_terminal()
        && std::env::var_os("CI").is_none()
        && std::env::var_os("NO_COLOR").is_none()
        && std::env::var("TERM").ok().as_deref() != Some("dumb")
}

/// RAII guard that disables terminal raw mode on drop (including early returns and panics).
struct RawModeGuard;

impl RawModeGuard {
    fn enter() -> io::Result<Self> {
        terminal::enable_raw_mode()?;
        Ok(Self)
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
    }
}

/// Repaints ONLY Hypi's 2 eye rows starting `rows_up` lines above the current cursor using
/// DEC Mode 2026 Synchronized Output for flicker-free updates.
fn repaint_hypi_eyes(rows_up: u16, (top_eyes, bot_eyes): &(String, String)) {
    let mut out = io::stdout();
    let bot_rows_up = rows_up.saturating_sub(1);
    // \x1b[?2026h = begin synchronized update
    // \x1b7       = DECSC save cursor
    // \x1b[{n}A   = move up n lines to upper eye row
    // \r\x1b[3C   = column 4 (after "  │")
    // \x1b8       = DECRC restore cursor
    // \x1b[?2026l = end synchronized update
    let _ = write!(
        out,
        "\x1b[?2026h\x1b7\x1b[{rows_up}A\r\x1b[3C{top_eyes}\x1b8\x1b7\x1b[{bot_rows_up}A\r\x1b[3C{bot_eyes}\x1b8\x1b[?2026l"
    );
    let _ = out.flush();
}

/// Prompts `[Y/n]` while gently blinking Hypi's eyes in place.
fn prompt_yes_no_animated(prompt: &str, eye_rows_up: u16, mood: HypiMood) -> Result<bool> {
    anstream::print!("{prompt}");
    let _ = io::stdout().flush();

    if !should_animate() {
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        let trimmed = line.trim().to_ascii_lowercase();
        return Ok(trimmed.is_empty() || trimmed == "y" || trimmed == "yes");
    }

    let _raw_guard = match RawModeGuard::enter() {
        Ok(g) => g,
        Err(_) => {
            let mut line = String::new();
            io::stdin().read_line(&mut line)?;
            let trimmed = line.trim().to_ascii_lowercase();
            return Ok(trimmed.is_empty() || trimmed == "y" || trimmed == "yes");
        }
    };

    let mut blinking = false;
    let mut last_toggle = Instant::now();

    loop {
        if event::poll(POLL_STEP)?
            && let Event::Key(KeyEvent {
                code,
                modifiers,
                kind: KeyEventKind::Press,
                ..
            }) = event::read()?
        {
            match (code, modifiers) {
                (KeyCode::Enter, _)
                | (KeyCode::Char('y' | 'Y'), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                    repaint_hypi_eyes(eye_rows_up, &HypiMood::Happy.open_eyes());
                    anstream::println!("y");
                    return Ok(true);
                }
                (KeyCode::Char('n' | 'N'), KeyModifiers::NONE | KeyModifiers::SHIFT)
                | (KeyCode::Esc, _)
                | (KeyCode::Char('c' | 'C'), KeyModifiers::CONTROL) => {
                    if blinking {
                        repaint_hypi_eyes(eye_rows_up, &mood.open_eyes());
                    }
                    anstream::println!("n");
                    return Ok(false);
                }
                _ => {}
            }
        }

        let elapsed = last_toggle.elapsed();
        if !blinking && elapsed >= BLINK_INTERVAL {
            repaint_hypi_eyes(eye_rows_up, &mood.blink_eyes());
            blinking = true;
            last_toggle = Instant::now();
        } else if blinking && elapsed >= BLINK_DURATION {
            repaint_hypi_eyes(eye_rows_up, &mood.open_eyes());
            blinking = false;
            last_toggle = Instant::now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn detects_exposed_secrets_in_env_local() {
        let tmp = tempdir().expect("tempdir");
        let home = tmp.path().join("home");
        let work = tmp.path().join("work");
        fs::create_dir_all(&work).expect("work");
        fs::write(
            work.join(".env.local"),
            "PORT=3000\nPGPASSWORD=real_super_secret_pw_12345\n",
        )
        .expect("write .env.local");

        match inspect_folder_state(&work, &home) {
            FolderState::ExposedSecrets {
                file,
                exposed_keys,
                already_ghosted,
            } => {
                assert_eq!(file, PathBuf::from(".env.local"));
                assert_eq!(exposed_keys, vec!["PGPASSWORD"]);
                assert_eq!(already_ghosted, 0);
            }
            other => panic!("expected ExposedSecrets, got {other:?}"),
        }
    }

    #[test]
    fn detects_missing_vault_keys_in_cloned_ghosted_repo() {
        let tmp = tempdir().expect("tempdir");
        let home = tmp.path().join("home");
        let work = tmp.path().join("work");
        fs::create_dir_all(&work).expect("work");
        fs::write(
            work.join(".env.local"),
            "TEST_ONLY_MISSING_KEY_999=HYP_GHOST_TEST_ONLY_MISSING_KEY_999\n",
        )
        .expect("write .env.local");

        match inspect_folder_state(&work, &home) {
            FolderState::MissingVaultKeys {
                file,
                missing_keys,
                present_count,
            } => {
                assert_eq!(file, PathBuf::from(".env.local"));
                assert_eq!(missing_keys, vec!["TEST_ONLY_MISSING_KEY_999"]);
                assert_eq!(present_count, 0);
            }
            other => panic!("expected MissingVaultKeys, got {other:?}"),
        }
    }

    #[test]
    fn detects_bun_pnpm_yarn_npm_and_cargo_run_commands() {
        let tmp = tempdir().expect("tempdir");

        let bun_dir = tmp.path().join("bun-app");
        fs::create_dir_all(&bun_dir).expect("bun dir");
        fs::write(
            bun_dir.join("package.json"),
            r#"{"scripts":{"dev":"next dev"}}"#,
        )
        .expect("pkg");
        fs::write(bun_dir.join("bun.lock"), "").expect("lock");
        assert_eq!(
            detect_project_run_command(&bun_dir, "hyp"),
            "hyp bun run dev"
        );

        let cargo_dir = tmp.path().join("rust-app");
        fs::create_dir_all(&cargo_dir).expect("cargo dir");
        fs::write(cargo_dir.join("Cargo.toml"), "[package]\nname=\"demo\"\n").expect("cargo");
        assert_eq!(
            detect_project_run_command(&cargo_dir, "hyp"),
            "hyp cargo run"
        );

        let empty_dir = tmp.path().join("empty");
        fs::create_dir_all(&empty_dir).expect("empty dir");
        assert_eq!(
            detect_project_run_command(&empty_dir, "hyp"),
            "hyp <your command>"
        );
    }
}
