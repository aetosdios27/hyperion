//! **Hypi** — Hyperion's trademark purple circular-faced interactive butler, modelled on the
//! Halo 3: ODST Superintendent's ring and big expressive eyes.
//!
//! Shown only when bare `hyp` is run in an interactive terminal (`stdin` + `stdout` are TTYs).
//! Pipes, CI, scripts, `hyp -h`, and `hyp --help` always stay 100% static and non-interactive.
//!
//! Security invariants:
//! - Strictly read-only until the user explicitly confirms `[Y/n]`.
//! - Never prints real secret values — key names only.
//! - Restores terminal raw mode and cursor state via an RAII drop guard on every exit path.

use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anstyle::{Color, RgbColor, Style};
use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::terminal;
use hyperion_core::GHOST_PLACEHOLDER_PREFIX;
use zeroize::Zeroizing;

use crate::dotenv::{
    LookupFailure, SourceLine, VarProblem, auto_dotenv, lookup_failure, run_prefix,
    scan_assignments, variant_dotenvs,
};
use crate::env_cmd::DotenvLineKind;
use crate::storage::{open_vault_readonly, resolve_data_dir};
use crate::term::{BOLD, DIM, GHOST, WARN_BOLD, paint};

const MAX_DOTENV_SCAN_BYTES: u64 = 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
const BLINK_INTERVAL: Duration = Duration::from_millis(2800);
const BLINK_DURATION: Duration = Duration::from_millis(140);
const POLL_STEP: Duration = Duration::from_millis(50);
/// Lines printed between the header's last row and the `[Y/n]` prompt in the exposed-secrets
/// flow: blank, two explanation lines, blank.
const ALERT_LINES_AFTER_HEADER: u16 = 4;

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

// ---------------------------------------------------------------------------------------------
// Face art — Halo 3: ODST "Superintendent" (Virgil) circular face, drawn in Braille.
//
// The face is a 7-row x 14-column Braille grid. A Braille cell is 2x4 dots and a terminal cell is
// ~1:2 (w:h), so every dot is square: 14 cols x 2 dots = 28 dots wide, 7 rows x 4 dots = 28 dots
// tall. The ring is therefore a true circle, not an ellipse.
//
// The outer ring never changes; only the "eye band" (rows 2..=4, interior columns 1..=12) does.
// Eye-band cells never share a Braille cell with ring dots, so each can be coloured independently
// and blink repaints touch only the interior of those 3 rows.
// ---------------------------------------------------------------------------------------------

/// Face height in terminal rows.
const FACE_ROWS: usize = 7;
/// Face width in terminal columns (every glyph is a width-1 Braille cell or a plain space).
#[cfg(test)]
const FACE_WIDTH: usize = 14;
/// Leading spaces before the face on every header line.
const FACE_INDENT: usize = 2;
/// First face row (0-based) that contains eye pixels.
const EYE_BAND_START: usize = 2;
/// Number of face rows that contain eye pixels.
const EYE_BAND_ROWS: usize = 3;
/// Interior columns of the eye band (between the two ring-edge cells).
#[cfg(test)]
const EYE_BAND_WIDTH: usize = FACE_WIDTH - 2;
/// Face row (0-based) that carries the `hypi · hyperion vX` title; summary and detail follow.
const TITLE_ROW: usize = 2;

/// Static ring rows above the eye band.
const RING_TOP: [&str; EYE_BAND_START] = ["  ⢀⡴⠒⠋⠉⠉⠙⠒⢦⡀  ", "⢀⡴⠁        ⠈⢦⡀"];
/// Left/right ring-edge cells of each eye-band row.
const RING_EDGES: [(&str, &str); EYE_BAND_ROWS] = [("⡼", "⢧"), ("⡇", "⢸"), ("⢳", "⡞")];
/// Static ring rows below the eye band.
const RING_BOTTOM: [&str; FACE_ROWS - EYE_BAND_START - EYE_BAND_ROWS] =
    ["⠈⠳⡀        ⢀⠞⠁", "  ⠈⠳⠤⣄⣀⣀⣠⠤⠞⠁  "];

/// One of the six faces on the Superintendent sheet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HypiExpression {
    /// Two big round eyes.
    Idle,
    /// Two flat lines.
    Blink,
    /// Inward-slanted worried eyes (inner ends raised).
    Worried,
    /// Left eye round, right eye half-lidded.
    Curious,
    /// Inward-angled intense eyes (inner ends lowered).
    Fierce,
    /// Two relaxed half-lidded eyes.
    Chill,
}

impl HypiExpression {
    /// Every expression, in sheet order.
    pub const ALL: [Self; 6] = [
        Self::Idle,
        Self::Blink,
        Self::Worried,
        Self::Curious,
        Self::Fierce,
        Self::Chill,
    ];

    /// Eye pixels for the 3 eye-band rows, each exactly [`EYE_BAND_WIDTH`] columns.
    const fn eye_band(self) -> [&'static str; EYE_BAND_ROWS] {
        match self {
            Self::Idle => [" ⣠⣤⣤⡀  ⢀⣤⣤⣄ ", " ⣿⣿⣿⣿  ⣿⣿⣿⣿ ", " ⠙⠛⠛⠁  ⠈⠛⠛⠋ "],
            Self::Blink => ["            ", " ⠤⠤⠤⠤  ⠤⠤⠤⠤ ", "            "],
            Self::Worried => ["            ", " ⣀⣤⣶⣿  ⣿⣶⣤⣀ ", " ⠙⠛⠛⠁  ⠈⠛⠛⠋ "],
            Self::Curious => [" ⣠⣤⣤⡀       ", " ⣿⣿⣿⣿  ⣤⣤⣤⣤ ", " ⠙⠛⠛⠁  ⠈⠛⠛⠋ "],
            Self::Fierce => ["            ", " ⣿⣶⣄⡀  ⢀⣠⣶⣿ ", " ⠙⠛⠛⠁  ⠈⠛⠛⠋ "],
            Self::Chill => ["            ", " ⣤⣤⣤⣤  ⣤⣤⣤⣤ ", " ⠙⠛⠛⠁  ⠈⠛⠛⠋ "],
        }
    }

    /// The whole face as plain (uncoloured) rows; used for layout checks and previews.
    pub fn plain_rows(self) -> [String; FACE_ROWS] {
        let band = self.eye_band();
        std::array::from_fn(|row| match row {
            r if r < EYE_BAND_START => RING_TOP[r].to_owned(),
            r if r < EYE_BAND_START + EYE_BAND_ROWS => {
                let i = r - EYE_BAND_START;
                format!("{}{}{}", RING_EDGES[i].0, band[i], RING_EDGES[i].1)
            }
            r => RING_BOTTOM[r - EYE_BAND_START - EYE_BAND_ROWS].to_owned(),
        })
    }

    /// The whole face with a violet ring and `eye_style` eyes.
    fn painted_rows(self, eye_style: Style) -> [String; FACE_ROWS] {
        let band = self.eye_band();
        std::array::from_fn(|row| match row {
            r if r < EYE_BAND_START => paint(HYPI_PURPLE, RING_TOP[r]),
            r if r < EYE_BAND_START + EYE_BAND_ROWS => {
                let i = r - EYE_BAND_START;
                format!(
                    "{}{}{}",
                    paint(HYPI_PURPLE, RING_EDGES[i].0),
                    paint(eye_style, band[i]),
                    paint(HYPI_PURPLE, RING_EDGES[i].1)
                )
            }
            r => paint(HYPI_PURPLE, RING_BOTTOM[r - EYE_BAND_START - EYE_BAND_ROWS]),
        })
    }
}

/// An expression plus the colour its eyes are painted in.
#[derive(Debug, Clone, Copy)]
struct HypiEyes {
    expression: HypiExpression,
    style: Style,
}

/// Mood of Hypi's face; each maps to one expression on the Superintendent sheet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HypiMood {
    /// Watchful and neutral (violet round eyes).
    Idle,
    /// Exposed secrets detected (amber worried eyes).
    Alert,
    /// Something is missing — vault keys or a `.env` (violet, one eye half-lidded).
    Curious,
    /// Protected / action succeeded (emerald relaxed half-lidded eyes).
    Happy,
    /// Error / denied (red fierce eyes; locked in, never blinks).
    Oops,
}

impl HypiMood {
    fn open_expression(self) -> HypiExpression {
        match self {
            Self::Idle => HypiExpression::Idle,
            Self::Alert => HypiExpression::Worried,
            Self::Curious => HypiExpression::Curious,
            Self::Happy => HypiExpression::Chill,
            Self::Oops => HypiExpression::Fierce,
        }
    }

    fn eye_style(self) -> Style {
        match self {
            Self::Idle | Self::Curious => HYPI_PURPLE,
            Self::Alert => HYPI_AMBER,
            Self::Happy => HYPI_GREEN,
            Self::Oops => HYPI_RED,
        }
    }

    fn open_eyes(self) -> HypiEyes {
        HypiEyes {
            expression: self.open_expression(),
            style: self.eye_style(),
        }
    }

    fn blink_eyes(self) -> HypiEyes {
        let expression = match self {
            Self::Oops => HypiExpression::Fierce,
            _ => HypiExpression::Blink,
        };
        HypiEyes {
            expression,
            style: self.eye_style(),
        }
    }

    fn face_rows(self) -> [String; FACE_ROWS] {
        self.open_expression().painted_rows(self.eye_style())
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
        problems: Vec<VarProblem>,
    },
    /// A `.env*` file references `HYP_GHOST_*` secrets the vault cannot supply (missing,
    /// expired, or unreadable).
    UnresolvedSecrets {
        file: PathBuf,
        problems: Vec<VarProblem>,
        present_count: usize,
    },
    /// A `.env*` file exists but cannot be read or parsed.
    BrokenDotenv { file: PathBuf, reason: String },
    /// All secrets in the `.env*` file are safely hidden and present in the vault.
    Protected { file: PathBuf, secret_count: usize },
    /// A `.env*` file exists, but only contains non-secret config.
    ConfigOnly { file: PathBuf },
    /// No `.env*` file found in the current working directory.
    NoDotenv {
        vault_secret_count: usize,
        vault_error: Option<String>,
    },
}

impl FolderState {
    /// The dotenv file this state describes.
    fn file(&self) -> Option<&Path> {
        match self {
            Self::ExposedSecrets { file, .. }
            | Self::UnresolvedSecrets { file, .. }
            | Self::BrokenDotenv { file, .. }
            | Self::Protected { file, .. }
            | Self::ConfigOnly { file } => Some(file),
            Self::NoDotenv { .. } => None,
        }
    }
}

/// Runs the interactive Hypi butler when bare `hyp` is invoked in a TTY.
pub fn run_interactive_butler(argv0: Option<&str>) -> Result<()> {
    let bin = crate::ux_cmd::display_bin_name(argv0);
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let data_dir = resolve_data_dir(None)?;
    let state = inspect_folder_state(&cwd, &data_dir);
    // `.env.<name>` files only load with `--env-file`, so every suggested command carries it.
    let hyp = state
        .file()
        .map_or_else(|| bin.to_owned(), |file| run_prefix(bin, &cwd, file));
    let auto_loads = hyp == bin;
    let project_cmd = detect_project_run_command(&cwd, &hyp);
    let shell_name = detect_user_shell();
    let other_variants: Vec<String> = variant_dotenvs(&cwd)
        .into_iter()
        .filter(|name| state.file() != Some(Path::new(name)))
        .collect();

    match state {
        FolderState::ExposedSecrets {
            file,
            exposed_keys,
            problems,
            ..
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

            // Lines printed after the header and before the prompt line (see below).
            // From the prompt line, Hypi's top face row is `FACE_ROWS + ALERT_LINES_AFTER_HEADER`
            // lines up:
            //   line -11: face row 0 (ring top)
            //   ...        face rows 1..=6 (title on row 2, summary row 3, detail row 4)
            //   line  -5: face row 6 (ring bottom)
            //   line  -4: (blank)
            //   line  -3: I can move...
            //   line  -2: HYP_GHOST_* placeholders...
            //   line  -1: (blank)
            //   line   0: prompt line
            let prompt = format!(
                "  {} Hide secrets in {} now? {} ",
                paint(HYPI_PURPLE, "?"),
                paint(BOLD, &file_label),
                paint(DIM, "[Y/n]")
            );
            let confirmed = prompt_yes_no_animated(
                &prompt,
                hypi_face_rows_up(ALERT_LINES_AFTER_HEADER),
                HypiMood::Alert,
            )?;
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
                    paint(BOLD, &hyp)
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
            print_problems(&problems);
        }
        FolderState::UnresolvedSecrets { file, problems, .. } => {
            let count = problems.len();
            let noun = if count == 1 { "variable" } else { "variables" };
            let names: Vec<String> = problems.iter().map(|p| p.key.clone()).collect();

            print_hypi_header(
                HypiMood::Curious,
                &format!("{count} {noun} in {} will not work", file.display()),
                Some(&format_key_preview(&names, 3)),
            );
            anstream::println!();
            print_problems(&problems);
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
                        "Run `{bin} env status {}` for the full list, or `{bin} --help` for all commands.",
                        file.display()
                    )
                )
            );
            anstream::println!();
        }
        FolderState::BrokenDotenv { file, reason } => {
            print_hypi_header(
                HypiMood::Oops,
                &format!("I can't load {}", file.display()),
                None,
            );
            anstream::println!();
            anstream::println!("  {} {reason}", paint(WARN_BOLD, "!"));
            anstream::println!();
            anstream::println!(
                "  {}",
                paint(
                    DIM,
                    format!(
                        "Fix it, then run `{bin}` again. Until then none of its variables load."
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
                paint(BOLD, &hyp)
            );
            anstream::println!();
            anstream::println!(
                "    {:<28} {}",
                paint(BOLD, &project_cmd),
                paint(DIM, "Start your app (real keys stay off disk)")
            );
            anstream::println!(
                "    {:<28} {}",
                paint(BOLD, format!("{hyp} -S bash")),
                paint(DIM, "Open a locked-down shell")
            );
            if auto_loads {
                anstream::println!(
                    "    {:<28} {}",
                    paint(BOLD, format!("{bin} env share @teammate")),
                    paint(DIM, "Share this repo's keys via GitHub SSH")
                );
            }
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
                paint(BOLD, format!("{hyp} -S bash")),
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
        FolderState::NoDotenv {
            vault_secret_count,
            vault_error,
        } => {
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
            print_hypi_header(HypiMood::Curious, &subtitle, None);
            anstream::println!();
            if let Some(reason) = vault_error {
                anstream::println!(
                    "  {} could not read your vault ({reason}) · try {bin} doctor",
                    paint(WARN_BOLD, "!")
                );
                anstream::println!();
            }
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

    if let Some(first) = other_variants.first() {
        anstream::println!(
            "  {}",
            paint(
                DIM,
                format!(
                    "Also here: {} · use one with `{bin} --env-file {first} <command>`",
                    other_variants.join(", ")
                )
            )
        );
        anstream::println!();
    }

    Ok(())
}

/// One line per variable that will not resolve, each followed by its fix.
fn print_problems(problems: &[VarProblem]) {
    if problems.is_empty() {
        return;
    }
    for problem in problems {
        anstream::println!("  {} {problem}", paint(WARN_BOLD, "!"));
        anstream::println!("    {}", paint(DIM, format!("fix: {}", problem.remedy())));
    }
    anstream::println!();
}

/// Builds the [`FACE_ROWS`] header lines: the circular face side-by-side with the title,
/// summary, and optional dim detail line.
fn hypi_header_lines(
    mood: HypiMood,
    summary: &str,
    detail: Option<&str>,
    version: &str,
) -> Vec<String> {
    let indent = " ".repeat(FACE_INDENT);
    mood.face_rows()
        .into_iter()
        .enumerate()
        .map(|(row, face)| {
            let text = match row.checked_sub(TITLE_ROW) {
                Some(0) => Some(format!(
                    "{} {}",
                    paint(BOLD, "hypi"),
                    paint(DIM, format!("· hyperion v{version}"))
                )),
                Some(1) => Some(paint(BOLD, summary)),
                Some(2) => detail.map(|d| paint(DIM, d)),
                _ => None,
            };
            match text {
                Some(text) => format!("{indent}{face}  {text}"),
                None => format!("{indent}{face}"),
            }
        })
        .collect()
}

/// Prints the 7-row circular Superintendent-style Hypi side-by-side with version, summary,
/// and optional dim detail line (preceded by one blank line).
fn print_hypi_header(mood: HypiMood, summary: &str, detail: Option<&str>) {
    anstream::println!();
    for line in hypi_header_lines(mood, summary, detail, env!("CARGO_PKG_VERSION")) {
        anstream::println!("{line}");
    }
}

/// Inspects `cwd` and the local vault strictly read-only to decide which Hypi state applies.
///
/// Looks at the file `hyp run` would load, else the first `.env.<name>` variant.
pub fn inspect_folder_state(cwd: &Path, data_dir: &Path) -> FolderState {
    let vault = open_vault_readonly(data_dir).map_err(|err| format!("{err:#}"));

    let primary = auto_dotenv(cwd)
        .map(PathBuf::from)
        .or_else(|| variant_dotenvs(cwd).into_iter().next().map(PathBuf::from));
    let Some(file) = primary else {
        let listed = vault.and_then(|v| {
            v.list()
                .map_err(|err| format!("could not list secrets: {err}"))
        });
        let (vault_secret_count, vault_error) = match listed {
            Ok(keys) => (
                keys.iter()
                    .filter(|k| k.starts_with(GHOST_PLACEHOLDER_PREFIX))
                    .count(),
                None,
            ),
            Err(reason) => (0, Some(reason)),
        };
        return FolderState::NoDotenv {
            vault_secret_count,
            vault_error,
        };
    };

    let entries = read_bounded_zeroizing(&cwd.join(&file), MAX_DOTENV_SCAN_BYTES)
        .map_err(|err| format!("{}: {err}", file.display()))
        .and_then(|raw| scan_assignments(&file, &raw));
    let entries = match entries {
        Ok(entries) => entries,
        Err(reason) => return FolderState::BrokenDotenv { file, reason },
    };

    let mut exposed_keys = Vec::new();
    let mut problems = Vec::new();
    let mut present_count = 0usize;

    for entry in entries {
        match entry.kind {
            // Only the assignment that wins at launch needs its secret to resolve.
            DotenvLineKind::Ghosted(_) if entry.overridden => {}
            DotenvLineKind::Ghosted(placeholder) => {
                let failure = match &vault {
                    Ok(vault) => lookup_failure(vault.as_ref(), &placeholder),
                    Err(reason) => Some(LookupFailure::Unreadable(reason.clone())),
                };
                match failure {
                    None => present_count += 1,
                    Some(failure) => problems.push(VarProblem {
                        key: entry.key,
                        source: Some(SourceLine {
                            file: file.clone(),
                            line: entry.line,
                        }),
                        placeholder,
                        failure,
                    }),
                }
            }
            DotenvLineKind::Plaintext(class) if class.is_secret() => {
                if !exposed_keys.contains(&entry.key) {
                    exposed_keys.push(entry.key);
                }
            }
            DotenvLineKind::Plaintext(_) => {}
        }
    }

    if !exposed_keys.is_empty() {
        FolderState::ExposedSecrets {
            file,
            exposed_keys,
            already_ghosted: present_count,
            problems,
        }
    } else if !problems.is_empty() {
        FolderState::UnresolvedSecrets {
            file,
            problems,
            present_count,
        }
    } else if present_count > 0 {
        FolderState::Protected {
            file,
            secret_count: present_count,
        }
    } else {
        FolderState::ConfigOnly { file }
    }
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

fn rows_u16(n: usize) -> u16 {
    u16::try_from(n).unwrap_or(u16::MAX)
}

/// Lines from the prompt line up to face row 0, given `lines_after_header` printed after the
/// header's last face row.
fn hypi_face_rows_up(lines_after_header: u16) -> u16 {
    rows_u16(FACE_ROWS).saturating_add(lines_after_header)
}

/// Builds the DEC Mode 2026 synchronized repaint of the 3 eye-band rows.
///
/// `rows_up` is the distance (in lines) from the cursor to face row 0, so face row `r` is
/// `rows_up - r` lines above the cursor. Returns `None` when the face is not that far above
/// the cursor (nothing safe to repaint).
fn hypi_repaint_sequence(rows_up: u16, eyes: HypiEyes) -> Option<String> {
    if rows_up < rows_u16(FACE_ROWS) {
        return None;
    }
    let band = eyes.expression.eye_band();
    // Column of the first interior cell: indent + 1 ring-edge cell.
    let col = FACE_INDENT + 1;
    // \x1b[?2026h = begin synchronized update
    // \x1b7       = DECSC save cursor            (per row)
    // \x1b[{n}A   = move up n lines to face row  (per row)
    // \r\x1b[{c}C = column `c` (first interior cell, after indent + ring edge)
    // \x1b8       = DECRC restore cursor         (per row, so the cursor never drifts)
    // \x1b[?2026l = end synchronized update
    let mut seq = String::from("\x1b[?2026h");
    for (i, row) in band.iter().enumerate() {
        let up = rows_up - rows_u16(EYE_BAND_START + i);
        let cells = paint(eyes.style, row);
        seq.push_str(&format!("\x1b7\x1b[{up}A\r\x1b[{col}C{cells}\x1b8"));
    }
    seq.push_str("\x1b[?2026l");
    Some(seq)
}

/// Repaints ONLY Hypi's 3 eye-band rows (interior cells, never the ring) starting `rows_up`
/// lines above the current cursor using DEC Mode 2026 Synchronized Output.
fn repaint_hypi_eyes(rows_up: u16, eyes: HypiEyes) {
    // If the face has scrolled out of the visible screen the cursor-up would clamp to row 0 and
    // overwrite the wrong line, so skip the repaint entirely.
    let fits = terminal::size().is_ok_and(|(_, rows)| rows > rows_up);
    if !fits {
        return;
    }
    let Some(seq) = hypi_repaint_sequence(rows_up, eyes) else {
        return;
    };
    let mut out = io::stdout();
    let _ = out.write_all(seq.as_bytes());
    let _ = out.flush();
}

/// Prompts `[Y/n]` while gently blinking Hypi's eyes in place. `eye_rows_up` is the distance in
/// lines from the prompt line up to Hypi's top face row (see [`hypi_face_rows_up`]).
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
                    repaint_hypi_eyes(eye_rows_up, HypiMood::Happy.open_eyes());
                    anstream::println!("y");
                    return Ok(true);
                }
                (KeyCode::Char('n' | 'N'), KeyModifiers::NONE | KeyModifiers::SHIFT)
                | (KeyCode::Esc, _)
                | (KeyCode::Char('c' | 'C'), KeyModifiers::CONTROL) => {
                    if blinking {
                        repaint_hypi_eyes(eye_rows_up, mood.open_eyes());
                    }
                    anstream::println!("n");
                    return Ok(false);
                }
                _ => {}
            }
        }

        let elapsed = last_toggle.elapsed();
        if !blinking && elapsed >= BLINK_INTERVAL {
            repaint_hypi_eyes(eye_rows_up, mood.blink_eyes());
            blinking = true;
            last_toggle = Instant::now();
        } else if blinking && elapsed >= BLINK_DURATION {
            repaint_hypi_eyes(eye_rows_up, mood.open_eyes());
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
                problems,
            } => {
                assert!(problems.is_empty());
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
            FolderState::UnresolvedSecrets {
                file,
                problems,
                present_count,
            } => {
                assert_eq!(file, PathBuf::from(".env.local"));
                assert_eq!(
                    problems[0].to_string(),
                    "TEST_ONLY_MISSING_KEY_999 (.env.local:1): secret TEST_ONLY_MISSING_KEY_999 is not in the vault"
                );
                assert_eq!(present_count, 0);
            }
            other => panic!("expected MissingVaultKeys, got {other:?}"),
        }
    }

    #[test]
    fn reports_a_broken_dotenv_instead_of_calling_it_absent() {
        let tmp = tempdir().expect("tempdir");
        fs::write(
            tmp.path().join(".env.staging"),
            "PORT=3000\nAPI_KEY=\"sk_live_never_leak_me\n",
        )
        .expect("write");

        let state = inspect_folder_state(tmp.path(), &tmp.path().join("home"));
        assert_eq!(
            state,
            FolderState::BrokenDotenv {
                file: PathBuf::from(".env.staging"),
                reason: ".env.staging:2: unterminated \" quote at line 2 (variable API_KEY)"
                    .to_owned(),
            }
        );
    }

    #[test]
    fn detects_postgres_and_redis_uri_placeholders() {
        let tmp = tempdir().expect("tempdir");
        fs::write(
            tmp.path().join(".env"),
            concat!(
                "DATABASE_URL=postgres://hyp:HYP_GHOST_DATABASE_URL@127.0.0.1:5432/db\n",
                "REDIS_URL=redis://:HYP_GHOST_REDIS_URL@127.0.0.1:6379/0\n",
            ),
        )
        .expect("write .env");

        let state = inspect_folder_state(tmp.path(), &tmp.path().join("home"));
        assert!(
            matches!(
                state,
                FolderState::UnresolvedSecrets { .. } | FolderState::Protected { .. }
            ),
            "{state:?}"
        );
    }

    #[test]
    fn reports_plaintext_duplicate_even_when_last_assignment_is_ghosted() {
        let tmp = tempdir().expect("tempdir");
        fs::write(
            tmp.path().join(".env"),
            "API_KEY=real_secret\nAPI_KEY=HYP_GHOST_API_KEY\n",
        )
        .expect("write .env");

        let state = inspect_folder_state(tmp.path(), &tmp.path().join("home"));
        assert!(
            matches!(&state, FolderState::ExposedSecrets { exposed_keys, .. } if exposed_keys == &["API_KEY"]),
            "{state:?}"
        );
    }

    #[test]
    fn reports_only_env_key_for_malformed_placeholders() {
        let tmp = tempdir().expect("tempdir");
        fs::write(
            tmp.path().join(".env"),
            concat!(
                "FOO=HYP_GHOST_FOO secret_tail\n",
                "DATABASE_URL=postgres://hyp:HYP_GHOST_DATABASE_URL%20secret_tail@127.0.0.1:5432/db\n",
            ),
        )
        .expect("write .env");

        let state = inspect_folder_state(tmp.path(), &tmp.path().join("home"));
        assert!(
            matches!(&state, FolderState::ExposedSecrets { exposed_keys, .. } if exposed_keys == &["FOO", "DATABASE_URL"]),
            "{state:?}"
        );
        assert!(!format!("{state:?}").contains("secret_tail"));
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

    fn strip(s: &str) -> String {
        anstream::adapter::strip_str(s).to_string()
    }

    #[test]
    fn every_expression_has_identical_row_count_and_visual_width() {
        use unicode_width::UnicodeWidthStr;
        for expr in HypiExpression::ALL {
            let rows = expr.plain_rows();
            assert_eq!(rows.len(), FACE_ROWS, "{expr:?} row count");
            for (i, row) in rows.iter().enumerate() {
                assert_eq!(
                    UnicodeWidthStr::width(row.as_str()),
                    FACE_WIDTH,
                    "{expr:?} row {i} visual width"
                );
                assert_eq!(row.chars().count(), FACE_WIDTH, "{expr:?} row {i} cells");
            }
            for band in expr.eye_band() {
                assert_eq!(band.chars().count(), EYE_BAND_WIDTH, "{expr:?} band width");
            }
        }
    }

    #[test]
    fn ring_is_identical_across_expressions_outside_the_eye_band() {
        let reference = HypiExpression::Idle.plain_rows();
        for expr in HypiExpression::ALL {
            let rows = expr.plain_rows();
            for r in 0..FACE_ROWS {
                let in_band = (EYE_BAND_START..EYE_BAND_START + EYE_BAND_ROWS).contains(&r);
                if in_band {
                    let edges = |s: &str| {
                        let cs: Vec<char> = s.chars().collect();
                        (cs[0], cs[cs.len() - 1])
                    };
                    assert_eq!(edges(&rows[r]), edges(&reference[r]), "{expr:?} row {r}");
                } else {
                    assert_eq!(rows[r], reference[r], "{expr:?} row {r}");
                }
            }
        }
    }

    #[test]
    fn every_mood_header_has_face_rows_lines_with_text_beside_the_face() {
        for mood in [
            HypiMood::Idle,
            HypiMood::Alert,
            HypiMood::Curious,
            HypiMood::Happy,
            HypiMood::Oops,
        ] {
            let lines = hypi_header_lines(mood, "summary here", Some("KEY_A, KEY_B"), "9.9.9");
            assert_eq!(lines.len(), FACE_ROWS);
            let plain: Vec<String> = lines.iter().map(|l| strip(l)).collect();
            assert!(plain[TITLE_ROW].contains("hypi · hyperion v9.9.9"));
            assert!(plain[TITLE_ROW + 1].contains("summary here"));
            assert!(plain[TITLE_ROW + 2].contains("KEY_A, KEY_B"));
            for (i, line) in plain.iter().enumerate() {
                let face: String = line.chars().skip(FACE_INDENT).take(FACE_WIDTH).collect();
                assert_eq!(
                    face,
                    mood.open_expression().plain_rows()[i],
                    "{mood:?} row {i}"
                );
            }
        }
    }

    #[test]
    fn repaint_row_offsets_hit_exactly_the_eye_band_rows_of_the_printed_header() {
        // Simulate the exposed-secrets screen: header lines, then the lines before the prompt.
        let mood = HypiMood::Alert;
        let mut screen: Vec<String> = hypi_header_lines(mood, "found", None, "0.0.0")
            .iter()
            .map(|l| strip(l))
            .collect();
        for _ in 0..ALERT_LINES_AFTER_HEADER {
            screen.push(String::new());
        }
        let prompt_line = screen.len(); // cursor lives on this line
        let rows_up = hypi_face_rows_up(ALERT_LINES_AFTER_HEADER);
        assert_eq!(
            usize::from(rows_up),
            prompt_line,
            "face row 0 is line 0 of screen"
        );

        let eyes = mood.blink_eyes();
        let seq = hypi_repaint_sequence(rows_up, eyes).expect("sequence");
        let plain_seq = seq.clone();
        assert!(plain_seq.starts_with("\x1b[?2026h") && plain_seq.ends_with("\x1b[?2026l"));
        assert_eq!(plain_seq.matches("\x1b7").count(), EYE_BAND_ROWS);
        assert_eq!(
            plain_seq.matches("\x1b8").count(),
            EYE_BAND_ROWS,
            "balanced save/restore"
        );

        // Each `\x1b[{n}A` must land on face rows EYE_BAND_START.. in order, and the cells
        // written at column FACE_INDENT + 1 must sit between the ring-edge cells.
        let ups: Vec<usize> = seq
            .split("\x1b[")
            .filter_map(|chunk| {
                let (num, rest) = chunk.split_once('A')?;
                rest.starts_with("\r").then(|| num.parse().ok())?
            })
            .collect();
        assert_eq!(ups.len(), EYE_BAND_ROWS);
        for (i, up) in ups.iter().enumerate() {
            let target = prompt_line - up;
            assert_eq!(target, EYE_BAND_START + i, "band row {i} lands on face row");
            let chars: Vec<char> = screen[target].chars().collect();
            let before: String = chars[..FACE_INDENT + 1].iter().collect();
            assert_eq!(before.trim_start(), RING_EDGES[i].0, "left ring edge");
            assert_eq!(
                chars[FACE_INDENT + FACE_WIDTH - 1].to_string(),
                RING_EDGES[i].1
            );
        }
        assert!(hypi_repaint_sequence(rows_u16(FACE_ROWS) - 1, eyes).is_none());
    }

    #[test]
    fn blink_keeps_fierce_locked_in_and_other_moods_blink() {
        assert_eq!(
            HypiMood::Oops.blink_eyes().expression,
            HypiExpression::Fierce
        );
        for mood in [
            HypiMood::Idle,
            HypiMood::Alert,
            HypiMood::Curious,
            HypiMood::Happy,
        ] {
            assert_eq!(mood.blink_eyes().expression, HypiExpression::Blink);
        }
    }
}
