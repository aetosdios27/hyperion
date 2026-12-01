use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, bail};
use hyperion_core::{
    EnvFileError, SecretValue, SecretVault, env_key_to_ghost_placeholder, is_valid_placeholder,
};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use crate::cli::{EnvArgs, EnvCommand, EnvGhostArgs, EnvStatusArgs};
use crate::commands::ensure_initialized;
use crate::storage::open_vault;
use crate::term::{self, BOLD, DIM, ERR, GHOST, Hint, OK, WARN, paint};

// ---------------------------------------------------------------------------------------
// Smart secret classification
// ---------------------------------------------------------------------------------------

/// Smart-filter verdict for one plaintext `.env` assignment, carrying the one rule that
/// decided it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Classification {
    /// Looks like a credential: ghosted by default.
    Secret(SecretSignal),
    /// Looks like ordinary configuration: left as plaintext by default.
    Config(ConfigSignal),
}

impl Classification {
    pub fn is_secret(self) -> bool {
        matches!(self, Self::Secret(_))
    }
}

/// Why an assignment was classified as a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretSignal {
    /// The value starts with a known credential format (`sk_live_`, `ghp_`, `AKIA`, a PEM header).
    ValueFormat,
    /// The value is a URL with an embedded password (`scheme://user:pass@host`).
    UrlCredentials,
    /// The key name marks a credential (`*_TOKEN`, `*_SECRET`, `PASSWORD`, ...).
    KeyName,
}

/// Why an assignment was classified as non-secret configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigSignal {
    /// A well-known runtime setting (`PORT`, `NODE_ENV`, `RUST_LOG`, ...).
    KnownSetting,
    /// A client-bundled public prefix (`NEXT_PUBLIC_*`, `VITE_*`, `PUBLIC_*`).
    PublicPrefix,
    /// Neither the key name nor the value carries a secret signal.
    NoSecretSignal,
}

impl ConfigSignal {
    fn label(self) -> &'static str {
        match self {
            Self::KnownSetting => "known runtime setting",
            Self::PublicPrefix => "public client variable",
            Self::NoSecretSignal => "no secret signal in key or value",
        }
    }
}

/// What a classification rule inspects. Key matchers see the key uppercased; value matchers
/// see the parsed value exactly (case-sensitive).
enum Matcher {
    ValuePrefix(&'static [&'static str]),
    ValueUrlWithPassword,
    KeyExact(&'static [&'static str]),
    KeyPrefix(&'static [&'static str]),
    KeyContains(&'static [&'static str]),
}

impl Matcher {
    fn matches(&self, upper_key: &str, value: &str) -> bool {
        match self {
            Self::ValuePrefix(prefixes) => prefixes.iter().any(|p| value.starts_with(p)),
            Self::ValueUrlWithPassword => url_has_password(value),
            Self::KeyExact(keys) => keys.contains(&upper_key),
            Self::KeyPrefix(prefixes) => prefixes.iter().any(|p| upper_key.starts_with(p)),
            Self::KeyContains(needles) => needles.iter().any(|n| upper_key.contains(n)),
        }
    }
}

/// Smart classification rules, evaluated top to bottom: the first match decides, and an
/// assignment no rule matches is [`ConfigSignal::NoSecretSignal`]. Value rules run first so a
/// credential pasted into a public or config key (`NEXT_PUBLIC_FOO=sk_live_...`) is still
/// ghosted.
const RULES: &[(Matcher, Classification)] = &[
    (
        Matcher::ValuePrefix(&[
            "sk-",
            "sk_live_",
            "sk_test_",
            "rk_live_",
            "rk_test_",
            "pk_live_",
            "ghp_",
            "gho_",
            "ghs_",
            "ghu_",
            "github_pat_",
            "xoxb-",
            "xoxp-",
            "xoxa-",
            "re_",
            "AKIA",
            "ASIA",
            "AIza",
            "glpat-",
            "npm_",
            "pypi-",
            "hf_",
            "sbp_",
            "whsec_",
            "-----BEGIN ",
        ]),
        Classification::Secret(SecretSignal::ValueFormat),
    ),
    (
        Matcher::ValueUrlWithPassword,
        Classification::Secret(SecretSignal::UrlCredentials),
    ),
    (
        Matcher::KeyExact(&[
            "PORT",
            "HOST",
            "NODE_ENV",
            "APP_ENV",
            "RUST_LOG",
            "LOG_LEVEL",
            "DEBUG",
            "TZ",
            "LANG",
        ]),
        Classification::Config(ConfigSignal::KnownSetting),
    ),
    (
        Matcher::KeyPrefix(&["NEXT_PUBLIC_", "VITE_", "PUBLIC_"]),
        Classification::Config(ConfigSignal::PublicPrefix),
    ),
    (
        // `API_KEY` and `PRIVATE_KEY` are caught by `_KEY` below.
        Matcher::KeyExact(&["SECRET", "TOKEN", "PASSWORD", "AUTH"]),
        Classification::Secret(SecretSignal::KeyName),
    ),
    (
        // `_KEY` also covers `_API_KEY`, `_PRIVATE_KEY`, `_ACCESS_KEY` and `_SIGNING_KEY`;
        // `_PASS` covers `_PASSWORD`; `_CREDENTIAL` covers `_CREDENTIALS`.
        Matcher::KeyContains(&[
            "_KEY",
            "_SECRET",
            "_TOKEN",
            "_PASS",
            "_AUTH",
            "_CREDENTIAL",
            "_DSN",
            "_WEBHOOK",
            "APIKEY",
        ]),
        Classification::Secret(SecretSignal::KeyName),
    ),
];

/// Classifies one plaintext `key=value` assignment with the smart default [`RULES`].
pub fn classify(key: &str, value: &str) -> Classification {
    let upper_key = key.to_ascii_uppercase();
    RULES
        .iter()
        .find(|(matcher, _)| matcher.matches(&upper_key, value))
        .map_or(
            Classification::Config(ConfigSignal::NoSecretSignal),
            |(_, verdict)| *verdict,
        )
}

/// True if `value` is a URL whose authority embeds a non-empty password
/// (`scheme://user:pass@host` or `scheme://:pass@host`). The host may be empty, as in
/// Postgres unix-socket URLs (`postgresql://user:pass@/db?host=/run/postgresql`).
fn url_has_password(value: &str) -> bool {
    let Some((_, rest)) = value.split_once("://") else {
        return false;
    };
    let authority = rest.find(['/', '?', '#']).map_or(rest, |end| &rest[..end]);
    let Some((userinfo, _host)) = authority.rsplit_once('@') else {
        return false;
    };
    userinfo
        .split_once(':')
        .is_some_and(|(_, password)| !password.is_empty())
}

// ---------------------------------------------------------------------------------------
// --all / --only / --skip
// ---------------------------------------------------------------------------------------

/// Which plaintext assignments `hyp env ghost` rewrites.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum GhostFilter {
    /// Ghost assignments that [`classify`] as secrets.
    #[default]
    Smart,
    /// Ghost every non-empty plaintext assignment (`--all`).
    All,
    /// Ghost exactly these keys, whatever their classification (`--only`).
    Only(BTreeSet<String>),
    /// Smart filtering, but never ghost these keys (`--skip`).
    Skip(BTreeSet<String>),
}

impl GhostFilter {
    /// Builds the filter from `--all` / `--only` / `--skip`. Clap already rejects combined
    /// flags; this re-checks so library callers fail closed too.
    pub fn from_args(all: bool, only: &[String], skip: &[String]) -> Result<Self> {
        match (all, only.is_empty(), skip.is_empty()) {
            (false, true, true) => Ok(Self::Smart),
            (true, true, true) => Ok(Self::All),
            (false, false, true) => Ok(Self::Only(only.iter().cloned().collect())),
            (false, true, false) => Ok(Self::Skip(skip.iter().cloned().collect())),
            _ => bail!("--all, --only and --skip cannot be combined"),
        }
    }

    /// Why `key=value` stays plaintext, or `None` to ghost it.
    fn skip_reason(&self, key: &str, value: &str) -> Option<SkipReason> {
        match self {
            Self::All => None,
            Self::Only(keys) => (!keys.contains(key)).then_some(SkipReason::NotInOnly),
            Self::Skip(keys) if keys.contains(key) => Some(SkipReason::Excluded),
            Self::Smart | Self::Skip(_) => {
                (!classify(key, value).is_secret()).then_some(SkipReason::NonSecret)
            }
        }
    }

    /// The flag and keys the user named explicitly. Every one must be set in the file, so a
    /// typo fails closed instead of silently ghosting (or keeping) the wrong key.
    fn named_keys(&self) -> Option<(&'static str, &BTreeSet<String>)> {
        match self {
            Self::Only(keys) => Some(("--only", keys)),
            Self::Skip(keys) => Some(("--skip", keys)),
            Self::Smart | Self::All => None,
        }
    }
}

/// Why `hyp env ghost` left a plaintext assignment untouched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// Smart filtering classified it as non-secret configuration.
    NonSecret,
    /// Named in `--skip`.
    Excluded,
    /// Not named in `--only`.
    NotInOnly,
}

impl SkipReason {
    fn label(self) -> &'static str {
        match self {
            Self::NonSecret => "non-secret",
            Self::Excluded => "--skip",
            Self::NotInOnly => "not in --only",
        }
    }
}

// ---------------------------------------------------------------------------------------
// Plans and statuses
// ---------------------------------------------------------------------------------------

/// Outcome of a single `.env` assignment planned for `hyp env ghost`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GhostLineAction {
    /// Value was already a valid `HYP_GHOST_*` placeholder; left untouched.
    AlreadyGhosted { key: String, placeholder: String },
    /// Plaintext secret will be stored in the vault and rewritten to `placeholder`.
    Ghosted { key: String, placeholder: String },
    /// Plaintext value left untouched on disk and kept out of the vault.
    Skipped { key: String, reason: SkipReason },
}

impl GhostLineAction {
    fn key(&self) -> &str {
        match self {
            Self::AlreadyGhosted { key, .. }
            | Self::Ghosted { key, .. }
            | Self::Skipped { key, .. } => key,
        }
    }
}

/// Pure, side-effect-free transformation plan for a `.env` file.
pub struct GhostPlan {
    /// Rewritten `.env` file content (preserves comments, blank lines, `export `, key order).
    pub rewritten: String,
    /// Secrets to persist into the Hyperion vault (`(placeholder, secret)`).
    pub secrets_to_store: Vec<(String, SecretValue)>,
    /// Per-key transformation summary (never contains secret values).
    pub actions: Vec<GhostLineAction>,
    /// Whether the rewritten file differs from the original.
    pub changed: bool,
}

/// Per-outcome counts for a [`GhostPlan`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct GhostCounts {
    ghosted: usize,
    already: usize,
    skipped: usize,
}

impl GhostCounts {
    fn tally(actions: &[GhostLineAction]) -> Self {
        let mut counts = Self::default();
        for action in actions {
            match action {
                GhostLineAction::Ghosted { .. } => counts.ghosted += 1,
                GhostLineAction::AlreadyGhosted { .. } => counts.already += 1,
                GhostLineAction::Skipped { .. } => counts.skipped += 1,
            }
        }
        counts
    }
}

/// Vault status for a single key in a `.env` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvKeyStatus {
    /// Value is `HYP_GHOST_*` and the secret exists in the Hyperion vault.
    GhostedReady { key: String, placeholder: String },
    /// Value is `HYP_GHOST_*` but the secret is missing from the vault.
    GhostedMissing { key: String, placeholder: String },
    /// Plaintext value that [`classify`] flags as a secret.
    PlaintextExposed { key: String },
    /// Plaintext value that [`classify`] treats as non-secret configuration.
    Config { key: String, signal: ConfigSignal },
}

impl EnvKeyStatus {
    fn key(&self) -> &str {
        match self {
            Self::GhostedReady { key, .. }
            | Self::GhostedMissing { key, .. }
            | Self::PlaintextExposed { key }
            | Self::Config { key, .. } => key,
        }
    }

    fn label(&self) -> &'static str {
        match self {
            Self::GhostedReady { .. } => "ghosted (ready)",
            Self::GhostedMissing { .. } => "missing in vault",
            Self::PlaintextExposed { .. } => "plaintext (secret — exposed)",
            Self::Config { .. } => "config (non-secret)",
        }
    }
}

// ---------------------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------------------

/// Dispatches `hyperion env <subcommand>`.
pub fn cmd_env(data_dir: &Path, args: EnvArgs) -> Result<()> {
    match args.command {
        EnvCommand::Ghost(ghost_args) => cmd_env_ghost(data_dir, ghost_args),
        EnvCommand::Status(status_args) => cmd_env_status(data_dir, status_args),
    }
}

fn cmd_env_ghost(data_dir: &Path, args: EnvGhostArgs) -> Result<()> {
    // Reject symlinks before touching the vault or rewriting, so we never replace a symlink
    // with a regular file while leaving its target plaintext on disk.
    if let Ok(meta) = fs::symlink_metadata(&args.path)
        && meta.file_type().is_symlink()
    {
        return Err(Hint::new(
            format!(
                "refusing to ghost symlink '{}': pass the target file directly",
                args.path.display()
            ),
            "resolve the symlink target and run `hyp env ghost <target>` so no plaintext copy remains",
        )
        .into());
    }

    let filter = GhostFilter::from_args(args.all, &args.only, &args.skip)?;
    let raw = read_env_file(&args.path)?;
    let plan = plan_ghost_dotenv(&raw, &filter).with_context(|| {
        format!(
            "cannot ghost {} (no files or secrets were modified)",
            args.path.display()
        )
    })?;
    let counts = GhostCounts::tally(&plan.actions);

    if args.dry_run {
        print_ghost_report(&args.path, &plan.actions, counts, true);
        return Ok(());
    }

    if !plan.secrets_to_store.is_empty() {
        // Silently initialize ~/.hyperion only when there are real secrets to store.
        ensure_initialized(data_dir, false)?;

        // Hold an exclusive cross-process flock across the compare-and-store critical section
        // so concurrent `hyp env ghost` and `hyp secret set` processes cannot race.
        let _vault_lock = crate::storage::acquire_vault_lock(data_dir)?;
        let vault = open_vault(data_dir)?;

        // Fail closed before mutating the vault or file if any placeholder already holds a
        // different secret value (e.g. ghosting .env.staging then .env.production with the same key).
        for (placeholder, secret) in &plan.secrets_to_store {
            match vault.get(placeholder) {
                Ok(existing) if &existing != secret => {
                    return Err(Hint::new(
                        format!(
                            "refusing to overwrite existing vault secret {placeholder} with a different value"
                        ),
                        format!(
                            "update it explicitly with `hyp secret set {}` or use a distinct env key name",
                            term::ghost_name(placeholder)
                        ),
                    )
                    .into());
                }
                Ok(_) | Err(hyperion_core::VaultError::NotFound { .. }) => {}
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!("failed to check existing secret {placeholder} in vault")
                    });
                }
            }
        }

        for (placeholder, secret) in plan.secrets_to_store {
            vault
                .set(&placeholder, secret)
                .with_context(|| format!("failed to store secret {placeholder} in vault"))?;
        }
    }

    if plan.changed {
        atomic_write_preserving_perms(&args.path, plan.rewritten.as_bytes())?;
    }

    print_ghost_report(&args.path, &plan.actions, counts, false);
    Ok(())
}

fn cmd_env_status(data_dir: &Path, args: EnvStatusArgs) -> Result<()> {
    let raw = read_env_file(&args.path)?;
    let vault = open_vault(data_dir)?;
    let entries = inspect_dotenv_status(&raw, vault.as_ref())
        .with_context(|| format!("failed to inspect {}", args.path.display()))?;

    print_status_table(&args.path, &entries);
    Ok(())
}

fn read_env_file(path: &Path) -> Result<Zeroizing<String>> {
    if !path.exists() {
        return Err(Hint::new(
            format!("env file not found: {}", path.display()),
            "pass a path (e.g. `hyp env ghost .env.local`) or run from a directory with a .env file",
        )
        .into());
    }
    let content =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    Ok(Zeroizing::new(content))
}

/// Parses a `.env` file line-by-line and builds a [`GhostPlan`] for `filter` without side
/// effects.
///
/// Preserves comments, blank lines, `export ` prefixes, indentation, key order, inline comments,
/// UTF-8 BOM, and line endings (`\n` or `\r\n`). Fails if `--only` / `--skip` name a key that
/// has no non-empty assignment in the file.
pub fn plan_ghost_dotenv(content: &str, filter: &GhostFilter) -> Result<GhostPlan> {
    let mut rewritten = String::with_capacity(content.len());
    let mut secrets_to_store: Vec<(String, SecretValue)> = Vec::new();
    let mut actions: Vec<GhostLineAction> = Vec::new();
    let mut present_keys: HashSet<&str> = HashSet::new();
    let mut changed = false;

    for (idx, segment) in split_lines_preserving_endings(content).enumerate() {
        let line_no = idx + 1;
        let (line_body, line_ending) = strip_line_ending(segment);
        let (bom, body_without_bom) = if idx == 0 {
            if let Some(rest) = line_body.strip_prefix('\u{feff}') {
                ("\u{feff}", rest)
            } else {
                ("", line_body)
            }
        } else {
            ("", line_body)
        };

        let trimmed = body_without_bom.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            rewritten.push_str(segment);
            continue;
        }

        let parsed = parse_assignment_line(body_without_bom, line_no)?;
        let Some(secret) = parsed.value else {
            // Empty value (e.g. KEY=, KEY="", KEY=''); leave untouched.
            rewritten.push_str(segment);
            continue;
        };
        present_keys.insert(parsed.key);

        if is_valid_placeholder(secret.expose()) {
            actions.push(GhostLineAction::AlreadyGhosted {
                key: parsed.key.to_owned(),
                placeholder: secret.expose().to_owned(),
            });
            rewritten.push_str(segment);
            continue;
        }

        if let Some(reason) = filter.skip_reason(parsed.key, secret.expose()) {
            actions.push(GhostLineAction::Skipped {
                key: parsed.key.to_owned(),
                reason,
            });
            rewritten.push_str(segment);
            continue;
        }

        let placeholder = env_key_to_ghost_placeholder(parsed.key).with_context(|| {
            format!(
                "cannot map env key '{}' at line {line_no} to a valid HYP_GHOST_* placeholder",
                parsed.key
            )
        })?;
        // Reject conflicting plaintext values for the same placeholder within one file.
        if let Some((_, existing)) = secrets_to_store.iter().find(|(p, _)| p == &placeholder) {
            if existing != &secret {
                bail!(
                    "conflicting plaintext values for {placeholder} at line {line_no}; resolve duplicates before ghosting"
                );
            }
        } else {
            secrets_to_store.push((placeholder.clone(), secret));
        }
        actions.push(GhostLineAction::Ghosted {
            key: parsed.key.to_owned(),
            placeholder: placeholder.clone(),
        });

        // Replace ONLY the inner value span so surrounding quotes, spacing around `=`,
        // trailing comments, and trailing whitespace remain byte-for-byte intact.
        rewritten.push_str(bom);
        rewritten.push_str(&body_without_bom[..parsed.value_span.start]);
        rewritten.push_str(&placeholder);
        rewritten.push_str(&body_without_bom[parsed.value_span.end..]);
        rewritten.push_str(line_ending);
        changed = true;
    }

    if let Some((flag, keys)) = filter.named_keys() {
        let missing: Vec<&str> = keys
            .iter()
            .map(String::as_str)
            .filter(|key| !present_keys.contains(key))
            .collect();
        if !missing.is_empty() {
            return Err(Hint::new(
                format!(
                    "{flag} names key(s) with no value in this file: {}",
                    missing.join(", ")
                ),
                "keys are case-sensitive; check the spelling against the file",
            )
            .into());
        }
    }

    Ok(GhostPlan {
        rewritten,
        secrets_to_store,
        actions,
        changed,
    })
}

/// Inspects every non-empty assignment line in a `.env` file against `vault`.
///
/// Reports every line (including overridden duplicate assignments) so plaintext secrets earlier
/// in the file are never hidden by a later ghosted line.
pub fn inspect_dotenv_status(content: &str, vault: &dyn SecretVault) -> Result<Vec<EnvKeyStatus>> {
    let stored: HashSet<String> = vault
        .list()
        .context("failed to list secrets from vault")?
        .into_iter()
        .collect();

    let mut statuses: Vec<EnvKeyStatus> = Vec::new();

    for (idx, segment) in split_lines_preserving_endings(content).enumerate() {
        let line_no = idx + 1;
        let (line_body, _) = strip_line_ending(segment);
        let body = if idx == 0 {
            line_body.strip_prefix('\u{feff}').unwrap_or(line_body)
        } else {
            line_body
        };

        let trimmed = body.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let parsed = parse_assignment_line(body, line_no)?;
        let Some(secret) = parsed.value else {
            continue;
        };

        let key = parsed.key.to_owned();
        let status = if is_valid_placeholder(secret.expose()) {
            let placeholder = secret.expose().to_owned();
            if stored.contains(&placeholder) {
                EnvKeyStatus::GhostedReady { key, placeholder }
            } else {
                EnvKeyStatus::GhostedMissing { key, placeholder }
            }
        } else {
            match classify(&key, secret.expose()) {
                Classification::Secret(_) => EnvKeyStatus::PlaintextExposed { key },
                Classification::Config(signal) => EnvKeyStatus::Config { key, signal },
            }
        };

        statuses.push(status);
    }

    Ok(statuses)
}

fn atomic_write_preserving_perms(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let existing_perms = fs::metadata(path).ok().map(|m| m.permissions());

    let mut tmp = NamedTempFile::new_in(parent).with_context(|| {
        format!(
            "failed to create temporary file in {} for atomic rewrite",
            parent.display()
        )
    })?;

    if let Some(perms) = existing_perms {
        tmp.as_file()
            .set_permissions(perms)
            .with_context(|| format!("failed to preserve permissions on {}", path.display()))?;
    }

    tmp.write_all(bytes)
        .with_context(|| format!("failed to write temporary file for {}", path.display()))?;
    tmp.as_file()
        .sync_all()
        .with_context(|| format!("failed to sync temporary file for {}", path.display()))?;

    tmp.persist(path)
        .map_err(|err| err.error)
        .with_context(|| format!("failed to atomically replace {}", path.display()))?;

    Ok(())
}

// ---------------------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------------------

fn key_column_width<'a>(keys: impl Iterator<Item = &'a str>) -> usize {
    keys.map(|k| k.chars().count()).max().unwrap_or(3).max(3)
}

/// Prints the per-key plan and the `ghosted · already ghosted · skipped` counts, for both
/// `--dry-run` and an applied run.
fn print_ghost_report(
    path: &Path,
    actions: &[GhostLineAction],
    counts: GhostCounts,
    dry_run: bool,
) {
    let title = if dry_run {
        format!(
            "env ghost {} {}",
            paint(BOLD, path.display()),
            paint(WARN, "(dry-run)")
        )
    } else {
        format!("env ghost {}", paint(BOLD, path.display()))
    };
    anstream::println!();
    anstream::println!("{}", term::header(&title));
    anstream::println!();

    if actions.is_empty() {
        anstream::println!(
            "  {}",
            paint(DIM, "no assignments found; nothing to change")
        );
        anstream::println!();
        return;
    }

    let width = key_column_width(actions.iter().map(GhostLineAction::key));
    for action in actions {
        match action {
            GhostLineAction::Ghosted { key, placeholder } => {
                let row = format!(
                    "{}  {}  {}",
                    paint(BOLD, format!("{key:<width$}")),
                    paint(DIM, "→"),
                    paint(GHOST, placeholder)
                );
                if dry_run {
                    anstream::println!("  {} {row}", paint(WARN, "~"));
                } else {
                    anstream::println!("{}", term::success(row));
                }
            }
            GhostLineAction::AlreadyGhosted { key, placeholder } => {
                anstream::println!(
                    "  {} {}  {}  {}",
                    paint(DIM, "·"),
                    paint(DIM, format!("{key:<width$}")),
                    paint(DIM, "already ghosted"),
                    paint(DIM, placeholder)
                );
            }
            GhostLineAction::Skipped { key, reason } => {
                anstream::println!(
                    "  {} {}  {}",
                    paint(DIM, "·"),
                    paint(DIM, format!("{key:<width$}")),
                    paint(DIM, format!("(skipped: {})", reason.label()))
                );
            }
        }
    }

    let GhostCounts {
        ghosted,
        already,
        skipped,
    } = counts;
    anstream::println!();
    if dry_run {
        anstream::println!(
            "  {}",
            paint(
                DIM,
                format!(
                    "dry-run: {ghosted} would be ghosted · {already} already ghosted · {skipped} skipped · no files or vault modified"
                )
            )
        );
    } else {
        let file = if ghosted > 0 {
            format!("updated {}", path.display())
        } else {
            format!("{} unchanged", path.display())
        };
        anstream::println!(
            "{}",
            term::success(format!(
                "ghosted {ghosted} · already ghosted {already} · skipped {skipped} · {file}"
            ))
        );
    }

    if actions.iter().any(|a| {
        matches!(
            a,
            GhostLineAction::Skipped {
                reason: SkipReason::NonSecret,
                ..
            }
        )
    }) {
        anstream::println!(
            "  {}",
            paint(
                DIM,
                "non-secret keys stay plaintext · force one with --only KEY, or every key with --all"
            )
        );
    }
    anstream::println!();
}

fn print_status_table(path: &Path, entries: &[EnvKeyStatus]) {
    anstream::println!();
    anstream::println!(
        "{}",
        term::header(&format!("env status {}", paint(BOLD, path.display())))
    );
    anstream::println!();

    if entries.is_empty() {
        anstream::println!("  {}", paint(DIM, "no assignments found in file"));
        anstream::println!();
        return;
    }

    let width = key_column_width(entries.iter().map(EnvKeyStatus::key));
    let status_width = entries
        .iter()
        .map(|e| e.label().chars().count())
        .max()
        .unwrap_or(6)
        .max(6);

    anstream::println!(
        "  {}  {}  {}",
        paint(DIM, format!("{:<width$}", "KEY")),
        paint(DIM, format!("{:<status_width$}", "STATUS")),
        paint(DIM, "DETAIL")
    );
    anstream::println!("{}", term::rule());

    for entry in entries {
        let (key_style, status_style, detail) = match entry {
            EnvKeyStatus::GhostedReady { placeholder, .. } => (BOLD, OK, paint(GHOST, placeholder)),
            EnvKeyStatus::GhostedMissing { placeholder, .. } => (
                BOLD,
                WARN,
                paint(
                    DIM,
                    format!("hint: hyp secret set {}", term::ghost_name(placeholder)),
                ),
            ),
            EnvKeyStatus::PlaintextExposed { .. } => {
                (BOLD, ERR, paint(DIM, "hint: run hyp env ghost"))
            }
            EnvKeyStatus::Config { signal, .. } => (DIM, DIM, paint(DIM, signal.label())),
        };
        anstream::println!(
            "  {}  {}  {}",
            paint(key_style, format!("{:<width$}", entry.key())),
            paint(status_style, format!("{:<status_width$}", entry.label())),
            detail
        );
    }
    anstream::println!();
}

struct ParsedAssignmentLine<'a> {
    key: &'a str,
    value: Option<SecretValue>,
    /// Byte span within the original line covering ONLY the value characters to replace
    /// (inside quotes for quoted values; trimmed value bytes for unquoted values).
    value_span: std::ops::Range<usize>,
}

fn parse_assignment_line(line: &str, line_no: usize) -> Result<ParsedAssignmentLine<'_>> {
    let leading_ws_len = line.len() - line.trim_start().len();
    let after_ws = &line[leading_ws_len..];

    let export_len = if let Some(after_export) = after_ws.strip_prefix("export")
        && let Some(first) = after_export.as_bytes().first()
        && matches!(first, b' ' | b'\t')
    {
        let ws_after_export = after_export.len() - after_export.trim_start().len();
        "export".len() + ws_after_export
    } else {
        0
    };

    let prefix_len = leading_ws_len + export_len;
    let assignment = &line[prefix_len..];

    let Some(eq_rel) = assignment.find('=') else {
        bail!("{}", EnvFileError::MissingEquals { line: line_no });
    };
    let raw_key = &assignment[..eq_rel];
    let raw_value_offset = prefix_len + eq_rel + 1;
    let raw_value = &line[raw_value_offset..];

    let key = raw_key.trim();
    if !is_valid_env_key(key) {
        bail!("{}", EnvFileError::InvalidKey { line: line_no });
    }

    let (value, rel_span) = parse_value_with_span(raw_value, line_no)?;
    Ok(ParsedAssignmentLine {
        key,
        value,
        value_span: (raw_value_offset + rel_span.start)..(raw_value_offset + rel_span.end),
    })
}

/// Clap value parser for `--only` / `--skip` key names (`[A-Za-z_][A-Za-z0-9_]*`).
pub(crate) fn parse_env_key_arg(raw: &str) -> Result<String, String> {
    let key = raw.trim();
    if is_valid_env_key(key) {
        Ok(key.to_owned())
    } else {
        Err("expected an env key name like OPENAI_API_KEY ([A-Za-z_][A-Za-z0-9_]*)".to_owned())
    }
}

fn is_valid_env_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn parse_value_with_span(
    raw_value: &str,
    line_no: usize,
) -> Result<(Option<SecretValue>, std::ops::Range<usize>)> {
    let ws_prefix = raw_value.len() - raw_value.trim_start().len();
    let val = &raw_value[ws_prefix..];
    if val.is_empty() {
        return Ok((None, ws_prefix..ws_prefix));
    }

    if let Some(rest) = val.strip_prefix('\'') {
        let Some(close_idx) = rest.find('\'') else {
            bail!(
                "{}",
                EnvFileError::UnterminatedQuote {
                    line: line_no,
                    quote: '\'',
                }
            );
        };
        let inner = &rest[..close_idx];
        let after_quote = &rest[close_idx + 1..];
        let trailing = after_quote.trim();
        if !trailing.is_empty() && !trailing.starts_with('#') {
            bail!(
                "{}",
                EnvFileError::TrailingCharactersAfterQuote { line: line_no }
            );
        }
        let span = (ws_prefix + 1)..(ws_prefix + 1 + close_idx);
        if inner.is_empty() {
            return Ok((None, span));
        }
        return Ok((Some(SecretValue::new(inner)), span));
    }

    if let Some(rest) = val.strip_prefix('"') {
        let mut out = Zeroizing::new(String::with_capacity(rest.len()));
        let mut chars = rest.char_indices();
        let mut close_pos: Option<usize> = None;

        while let Some((pos, ch)) = chars.next() {
            match ch {
                '\\' => match chars.next() {
                    Some((_, 'n')) => out.push('\n'),
                    Some((_, 'r')) => out.push('\r'),
                    Some((_, 't')) => out.push('\t'),
                    Some((_, '"')) => out.push('"'),
                    Some((_, '\\')) => out.push('\\'),
                    Some((_, other)) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => {
                        bail!(
                            "{}",
                            EnvFileError::UnterminatedQuote {
                                line: line_no,
                                quote: '"',
                            }
                        );
                    }
                },
                '"' => {
                    close_pos = Some(pos);
                    break;
                }
                other => out.push(other),
            }
        }

        let Some(close_idx) = close_pos else {
            bail!(
                "{}",
                EnvFileError::UnterminatedQuote {
                    line: line_no,
                    quote: '"',
                }
            );
        };

        let after_quote = &rest[close_idx + 1..];
        let trailing = after_quote.trim();
        if !trailing.is_empty() && !trailing.starts_with('#') {
            bail!(
                "{}",
                EnvFileError::TrailingCharactersAfterQuote { line: line_no }
            );
        }
        let span = (ws_prefix + 1)..(ws_prefix + 1 + close_idx);
        if out.is_empty() {
            return Ok((None, span));
        }
        return Ok((Some(SecretValue::new(std::mem::take(&mut *out))), span));
    }

    if val.starts_with('#') {
        return Ok((None, ws_prefix..ws_prefix));
    }

    // Strip inline ` #...` or `\t#...` comment while keeping `#` inside values (e.g. passwords).
    let mut comment_start: Option<usize> = None;
    let bytes = val.as_bytes();
    for i in 1..bytes.len() {
        if bytes[i] == b'#' && matches!(bytes[i - 1], b' ' | b'\t') {
            let mut ws_start = i - 1;
            while ws_start > 0 && matches!(bytes[ws_start - 1], b' ' | b'\t') {
                ws_start -= 1;
            }
            comment_start = Some(ws_start);
            break;
        }
    }

    let value_part = match comment_start {
        Some(idx) => &val[..idx],
        None => val,
    };

    let unquoted = value_part.trim_end();
    let span = ws_prefix..(ws_prefix + unquoted.len());
    if unquoted.is_empty() {
        return Ok((None, span));
    }

    Ok((Some(SecretValue::new(unquoted)), span))
}

/// Iterates over lines while preserving their original line endings (`\n`, `\r\n`, or none on EOF).
fn split_lines_preserving_endings(input: &str) -> impl Iterator<Item = &str> {
    input.split_inclusive('\n')
}

fn strip_line_ending(segment: &str) -> (&str, &str) {
    if let Some(body) = segment.strip_suffix("\r\n") {
        (body, "\r\n")
    } else if let Some(body) = segment.strip_suffix('\n') {
        (body, "\n")
    } else {
        (segment, "")
    }
}

#[cfg(test)]
mod tests {
    use hyperion_core::InMemoryVault;

    use super::*;

    fn keys(names: &[&str]) -> Vec<String> {
        names.iter().map(|k| (*k).to_owned()).collect()
    }

    fn skipped(key: &str, reason: SkipReason) -> GhostLineAction {
        GhostLineAction::Skipped {
            key: key.to_owned(),
            reason,
        }
    }

    fn ghosted(key: &str) -> GhostLineAction {
        GhostLineAction::Ghosted {
            key: key.to_owned(),
            placeholder: format!("HYP_GHOST_{key}"),
        }
    }

    #[test]
    fn plan_preserves_comments_blank_lines_export_and_order() {
        let input = "\
# Production credentials
export STRIPE_KEY=sk_live_secret_123

# GitHub token with inline comment
GITHUB_TOKEN=\"ghp_secret_456\" # team token
EMPTY_VAL=
ALREADY_GHOSTED=HYP_GHOST_ALREADY_GHOSTED
";

        let plan = plan_ghost_dotenv(input, &GhostFilter::Smart).expect("plan should succeed");
        assert!(plan.changed);
        assert_eq!(
            plan.rewritten,
            "\
# Production credentials
export STRIPE_KEY=HYP_GHOST_STRIPE_KEY

# GitHub token with inline comment
GITHUB_TOKEN=\"HYP_GHOST_GITHUB_TOKEN\" # team token
EMPTY_VAL=
ALREADY_GHOSTED=HYP_GHOST_ALREADY_GHOSTED
"
        );
        assert_eq!(plan.secrets_to_store.len(), 2);
        assert_eq!(plan.secrets_to_store[0].0, "HYP_GHOST_STRIPE_KEY");
        assert_eq!(plan.secrets_to_store[0].1.expose(), "sk_live_secret_123");
        assert_eq!(plan.secrets_to_store[1].0, "HYP_GHOST_GITHUB_TOKEN");
        assert_eq!(plan.secrets_to_store[1].1.expose(), "ghp_secret_456");

        // Second pass must be 100% idempotent.
        let second = plan_ghost_dotenv(&plan.rewritten, &GhostFilter::Smart).expect("second plan");
        assert!(!second.changed);
        assert!(second.secrets_to_store.is_empty());
        assert_eq!(second.rewritten, plan.rewritten);
        assert_eq!(second.actions.len(), 3);
        assert!(
            second
                .actions
                .iter()
                .all(|a| matches!(a, GhostLineAction::AlreadyGhosted { .. }))
        );
    }

    #[test]
    fn plan_preserves_crlf_and_no_trailing_newline() {
        let input = "# header\r\nAPI_KEY=raw_secret_val";
        let plan = plan_ghost_dotenv(input, &GhostFilter::Smart).expect("plan should succeed");
        assert_eq!(plan.rewritten, "# header\r\nAPI_KEY=HYP_GHOST_API_KEY");
    }

    #[test]
    fn inspect_status_classifies_ready_missing_plaintext_and_config() {
        let vault = InMemoryVault::new();
        vault
            .set("HYP_GHOST_STRIPE_KEY", SecretValue::new("sk_live_real"))
            .expect("set vault");

        let input = "\
STRIPE_KEY=HYP_GHOST_STRIPE_KEY
GITHUB_TOKEN=HYP_GHOST_GITHUB_TOKEN
OPENAI_API_KEY=sk-proj-raw-exposed
APP_ENV=dev
NEXT_PUBLIC_APP_NAME=Hyperion
DATABASE_URL=postgres://localhost/db
NEXT_PUBLIC_LEAK=sk_live_leaked_123
";
        let statuses = inspect_dotenv_status(input, &vault).expect("inspect should succeed");
        assert_eq!(
            statuses,
            vec![
                EnvKeyStatus::GhostedReady {
                    key: "STRIPE_KEY".to_owned(),
                    placeholder: "HYP_GHOST_STRIPE_KEY".to_owned(),
                },
                EnvKeyStatus::GhostedMissing {
                    key: "GITHUB_TOKEN".to_owned(),
                    placeholder: "HYP_GHOST_GITHUB_TOKEN".to_owned(),
                },
                EnvKeyStatus::PlaintextExposed {
                    key: "OPENAI_API_KEY".to_owned(),
                },
                EnvKeyStatus::Config {
                    key: "APP_ENV".to_owned(),
                    signal: ConfigSignal::KnownSetting,
                },
                EnvKeyStatus::Config {
                    key: "NEXT_PUBLIC_APP_NAME".to_owned(),
                    signal: ConfigSignal::PublicPrefix,
                },
                EnvKeyStatus::Config {
                    key: "DATABASE_URL".to_owned(),
                    signal: ConfigSignal::NoSecretSignal,
                },
                EnvKeyStatus::PlaintextExposed {
                    key: "NEXT_PUBLIC_LEAK".to_owned(),
                },
            ]
        );
    }

    #[test]
    fn syntax_error_never_leaks_secret_value() {
        let input = "API_KEY=\"super_secret_unterminated_value";
        let err = plan_ghost_dotenv(input, &GhostFilter::Smart)
            .err()
            .expect("should fail on unterminated quote");
        let msg = format!("{err:#}");
        assert!(!msg.contains("super_secret_unterminated_value"));
    }

    #[test]
    fn classify_flags_secret_key_names() {
        for key in [
            "OPENAI_API_KEY",
            "STRIPE_SECRET",
            "GITHUB_TOKEN",
            "DB_PASSWORD",
            "SMTP_PASS",
            "BASIC_AUTH",
            "AWS_CREDENTIAL",
            "GCP_CREDENTIALS",
            "SENTRY_DSN",
            "SLACK_WEBHOOK",
            "JWT_PRIVATE_KEY",
            "AWS_ACCESS_KEY",
            "COOKIE_SIGNING_KEY",
            "SECRET_KEY_BASE",
            "OPENAI_APIKEY",
            "SECRET",
            "TOKEN",
            "PASSWORD",
            "API_KEY",
            "AUTH",
            "PRIVATE_KEY",
            "lowercase_api_key",
        ] {
            assert_eq!(
                classify(key, "arbitrary-unprefixed-value"),
                Classification::Secret(SecretSignal::KeyName),
                "{key}"
            );
        }
    }

    #[test]
    fn classify_value_prefix_wins_over_config_and_public_keys() {
        for value in [
            "sk-proj-abc123",
            "sk_live_123456",
            "sk_test_123456",
            "rk_live_123456",
            "rk_test_123456",
            "pk_live_123456",
            "ghp_123456",
            "gho_123456",
            "ghs_123456",
            "ghu_123456",
            "github_pat_123456",
            "xoxb-123456",
            "xoxp-123456",
            "xoxa-123456",
            "re_123456",
            "AKIAIOSFODNN7EXAMPLE",
            "ASIAIOSFODNN7EXAMPLE",
            "AIzaSyD-123456",
            "glpat-123456",
            "npm_123456",
            "pypi-123456",
            "hf_123456",
            "sbp_123456",
            "whsec_123456",
            "-----BEGIN PRIVATE KEY-----\nabc",
        ] {
            for key in ["NEXT_PUBLIC_FOO", "VITE_FOO", "PORT", "APP_NAME"] {
                assert_eq!(
                    classify(key, value),
                    Classification::Secret(SecretSignal::ValueFormat),
                    "{key}={value}"
                );
            }
        }
        // Prefixes are case-sensitive, so a timezone like `Asia/Tokyo` is not an AWS key.
        assert_eq!(
            classify("TZ", "Asia/Tokyo"),
            Classification::Config(ConfigSignal::KnownSetting)
        );
    }

    #[test]
    fn classify_skips_config_and_public_keys_without_secret_values() {
        for (key, value) in [
            ("PORT", "3000"),
            ("HOST", "0.0.0.0"),
            ("NODE_ENV", "development"),
            ("APP_ENV", "dev"),
            ("RUST_LOG", "info"),
            ("LOG_LEVEL", "debug"),
            ("DEBUG", "true"),
            ("TZ", "UTC"),
            ("LANG", "en_US.UTF-8"),
            ("port", "3000"),
        ] {
            assert_eq!(
                classify(key, value),
                Classification::Config(ConfigSignal::KnownSetting),
                "{key}={value}"
            );
        }
        // A public prefix wins over a secret-looking key name: these ship to the browser.
        for key in ["NEXT_PUBLIC_API_KEY", "VITE_PUBLIC_TOKEN", "PUBLIC_KEY"] {
            assert_eq!(
                classify(key, "public-client-value"),
                Classification::Config(ConfigSignal::PublicPrefix),
                "{key}"
            );
        }
        for (key, value) in [
            ("APP_NAME", "hyperion"),
            ("NEXTAUTH_URL", "http://localhost"),
        ] {
            assert_eq!(
                classify(key, value),
                Classification::Config(ConfigSignal::NoSecretSignal),
                "{key}={value}"
            );
        }
    }

    #[test]
    fn classify_connection_urls_by_embedded_password() {
        for (key, value) in [
            ("DATABASE_URL", "postgres://user:pass@host/db"),
            ("REDIS_URL", "redis://:secretpass@localhost:6379/0"),
            (
                "MONGO_URI",
                "mongodb+srv://admin:p@ss@cluster.example.net/app",
            ),
            ("POSTGRES_URL", "postgresql://svc:pw@127.0.0.1:5432/prod"),
            // Unix-socket form with an empty host still carries a password.
            (
                "DATABASE_URL",
                "postgresql://svc:pw@/app?host=/run/postgresql",
            ),
            // Credentials are a value signal, so any key and even public keys are caught.
            ("AMQP_URL", "amqp://guest:hunter2@rabbit:5672"),
            ("NEXT_PUBLIC_DB", "https://user:pw@db.example.com"),
        ] {
            assert_eq!(
                classify(key, value),
                Classification::Secret(SecretSignal::UrlCredentials),
                "{key}={value}"
            );
        }

        for value in [
            "postgres://localhost/db",
            "redis://localhost:6379/0",
            "postgres://user@localhost/db",
            "postgres://user:@localhost/db",
            "postgres://localhost/user:pass@in-path",
            "https://host:8080/users/@me",
            "not a url",
        ] {
            assert_eq!(
                classify("DATABASE_URL", value),
                Classification::Config(ConfigSignal::NoSecretSignal),
                "{value}"
            );
        }
    }

    #[test]
    fn plan_smart_default_skips_config_and_ghosts_secrets_and_leaked_public_values() {
        let input = "\
APP_ENV=dev
PORT=3000
OPENAI_API_KEY=sk-proj-secret-123
NEXT_PUBLIC_FOO=sk_live_123456
NEXT_PUBLIC_APP_NAME=Hyperion
DATABASE_URL=postgres://user:pass@db.internal/app
REDIS_URL=redis://localhost:6379
";
        let plan = plan_ghost_dotenv(input, &GhostFilter::Smart).expect("smart plan");
        assert!(plan.changed);
        assert_eq!(
            plan.rewritten,
            "\
APP_ENV=dev
PORT=3000
OPENAI_API_KEY=HYP_GHOST_OPENAI_API_KEY
NEXT_PUBLIC_FOO=HYP_GHOST_NEXT_PUBLIC_FOO
NEXT_PUBLIC_APP_NAME=Hyperion
DATABASE_URL=HYP_GHOST_DATABASE_URL
REDIS_URL=redis://localhost:6379
"
        );
        let stored: Vec<&str> = plan
            .secrets_to_store
            .iter()
            .map(|(p, _)| p.as_str())
            .collect();
        assert_eq!(
            stored,
            [
                "HYP_GHOST_OPENAI_API_KEY",
                "HYP_GHOST_NEXT_PUBLIC_FOO",
                "HYP_GHOST_DATABASE_URL"
            ]
        );
        assert_eq!(
            plan.actions,
            vec![
                skipped("APP_ENV", SkipReason::NonSecret),
                skipped("PORT", SkipReason::NonSecret),
                ghosted("OPENAI_API_KEY"),
                ghosted("NEXT_PUBLIC_FOO"),
                skipped("NEXT_PUBLIC_APP_NAME", SkipReason::NonSecret),
                ghosted("DATABASE_URL"),
                skipped("REDIS_URL", SkipReason::NonSecret),
            ]
        );
        assert_eq!(
            GhostCounts::tally(&plan.actions),
            GhostCounts {
                ghosted: 3,
                already: 0,
                skipped: 4,
            }
        );

        // A file with only config is left byte-for-byte unchanged and stores nothing.
        let config_only = "PORT=3000\nNODE_ENV=production\n";
        let plan = plan_ghost_dotenv(config_only, &GhostFilter::Smart).expect("config-only plan");
        assert!(!plan.changed);
        assert!(plan.secrets_to_store.is_empty());
        assert_eq!(plan.rewritten, config_only);
    }

    const FILTER_INPUT: &str = "\
PORT=3000
DATABASE_URL=postgres://localhost/db
OPENAI_API_KEY=sk-proj-secret-123
STRIPE_KEY=sk_live_stripe_999
ALREADY=HYP_GHOST_ALREADY
EMPTY=
";

    #[test]
    fn plan_all_ghosts_every_non_empty_plaintext_assignment() {
        let plan = plan_ghost_dotenv(FILTER_INPUT, &GhostFilter::All).expect("--all plan");
        assert_eq!(
            plan.rewritten,
            "\
PORT=HYP_GHOST_PORT
DATABASE_URL=HYP_GHOST_DATABASE_URL
OPENAI_API_KEY=HYP_GHOST_OPENAI_API_KEY
STRIPE_KEY=HYP_GHOST_STRIPE_KEY
ALREADY=HYP_GHOST_ALREADY
EMPTY=
"
        );
        assert_eq!(plan.secrets_to_store.len(), 4);
        assert!(
            !plan
                .actions
                .iter()
                .any(|a| matches!(a, GhostLineAction::Skipped { .. }))
        );
    }

    #[test]
    fn plan_only_ghosts_exactly_the_named_keys() {
        let filter =
            GhostFilter::from_args(false, &keys(&["DATABASE_URL", "PORT", "ALREADY"]), &[])
                .expect("--only filter");
        let plan = plan_ghost_dotenv(FILTER_INPUT, &filter).expect("--only plan");
        assert_eq!(
            plan.rewritten,
            "\
PORT=HYP_GHOST_PORT
DATABASE_URL=HYP_GHOST_DATABASE_URL
OPENAI_API_KEY=sk-proj-secret-123
STRIPE_KEY=sk_live_stripe_999
ALREADY=HYP_GHOST_ALREADY
EMPTY=
"
        );
        assert_eq!(
            plan.actions,
            vec![
                ghosted("PORT"),
                ghosted("DATABASE_URL"),
                skipped("OPENAI_API_KEY", SkipReason::NotInOnly),
                skipped("STRIPE_KEY", SkipReason::NotInOnly),
                GhostLineAction::AlreadyGhosted {
                    key: "ALREADY".to_owned(),
                    placeholder: "HYP_GHOST_ALREADY".to_owned(),
                },
            ]
        );
    }

    #[test]
    fn plan_skip_excludes_named_keys_and_keeps_smart_filtering() {
        let filter = GhostFilter::from_args(false, &[], &keys(&["STRIPE_KEY"])).expect("--skip");
        let plan = plan_ghost_dotenv(FILTER_INPUT, &filter).expect("--skip plan");
        assert_eq!(
            plan.actions,
            vec![
                skipped("PORT", SkipReason::NonSecret),
                skipped("DATABASE_URL", SkipReason::NonSecret),
                ghosted("OPENAI_API_KEY"),
                skipped("STRIPE_KEY", SkipReason::Excluded),
                GhostLineAction::AlreadyGhosted {
                    key: "ALREADY".to_owned(),
                    placeholder: "HYP_GHOST_ALREADY".to_owned(),
                },
            ]
        );
        assert_eq!(plan.secrets_to_store.len(), 1);
        assert!(plan.rewritten.contains("STRIPE_KEY=sk_live_stripe_999"));
    }

    #[test]
    fn plan_fails_closed_when_only_or_skip_names_a_missing_key() {
        for filter in [
            GhostFilter::from_args(false, &keys(&["PORT", "DOES_NOT_EXIST"]), &[]),
            GhostFilter::from_args(false, &[], &keys(&["DOES_NOT_EXIST"])),
            // Case-sensitive, and an empty assignment does not count as present.
            GhostFilter::from_args(false, &keys(&["port"]), &[]),
            GhostFilter::from_args(false, &keys(&["EMPTY"]), &[]),
        ] {
            let filter = filter.expect("filter");
            let err = plan_ghost_dotenv(FILTER_INPUT, &filter)
                .err()
                .expect("missing named key must fail");
            let msg = format!("{err:#}");
            assert!(msg.contains("no value in this file"), "{msg}");
            assert!(!msg.contains("sk-proj-secret-123"), "{msg}");
            assert!(!msg.contains("sk_live_stripe_999"), "{msg}");
        }
    }

    #[test]
    fn filter_from_args_rejects_combined_flags() {
        let port = keys(&["PORT"]);
        assert_eq!(
            GhostFilter::from_args(false, &[], &[]).expect("smart"),
            GhostFilter::Smart
        );
        assert_eq!(
            GhostFilter::from_args(true, &[], &[]).expect("all"),
            GhostFilter::All
        );
        assert!(GhostFilter::from_args(true, &port, &[]).is_err());
        assert!(GhostFilter::from_args(true, &[], &port).is_err());
        assert!(GhostFilter::from_args(false, &port, &port).is_err());
        assert!(GhostFilter::from_args(true, &port, &port).is_err());
    }

    #[test]
    fn env_key_arg_parser_accepts_names_and_rejects_garbage() {
        assert_eq!(
            parse_env_key_arg(" OPENAI_API_KEY "),
            Ok("OPENAI_API_KEY".to_owned())
        );
        assert_eq!(parse_env_key_arg("_private"), Ok("_private".to_owned()));
        for bad in ["", "  ", "1PORT", "BAD KEY", "KEY=value", "KEY-NAME"] {
            assert!(parse_env_key_arg(bad).is_err(), "{bad:?}");
        }
    }
}
