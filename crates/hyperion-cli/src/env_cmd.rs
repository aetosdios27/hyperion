use std::collections::HashSet;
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

/// Outcome of a single `.env` assignment planned for `hyp env ghost`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GhostLineAction {
    /// Value was already a valid `HYP_GHOST_*` placeholder; left untouched.
    AlreadyGhosted { key: String, placeholder: String },
    /// Plaintext secret will be stored in the vault and rewritten to `placeholder`.
    Ghosted { key: String, placeholder: String },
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

/// Vault status for a single key in a `.env` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvKeyStatus {
    /// Value is `HYP_GHOST_*` and the secret exists in the Hyperion vault.
    GhostedReady { key: String, placeholder: String },
    /// Value is `HYP_GHOST_*` but the secret is missing from the vault.
    GhostedMissing { key: String, placeholder: String },
    /// Raw plaintext secret sitting in `.env`.
    PlaintextExposed { key: String },
}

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

    let raw = read_env_file(&args.path)?;
    let plan = plan_ghost_dotenv(&raw).with_context(|| {
        format!(
            "failed to parse {} (no files or secrets were modified)",
            args.path.display()
        )
    })?;

    let ghosted_count = plan
        .actions
        .iter()
        .filter(|a| matches!(a, GhostLineAction::Ghosted { .. }))
        .count();
    let already_count = plan
        .actions
        .iter()
        .filter(|a| matches!(a, GhostLineAction::AlreadyGhosted { .. }))
        .count();

    if args.dry_run {
        print_ghost_dry_run(&args.path, &plan.actions, ghosted_count, already_count);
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

    print_ghost_applied(&args.path, &plan.actions, ghosted_count, already_count);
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

/// Parses a `.env` file line-by-line and builds a [`GhostPlan`] without side effects.
///
/// Preserves comments, blank lines, `export ` prefixes, indentation, key order, inline comments,
/// UTF-8 BOM, and line endings (`\n` or `\r\n`).
pub fn plan_ghost_dotenv(content: &str) -> Result<GhostPlan> {
    let mut rewritten = String::with_capacity(content.len());
    let mut secrets_to_store: Vec<(String, SecretValue)> = Vec::new();
    let mut actions: Vec<GhostLineAction> = Vec::new();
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

        if is_valid_placeholder(secret.expose()) {
            let placeholder = secret.expose().to_owned();
            actions.push(GhostLineAction::AlreadyGhosted {
                key: parsed.key.to_owned(),
                placeholder,
            });
            rewritten.push_str(segment);
        } else {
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
            EnvKeyStatus::PlaintextExposed { key }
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

fn print_ghost_dry_run(
    path: &Path,
    actions: &[GhostLineAction],
    ghosted_count: usize,
    already_count: usize,
) {
    anstream::println!();
    anstream::println!(
        "{}",
        term::header(&format!(
            "env ghost {} {}",
            paint(BOLD, path.display()),
            paint(WARN, "(dry-run)")
        ))
    );
    anstream::println!();

    if actions.is_empty() {
        anstream::println!(
            "  {}",
            paint(DIM, "no secret assignments found; nothing to change")
        );
        anstream::println!();
        return;
    }

    let width = actions
        .iter()
        .map(|a| match a {
            GhostLineAction::AlreadyGhosted { key, .. } | GhostLineAction::Ghosted { key, .. } => {
                key.chars().count()
            }
        })
        .max()
        .unwrap_or(3)
        .max(3);

    for action in actions {
        match action {
            GhostLineAction::Ghosted { key, placeholder } => {
                anstream::println!(
                    "  {} {}  {}  {}",
                    paint(WARN, "~"),
                    paint(BOLD, format!("{key:<width$}")),
                    paint(DIM, "→"),
                    paint(GHOST, placeholder)
                );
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
        }
    }

    anstream::println!();
    anstream::println!(
        "  {}",
        paint(
            DIM,
            format!(
                "dry-run: {ghosted_count} would be ghosted, {already_count} already ghosted · no files or vault modified"
            )
        )
    );
    anstream::println!();
}

fn print_ghost_applied(
    path: &Path,
    actions: &[GhostLineAction],
    ghosted_count: usize,
    already_count: usize,
) {
    anstream::println!();
    anstream::println!(
        "{}",
        term::header(&format!("env ghost {}", paint(BOLD, path.display())))
    );
    anstream::println!();

    if actions.is_empty() {
        anstream::println!(
            "  {}",
            paint(DIM, "no secret assignments found; file unchanged")
        );
        anstream::println!();
        return;
    }

    let width = actions
        .iter()
        .map(|a| match a {
            GhostLineAction::AlreadyGhosted { key, .. } | GhostLineAction::Ghosted { key, .. } => {
                key.chars().count()
            }
        })
        .max()
        .unwrap_or(3)
        .max(3);

    for action in actions {
        match action {
            GhostLineAction::Ghosted { key, placeholder } => {
                anstream::println!(
                    "{}",
                    term::success(format!(
                        "{}  {}  {}",
                        paint(BOLD, format!("{key:<width$}")),
                        paint(DIM, "→"),
                        paint(GHOST, placeholder)
                    ))
                );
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
        }
    }

    anstream::println!();
    if ghosted_count > 0 {
        anstream::println!(
            "{}",
            term::success(format!(
                "ghosted {ghosted_count} assignment(s) into vault ({already_count} already ghosted) · updated {}",
                path.display()
            ))
        );
    } else {
        anstream::println!(
            "{}",
            term::success(format!(
                "all {already_count} secret(s) already ghosted · {} unchanged",
                path.display()
            ))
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

    let width = entries
        .iter()
        .map(|e| match e {
            EnvKeyStatus::GhostedReady { key, .. }
            | EnvKeyStatus::GhostedMissing { key, .. }
            | EnvKeyStatus::PlaintextExposed { key } => key.chars().count(),
        })
        .max()
        .unwrap_or(3)
        .max(3);

    anstream::println!(
        "  {}  {}  {}",
        paint(DIM, format!("{:<width$}", "KEY")),
        paint(DIM, format!("{:<20}", "STATUS")),
        paint(DIM, "DETAIL")
    );
    anstream::println!("{}", term::rule());

    for entry in entries {
        match entry {
            EnvKeyStatus::GhostedReady { key, placeholder } => {
                anstream::println!(
                    "  {}  {}  {}",
                    paint(BOLD, format!("{key:<width$}")),
                    paint(OK, format!("{:<20}", "ghosted (ready)")),
                    paint(GHOST, placeholder)
                );
            }
            EnvKeyStatus::GhostedMissing { key, placeholder } => {
                let short_name = term::ghost_name(placeholder);
                anstream::println!(
                    "  {}  {}  {}",
                    paint(BOLD, format!("{key:<width$}")),
                    paint(WARN, format!("{:<20}", "ghosted (missing)")),
                    paint(DIM, format!("hint: hyp secret set {short_name}"))
                );
            }
            EnvKeyStatus::PlaintextExposed { key } => {
                anstream::println!(
                    "  {}  {}  {}",
                    paint(BOLD, format!("{key:<width$}")),
                    paint(ERR, format!("{:<20}", "plaintext (exposed)")),
                    paint(DIM, "hint: run hyp env ghost")
                );
            }
        }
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

        let plan = plan_ghost_dotenv(input).expect("plan should succeed");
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
        let second = plan_ghost_dotenv(&plan.rewritten).expect("second plan should succeed");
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
        let plan = plan_ghost_dotenv(input).expect("plan should succeed");
        assert_eq!(plan.rewritten, "# header\r\nAPI_KEY=HYP_GHOST_API_KEY");
    }

    #[test]
    fn inspect_status_classifies_ready_missing_and_plaintext() {
        let vault = InMemoryVault::new();
        vault
            .set("HYP_GHOST_STRIPE_KEY", SecretValue::new("sk_live_real"))
            .expect("set vault");

        let input = "\
STRIPE_KEY=HYP_GHOST_STRIPE_KEY
GITHUB_TOKEN=HYP_GHOST_GITHUB_TOKEN
OPENAI_API_KEY=sk-proj-raw-exposed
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
            ]
        );
    }

    #[test]
    fn syntax_error_never_leaks_secret_value() {
        let input = "API_KEY=\"super_secret_unterminated_value";
        let err = plan_ghost_dotenv(input)
            .err()
            .expect("should fail on unterminated quote");
        let msg = format!("{err:#}");
        assert!(!msg.contains("super_secret_unterminated_value"));
    }
}
