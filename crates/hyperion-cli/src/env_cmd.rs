use std::collections::{HashMap, HashSet};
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

    // Silently initialize ~/.hyperion if needed before touching the vault.
    ensure_initialized(data_dir, false)?;

    if !plan.secrets_to_store.is_empty() {
        let vault = open_vault(data_dir)?;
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
            secrets_to_store.push((placeholder.clone(), secret));
            actions.push(GhostLineAction::Ghosted {
                key: parsed.key.to_owned(),
                placeholder: placeholder.clone(),
            });

            rewritten.push_str(bom);
            rewritten.push_str(parsed.prefix_before_key);
            rewritten.push_str(parsed.key);
            rewritten.push('=');
            rewritten.push_str(&placeholder);
            rewritten.push_str(parsed.trailing_comment);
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

/// Inspects each non-empty assignment in a `.env` file against `vault`.
///
/// Preserves first-seen key order with last-occurrence-wins semantics (matching `parse_dotenv`).
pub fn inspect_dotenv_status(content: &str, vault: &dyn SecretVault) -> Result<Vec<EnvKeyStatus>> {
    let stored: HashSet<String> = vault
        .list()
        .context("failed to list secrets from vault")?
        .into_iter()
        .collect();

    let mut statuses: Vec<EnvKeyStatus> = Vec::new();
    let mut index_by_key: HashMap<String, usize> = HashMap::new();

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
                EnvKeyStatus::GhostedReady {
                    key: key.clone(),
                    placeholder,
                }
            } else {
                EnvKeyStatus::GhostedMissing {
                    key: key.clone(),
                    placeholder,
                }
            }
        } else {
            EnvKeyStatus::PlaintextExposed { key: key.clone() }
        };

        if let Some(&existing_idx) = index_by_key.get(&key) {
            statuses[existing_idx] = status;
        } else {
            let pos = statuses.len();
            index_by_key.insert(key, pos);
            statuses.push(status);
        }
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
                "ghosted {ghosted_count} secret(s) into vault ({already_count} already ghosted) · {} is now safe to commit",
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
    /// Leading whitespace plus optional `export ` / `export\t` prefix.
    prefix_before_key: &'a str,
    key: &'a str,
    value: Option<SecretValue>,
    /// Preserved trailing inline comment (including preceding whitespace), or empty.
    trailing_comment: &'a str,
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
    let prefix_before_key = &line[..prefix_len];
    let assignment = &line[prefix_len..];

    let Some((raw_key, raw_value)) = assignment.split_once('=') else {
        bail!("{}", EnvFileError::MissingEquals { line: line_no });
    };

    let key = raw_key.trim();
    if !is_valid_env_key(key) {
        bail!("{}", EnvFileError::InvalidKey { line: line_no });
    }

    let (value, trailing_comment) = parse_value_with_comment(raw_value, line_no)?;
    Ok(ParsedAssignmentLine {
        prefix_before_key,
        key,
        value,
        trailing_comment,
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

fn parse_value_with_comment(
    raw_value: &str,
    line_no: usize,
) -> Result<(Option<SecretValue>, &str)> {
    let val = raw_value.trim_start();
    if val.is_empty() {
        return Ok((None, ""));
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
        let comment = if trailing.starts_with('#') {
            after_quote.trim_end()
        } else {
            ""
        };
        if inner.is_empty() {
            return Ok((None, comment));
        }
        return Ok((Some(SecretValue::new(inner)), comment));
    }

    if let Some(rest) = val.strip_prefix('"') {
        let mut out = Zeroizing::new(String::with_capacity(rest.len()));
        let mut chars = rest.char_indices();
        let mut closed_after: Option<usize> = None;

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
                    closed_after = Some(pos + ch.len_utf8());
                    break;
                }
                other => out.push(other),
            }
        }

        let Some(end_idx) = closed_after else {
            bail!(
                "{}",
                EnvFileError::UnterminatedQuote {
                    line: line_no,
                    quote: '"',
                }
            );
        };

        let after_quote = &rest[end_idx..];
        let trailing = after_quote.trim();
        if !trailing.is_empty() && !trailing.starts_with('#') {
            bail!(
                "{}",
                EnvFileError::TrailingCharactersAfterQuote { line: line_no }
            );
        }
        let comment = if trailing.starts_with('#') {
            after_quote.trim_end()
        } else {
            ""
        };

        if out.is_empty() {
            return Ok((None, comment));
        }
        return Ok((Some(SecretValue::new(std::mem::take(&mut *out))), comment));
    }

    if val.starts_with('#') {
        return Ok((None, val.trim_end()));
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

    let (value_part, comment) = match comment_start {
        Some(idx) => (&val[..idx], val[idx..].trim_end()),
        None => (val.trim_end(), ""),
    };

    let unquoted = value_part.trim_end();
    if unquoted.is_empty() {
        return Ok((None, comment));
    }

    Ok((Some(SecretValue::new(unquoted)), comment))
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
GITHUB_TOKEN=HYP_GHOST_GITHUB_TOKEN # team token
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
