use std::collections::{BTreeSet, HashMap};
use std::fmt;

use thiserror::Error;
use zeroize::Zeroizing;

use crate::ghost::{GHOST_PLACEHOLDER_PREFIX, SecretValue, is_valid_placeholder};
use crate::vault::{SecretVault, VaultError};

/// Typed error returned when parsing `.env` files or converting env keys to ghost placeholders.
///
/// Error messages intentionally omit secret values and raw line contents so credentials
/// can never leak into logs or error reports.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EnvFileError {
    #[error("invalid .env syntax at line {line}: missing '=' separator")]
    MissingEquals { line: usize },

    #[error("invalid .env key at line {line}: must match [A-Za-z_][A-Za-z0-9_]*")]
    InvalidKey { line: usize },

    #[error("unterminated {quote} quote at line {line} (variable {key})")]
    UnterminatedQuote {
        line: usize,
        quote: char,
        key: String,
    },

    #[error("unexpected characters after closing quote at line {line} (variable {key})")]
    TrailingCharactersAfterQuote { line: usize, key: String },

    #[error(
        "environment variable name cannot be converted to a valid ghost placeholder (must produce HYP_GHOST_[A-Z][A-Z0-9_]{{0,63}})"
    )]
    InvalidPlaceholderKey,
}

impl EnvFileError {
    /// The 1-based line the error points at, if it comes from parsing a file.
    pub fn line(&self) -> Option<usize> {
        match self {
            Self::MissingEquals { line }
            | Self::InvalidKey { line }
            | Self::UnterminatedQuote { line, .. }
            | Self::TrailingCharactersAfterQuote { line, .. } => Some(*line),
            Self::InvalidPlaceholderKey => None,
        }
    }
}

/// One non-empty assignment from a `.env` file.
#[derive(Debug, Clone)]
pub struct DotenvEntry {
    pub key: String,
    pub value: SecretValue,
    /// 1-based line of the assignment that supplied `value` (the last one, for duplicates).
    pub line: usize,
}

/// Parses `.env` formatted text into `(key, SecretValue)` pairs.
///
/// Behavior:
/// - Skips blank lines and `#` comment lines.
/// - Strips an optional leading `export ` (or `export\t`) prefix.
/// - Splits on the first `=` and validates keys against `[A-Za-z_][A-Za-z0-9_]*`.
/// - Supports unquoted values (stripping inline ` #...` comments), single-quoted literal values
///   (`'...'`), and double-quoted values (`"..."` with `\n`, `\r`, `\t`, `\"`, `\\` escapes).
/// - Skips entries whose parsed value is empty (`KEY=`, `KEY=""`, `KEY=''`).
/// - Deduplicates by key with last-occurrence-wins semantics while preserving first-seen order.
pub fn parse_dotenv(content: &str) -> Result<Vec<(String, SecretValue)>, EnvFileError> {
    Ok(parse_dotenv_entries(content)?
        .into_iter()
        .map(|entry| (entry.key, entry.value))
        .collect())
}

/// [`parse_dotenv`], keeping the line each value came from.
pub fn parse_dotenv_entries(content: &str) -> Result<Vec<DotenvEntry>, EnvFileError> {
    let mut entries: Vec<DotenvEntry> = Vec::new();
    let mut index_by_key: HashMap<String, usize> = HashMap::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = if idx == 0 {
            raw_line.strip_prefix('\u{feff}').unwrap_or(raw_line)
        } else {
            raw_line
        };

        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let assignment = strip_export_prefix(trimmed);
        let Some((raw_key, raw_value)) = assignment.split_once('=') else {
            return Err(EnvFileError::MissingEquals { line: line_no });
        };

        let key = raw_key.trim();
        if !is_valid_env_key(key) {
            return Err(EnvFileError::InvalidKey { line: line_no });
        }

        let Some(value) = parse_value(raw_value, key, line_no)? else {
            continue;
        };

        let entry = DotenvEntry {
            key: key.to_owned(),
            value,
            line: line_no,
        };
        if let Some(&existing_idx) = index_by_key.get(key) {
            entries[existing_idx] = entry;
        } else {
            index_by_key.insert(entry.key.clone(), entries.len());
            entries.push(entry);
        }
    }

    Ok(entries)
}

/// Converts an environment variable name (e.g., `OPENAI_API_KEY` or `openai_api_key`)
/// into a validated ghost placeholder (`HYP_GHOST_OPENAI_API_KEY`).
pub fn env_key_to_ghost_placeholder(env_key: &str) -> Result<String, EnvFileError> {
    let trimmed = env_key.trim();
    let candidate = format!("{GHOST_PLACEHOLDER_PREFIX}{}", trimmed.to_ascii_uppercase());
    if is_valid_placeholder(&candidate) {
        Ok(candidate)
    } else {
        Err(EnvFileError::InvalidPlaceholderKey)
    }
}

fn strip_export_prefix(line: &str) -> &str {
    if let Some(after) = line.strip_prefix("export")
        && let Some(first) = after.as_bytes().first()
        && matches!(first, b' ' | b'\t')
    {
        return after.trim_start();
    }
    line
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

fn parse_value(
    raw_value: &str,
    key: &str,
    line_no: usize,
) -> Result<Option<SecretValue>, EnvFileError> {
    let val = raw_value.trim_start();
    if val.is_empty() {
        return Ok(None);
    }

    if let Some(rest) = val.strip_prefix('\'') {
        let Some(close_idx) = rest.find('\'') else {
            return Err(EnvFileError::UnterminatedQuote {
                line: line_no,
                quote: '\'',
                key: key.to_owned(),
            });
        };
        let inner = &rest[..close_idx];
        let trailing = rest[close_idx + 1..].trim();
        if !trailing.is_empty() && !trailing.starts_with('#') {
            return Err(EnvFileError::TrailingCharactersAfterQuote {
                line: line_no,
                key: key.to_owned(),
            });
        }
        if inner.is_empty() {
            return Ok(None);
        }
        return Ok(Some(SecretValue::new(inner)));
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
                        return Err(EnvFileError::UnterminatedQuote {
                            line: line_no,
                            quote: '"',
                            key: key.to_owned(),
                        });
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
            return Err(EnvFileError::UnterminatedQuote {
                line: line_no,
                quote: '"',
                key: key.to_owned(),
            });
        };

        let trailing = rest[end_idx..].trim();
        if !trailing.is_empty() && !trailing.starts_with('#') {
            return Err(EnvFileError::TrailingCharactersAfterQuote {
                line: line_no,
                key: key.to_owned(),
            });
        }

        if out.is_empty() {
            return Ok(None);
        }
        return Ok(Some(SecretValue::new(std::mem::take(&mut *out))));
    }

    if val.starts_with('#') {
        return Ok(None);
    }

    // Strip inline ` #...` or `\t#...` comment while keeping `#` inside values (e.g. URLs/passwords).
    let mut end = val.len();
    let bytes = val.as_bytes();
    for i in 1..bytes.len() {
        if bytes[i] == b'#' && matches!(bytes[i - 1], b' ' | b'\t') {
            end = i;
            break;
        }
    }

    let unquoted = val[..end].trim_end();
    if unquoted.is_empty() {
        return Ok(None);
    }

    Ok(Some(SecretValue::new(unquoted)))
}

/// Layered vault that resolves secrets from `primary` first, falling back to `fallback`
/// when `primary` returns `VaultError::NotFound`.
///
/// Mutations (`set`, `remove`) delegate to `primary` so ephemeral overlays (such as secrets
/// loaded from `--env-file`) do not mutate persistent vaults.
pub struct CompositeVault<P, F> {
    primary: P,
    fallback: F,
}

impl<P, F> fmt::Debug for CompositeVault<P, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompositeVault").finish_non_exhaustive()
    }
}

impl<P, F> CompositeVault<P, F> {
    pub fn new(primary: P, fallback: F) -> Self {
        Self { primary, fallback }
    }

    pub fn primary(&self) -> &P {
        &self.primary
    }

    pub fn fallback(&self) -> &F {
        &self.fallback
    }
}

impl<P, F> SecretVault for CompositeVault<P, F>
where
    P: SecretVault,
    F: SecretVault,
{
    fn get(&self, placeholder: &str) -> Result<SecretValue, VaultError> {
        match self.primary.get(placeholder) {
            Err(VaultError::NotFound(_)) => self.fallback.get(placeholder),
            other => other,
        }
    }

    fn set(&self, placeholder: &str, value: SecretValue) -> Result<(), VaultError> {
        self.primary.set(placeholder, value)
    }

    fn remove(&self, placeholder: &str) -> Result<bool, VaultError> {
        self.primary.remove(placeholder)
    }

    fn list(&self) -> Result<Vec<String>, VaultError> {
        let mut keys = BTreeSet::new();
        for key in self.primary.list()? {
            keys.insert(key);
        }
        for key in self.fallback.list()? {
            keys.insert(key);
        }
        Ok(keys.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::InMemoryVault;

    #[test]
    fn parses_dotenv_comments_exports_quotes_escapes_inline_comments_and_dedup() {
        let input = r#"
            # Leading comment
            OPENAI_API_KEY=sk-first-value

            export STRIPE_KEY=sk_live_12345   # inline comment
            HASH_VALUE=abc#not-a-comment # trailing comment
            SINGLE_QUOTED='literal\nvalue # keep hash' # trailing comment
            DOUBLE_QUOTED="line1\nline2\r\t\"quoted\"\\slash" # trailing comment
            EMPTY_UNQUOTED=
            EMPTY_SPACES=    # just comment
            EMPTY_SINGLE=''
            EMPTY_DOUBLE=""
            OPENAI_API_KEY=sk-last-wins
            export	TAB_EXPORT="tabbed"
        "#;

        let parsed = parse_dotenv(input).expect("valid dotenv");
        let map: HashMap<String, String> = parsed
            .iter()
            .map(|(k, v)| (k.clone(), v.expose().to_owned()))
            .collect();

        assert_eq!(parsed.len(), 6);
        assert_eq!(
            map.get("OPENAI_API_KEY").map(String::as_str),
            Some("sk-last-wins")
        );
        assert_eq!(
            map.get("STRIPE_KEY").map(String::as_str),
            Some("sk_live_12345")
        );
        assert_eq!(
            map.get("HASH_VALUE").map(String::as_str),
            Some("abc#not-a-comment")
        );
        assert_eq!(
            map.get("SINGLE_QUOTED").map(String::as_str),
            Some("literal\\nvalue # keep hash")
        );
        assert_eq!(
            map.get("DOUBLE_QUOTED").map(String::as_str),
            Some("line1\nline2\r\t\"quoted\"\\slash")
        );
        assert_eq!(map.get("TAB_EXPORT").map(String::as_str), Some("tabbed"));
        assert!(!map.contains_key("EMPTY_UNQUOTED"));
        assert!(!map.contains_key("EMPTY_SPACES"));
        assert!(!map.contains_key("EMPTY_SINGLE"));
        assert!(!map.contains_key("EMPTY_DOUBLE"));
    }

    #[test]
    fn malformed_dotenv_returns_typed_error_without_leaking_secrets() {
        let missing_eq = "SUPER_SECRET_TOKEN_12345";
        let err = parse_dotenv(missing_eq).expect_err("missing equals must fail");
        assert_eq!(err, EnvFileError::MissingEquals { line: 1 });
        assert!(!err.to_string().contains("SUPER_SECRET_TOKEN_12345"));

        let bad_key = "123BAD=sk_live_never_leak_me";
        let err = parse_dotenv(bad_key).expect_err("invalid key must fail");
        assert_eq!(err, EnvFileError::InvalidKey { line: 1 });
        assert!(!err.to_string().contains("sk_live_never_leak_me"));

        let unterminated_double = "KEY=\"sk_live_never_leak_me";
        let err = parse_dotenv(unterminated_double).expect_err("unterminated double quote");
        assert_eq!(
            err,
            EnvFileError::UnterminatedQuote {
                line: 1,
                quote: '"',
                key: "KEY".to_owned(),
            }
        );
        assert!(!err.to_string().contains("sk_live_never_leak_me"));

        let unterminated_single = "KEY='sk_live_never_leak_me";
        let err = parse_dotenv(unterminated_single).expect_err("unterminated single quote");
        assert_eq!(
            err,
            EnvFileError::UnterminatedQuote {
                line: 1,
                quote: '\'',
                key: "KEY".to_owned(),
            }
        );
        assert!(!err.to_string().contains("sk_live_never_leak_me"));

        let trailing = "KEY=\"sk_live_never_leak_me\" garbage";
        let err = parse_dotenv(trailing).expect_err("trailing chars must fail");
        assert_eq!(
            err,
            EnvFileError::TrailingCharactersAfterQuote {
                line: 1,
                key: "KEY".to_owned(),
            }
        );
        assert!(!err.to_string().contains("sk_live_never_leak_me"));
    }

    #[test]
    fn entries_carry_the_line_of_the_winning_assignment_and_errors_name_it() {
        let entries = parse_dotenv_entries("# c\nA=1\n\nB=2\nA=3\nC=\n").expect("valid");
        let seen: Vec<(&str, &str, usize)> = entries
            .iter()
            .map(|e| (e.key.as_str(), e.value.expose(), e.line))
            .collect();
        assert_eq!(seen, vec![("A", "3", 5), ("B", "2", 4)]);

        let err = parse_dotenv("A=1\nAPI_KEY=\"sk_live_never_leak_me\n").expect_err("quote");
        assert_eq!(err.line(), Some(2));
        assert_eq!(
            err.to_string(),
            "unterminated \" quote at line 2 (variable API_KEY)"
        );
        // A line with no usable key never echoes any of its own text.
        let err = parse_dotenv("A=1\nsk_live_never_leak_me\n").expect_err("no equals");
        assert_eq!(err.line(), Some(2));
        assert!(!err.to_string().contains("never_leak"));
    }

    #[test]
    fn env_key_to_ghost_placeholder_converts_and_validates() {
        assert_eq!(
            env_key_to_ghost_placeholder("OPENAI_API_KEY").expect("upper"),
            "HYP_GHOST_OPENAI_API_KEY"
        );
        assert_eq!(
            env_key_to_ghost_placeholder("openai_api_key").expect("lower"),
            "HYP_GHOST_OPENAI_API_KEY"
        );
        assert_eq!(
            env_key_to_ghost_placeholder("  stripe_key_2 ").expect("trimmed"),
            "HYP_GHOST_STRIPE_KEY_2"
        );

        assert_eq!(
            env_key_to_ghost_placeholder(""),
            Err(EnvFileError::InvalidPlaceholderKey)
        );
        assert_eq!(
            env_key_to_ghost_placeholder("_LEADING_UNDERSCORE"),
            Err(EnvFileError::InvalidPlaceholderKey)
        );
        assert_eq!(
            env_key_to_ghost_placeholder("1LEADING_DIGIT"),
            Err(EnvFileError::InvalidPlaceholderKey)
        );
        assert_eq!(
            env_key_to_ghost_placeholder("BAD-HYPHEN"),
            Err(EnvFileError::InvalidPlaceholderKey)
        );
        let too_long = "A".repeat(65);
        assert_eq!(
            env_key_to_ghost_placeholder(&too_long),
            Err(EnvFileError::InvalidPlaceholderKey)
        );
    }

    #[test]
    fn composite_vault_primary_overrides_fallback_and_unions_list() {
        let primary = InMemoryVault::new();
        let fallback = InMemoryVault::new();

        primary
            .set("HYP_GHOST_SHARED", SecretValue::new("from-primary"))
            .expect("set primary shared");
        primary
            .set("HYP_GHOST_PRIMARY_ONLY", SecretValue::new("p-only"))
            .expect("set primary only");

        fallback
            .set("HYP_GHOST_SHARED", SecretValue::new("from-fallback"))
            .expect("set fallback shared");
        fallback
            .set("HYP_GHOST_FALLBACK_ONLY", SecretValue::new("f-only"))
            .expect("set fallback only");

        let composite = CompositeVault::new(primary, fallback);

        assert_eq!(
            composite.get("HYP_GHOST_SHARED").expect("shared").expose(),
            "from-primary"
        );
        assert_eq!(
            composite
                .get("HYP_GHOST_PRIMARY_ONLY")
                .expect("primary only")
                .expose(),
            "p-only"
        );
        assert_eq!(
            composite
                .get("HYP_GHOST_FALLBACK_ONLY")
                .expect("fallback only")
                .expose(),
            "f-only"
        );
        assert!(matches!(
            composite.get("HYP_GHOST_MISSING"),
            Err(VaultError::NotFound(_))
        ));

        assert_eq!(
            composite.list().expect("list"),
            vec![
                "HYP_GHOST_FALLBACK_ONLY",
                "HYP_GHOST_PRIMARY_ONLY",
                "HYP_GHOST_SHARED",
            ]
        );

        // Mutations delegate to primary and do not touch fallback
        composite
            .set("HYP_GHOST_NEW", SecretValue::new("new-val"))
            .expect("set");
        assert_eq!(
            composite
                .primary()
                .get("HYP_GHOST_NEW")
                .expect("in primary")
                .expose(),
            "new-val"
        );
        assert!(matches!(
            composite.fallback().get("HYP_GHOST_NEW"),
            Err(VaultError::NotFound(_))
        ));

        assert!(
            composite
                .remove("HYP_GHOST_SHARED")
                .expect("remove from primary")
        );
        // Now falls back to fallback vault
        assert_eq!(
            composite
                .get("HYP_GHOST_SHARED")
                .expect("shared falls back")
                .expose(),
            "from-fallback"
        );
    }
}
