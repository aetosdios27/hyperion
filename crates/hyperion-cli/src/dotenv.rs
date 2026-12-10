//! Which `.env` files apply in a folder, and why a variable in one will not work.
//!
//! Everything printed from here is a variable name, a `HYP_GHOST_*` name or `file:line`,
//! never a value.

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use hyperion_core::{
    EnvFileError, SecretVault, VaultError, is_valid_placeholder, parse_dotenv_entries,
    parse_postgres_dsn, parse_redis_dsn,
};

use crate::env_cmd::{DotenvLine, inspect_dotenv_lines};
use crate::storage::{DEFAULT_DOTENV_FILENAME, LOCAL_DOTENV_FILENAME};
use crate::term;

/// Directory entries scanned for `.env.*` variants.
const MAX_DIR_ENTRIES: usize = 4096;
/// Variants reported per directory.
const MAX_VARIANTS: usize = 16;
/// `.env.<name>` endings that are templates or other tools' files, not environments.
const NOT_VARIANT_SUFFIXES: &[&str] = &[".example", ".sample", ".template", ".dist", ".vault"];

/// The file `hyp run` loads from `dir` without `--env-file`: `.env`, else `.env.local`.
pub fn auto_dotenv(dir: &Path) -> Option<&'static str> {
    [DEFAULT_DOTENV_FILENAME, LOCAL_DOTENV_FILENAME]
        .into_iter()
        .find(|name| dir.join(name).is_file())
}

/// The `.env.<name>` files in `dir` that only load with `--env-file`, sorted. Names are limited
/// to `[A-Za-z0-9._-]` so they are always safe to print inside a suggested command.
pub fn variant_dotenvs(dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .take(MAX_DIR_ENTRIES)
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| is_variant_name(name) && dir.join(name).is_file())
        .collect();
    names.sort();
    names.truncate(MAX_VARIANTS);
    names
}

fn is_variant_name(name: &str) -> bool {
    name.starts_with(".env.")
        && name != LOCAL_DOTENV_FILENAME
        && !NOT_VARIANT_SUFFIXES
            .iter()
            .any(|suffix| name.ends_with(suffix))
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// `bin`, plus `--env-file <file>` when running in `dir` would not load `file` by itself.
pub fn run_prefix(bin: &str, dir: &Path, file: &Path) -> String {
    let file = file.strip_prefix(".").unwrap_or(file);
    if auto_dotenv(dir).is_some_and(|auto| file == Path::new(auto)) {
        bin.to_owned()
    } else {
        format!("{bin} --env-file {}", shell_word(file))
    }
}

/// `path` as one shell word, with control characters blanked so it cannot drive the terminal.
fn shell_word(path: &Path) -> String {
    let text: String = path
        .display()
        .to_string()
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    let plain = !text.starts_with('-')
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._/-".contains(c));
    if plain && !text.is_empty() {
        text
    } else {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
}

/// The placeholder a `.env` value refers to: a bare `HYP_GHOST_*`, or one used as the password
/// of a Postgres or Redis URL. Only validated names are returned, so a malformed value is never
/// echoed back.
pub fn ghost_reference(value: &str) -> Option<String> {
    if is_valid_placeholder(value) {
        return Some(value.to_owned());
    }
    if let Some(dsn) = parse_postgres_dsn(value) {
        return is_valid_placeholder(&dsn.password).then(|| dsn.password.to_string());
    }
    let password = parse_redis_dsn(value)?.password?;
    is_valid_placeholder(&password).then(|| password.to_string())
}

/// Every assignment in `file`, including ones a later line overrides, or `file:line: reason`
/// for the first parse error.
pub(crate) fn scan_assignments(file: &Path, content: &str) -> Result<Vec<DotenvLine>, String> {
    let effective: HashSet<usize> = parse_dotenv_entries(content)
        .map_err(|err| describe_parse_error(file, &err))?
        .iter()
        .map(|entry| entry.line)
        .collect();
    let mut lines =
        inspect_dotenv_lines(content).map_err(|err| format!("{}: {err}", file.display()))?;
    for line in &mut lines {
        line.overridden = !effective.contains(&line.line);
    }
    Ok(lines)
}

/// A line in a `.env` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceLine {
    pub file: PathBuf,
    pub line: usize,
}

impl fmt::Display for SourceLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.file.display(), self.line)
    }
}

/// `file:line: reason` for a parse error (the reason names the variable when it is safe to).
pub fn describe_parse_error(file: &Path, err: &EnvFileError) -> String {
    match err.line() {
        Some(line) => format!("{}:{line}: {err}", file.display()),
        None => format!("{}: {err}", file.display()),
    }
}

/// Why the vault cannot supply a referenced secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookupFailure {
    Missing,
    /// A leased secret past its TTL.
    Expired,
    /// The vault itself failed. Carries the backend's reason, which never holds a value.
    Unreadable(String),
}

impl From<VaultError> for LookupFailure {
    fn from(err: VaultError) -> Self {
        match err {
            VaultError::NotFound(_) => Self::Missing,
            VaultError::Expired { .. } => Self::Expired,
            other => Self::Unreadable(other.to_string()),
        }
    }
}

/// Reads `placeholder` and discards the value, returning only why that failed.
pub fn lookup_failure(vault: &dyn SecretVault, placeholder: &str) -> Option<LookupFailure> {
    vault.get(placeholder).err().map(LookupFailure::from)
}

/// One variable whose secret will not resolve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VarProblem {
    pub key: String,
    /// Where the variable is assigned; `None` for bindings that do not come from a file.
    pub source: Option<SourceLine>,
    pub placeholder: String,
    pub failure: LookupFailure,
}

impl VarProblem {
    /// The command that fixes it.
    pub fn remedy(&self) -> String {
        let name = term::ghost_name(&self.placeholder);
        match self.failure {
            LookupFailure::Missing => format!("hyp secret set {name}"),
            LookupFailure::Expired => {
                format!("hyp env import <file.hyp-lease>, or hyp secret set {name}")
            }
            LookupFailure::Unreadable(_) => "hyp doctor".to_owned(),
        }
    }
}

/// `API_KEY (.env:3): secret OPENAI is not in the vault`
impl fmt::Display for VarProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.key)?;
        if let Some(source) = &self.source {
            write!(f, " ({source})")?;
        }
        let name = term::ghost_name(&self.placeholder);
        match &self.failure {
            LookupFailure::Missing => write!(f, ": secret {name} is not in the vault"),
            LookupFailure::Expired => write!(f, ": secret {name} has expired"),
            LookupFailure::Unreadable(reason) => {
                write!(f, ": could not read secret {name} ({reason})")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variants_exclude_templates_auto_files_and_unprintable_names() {
        let tmp = tempfile::tempdir().expect("tempdir");
        for name in [
            ".env",
            ".env.local",
            ".env.staging",
            ".env.development",
            ".env.development.local",
            ".env.example",
            ".env.staging.sample",
            ".env.vault",
            ".env.$(id)",
            ".envrc",
        ] {
            fs::write(tmp.path().join(name), "A=1\n").expect("write");
        }
        fs::create_dir(tmp.path().join(".env.d")).expect("dir");
        assert_eq!(
            variant_dotenvs(tmp.path()),
            vec![".env.development", ".env.development.local", ".env.staging"]
        );
        assert_eq!(auto_dotenv(tmp.path()), Some(".env"));
    }

    #[test]
    fn run_prefix_names_every_file_that_would_not_load_by_itself() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path();
        fs::write(dir.join(".env.local"), "A=1\n").expect("write");
        let prefix = |file: &str| run_prefix("hyp", dir, Path::new(file));
        assert_eq!(prefix(".env.local"), "hyp");
        assert_eq!(prefix("./.env.local"), "hyp");
        assert_eq!(prefix(".env.staging"), "hyp --env-file .env.staging");
        assert_eq!(prefix("my env"), "hyp --env-file 'my env'");

        // `.env` now shadows `.env.local`.
        fs::write(dir.join(".env"), "A=1\n").expect("write");
        assert_eq!(prefix(".env.local"), "hyp --env-file .env.local");
        assert_eq!(prefix(".env"), "hyp");
    }

    #[test]
    fn problems_name_the_variable_and_line_but_no_value() {
        let problem = VarProblem {
            key: "API_KEY".to_owned(),
            source: Some(SourceLine {
                file: PathBuf::from(".env.staging"),
                line: 3,
            }),
            placeholder: "HYP_GHOST_OPENAI".to_owned(),
            failure: LookupFailure::Expired,
        };
        assert_eq!(
            problem.to_string(),
            "API_KEY (.env.staging:3): secret OPENAI has expired"
        );
        assert_eq!(
            LookupFailure::from(VaultError::NotFound("HYP_GHOST_X".to_owned())),
            LookupFailure::Missing
        );
        assert_eq!(
            LookupFailure::from(VaultError::Crypto("authentication failed".to_owned())),
            LookupFailure::Unreadable(
                "vault cryptographic error: authentication failed".to_owned()
            )
        );
    }
}
