//! Which `.env` files apply in a folder, and why a variable in one will not work.
//!
//! Everything printed from here is a variable name, a `HYP_GHOST_*` name or `file:line`,
//! never a value.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hyperion_core::{
    EnvFileError, GHOST_PLACEHOLDER_PREFIX, SecretScopeConfig, SecretValue, SecretVault,
    VaultError, extract_ghost_pg_placeholder, host_matches_pattern, is_valid_placeholder,
    parse_dotenv_entries, parse_postgres_dsn, parse_redis_dsn,
};
use zeroize::Zeroizing;

use crate::env_cmd::{DotenvLine, inspect_dotenv_lines};
use crate::plain::Choices;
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

/// True when `value` was meant to refer to a secret (bare, or as a database URL password) but
/// is not a valid placeholder.
pub(crate) fn is_malformed_reference(value: &str) -> bool {
    let malformed = |text: &str| {
        text.trim_start().starts_with(GHOST_PLACEHOLDER_PREFIX) && !is_valid_placeholder(text)
    };
    if malformed(value) {
        return true;
    }
    if let Some(dsn) = parse_postgres_dsn(value) {
        return malformed(&dsn.password);
    }
    parse_redis_dsn(value)
        .and_then(|dsn| dsn.password)
        .is_some_and(|password| malformed(&password))
}

/// Env var name to the database URL a user wrote around a placeholder, such as
/// `redis://:HYP_GHOST_REDIS@cache.internal`. Hyperion's own loopback DSN is not one: it stands
/// for a whole stored URL.
pub(crate) type UrlTemplates = BTreeMap<String, String>;

pub(crate) fn is_url_template(value: &str) -> bool {
    !is_valid_placeholder(value)
        && extract_ghost_pg_placeholder(value).is_none()
        && ghost_reference(value).is_some()
}

/// The value the `.env` text `reference` stands for, given what the vault holds for its
/// placeholder.
///
/// A bare placeholder, or a URL whose vault value is a URL of the same kind, stands for the
/// vault value. In a hand-written URL any other value is the password, and only the password is
/// replaced. `None` when neither reading is safe: a URL is never replaced by a bare password,
/// and a URL of another kind is never sent as one.
pub(crate) fn expand_reference(reference: &str, secret: &SecretValue) -> Option<SecretValue> {
    if is_valid_placeholder(reference) {
        return Some(secret.clone());
    }
    let same_kind = if parse_postgres_dsn(reference).is_some() {
        parse_postgres_dsn(secret.expose()).is_some()
    } else {
        parse_redis_dsn(secret.expose()).is_some()
    };
    if same_kind {
        return Some(secret.clone());
    }
    if !is_url_template(reference) || has_url_scheme(secret.expose()) {
        return None;
    }
    fill_password(reference, secret.expose())
}

fn has_url_scheme(value: &str) -> bool {
    value.split_once("://").is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b))
    })
}

/// `url` with its password component replaced by `password`, percent-encoded.
fn fill_password(url: &str, password: &str) -> Option<SecretValue> {
    let start = url.find("://")? + 3;
    let end = url[start..]
        .find(['/', '?'])
        .map_or(url.len(), |len| start + len);
    let at = url[start..end].rfind('@')?;
    let colon = url[start..start + at].find(':')?;
    // Sized up front so growing never leaves an unwiped copy behind.
    let mut filled = Zeroizing::new(String::with_capacity(url.len() + 3 * password.len()));
    filled.push_str(&url[..=start + colon]);
    for byte in password.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            filled.push(char::from(byte));
        } else {
            filled.push('%');
            for nibble in [byte >> 4, byte & 0x0f] {
                filled.extend(
                    char::from_digit(u32::from(nibble), 16).map(|c| c.to_ascii_uppercase()),
                );
            }
        }
    }
    filled.push_str(&url[start + at..]);
    Some(SecretValue::new(std::mem::take(&mut *filled)))
}

/// Query parameters that never change where a client connects. libpq lets `host`, `hostaddr`,
/// `port` and `service` override the URL, so anything not listed here is refused.
const SAME_DESTINATION_PARAMS: &[&str] = &[
    "application_name",
    "connect_timeout",
    "connection_limit",
    "db",
    "family",
    "max_connection_lifetime",
    "max_idle_connection_lifetime",
    "pgbouncer",
    "pool_timeout",
    "schema",
    "socket_timeout",
    "sslmode",
    "statement_cache_size",
];

/// Whether `[secrets.<NAME>] hosts` covers the destination of `template`, a hand-written database
/// URL about to receive a password from the vault. The `.env` file picks that destination, so an
/// unscoped secret, or a URL a client could read as pointing elsewhere (a host list, `?host=`),
/// is refused.
pub(crate) fn url_host_is_pinned(
    placeholder: &str,
    template: &str,
    scopes: &BTreeMap<String, SecretScopeConfig>,
) -> bool {
    let Some(scope) = scopes.get(placeholder) else {
        return false;
    };
    let Some(host) = parse_postgres_dsn(template)
        .map(|dsn| dsn.host)
        .or_else(|| parse_redis_dsn(template).map(|dsn| dsn.host))
    else {
        return false;
    };
    let single_host = host.parse::<Ipv6Addr>().is_ok()
        || host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b));
    let same_destination = template.split_once('?').is_none_or(|(_, query)| {
        query
            .split('&')
            .filter(|pair| !pair.is_empty())
            .all(|pair| {
                let key = pair.split_once('=').map_or(pair, |(key, _)| key);
                SAME_DESTINATION_PARAMS.contains(&key)
            })
    });
    single_host
        && same_destination
        && scope
            .hosts
            .iter()
            .any(|pattern| host_matches_pattern(&host, pattern))
}

/// The refusal for password-only secrets whose URL is not pinned; `refused` holds
/// `(env var, placeholder)` pairs.
pub(crate) fn unpinned_url_error(refused: &[(String, String)]) -> term::Hint {
    let listed: Vec<String> = refused
        .iter()
        .map(|(var, placeholder)| format!("{var} ({placeholder})"))
        .collect();
    let fixes: Vec<String> = refused
        .iter()
        .map(|(var, placeholder)| {
            let name = term::ghost_name(placeholder);
            format!(
                "for {var}, store the whole URL with `hyp secret set {name}` and write \
                 {var}={placeholder}, or add `[secrets.{name}] hosts = [\"<host>\"]` for its \
                 host to hyperion.toml"
            )
        })
        .collect();
    term::Hint::new(
        format!(
            "refusing to put a vault password into a URL from .env: {}. The vault holds only the \
             password, and no host scope covers where that URL points",
            listed.join(", ")
        ),
        fixes.join("; "),
    )
}

/// One Ghost database listener: its placeholder, and the URL to fill when the vault holds only
/// that URL's password.
pub(crate) type DbGrant = (String, Option<String>);

/// The database URL an env binding connects to, and the listener it needs.
pub(crate) fn db_url(
    env_var: &str,
    placeholder: &str,
    vault: &dyn SecretVault,
    templates: &UrlTemplates,
) -> Option<(DbGrant, SecretValue)> {
    let secret = vault.get(placeholder).ok()?;
    let template = templates.get(env_var);
    let url = match template {
        Some(template) => expand_reference(template, &secret)?,
        None => secret.clone(),
    };
    let template = template.filter(|_| url != secret).cloned();
    Some(((placeholder.to_owned(), template), url))
}

/// The vault as the listener for `grant` sees it. Every read goes to the real vault, so expiry
/// and removal still apply, and the placeholder keeps its name and so its host scope.
pub(crate) fn grant_vault(vault: &Arc<dyn SecretVault>, grant: &DbGrant) -> Arc<dyn SecretVault> {
    match grant {
        (placeholder, Some(template)) => Arc::new(UrlTemplateVault {
            inner: Arc::clone(vault),
            placeholder: placeholder.clone(),
            template: template.clone(),
        }),
        (_, None) => Arc::clone(vault),
    }
}

struct UrlTemplateVault {
    inner: Arc<dyn SecretVault>,
    placeholder: String,
    template: String,
}

impl SecretVault for UrlTemplateVault {
    fn get(&self, placeholder: &str) -> Result<SecretValue, VaultError> {
        let secret = self.inner.get(placeholder)?;
        if placeholder != self.placeholder {
            return Ok(secret);
        }
        expand_reference(&self.template, &secret)
            .ok_or_else(|| VaultError::NotFound(placeholder.to_owned()))
    }

    fn set(&self, placeholder: &str, value: SecretValue) -> Result<(), VaultError> {
        self.inner.set(placeholder, value)
    }

    fn remove(&self, placeholder: &str) -> Result<bool, VaultError> {
        self.inner.remove(placeholder)
    }

    fn list(&self) -> Result<Vec<String>, VaultError> {
        self.inner.list()
    }
}

/// Every assignment in `file`, including ones a later line overrides, or `file:line: reason`
/// for the first parse error.
pub(crate) fn scan_assignments(file: &Path, content: &str) -> Result<Vec<DotenvLine>, String> {
    let effective: HashSet<usize> = parse_dotenv_entries(content)
        .map_err(|err| describe_parse_error(file, &err))?
        .iter()
        .map(|entry| entry.line)
        .collect();
    // Hypi and doctor only act on secret verdicts, which no confirmation changes.
    let mut lines = inspect_dotenv_lines(content, &Choices::default())
        .map_err(|err| format!("{}: {err}", file.display()))?;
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
