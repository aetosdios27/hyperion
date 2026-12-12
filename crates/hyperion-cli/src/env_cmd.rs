use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::SystemTime;

use anyhow::{Context, Result, bail};
use hyperion_core::{
    DEFAULT_PG_PROXY_PORT, EnvFileError, SecretValue, SecretVault, VaultError,
    build_ghost_postgres_dsn, env_key_to_ghost_placeholder, extract_ghost_pg_placeholder,
    is_ghost_postgres_dsn, is_valid_placeholder, parse_dotenv_entries, parse_postgres_dsn,
};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use crate::cli::{EnvArgs, EnvCommand, EnvGhostArgs, EnvPlainArgs, EnvStatusArgs, EnvUnghostArgs};
use crate::commands::ensure_initialized;
use crate::plain::{Candidate, Choices, ValueShape};
use crate::reveal::{ask_yes_no, confirm_reveal, controlling_terminal};
use crate::storage::{DotenvSource, open_vault, read_dotenv_file};
use crate::term::{self, BOLD, DIM, ERR, GHOST, Hint, OK, WARN, WARN_BOLD, paint};

// ---------------------------------------------------------------------------------------
// Smart secret classification
// ---------------------------------------------------------------------------------------

/// Smart-filter verdict for one plaintext `.env` assignment, carrying the one rule that
/// decided it.
///
/// Only [`Classification::Config`] is plaintext on this verdict alone. A launch (`hyp run`)
/// ghosts everything else unless a human has confirmed it plain (see [`crate::plain`]), and so
/// does `hyp env ghost` for [`Classification::Suggested`]. `env ghost` leaves
/// [`Classification::Unknown`] in the file, since it rewrites only what it has a reason to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Classification {
    /// Looks like a credential: ghosted by default.
    Secret(SecretSignal),
    /// Unambiguously not a credential, or confirmed by a human: plaintext on disk and in the
    /// child.
    Config(ConfigSignal),
    /// Looks like configuration, but a human decides: ghosted until confirmed plain.
    Suggested(SuggestSignal),
    /// No rule matched: left alone on disk, ghosted at launch (fail closed).
    Unknown,
}

impl Classification {
    pub fn is_secret(self) -> bool {
        matches!(self, Self::Secret(_))
    }

    /// True only when the assignment may be plaintext without asking anyone.
    pub fn is_positive_config(self) -> bool {
        matches!(self, Self::Config(_))
    }
}

/// Why an assignment was classified as a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretSignal {
    /// The value starts with a known credential format (`sk_live_`, `ghp_`, `AKIA`, a PEM header).
    ValueFormat,
    /// The value is a URL with an embedded password (`scheme://user:pass@host`).
    UrlCredentials,
    /// The value looks randomly generated (see [`looks_random`]).
    HighEntropy,
    /// The key name marks a credential (`*_TOKEN`, `*_SECRET`, `PASSWORD`, ...).
    KeyName,
    /// Nothing says it is a credential, and no human has said it is not. Only reported for
    /// ghosted values; [`classify`] never returns it.
    NotConfirmed,
}

impl SecretSignal {
    pub fn label(self) -> &'static str {
        match self {
            Self::ValueFormat => "known credential format",
            Self::UrlCredentials => "URL with password",
            Self::HighEntropy => "random-looking value",
            Self::KeyName => "secret-looking key name",
            Self::NotConfirmed => "not confirmed plain",
        }
    }
}

/// Why an assignment was classified as non-secret configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigSignal {
    /// A well-known runtime setting (`PORT`, `NODE_ENV`, `RUST_LOG`, ...) with a value that
    /// setting can take, or an OAuth `*_CLIENT_ID`.
    KnownSetting,
    /// A client-bundled public prefix (`NEXT_PUBLIC_*`, `VITE_*`, `PUBLIC_*`).
    PublicPrefix,
    /// A human confirmed it on the terminal. [`classify`] never returns it.
    Confirmed,
}

impl ConfigSignal {
    pub fn label(self) -> &'static str {
        match self {
            Self::KnownSetting => "known runtime setting",
            Self::PublicPrefix => "public client variable",
            Self::Confirmed => "confirmed plain",
        }
    }
}

/// Why an assignment is suggested as configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuggestSignal {
    /// A common tool setting (`CI`, `NO_COLOR`, `RAILS_ENV`, ...).
    CommonSetting,
    /// A boolean or small integer under a key name that hints at no credential. A PIN or door
    /// code looks the same, hence the question.
    PlainLiteral,
}

/// Whether a value is one a named setting can take.
type ValueCheck = fn(&str) -> bool;

/// What a classification rule inspects. Key matchers see the key uppercased; value matchers
/// see the parsed value exactly (case-sensitive).
enum Matcher {
    ValuePrefix(&'static [&'static str]),
    /// `(prefix, n)`: the value starts with `prefix` followed by at least `n` more characters.
    ValuePrefixWithTail(&'static [(&'static str, usize)]),
    ValueUrlWithPassword,
    ValueLooksRandom,
    /// A boolean or small integer whose key name hints at no credential (see
    /// [`is_plain_literal`] and [`key_hints_at_credential`]).
    PlainLiteralValue,
    KeyExact(&'static [&'static str]),
    /// `(key, accepts)`: this exact key holding a value `accepts` allows.
    Setting(&'static [(&'static str, ValueCheck)]),
    KeyPrefix(&'static [&'static str]),
    KeySuffix(&'static [&'static str]),
    KeyContains(&'static [&'static str]),
}

impl Matcher {
    fn matches(&self, upper_key: &str, value: &str) -> bool {
        match self {
            Self::ValuePrefix(prefixes) => prefixes.iter().any(|p| value.starts_with(p)),
            Self::ValuePrefixWithTail(prefixes) => prefixes.iter().any(|(prefix, min_tail)| {
                value
                    .strip_prefix(prefix)
                    .is_some_and(|tail| tail.chars().count() >= *min_tail)
            }),
            Self::ValueUrlWithPassword => url_has_password(value),
            Self::ValueLooksRandom => looks_random(value),
            Self::PlainLiteralValue => {
                is_plain_literal(value) && !key_hints_at_credential(upper_key)
            }
            Self::KeyExact(keys) => keys.contains(&upper_key),
            Self::Setting(settings) => settings
                .iter()
                .any(|(key, accepts)| *key == upper_key && accepts(value)),
            Self::KeyPrefix(prefixes) => prefixes.iter().any(|p| upper_key.starts_with(p)),
            Self::KeySuffix(suffixes) => suffixes.iter().any(|s| upper_key.ends_with(s)),
            Self::KeyContains(needles) => needles.iter().any(|n| upper_key.contains(n)),
        }
    }
}

/// Smart classification rules, evaluated top to bottom: the first match decides, and an
/// assignment no rule matches is [`Classification::Unknown`]. Value rules run first so a
/// credential pasted into a public or config key (`NEXT_PUBLIC_FOO=sk_live_...`,
/// `HOST=<random token>`) is still ghosted.
const RULES: &[(Matcher, Classification)] = &[
    (
        Matcher::ValuePrefix(&[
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
            "hyp_lease_",
            "-----BEGIN ",
        ]),
        Classification::Secret(SecretSignal::ValueFormat),
    ),
    (
        // OpenAI and Anthropic keys (`sk-proj-...`, `sk-ant-...`, classic `sk-...`) carry 32+
        // characters after `sk-`; locale tags such as `sk-SK` carry two.
        Matcher::ValuePrefixWithTail(&[("sk-", 16)]),
        Classification::Secret(SecretSignal::ValueFormat),
    ),
    (
        Matcher::ValueUrlWithPassword,
        Classification::Secret(SecretSignal::UrlCredentials),
    ),
    (
        // Public OAuth client identifiers (e.g. `GOOGLE_CLIENT_ID`, `GITHUB_CLIENT_ID`) are sent
        // to browsers in redirect URLs and often look high-entropy; keep them plaintext unless
        // they carry an explicit secret prefix (checked above) or are forced with `--only`.
        Matcher::KeySuffix(&["_CLIENT_ID"]),
        Classification::Config(ConfigSignal::KnownSetting),
    ),
    (
        Matcher::ValueLooksRandom,
        Classification::Secret(SecretSignal::HighEntropy),
    ),
    (
        // Credential-name rules run BEFORE public prefixes (`NEXT_PUBLIC_*`, `VITE_*`, `PUBLIC_*`)
        // so `VITE_API_KEY` or `NEXT_PUBLIC_APP_TOKEN` is never misclassified as non-secret config.
        // `API_KEY` and `PRIVATE_KEY` are caught by `_KEY` below.
        Matcher::KeyExact(&["SECRET", "TOKEN", "PASSWORD", "AUTH", "DSN"]),
        Classification::Secret(SecretSignal::KeyName),
    ),
    (
        // `_KEY` also covers `_API_KEY`, `_PRIVATE_KEY`, `_ACCESS_KEY` and `_SIGNING_KEY`;
        // `PASSWORD` / `PASSWD` / `PGPASS` / `MYSQL_PWD` cover underscore-free DB password vars
        // such as libpq's `PGPASSWORD` (emitted by `vercel env pull` / Neon).
        Matcher::KeyContains(&[
            "_KEY",
            "_SECRET",
            "_TOKEN",
            "_PASS",
            "PASSWORD",
            "PASSWD",
            "PGPASS",
            "MYSQL_PWD",
            "_AUTH",
            "_CREDENTIAL",
            "_DSN",
            "_WEBHOOK",
            "APIKEY",
        ]),
        Classification::Secret(SecretSignal::KeyName),
    ),
    (
        Matcher::Setting(&[
            ("PORT", is_port),
            ("HOST", is_host),
            ("NODE_ENV", is_environment_name),
            ("APP_ENV", is_environment_name),
            ("RUST_LOG", is_log_filter),
            ("LOG_LEVEL", is_log_level),
            ("DEBUG", is_log_filter),
            ("TZ", is_locale_or_zone),
            ("LANG", is_locale_or_zone),
        ]),
        Classification::Config(ConfigSignal::KnownSetting),
    ),
    (
        Matcher::KeyPrefix(&["NEXT_PUBLIC_", "VITE_", "PUBLIC_"]),
        Classification::Config(ConfigSignal::PublicPrefix),
    ),
    (
        Matcher::KeyExact(&[
            "LC_ALL",
            "LC_CTYPE",
            "HOSTNAME",
            "ENVIRONMENT",
            "RAILS_ENV",
            "RACK_ENV",
            "FLASK_ENV",
            "FLASK_DEBUG",
            "DJANGO_DEBUG",
            "DJANGO_SETTINGS_MODULE",
            "RUST_BACKTRACE",
            "LOGLEVEL",
            "LOG_FORMAT",
            "CI",
            "NO_COLOR",
            "FORCE_COLOR",
        ]),
        Classification::Suggested(SuggestSignal::CommonSetting),
    ),
    (
        // Last, so every credential rule above has already had its say.
        Matcher::PlainLiteralValue,
        Classification::Suggested(SuggestSignal::PlainLiteral),
    ),
];

/// A non-empty value of at most `max` bytes, all alphanumeric or in `punctuation`.
fn is_made_of(value: &str, max: usize, punctuation: &[u8]) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || punctuation.contains(&b))
}

fn is_port(value: &str) -> bool {
    value.bytes().all(|b| b.is_ascii_digit()) && value.parse::<u16>().is_ok()
}

fn is_host(value: &str) -> bool {
    is_made_of(value, 253, b".-_:[]*")
}

/// `development`, `staging`, `e2e`: a short name with at least one letter.
fn is_environment_name(value: &str) -> bool {
    is_made_of(value, 32, b"-_") && value.bytes().any(|b| b.is_ascii_alphabetic())
}

/// `RUST_LOG` directives and `DEBUG` namespaces (`info,tower=debug`, `express:*`, `1`).
fn is_log_filter(value: &str) -> bool {
    is_made_of(value, 256, b"_-:=,.*/ []{}")
}

fn is_log_level(value: &str) -> bool {
    const LEVELS: &[&str] = &[
        "all", "trace", "silly", "debug", "verbose", "http", "info", "notice", "warn", "warning",
        "error", "err", "critical", "crit", "fatal", "silent", "off", "none",
    ];
    LEVELS.iter().any(|level| value.eq_ignore_ascii_case(level))
        || matches!(value.as_bytes(), [b'0'..=b'9'])
}

/// `Europe/Berlin`, `UTC+2`, `en_US.UTF-8`.
fn is_locale_or_zone(value: &str) -> bool {
    is_made_of(value, 64, b"_-+/:.@,")
}

/// Classifies one plaintext `key=value` assignment with the smart default [`RULES`].
pub fn classify(key: &str, value: &str) -> Classification {
    let upper_key = key.to_ascii_uppercase();
    RULES
        .iter()
        .find(|(matcher, _)| matcher.matches(&upper_key, value))
        .map_or(Classification::Unknown, |(_, verdict)| *verdict)
}

/// Most digits a [`is_plain_literal`] integer may have (covers every TCP port).
const PLAIN_INTEGER_MAX_DIGITS: usize = 5;

/// `true`/`false`/`yes`/`no`/`on`/`off` in any case.
pub(crate) fn is_boolean_literal(value: &str) -> bool {
    ["true", "false", "yes", "no", "on", "off"]
        .iter()
        .any(|word| value.eq_ignore_ascii_case(word))
}

/// A [`is_boolean_literal`] word, or an integer of at most [`PLAIN_INTEGER_MAX_DIGITS`]
/// digits. A leading zero (`0042`) reads as a code, not a number.
pub(crate) fn is_plain_literal(value: &str) -> bool {
    if is_boolean_literal(value) {
        return true;
    }
    let digits = value.strip_prefix('-').unwrap_or(value);
    !digits.is_empty()
        && digits.len() <= PLAIN_INTEGER_MAX_DIGITS
        && digits.bytes().all(|b| b.is_ascii_digit())
        && (digits.len() == 1 || !digits.starts_with('0'))
}

/// Words that, anywhere in a key, keep even a boolean or small number hidden.
const CREDENTIAL_WORDS: &[&str] = &[
    "ACCOUNT", "AUTH", "CARD", "CERT", "CODE", "COOKIE", "CRED", "DSN", "KEY", "LOGIN", "PASS",
    "PRIVATE", "PWD", "SALT", "SECRET", "SEED", "SESSION", "SIGN", "TOKEN", "TOTP", "WEBHOOK",
];
/// Short words that count only at the end of a `_`-separated part (`ADMIN_PIN`, not `PING`).
const CREDENTIAL_PART_SUFFIXES: &[&str] = &[
    "2FA", "CVC", "CVV", "IBAN", "MFA", "OTP", "PIN", "PSK", "PW", "SSN",
];

/// Deliberately wider than the secret key-name [`RULES`]: it only decides whether a literal
/// may be offered as config, so a false hit costs nothing but staying ghosted.
fn key_hints_at_credential(upper_key: &str) -> bool {
    CREDENTIAL_WORDS.iter().any(|word| upper_key.contains(word))
        || upper_key
            .split('_')
            .any(|part| CREDENTIAL_PART_SUFFIXES.iter().any(|s| part.ends_with(s)))
}

/// True if `value` is a URL whose authority embeds credentials: either a non-empty password
/// (`scheme://user:pass@host`, `scheme://:pass@host`) or a bare userinfo token without a colon
/// (`scheme://token@host`, as used by Sentry DSNs and some git/registry URLs).
fn url_has_password(value: &str) -> bool {
    let Some((_, rest)) = value.split_once("://") else {
        return false;
    };
    let authority = rest.find(['/', '?', '#']).map_or(rest, |end| &rest[..end]);
    let Some((userinfo, _host)) = authority.rsplit_once('@') else {
        return false;
    };
    if userinfo.is_empty() {
        return false;
    }
    match userinfo.split_once(':') {
        Some((_, password)) => !password.is_empty(),
        None => true,
    }
}

/// Shortest value [`looks_random`] accepts.
const RANDOM_MIN_LEN: usize = 24;
/// Lowest Shannon entropy, in bits per character, [`looks_random`] accepts.
const RANDOM_MIN_BITS_PER_CHAR: f64 = 4.0;
/// [`looks_random`] needs at least one character-class switch per this many letters and digits.
const RANDOM_CHARS_PER_SWITCH: usize = 5;

/// True if `value` looks randomly generated: at least [`RANDOM_MIN_LEN`] characters drawn
/// only from `[A-Za-z0-9_\-+/=.]` (base64, base64url and the usual token separators; no
/// spaces, so URLs and prose never match), with at least [`RANDOM_MIN_BITS_PER_CHAR`] bits of
/// Shannon entropy per character.
///
/// Entropy alone also clears plenty of ordinary config (`/var/lib/postgresql/16/main/pg_hba.conf`
/// scores 4.3), so three shape checks keep config out:
///
/// - **Canonical UUIDs never match.** A UUID under a non-secret key is far more often an
///   identifier (build id, tenant id, client id) than a credential, and an evenly spread one
///   scores 4.06, so without this check a build id would be ghosted at random. A UUID that is
///   a credential usually sits under a secret-looking key (`HEROKU_API_KEY`), which the
///   key-name rules still catch.
/// - **Version strings never match** (`v1.27.3-gke.100+build.4f9c2e1`): tokens never start
///   with `digits.digit`.
/// - **The value must read as random rather than as words.** Paths, hostnames, image refs
///   and CamelCase names switch between lowercase, uppercase and digits only at word
///   boundaries; random base62 and base64 switch on about every other character. A value
///   must switch at least once per [`RANDOM_CHARS_PER_SWITCH`] letters and digits (a capital
///   followed by lowercase, as in `Word`, is not a switch). This misses under 0.3% of random
///   32-character base62/base64 keys.
///
/// Hex has 16 symbols, so hex digests and hex keys top out at exactly 4.0 bits per character
/// and practically never match; the key-name rules catch them. Base64 of any text long
/// enough to reach 24 characters is indistinguishable from a key and is ghosted.
fn looks_random(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < RANDOM_MIN_LEN
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"_-+/=.".contains(b))
        || is_canonical_uuid(bytes)
        || is_version_like(bytes)
    {
        return false;
    }
    let (switches, alnum) = class_switches(bytes);
    alnum > 0
        && switches * RANDOM_CHARS_PER_SWITCH >= alnum
        && shannon_entropy(bytes) >= RANDOM_MIN_BITS_PER_CHAR
}

/// Shannon entropy of `bytes` in bits per byte (0.0 for an empty slice).
fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let len = bytes.len() as f64;
    counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let p = count as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// `8-4-4-4-12` hex digits, either case.
fn is_canonical_uuid(bytes: &[u8]) -> bool {
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => *b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// Starts like a version number: an optional `v`, digits, a dot, then a digit.
fn is_version_like(bytes: &[u8]) -> bool {
    let rest = bytes
        .strip_prefix(b"v")
        .or_else(|| bytes.strip_prefix(b"V"))
        .unwrap_or(bytes);
    let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    digits > 0
        && rest.get(digits) == Some(&b'.')
        && rest.get(digits + 1).is_some_and(u8::is_ascii_digit)
}

/// Counts `(switches, letters_and_digits)`: how often consecutive letters and digits change
/// between lowercase, uppercase and digit. Any other byte ends a run, and uppercase followed
/// by lowercase (a capitalized word) does not count.
fn class_switches(bytes: &[u8]) -> (usize, usize) {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Class {
        Lower,
        Upper,
        Digit,
    }

    let mut switches = 0;
    let mut alnum = 0;
    let mut prev: Option<Class> = None;
    for &b in bytes {
        let class = match b {
            b'a'..=b'z' => Class::Lower,
            b'A'..=b'Z' => Class::Upper,
            b'0'..=b'9' => Class::Digit,
            _ => {
                prev = None;
                continue;
            }
        };
        alnum += 1;
        if let Some(prev) = prev
            && prev != class
            && !(prev == Class::Upper && class == Class::Lower)
        {
            switches += 1;
        }
        prev = Some(class);
    }
    (switches, alnum)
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
    fn skip_reason(&self, key: &str, value: &str, choices: &Choices) -> Option<SkipReason> {
        match self {
            Self::All => None,
            Self::Only(keys) => (!keys.contains(key)).then_some(SkipReason::NotInOnly),
            Self::Skip(keys) if keys.contains(key) => Some(SkipReason::Excluded),
            Self::Smart | Self::Skip(_) => match classify(key, value) {
                Classification::Secret(_) => None,
                Classification::Config(_) => Some(SkipReason::NonSecret),
                class @ (Classification::Suggested(_) | Classification::Unknown) => {
                    match choices.answer(key, value) {
                        Some(plain) => plain.then_some(SkipReason::ConfirmedPlain),
                        None => (class == Classification::Unknown && !choices.knows(key))
                            .then_some(SkipReason::NonSecret),
                    }
                }
            },
        }
    }

    /// True if this filter would leave `key=value` to a human who has not answered yet.
    fn needs_answer(&self, key: &str, value: &str, choices: &Choices) -> bool {
        match self {
            Self::All | Self::Only(_) => return false,
            Self::Skip(keys) if keys.contains(key) => return false,
            Self::Smart | Self::Skip(_) => {}
        }
        choices.answer(key, value).is_none()
            && match classify(key, value) {
                Classification::Suggested(_) => true,
                Classification::Unknown => choices.knows(key),
                Classification::Secret(_) | Classification::Config(_) => false,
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
    /// Smart filtering found no reason to ghost it.
    NonSecret,
    /// A human confirmed it as config.
    ConfirmedPlain,
    /// Named in `--skip`.
    Excluded,
    /// Not named in `--only`.
    NotInOnly,
}

impl SkipReason {
    fn label(self) -> &'static str {
        match self {
            Self::NonSecret => "non-secret",
            Self::ConfirmedPlain => "confirmed plain",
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
    pub rewritten: Zeroizing<String>,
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

/// Which ghosted assignments `hyp env unghost` restores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnghostSelection {
    /// Every ghosted key whose vault value [`classify`]s as config (`--config`).
    Config,
    /// Exactly these keys (`KEY ...`). A vault value that classifies as a secret is refused
    /// unless `allow_secret` (`--allow-secret`).
    Keys {
        keys: BTreeSet<String>,
        allow_secret: bool,
    },
}

impl UnghostSelection {
    /// Builds the selection from `KEY ...` / `--config` / `--allow-secret`. Clap already
    /// rejects bad combinations; this re-checks so library callers fail closed too.
    pub fn from_args(keys: &[String], config: bool, allow_secret: bool) -> Result<Self> {
        match (config, keys.is_empty(), allow_secret) {
            (true, true, false) => Ok(Self::Config),
            (true, _, _) => bail!("--config cannot be combined with KEY arguments or --allow-secret"),
            (false, false, _) => Ok(Self::Keys {
                keys: keys.iter().cloned().collect(),
                allow_secret,
            }),
            (false, true, _) => Err(Hint::new(
                "no keys to restore",
                "name them (`hyp env unghost PORT NODE_ENV`) or restore every config value with `hyp env unghost --config`",
            )
            .into()),
        }
    }
}

/// Why `hyp env unghost` left a ghosted assignment alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepReason {
    /// `--config`: the vault value classifies as a secret.
    Secret(SecretSignal),
    /// `--config`: the placeholder has no vault value to classify or restore.
    MissingInVault,
    /// `KEY ...`: not one of the named keys.
    NotNamed,
}

impl KeepReason {
    fn label(self) -> String {
        match self {
            Self::Secret(SecretSignal::NotConfirmed) => SecretSignal::NotConfirmed.label().into(),
            Self::Secret(signal) => format!("secret, {}", signal.label()),
            Self::MissingInVault => "missing in vault".to_owned(),
            Self::NotNamed => "not named".to_owned(),
        }
    }
}

/// Outcome of a single `.env` assignment planned for `hyp env unghost`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnghostLineAction {
    /// The placeholder is replaced by its vault value, which classifies as config.
    Restored {
        key: String,
        placeholder: String,
        signal: ConfigSignal,
    },
    /// The placeholder is replaced by a vault value that classifies as a secret
    /// (`--allow-secret`): the secret ends up in plaintext on disk.
    RestoredSecret {
        key: String,
        placeholder: String,
        signal: SecretSignal,
    },
    /// The placeholder stays in place.
    Kept {
        key: String,
        placeholder: String,
        reason: KeepReason,
    },
    /// A named key whose value is already plaintext; nothing to restore.
    AlreadyPlaintext { key: String },
}

impl UnghostLineAction {
    fn key(&self) -> &str {
        match self {
            Self::Restored { key, .. }
            | Self::RestoredSecret { key, .. }
            | Self::Kept { key, .. }
            | Self::AlreadyPlaintext { key } => key,
        }
    }
}

/// Pure, side-effect-free restore plan for a `.env` file.
pub struct UnghostPlan {
    /// Rewritten `.env` file content. Zeroized on drop: with `--allow-secret` it holds secrets.
    pub rewritten: Zeroizing<String>,
    /// Per-key restore summary (never contains values).
    pub actions: Vec<UnghostLineAction>,
    /// Whether the rewritten file differs from the original.
    pub changed: bool,
}

/// Per-outcome counts for an [`UnghostPlan`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct UnghostCounts {
    restored: usize,
    secrets: usize,
    kept: usize,
    plaintext: usize,
}

impl UnghostCounts {
    fn tally(actions: &[UnghostLineAction]) -> Self {
        let mut counts = Self::default();
        for action in actions {
            match action {
                UnghostLineAction::Restored { .. } => counts.restored += 1,
                UnghostLineAction::RestoredSecret { .. } => {
                    counts.restored += 1;
                    counts.secrets += 1;
                }
                UnghostLineAction::Kept { .. } => counts.kept += 1,
                UnghostLineAction::AlreadyPlaintext { .. } => counts.plaintext += 1,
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
    /// Value is `HYP_GHOST_*`, but its vault value classifies as non-secret config, so it
    /// probably should not be ghosted (`hyp env unghost --config` restores it).
    GhostedConfig {
        key: String,
        placeholder: String,
        signal: ConfigSignal,
    },
    /// Value is `HYP_GHOST_*` but the secret is missing from the vault.
    GhostedMissing { key: String, placeholder: String },
    /// Value is `HYP_GHOST_*` but the leased secret's TTL has passed.
    GhostedExpired { key: String, placeholder: String },
    /// Plaintext value that [`classify`] flags as a secret.
    PlaintextExposed { key: String, signal: SecretSignal },
    /// Plaintext value that is unambiguous or confirmed non-secret configuration.
    Config { key: String, signal: ConfigSignal },
    /// Plaintext value that looks like config but awaits a human; `hyp run` hides it.
    Suggested { key: String },
    /// Plaintext value no rule recognizes; `hyp run` hides it from the command.
    Unknown { key: String },
}

impl EnvKeyStatus {
    fn key(&self) -> &str {
        match self {
            Self::GhostedReady { key, .. }
            | Self::GhostedConfig { key, .. }
            | Self::GhostedMissing { key, .. }
            | Self::GhostedExpired { key, .. }
            | Self::PlaintextExposed { key, .. }
            | Self::Config { key, .. }
            | Self::Suggested { key }
            | Self::Unknown { key } => key,
        }
    }

    fn label(&self) -> &'static str {
        match self {
            Self::GhostedReady { .. } => "ghosted (ready)",
            Self::GhostedConfig { .. } => "ghosted (non-secret)",
            Self::GhostedMissing { .. } => "missing in vault",
            Self::GhostedExpired { .. } => "expired in vault",
            Self::PlaintextExposed { .. } => "plaintext (secret — exposed)",
            Self::Config { .. } => "config (non-secret)",
            Self::Suggested { .. } => "config? (unconfirmed)",
            Self::Unknown { .. } => "unrecognized",
        }
    }
}

// ---------------------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------------------

/// Dispatches `hyperion env <subcommand>`.
/// When the caller relied on the default `.env` path and `.env` does not exist in the current
/// directory, fall back to `.env.local` (standard for Next.js / `vercel env pull`) if present.
fn resolve_default_dotenv_path(path: std::path::PathBuf) -> std::path::PathBuf {
    if path == Path::new(".env") && !path.exists() {
        let env_local = std::path::PathBuf::from(".env.local");
        if env_local.exists() {
            return env_local;
        }
    }
    path
}

pub async fn cmd_env(data_dir: &Path, args: EnvArgs) -> Result<()> {
    match args.command {
        EnvCommand::Ghost(mut ghost_args) => {
            ghost_args.path = resolve_default_dotenv_path(ghost_args.path);
            cmd_env_ghost(data_dir, ghost_args)
        }
        EnvCommand::Unghost(mut unghost_args) => {
            unghost_args.path = resolve_default_dotenv_path(unghost_args.path);
            cmd_env_unghost(data_dir, unghost_args)
        }
        EnvCommand::Plain(mut plain_args) => {
            plain_args.file = resolve_default_dotenv_path(plain_args.file);
            cmd_env_plain(data_dir, plain_args)
        }
        EnvCommand::Status(mut status_args) => {
            status_args.path = resolve_default_dotenv_path(status_args.path);
            cmd_env_status(data_dir, status_args)
        }
        EnvCommand::Hydrate(hydrate_args) => {
            crate::hydrate_cmd::run_env_hydrate(data_dir, hydrate_args).await
        }
        EnvCommand::Share(share_args) => {
            crate::hydrate_cmd::run_lease_share(data_dir, share_args).await
        }
    }
}

/// Refuses to rewrite a symlink: replacing it with a regular file would leave the target's
/// old contents on disk.
fn reject_symlink(path: &Path, command: &str, hint: &str) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(Hint::new(
            format!(
                "refusing to {command} symlink '{}': pass the target file directly",
                path.display()
            ),
            hint,
        )
        .into());
    }
    Ok(())
}

/// [`classify`], upgraded to config if a human confirmed this key and value shape.
fn classify_confirmed(key: &str, value: &str, choices: &Choices) -> Classification {
    match classify(key, value) {
        Classification::Suggested(_) | Classification::Unknown
            if choices.answer(key, value) == Some(true) =>
        {
            Classification::Config(ConfigSignal::Confirmed)
        }
        class => class,
    }
}

/// Shared classification for a ghosted `.env` entry (`KEY=HYP_GHOST_...`) used by
/// `plan_unghost_dotenv`, `inspect_dotenv_status` and `env plain`.
///
/// Requires [`Classification::Config`] for BOTH the destination key AND the vault
/// placeholder's implied key, so aliases like `PORT=HYP_GHOST_DB_PASSWORD` or
/// `PORT=HYP_GHOST_DOOR` can never bypass `--allow-secret`. A confirmation covers the
/// placeholder only when it is named after the confirmed key.
fn classify_ghosted_entry(
    key: &str,
    placeholder: &str,
    real_value: &str,
    choices: &Choices,
) -> Result<ConfigSignal, SecretSignal> {
    let placeholder_key = placeholder
        .strip_prefix(hyperion_core::GHOST_PLACEHOLDER_PREFIX)
        .unwrap_or(placeholder);
    let key_class = classify_confirmed(key, real_value, choices);
    let placeholder_class = if placeholder_key.eq_ignore_ascii_case(key) {
        key_class
    } else {
        classify(placeholder_key, real_value)
    };
    match (key_class, placeholder_class) {
        (Classification::Secret(signal), _) | (_, Classification::Secret(signal)) => Err(signal),
        (Classification::Config(signal), Classification::Config(_)) => Ok(signal),
        _ => Err(SecretSignal::NotConfirmed),
    }
}

/// Acquires an exclusive per-dotenv-file lock in a per-user runtime/temp directory (never
/// creating dotfiles in the user's repo) so concurrent `ghost`/`unghost` commands targeting the
/// same `.env` file with different `--dir` vaults cannot overwrite each other with stale snapshots.
#[cfg(unix)]
fn acquire_dotenv_path_lock(path: &Path) -> Result<fs::File> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    use std::path::PathBuf;

    let canonical = match fs::canonicalize(path) {
        Ok(p) => p,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(Hint::new(
                format!("env file not found: {}", path.display()),
                missing_env_file_hint(
                    "ghost",
                    "pass a path (e.g. `hyp env ghost .env.local`) or run from a directory with a .env file",
                ),
            )
            .into());
        }
        Err(err) => {
            return Err(err).with_context(|| format!("failed to canonicalize {}", path.display()));
        }
    };
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in canonical.as_os_str().as_encoded_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let hex = format!("{hash:016x}");
    let uid = rustix::process::getuid().as_raw();

    let is_verified_owner_dir = |meta: &fs::Metadata| -> bool {
        meta.is_dir()
            && !meta.file_type().is_symlink()
            && meta.uid() == uid
            && (meta.mode() & 0o7777) == 0o700
    };

    let runtime_dir = PathBuf::from(format!("/run/user/{uid}"));
    let lock_dir = match fs::symlink_metadata(&runtime_dir) {
        Ok(meta) => {
            if !is_verified_owner_dir(&meta) {
                anyhow::bail!(
                    "refusing to use untrusted runtime lock directory {} (must be an owner-only 0700 directory)",
                    runtime_dir.display()
                );
            }
            runtime_dir
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let fallback_dir = PathBuf::from(format!("/tmp/hyperion-locks-{uid}"));
            let _ = fs::DirBuilder::new().mode(0o700).create(&fallback_dir);
            let meta = fs::symlink_metadata(&fallback_dir).with_context(|| {
                format!(
                    "failed to inspect lock directory {}",
                    fallback_dir.display()
                )
            })?;
            if !is_verified_owner_dir(&meta) {
                anyhow::bail!(
                    "refusing to use untrusted lock directory {} (must be an owner-only 0700 directory)",
                    fallback_dir.display()
                );
            }
            fallback_dir
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed to inspect runtime lock directory {}",
                    runtime_dir.display()
                )
            });
        }
    };

    let lock_path = lock_dir.join(format!("hyperion-env-{hex}.lock"));
    let file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(&lock_path)
        .with_context(|| format!("failed to open env file lock {}", lock_path.display()))?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive).with_context(|| {
        format!(
            "failed to acquire exclusive lock on {}",
            lock_path.display()
        )
    })?;
    Ok(file)
}

#[cfg(not(unix))]
fn acquire_dotenv_path_lock(_path: &Path) -> Result<()> {
    // Never rewrite a dotenv file unlocked.
    anyhow::bail!("atomic cross-process env file locking is only supported on Unix platforms");
}

/// Ghosts `path` using smart defaults (invoked by both `hyp env ghost` and the Hypi butler).
pub(crate) fn ghost_dotenv_path(data_dir: &Path, path: std::path::PathBuf) -> Result<()> {
    cmd_env_ghost(
        data_dir,
        EnvGhostArgs {
            path,
            dry_run: false,
            all: false,
            only: Vec::new(),
            skip: Vec::new(),
        },
    )
}

fn cmd_env_ghost(data_dir: &Path, args: EnvGhostArgs) -> Result<()> {
    // Reject symlinks before touching the vault or rewriting, so we never replace a symlink
    // with a regular file while leaving its target plaintext on disk.
    reject_symlink(
        &args.path,
        "ghost",
        "resolve the symlink target and run `hyp env ghost <target>` so no plaintext copy remains",
    )?;

    let filter = GhostFilter::from_args(args.all, &args.only, &args.skip)?;

    if args.dry_run {
        let raw = read_env_file(
            &args.path,
            "pass a path (e.g. `hyp env ghost .env.local`) or run from a directory with a .env file",
        )?;
        let choices = Choices::load_or_warn(data_dir, &args.path);
        let plan = plan_ghost_dotenv(&raw, &filter, &choices).with_context(|| {
            format!(
                "cannot ghost {} (no files or secrets were modified)",
                args.path.display()
            )
        })?;
        let counts = GhostCounts::tally(&plan.actions);
        print_ghost_report(&args.path, &plan.actions, counts, true);
        let undecided = unanswered(&raw, &filter, &choices, &args.path)?;
        if !undecided.is_empty() {
            let names: Vec<&str> = undecided.iter().map(|c| c.key.as_str()).collect();
            anstream::println!(
                "  {}",
                paint(
                    DIM,
                    format!(
                        "a real run asks whether to keep these plain: {}",
                        names.join(" ")
                    )
                )
            );
            anstream::println!();
        }
        return Ok(());
    }

    // Hold the exclusive cross-process vault + keyring lock AND per-dotenv-file lock across
    // the ENTIRE read -> plan -> vault compare-and-store -> atomic file replacement transaction
    // so concurrent `ghost`, `unghost`, `secret set`, and `secret rm` (even with different `--dir`)
    // cannot race or publish stale snapshots.
    let _vault_lock = crate::storage::acquire_vault_lock(data_dir)?;
    let _env_lock = acquire_dotenv_path_lock(&args.path)?;
    let (raw, fingerprint) = read_ghost_snapshot(
        &args.path,
        "pass a path (e.g. `hyp env ghost .env.local`) or run from a directory with a .env file",
    )?;
    // Asked under the locks, so the file the human answered about is the one rewritten.
    let mut choices = Choices::load_or_warn(data_dir, &args.path);
    let undecided = unanswered(&raw, &filter, &choices, &args.path)?;
    if !undecided.is_empty() {
        crate::plain::decide(data_dir, &undecided, controlling_terminal);
        choices = Choices::load_or_warn(data_dir, &args.path);
    }
    let plan = plan_ghost_dotenv(&raw, &filter, &choices).with_context(|| {
        format!(
            "cannot ghost {} (no files or secrets were modified)",
            args.path.display()
        )
    })?;
    let counts = GhostCounts::tally(&plan.actions);

    if !plan.secrets_to_store.is_empty() {
        fingerprint.verify(&args.path)?;
        // Silently initialize ~/.hyperion only when there are real secrets to store.
        ensure_initialized(data_dir, false)?;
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
                Ok(_) | Err(VaultError::NotFound { .. }) => {}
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
        atomic_write_preserving_perms(
            &args.path,
            plan.rewritten.as_bytes(),
            false,
            Some(fingerprint),
        )?;
    }

    print_ghost_report(&args.path, &plan.actions, counts, false);
    Ok(())
}

fn check_unghost_allow_secret_allowed(
    allow_secret: bool,
    hyperion_active: Option<&std::ffi::OsStr>,
) -> Result<()> {
    if allow_secret && hyperion_active.is_some_and(|v| v == "1") {
        return Err(Hint::new(
            "refusing `hyp env unghost --allow-secret` inside an active Hyperion session",
            "exit the Hyperion session and run `hyp env unghost --allow-secret` in your own shell",
        )
        .into());
    }
    Ok(())
}

fn cmd_env_unghost(data_dir: &Path, args: EnvUnghostArgs) -> Result<()> {
    check_unghost_allow_secret_allowed(
        args.allow_secret,
        std::env::var_os("HYPERION_ACTIVE").as_deref(),
    )?;

    reject_symlink(
        &args.path,
        "unghost",
        "resolve the symlink target and run `hyp env unghost --file <target>`",
    )?;

    let selection = UnghostSelection::from_args(&args.keys, args.config, args.allow_secret)?;

    if args.dry_run {
        let raw = read_env_file(
            &args.path,
            "pass the file with --file (e.g. `hyp env unghost --config --file .env.local`)",
        )?;
        // Read-only vault open ensures `--dry-run` never creates data_dir or vault.key.
        let vault = crate::storage::open_vault_readonly(data_dir)?;
        let choices = Choices::load_or_warn(data_dir, &args.path);
        let plan =
            plan_unghost_dotenv(&raw, &selection, vault.as_ref(), &choices).with_context(|| {
                format!(
                    "cannot unghost {} (no files were modified)",
                    args.path.display()
                )
            })?;
        print_unghost_report(&args.path, &plan.actions, true);
        return Ok(());
    }

    // Hold the exclusive vault + keyring lock AND per-dotenv-file lock across read -> plan ->
    // atomic rewrite so concurrent `secret set`, `secret rm`, `ghost`, and `unghost` cannot
    // interleave even across different `--dir` values.
    let _vault_lock = crate::storage::acquire_vault_lock(data_dir)?;
    let _env_lock = acquire_dotenv_path_lock(&args.path)?;
    let raw = read_env_file(
        &args.path,
        "pass the file with --file (e.g. `hyp env unghost --config --file .env.local`)",
    )?;
    // Unghost only reads the vault; the vault keeps every value it restores.
    let vault = crate::storage::open_vault_readonly(data_dir)?;
    let choices = Choices::load_or_warn(data_dir, &args.path);
    let plan =
        plan_unghost_dotenv(&raw, &selection, vault.as_ref(), &choices).with_context(|| {
            format!(
                "cannot unghost {} (no files were modified)",
                args.path.display()
            )
        })?;

    let secret_keys: Vec<&str> = plan
        .actions
        .iter()
        .filter(|a| matches!(a, UnghostLineAction::RestoredSecret { .. }))
        .map(UnghostLineAction::key)
        .collect();
    let restores_secret = !secret_keys.is_empty();
    if restores_secret {
        // The locks stay held so the confirmed plan is exactly what gets written.
        confirm_reveal(
            controlling_terminal,
            "env unghost --allow-secret",
            &format!("written in plaintext to {}", args.path.display()),
            &secret_keys,
        )?;
    }

    if plan.changed {
        atomic_write_preserving_perms(
            &args.path,
            plan.rewritten.as_bytes(),
            restores_secret,
            None,
        )?;
    }

    print_unghost_report(&args.path, &plan.actions, false);
    Ok(())
}

fn cmd_env_status(data_dir: &Path, args: EnvStatusArgs) -> Result<()> {
    let raw = read_env_file(
        &args.path,
        &missing_env_file_hint(
            "status",
            "pass a path (e.g. `hyp env status .env.local`) or run from a directory with a .env file",
        ),
    )?;
    let vault = crate::storage::open_vault_readonly(data_dir)?;
    let choices = Choices::load_or_warn(data_dir, &args.path);
    let entries = inspect_dotenv_status(&raw, vault.as_ref(), &choices)
        .with_context(|| format!("failed to inspect {}", args.path.display()))?;

    print_status_table(&args.path, &entries);
    Ok(())
}

/// `hyp env plain`: records, or with `--reset` forgets, which variables of this project may be
/// plaintext. Both are confirmed on the controlling terminal.
fn cmd_env_plain(data_dir: &Path, args: EnvPlainArgs) -> Result<()> {
    if std::env::var_os("HYPERION_ACTIVE").is_some() {
        return Err(Hint::new(
            "refusing `hyp env plain` inside an active Hyperion session",
            "exit the Hyperion session and run it in your own shell",
        )
        .into());
    }
    let names: BTreeSet<String> = args.names.into_iter().collect();
    if args.reset {
        return reset_plain(data_dir, &args.file, names);
    }

    let raw = read_env_file(
        &args.file,
        "pass the file with --file (e.g. `hyp env plain FLAG --file .env.local`)",
    )?;
    let entries = parse_dotenv_entries(&raw)
        .with_context(|| format!("failed to parse {}", args.file.display()))?;
    let present: HashSet<&str> = entries.iter().map(|e| e.key.as_str()).collect();
    ensure_named_keys_present("named key(s)", &names, &present)?;

    let mut vault = None;
    let mut candidates = Vec::new();
    let mut ghosted = Vec::new();
    for entry in entries.iter().filter(|e| names.contains(&e.key)) {
        let key = entry.key.as_str();
        let (value, class) = match ghost_placeholder(entry.value.expose()) {
            Some(placeholder) => {
                if vault.is_none() {
                    vault = Some(crate::storage::open_vault_readonly(data_dir)?);
                }
                let Some(vault) = &vault else { continue };
                let real = vault.get(&placeholder).with_context(|| {
                    format!("cannot read the value behind {key} ({placeholder})")
                })?;
                let class = match classify_ghosted_entry(
                    key,
                    &placeholder,
                    real.expose(),
                    &Choices::default(),
                ) {
                    Ok(signal) => Classification::Config(signal),
                    Err(SecretSignal::NotConfirmed) => Classification::Unknown,
                    Err(signal) => Classification::Secret(signal),
                };
                ghosted.push(key);
                (real, class)
            }
            None => (entry.value.clone(), classify(key, entry.value.expose())),
        };
        if let Classification::Secret(signal) = class {
            return Err(Hint::new(
                format!(
                    "{key} looks like a secret ({}); it stays ghosted",
                    signal.label()
                ),
                "nothing was changed",
            )
            .into());
        }
        candidates.push(Candidate {
            file: args.file.clone(),
            key: key.to_owned(),
            shape: ValueShape::of(value.expose()),
        });
    }

    let list: Vec<&str> = candidates.iter().map(|c| c.key.as_str()).collect();
    confirm_on_terminal(&format!(
        "keep these plain, visible to every command run through hyp? {}",
        list.join(" ")
    ))?;
    crate::plain::record(data_dir, &candidates, true)?;
    anstream::println!(
        "{}",
        term::success(format!("plain from the next launch: {}", list.join(" ")))
    );
    if !ghosted.is_empty() {
        let flag = if args.file == Path::new(".env") {
            String::new()
        } else {
            format!(" --file {}", args.file.display())
        };
        anstream::println!(
            "  {}",
            paint(
                DIM,
                format!(
                    "still ghosted in the file; restore with: hyp env unghost {}{flag}",
                    ghosted.join(" ")
                )
            )
        );
    }
    Ok(())
}

fn reset_plain(data_dir: &Path, file: &Path, mut names: BTreeSet<String>) -> Result<()> {
    let choices = Choices::load(data_dir, file)?;
    if names.is_empty() {
        names = choices.names().map(str::to_owned).collect();
    } else {
        names.retain(|name| choices.knows(name));
    }
    if names.is_empty() {
        anstream::println!("  {}", paint(DIM, "no decisions to forget"));
        return Ok(());
    }
    let list: Vec<&str> = names.iter().map(String::as_str).collect();
    confirm_on_terminal(&format!(
        "forget the plain/ghosted answers for: {}",
        list.join(" ")
    ))?;
    crate::plain::forget(data_dir, file, &names)?;
    anstream::println!(
        "{}",
        term::success(format!("forgotten: {}", list.join(" ")))
    );
    Ok(())
}

fn confirm_on_terminal(question: &str) -> Result<()> {
    let answer = ask_yes_no(controlling_terminal, question).context(
        "`env plain` requires an interactive controlling terminal to confirm; nothing was changed",
    )?;
    if answer != Some(true) {
        bail!("`env plain` was not confirmed; nothing was changed");
    }
    Ok(())
}

/// Scans the current directory (bounded) for `.env.*` files so missing-file errors can
/// point the user straight at `.env.development` / `.env.staging` instead of a generic hint.
fn missing_env_file_hint(subcmd: &str, fallback: &str) -> String {
    let Ok(entries) = fs::read_dir(".") else {
        return fallback.to_owned();
    };
    let mut candidates: Vec<String> = entries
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
    candidates.sort();
    if let Some(first) = candidates.first() {
        format!("found {first} in this directory — try `hyp env {subcmd} {first}`")
    } else {
        fallback.to_owned()
    }
}

#[derive(PartialEq, Eq)]
struct DotenvFingerprint {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    len: u64,
    modified: SystemTime,
}

impl DotenvFingerprint {
    fn from_metadata(path: &Path, meta: &fs::Metadata) -> Result<Self> {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;

        #[cfg(unix)]
        if meta.nlink() > 1 {
            return Err(Hint::new(
                format!("refusing to ghost hard-linked env file: {}", path.display()),
                "ghosting would leave a plaintext copy behind. Remove the other hard links before retrying",
            )
            .into());
        }

        Ok(Self {
            #[cfg(unix)]
            dev: meta.dev(),
            #[cfg(unix)]
            ino: meta.ino(),
            len: meta.len(),
            modified: meta.modified().with_context(|| {
                format!("failed to read modification time for {}", path.display())
            })?,
        })
    }

    fn verify(&self, path: &Path) -> Result<()> {
        let conflict = || {
            Hint::new(
                format!(
                    "env file changed on disk during ghosting: {}",
                    path.display()
                ),
                "review the current file and retry `hyp env ghost`",
            )
        };
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(conflict().into());
            }
            Err(err) => {
                return Err(err).with_context(|| format!("failed to verify {}", path.display()));
            }
        };
        if !meta.is_file() || Self::from_metadata(path, &meta)? != *self {
            return Err(conflict().into());
        }
        Ok(())
    }
}

fn read_ghost_snapshot(path: &Path, hint: &str) -> Result<(Zeroizing<String>, DotenvFingerprint)> {
    let file = open_env_file(path, hint)?;
    // Taken before the read, so a save during it is seen as a change.
    let meta = file
        .metadata()
        .with_context(|| format!("failed to inspect {}", path.display()))?;
    let content = read_dotenv_file(file, path, DotenvSource::RegularFile)?;
    Ok((content, DotenvFingerprint::from_metadata(path, &meta)?))
}

fn read_env_file(path: &Path, hint: &str) -> Result<Zeroizing<String>> {
    read_dotenv_file(open_env_file(path, hint)?, path, DotenvSource::RegularFile)
}

fn open_env_file(path: &Path, hint: &str) -> Result<fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        match fs::OpenOptions::new()
            .read(true)
            .custom_flags(
                (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32,
            )
            .open(path)
        {
            Ok(f) => Ok(f),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Err(Hint::new(format!("env file not found: {}", path.display()), hint).into())
            }
            Err(err) if err.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) => {
                Err(Hint::new(
                    format!("refusing to follow symlink: {}", path.display()),
                    "resolve the symlink target and pass the real file path",
                )
                .into())
            }
            Err(err) => Err(err).with_context(|| format!("failed to open {}", path.display())),
        }
    }
    #[cfg(not(unix))]
    match fs::File::open(path) {
        Ok(f) => Ok(f),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            Err(Hint::new(format!("env file not found: {}", path.display()), hint).into())
        }
        Err(err) => Err(err).with_context(|| format!("failed to open {}", path.display())),
    }
}

/// The placeholder a value already refers to, bare or inside a ghost Postgres DSN.
fn ghost_placeholder(value: &str) -> Option<String> {
    if is_valid_placeholder(value) {
        Some(value.to_owned())
    } else {
        extract_ghost_pg_placeholder(value)
    }
}

/// Assignments `filter` cannot decide without asking, one per key.
fn unanswered(
    content: &str,
    filter: &GhostFilter,
    choices: &Choices,
    path: &Path,
) -> Result<Vec<Candidate>> {
    let mut undecided: Vec<Candidate> = Vec::new();
    rewrite_assignments(content, |Assignment { key, value, .. }| {
        if ghost_placeholder(value.expose()).is_none()
            && filter.needs_answer(key, value.expose(), choices)
        {
            undecided.retain(|c| c.key != key);
            undecided.push(Candidate {
                file: path.to_path_buf(),
                key: key.to_owned(),
                shape: ValueShape::of(value.expose()),
            });
        }
        Ok(None)
    })?;
    Ok(undecided)
}

/// Builds a [`GhostPlan`] for `filter` without side effects.
///
/// Rewrites through [`rewrite_assignments`], so formatting is preserved byte-for-byte. Fails if
/// `--only` / `--skip` name a key that has no non-empty assignment in the file. Under smart
/// filtering a suggested-config value is ghosted unless `choices` says to keep it plain.
pub fn plan_ghost_dotenv(
    content: &str,
    filter: &GhostFilter,
    choices: &Choices,
) -> Result<GhostPlan> {
    let mut secrets_to_store: Vec<(String, SecretValue)> = Vec::new();
    let mut actions: Vec<GhostLineAction> = Vec::new();
    let mut present_keys: HashSet<&str> = HashSet::new();

    let rewrite = rewrite_assignments(
        content,
        |Assignment {
             line_no,
             key,
             value,
         }| {
            present_keys.insert(key);

            if is_valid_placeholder(value.expose()) {
                actions.push(GhostLineAction::AlreadyGhosted {
                    key: key.to_owned(),
                    placeholder: value.expose().to_owned(),
                });
                return Ok(None);
            }

            if let Some(pg_placeholder) = extract_ghost_pg_placeholder(value.expose()) {
                actions.push(GhostLineAction::AlreadyGhosted {
                    key: key.to_owned(),
                    placeholder: pg_placeholder,
                });
                return Ok(None);
            }

            if let Some(reason) = filter.skip_reason(key, value.expose(), choices) {
                actions.push(GhostLineAction::Skipped {
                    key: key.to_owned(),
                    reason,
                });
                return Ok(None);
            }

            let placeholder = env_key_to_ghost_placeholder(key).with_context(|| {
                format!(
                    "cannot map env key '{key}' at line {line_no} to a valid HYP_GHOST_* placeholder"
                )
            })?;
            // Reject conflicting plaintext values for the same placeholder within one file.
            if let Some((_, existing)) = secrets_to_store.iter().find(|(p, _)| p == &placeholder) {
                if existing != value {
                    bail!(
                        "conflicting plaintext values for {placeholder} at line {line_no}; resolve duplicates before ghosting"
                    );
                }
            } else {
                secrets_to_store.push((placeholder.clone(), value.clone()));
            }
            let rewritten_val = if let Some(pg_dsn) = parse_postgres_dsn(value.expose())
                && !is_ghost_postgres_dsn(value.expose())
            {
                build_ghost_postgres_dsn(&placeholder, DEFAULT_PG_PROXY_PORT, &pg_dsn.database)
            } else {
                placeholder.clone()
            };
            actions.push(GhostLineAction::Ghosted {
                key: key.to_owned(),
                placeholder,
            });
            Ok(Some(SecretValue::new(rewritten_val)))
        },
    )?;

    if let Some((flag, keys)) = filter.named_keys() {
        ensure_named_keys_present(&format!("{flag} names key(s)"), keys, &present_keys)?;
    }

    Ok(GhostPlan {
        rewritten: rewrite.content,
        secrets_to_store,
        actions,
        changed: rewrite.changed,
    })
}

/// Builds an [`UnghostPlan`] for `selection` without side effects, reading real values from
/// `vault`.
///
/// Fails closed, so nothing is written, if a named key has no assignment in the file, if a
/// named key's placeholder is missing from the vault, or if a named key's vault value
/// classifies as a secret and `allow_secret` is off. With [`UnghostSelection::Config`], a
/// placeholder missing from the vault is kept and reported instead: `--config` never named it.
pub fn plan_unghost_dotenv(
    content: &str,
    selection: &UnghostSelection,
    vault: &dyn SecretVault,
    choices: &Choices,
) -> Result<UnghostPlan> {
    let mut actions: Vec<UnghostLineAction> = Vec::new();
    let mut present_keys: HashSet<&str> = HashSet::new();
    let mut missing: Vec<(String, String)> = Vec::new();
    let mut refused: Vec<String> = Vec::new();

    let rewrite = rewrite_assignments(content, |Assignment { key, value, .. }| {
        present_keys.insert(key);
        let named = match selection {
            UnghostSelection::Config => None,
            UnghostSelection::Keys { keys, .. } => Some(keys.contains(key)),
        };

        let placeholder = if is_valid_placeholder(value.expose()) {
            value.expose().to_owned()
        } else if let Some(pg_placeholder) = extract_ghost_pg_placeholder(value.expose()) {
            pg_placeholder
        } else {
            if named == Some(true) {
                actions.push(UnghostLineAction::AlreadyPlaintext {
                    key: key.to_owned(),
                });
            }
            return Ok(None);
        };
        if named == Some(false) {
            actions.push(UnghostLineAction::Kept {
                key: key.to_owned(),
                placeholder,
                reason: KeepReason::NotNamed,
            });
            return Ok(None);
        }

        let real = match vault.get(&placeholder) {
            Ok(real) => real,
            Err(VaultError::NotFound { .. }) => {
                if named.is_some() {
                    missing.push((key.to_owned(), placeholder));
                } else {
                    actions.push(UnghostLineAction::Kept {
                        key: key.to_owned(),
                        placeholder,
                        reason: KeepReason::MissingInVault,
                    });
                }
                return Ok(None);
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("failed to read {placeholder} from the vault"));
            }
        };

        let effective_class = classify_ghosted_entry(key, &placeholder, real.expose(), choices);

        match (effective_class, selection) {
            (Ok(signal), _) => {
                actions.push(UnghostLineAction::Restored {
                    key: key.to_owned(),
                    placeholder,
                    signal,
                });
                Ok(Some(real))
            }
            (Err(signal), UnghostSelection::Config) => {
                actions.push(UnghostLineAction::Kept {
                    key: key.to_owned(),
                    placeholder,
                    reason: KeepReason::Secret(signal),
                });
                Ok(None)
            }
            (
                Err(signal),
                UnghostSelection::Keys {
                    allow_secret: true, ..
                },
            ) => {
                actions.push(UnghostLineAction::RestoredSecret {
                    key: key.to_owned(),
                    placeholder,
                    signal,
                });
                Ok(Some(real))
            }
            (
                Err(signal),
                UnghostSelection::Keys {
                    allow_secret: false,
                    ..
                },
            ) => {
                refused.push(format!("{key} ({})", signal.label()));
                Ok(None)
            }
        }
    })?;

    if let UnghostSelection::Keys { keys, .. } = selection {
        ensure_named_keys_present("named key(s)", keys, &present_keys)?;
    }
    if !missing.is_empty() {
        let keys: Vec<String> = missing
            .iter()
            .map(|(key, placeholder)| format!("{key} ({placeholder})"))
            .collect();
        let commands: Vec<String> = missing
            .iter()
            .map(|(_, placeholder)| format!("`hyp secret set {}`", term::ghost_name(placeholder)))
            .collect();
        return Err(Hint::new(
            format!("no vault value to restore for: {}", keys.join(", ")),
            format!("store the real value first with {}", commands.join(", ")),
        )
        .into());
    }
    if !refused.is_empty() {
        return Err(Hint::new(
            format!(
                "refusing to write secret values to disk in plaintext: {}",
                refused.join(", ")
            ),
            "keep them ghosted; confirm config with `hyp env plain KEY`, or pass --allow-secret to restore anyway",
        )
        .into());
    }

    Ok(UnghostPlan {
        rewritten: rewrite.content,
        actions,
        changed: rewrite.changed,
    })
}

/// Fails if any of the explicitly named `keys` has no non-empty assignment in the file, so a
/// typo fails closed instead of silently acting on the wrong key.
fn ensure_named_keys_present(
    subject: &str,
    keys: &BTreeSet<String>,
    present_keys: &HashSet<&str>,
) -> Result<()> {
    let missing: Vec<&str> = keys
        .iter()
        .map(String::as_str)
        .filter(|key| !present_keys.contains(key))
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(Hint::new(
        format!(
            "{subject} with no value in this file: {}",
            missing.join(", ")
        ),
        "keys are case-sensitive; check the spelling against the file",
    )
    .into())
}

/// Inspects every non-empty assignment line in a `.env` file against `vault`.
///
/// Reports every line (including overridden duplicate assignments) so plaintext secrets earlier
/// in the file are never hidden by a later ghosted line. Reads each ghosted value from the vault
/// to flag ghosted config (`GhostedConfig`); values are never returned or printed.
pub fn inspect_dotenv_status(
    content: &str,
    vault: &dyn SecretVault,
    choices: &Choices,
) -> Result<Vec<EnvKeyStatus>> {
    let mut statuses: Vec<EnvKeyStatus> = Vec::new();

    rewrite_assignments(content, |Assignment { key, value, .. }| {
        let ghost_placeholder = if is_valid_placeholder(value.expose()) {
            Some(value.expose().to_owned())
        } else {
            extract_ghost_pg_placeholder(value.expose())
        };
        let status = if let Some(placeholder) = ghost_placeholder {
            match vault.get(&placeholder) {
                Ok(real) => match classify_ghosted_entry(key, &placeholder, real.expose(), choices)
                {
                    Ok(signal) => EnvKeyStatus::GhostedConfig {
                        key: key.to_owned(),
                        placeholder,
                        signal,
                    },
                    Err(_) => EnvKeyStatus::GhostedReady {
                        key: key.to_owned(),
                        placeholder,
                    },
                },
                Err(VaultError::NotFound { .. }) => EnvKeyStatus::GhostedMissing {
                    key: key.to_owned(),
                    placeholder,
                },
                Err(VaultError::Expired { .. }) => EnvKeyStatus::GhostedExpired {
                    key: key.to_owned(),
                    placeholder,
                },
                Err(err) => {
                    return Err(err)
                        .with_context(|| format!("failed to read {placeholder} from the vault"));
                }
            }
        } else {
            match classify_confirmed(key, value.expose(), choices) {
                Classification::Suggested(_) => EnvKeyStatus::Suggested {
                    key: key.to_owned(),
                },
                Classification::Secret(signal) => EnvKeyStatus::PlaintextExposed {
                    key: key.to_owned(),
                    signal,
                },
                Classification::Config(signal) => EnvKeyStatus::Config {
                    key: key.to_owned(),
                    signal,
                },
                Classification::Unknown => EnvKeyStatus::Unknown {
                    key: key.to_owned(),
                },
            }
        };
        statuses.push(status);
        Ok(None)
    })?;

    Ok(statuses)
}

// ---------------------------------------------------------------------------------------
// Rewriting
// ---------------------------------------------------------------------------------------

/// One non-empty `KEY=value` assignment visited by [`rewrite_assignments`].
struct Assignment<'a, 'v> {
    line_no: usize,
    key: &'a str,
    value: &'v SecretValue,
}

/// Output of [`rewrite_assignments`].
struct Rewrite {
    content: Zeroizing<String>,
    changed: bool,
}

/// Walks every non-empty `KEY=value` assignment in a `.env` file and lets `visit` return a new
/// value for it. `hyp env ghost`, `unghost` and `status` all parse and rewrite through here.
///
/// Everything `visit` leaves alone stays byte-for-byte intact: comments, blank lines (and
/// empty assignments such as `KEY=`), `export ` prefixes, indentation, key order, quotes,
/// spacing around `=`, inline comments, a UTF-8 BOM and line endings (`\n` or `\r\n`). A new
/// value is written by [`splice_value`].
fn rewrite_assignments<'a>(
    content: &'a str,
    mut visit: impl FnMut(Assignment<'a, '_>) -> Result<Option<SecretValue>>,
) -> Result<Rewrite> {
    let mut out = Zeroizing::new(String::with_capacity(content.len()));
    let mut changed = false;

    for (idx, segment) in split_lines_preserving_endings(content).enumerate() {
        let line_no = idx + 1;
        let (line_body, line_ending) = strip_line_ending(segment);
        let (bom, body) = match line_body.strip_prefix('\u{feff}') {
            Some(rest) if idx == 0 => ("\u{feff}", rest),
            _ => ("", line_body),
        };

        let trimmed = body.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            out.push_str(segment);
            continue;
        }

        let parsed = parse_assignment_line(body, line_no)?;
        let Some(value) = parsed.value.as_ref() else {
            out.push_str(segment);
            continue;
        };
        let Some(new_value) = visit(Assignment {
            line_no,
            key: parsed.key,
            value,
        })?
        else {
            out.push_str(segment);
            continue;
        };

        let new_body = splice_value(body, &parsed, &new_value, line_no)?;
        changed |= new_body.as_str() != body;
        out.push_str(bom);
        out.push_str(&new_body);
        out.push_str(line_ending);
    }

    Ok(Rewrite {
        content: out,
        changed,
    })
}

/// Returns `body` (one assignment line without its ending) with its value replaced by `value`.
///
/// Keeps the line's quoting when the value can be written there verbatim, and falls back to a
/// double-quoted, escaped value otherwise (newlines, `"`, `'`, ` #`, surrounding spaces). Each
/// candidate is re-parsed, and the first that reads back as exactly `value` wins; if none
/// does, this fails rather than write a line that loads a different value.
fn splice_value(
    body: &str,
    parsed: &ParsedAssignmentLine<'_>,
    value: &SecretValue,
    line_no: usize,
) -> Result<Zeroizing<String>> {
    let raw = value.expose();
    let span = parsed.value_span.clone();
    let mut candidates: Vec<(std::ops::Range<usize>, Zeroizing<String>)> = Vec::with_capacity(2);
    match parsed.quoting {
        Quoting::Double => candidates.push((span, escape_double_quoted(raw, false))),
        Quoting::Single | Quoting::Unquoted => {
            // A raw newline would split the line, so it is never written verbatim.
            if !raw.contains(['\n', '\r']) {
                candidates.push((span.clone(), Zeroizing::new(raw.to_owned())));
            }
            // Single quotes sit just outside the value span; replace them along with it.
            let span = if parsed.quoting == Quoting::Single {
                span.start.saturating_sub(1)..(span.end + 1).min(body.len())
            } else {
                span
            };
            candidates.push((span, escape_double_quoted(raw, true)));
        }
    }

    for (span, text) in candidates {
        let mut line = Zeroizing::new(String::with_capacity(body.len() + text.len()));
        line.push_str(&body[..span.start]);
        line.push_str(&text);
        line.push_str(&body[span.end..]);
        if let Ok(reparsed) = parse_assignment_line(&line, line_no)
            && reparsed.key == parsed.key
            && reparsed.value.as_ref() == Some(value)
        {
            return Ok(line);
        }
    }
    bail!(
        "cannot write the value of '{}' at line {line_no} so that it reads back unchanged",
        parsed.key
    )
}

/// Escapes `raw` for a double-quoted `.env` value, optionally adding the quotes.
fn escape_double_quoted(raw: &str, with_quotes: bool) -> Zeroizing<String> {
    // Every escape is two bytes for a one-byte character, so this never reallocates and
    // leaves no unzeroized copy of a secret behind.
    let mut out = Zeroizing::new(String::with_capacity(raw.len() * 2 + 2));
    if with_quotes {
        out.push('"');
    }
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    if with_quotes {
        out.push('"');
    }
    out
}

fn atomic_write_preserving_perms(
    path: &Path,
    bytes: &[u8],
    owner_only: bool,
    fingerprint: Option<DotenvFingerprint>,
) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let existing_perms = fs::symlink_metadata(path).ok().map(|m| m.permissions());

    let mut tmp = NamedTempFile::new_in(parent).with_context(|| {
        format!(
            "failed to create temporary file in {} for atomic rewrite",
            parent.display()
        )
    })?;

    if owner_only {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))
                .with_context(|| {
                    format!(
                        "failed to set owner-only permissions on secret-bearing {}",
                        path.display()
                    )
                })?;
        }
    } else if let Some(perms) = existing_perms {
        tmp.as_file()
            .set_permissions(perms)
            .with_context(|| format!("failed to preserve permissions on {}", path.display()))?;
    }

    tmp.write_all(bytes)
        .with_context(|| format!("failed to write temporary file for {}", path.display()))?;
    tmp.as_file()
        .sync_all()
        .with_context(|| format!("failed to sync temporary file for {}", path.display()))?;

    // Check after syncing the temp file so editor saves during the write can be detected.
    if let Some(fingerprint) = fingerprint {
        fingerprint.verify(path)?;
    } else {
        let meta = fs::symlink_metadata(path).with_context(|| {
            format!(
                "failed to verify destination {} before replace",
                path.display()
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(Hint::new(
                format!("refusing to replace symlink: {}", path.display()),
                "resolve the symlink target and pass the real file path",
            )
            .into());
        }
    }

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

/// `env <command> <path>` header, marked `(dry-run)` when nothing will be written.
fn print_report_header(command: &str, path: &Path, dry_run: bool) {
    let title = if dry_run {
        format!(
            "env {command} {} {}",
            paint(BOLD, path.display()),
            paint(WARN, "(dry-run)")
        )
    } else {
        format!("env {command} {}", paint(BOLD, path.display()))
    };
    anstream::println!();
    anstream::println!("{}", term::header(&title));
    anstream::println!();
}

/// A dimmed `· KEY  note` row for an assignment left as it was.
fn print_untouched_row(key: &str, width: usize, note: &str) {
    anstream::println!(
        "  {} {}  {}",
        paint(DIM, "·"),
        paint(DIM, format!("{key:<width$}")),
        paint(DIM, note)
    );
}

/// Prints the per-key plan and the `ghosted · already ghosted · skipped` counts, for both
/// `--dry-run` and an applied run.
fn print_ghost_report(
    path: &Path,
    actions: &[GhostLineAction],
    counts: GhostCounts,
    dry_run: bool,
) {
    print_report_header("ghost", path, dry_run);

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
                print_untouched_row(key, width, &format!("(skipped: {})", reason.label()));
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
    if !dry_run && ghosted > 0 {
        anstream::println!(
            "  {}",
            paint(
                DIM,
                format!(
                    "note: {} now has HYP_GHOST_* placeholders — plain commands won't have the real keys.",
                    path.display()
                )
            )
        );
        let prefix = crate::dotenv::run_prefix("hyp", Path::new("."), path);
        anstream::println!(
            "  {}",
            paint(
                DIM,
                format!(
                    "next: prefix commands with `{prefix}` (e.g. `{prefix} npm run dev`), or run `hyp shell init zsh` to auto-route"
                )
            )
        );
    }
    anstream::println!();
}

/// Prints the per-key restore plan and the `restored · kept ghosted · already plaintext`
/// counts, plus a warning naming every secret written to disk in plaintext.
fn print_unghost_report(path: &Path, actions: &[UnghostLineAction], dry_run: bool) {
    print_report_header("unghost", path, dry_run);

    if actions.is_empty() {
        anstream::println!(
            "  {}",
            paint(DIM, "no ghosted assignments found; nothing to change")
        );
        anstream::println!();
        return;
    }

    let width = key_column_width(actions.iter().map(UnghostLineAction::key));
    for action in actions {
        match action {
            UnghostLineAction::Restored {
                key,
                placeholder,
                signal,
            } => {
                let row = format!(
                    "{}  {}  {}  {}",
                    paint(BOLD, format!("{key:<width$}")),
                    paint(DIM, "←"),
                    paint(GHOST, placeholder),
                    paint(DIM, format!("(config, {})", signal.label()))
                );
                if dry_run {
                    anstream::println!("  {} {row}", paint(WARN, "~"));
                } else {
                    anstream::println!("{}", term::success(row));
                }
            }
            UnghostLineAction::RestoredSecret {
                key,
                placeholder,
                signal,
            } => {
                anstream::println!(
                    "  {} {}  {}  {}  {}",
                    paint(WARN_BOLD, if dry_run { "~" } else { "!" }),
                    paint(BOLD, format!("{key:<width$}")),
                    paint(DIM, "←"),
                    paint(GHOST, placeholder),
                    paint(
                        WARN,
                        format!("(secret, {}: plaintext on disk)", signal.label())
                    )
                );
            }
            UnghostLineAction::Kept { key, reason, .. } => {
                print_untouched_row(key, width, &format!("(kept ghosted: {})", reason.label()));
            }
            UnghostLineAction::AlreadyPlaintext { key } => {
                print_untouched_row(key, width, "already plaintext");
            }
        }
    }

    let UnghostCounts {
        restored,
        secrets,
        kept,
        plaintext,
    } = UnghostCounts::tally(actions);
    anstream::println!();
    if dry_run {
        anstream::println!(
            "  {}",
            paint(
                DIM,
                format!(
                    "dry-run: {restored} would be restored · {kept} kept ghosted · {plaintext} already plaintext · no files modified"
                )
            )
        );
    } else {
        let file = if restored > 0 {
            format!("updated {}", path.display())
        } else {
            format!("{} unchanged", path.display())
        };
        anstream::println!(
            "{}",
            term::success(format!(
                "restored {restored} · kept ghosted {kept} · already plaintext {plaintext} · {file}"
            ))
        );
    }

    if actions.iter().any(|a| {
        matches!(
            a,
            UnghostLineAction::Kept {
                reason: KeepReason::Secret(_),
                ..
            }
        )
    }) {
        anstream::println!(
            "  {}",
            paint(
                DIM,
                "secret values stay ghosted · restore one anyway with `hyp env unghost KEY --allow-secret`"
            )
        );
    }
    anstream::println!();

    if secrets > 0 {
        let keys: Vec<&str> = actions
            .iter()
            .filter(|a| matches!(a, UnghostLineAction::RestoredSecret { .. }))
            .map(UnghostLineAction::key)
            .collect();
        let (verb, tail) = if dry_run {
            ("would write", "")
        } else {
            ("wrote", " · do not commit it")
        };
        anstream::eprintln!(
            "  {} {}",
            paint(WARN_BOLD, "!"),
            paint(
                WARN_BOLD,
                format!(
                    "{verb} {secrets} secret value(s) to {} in plaintext: {}{tail}",
                    path.display(),
                    keys.join(", ")
                )
            )
        );
        anstream::eprintln!(
            "    {}",
            paint(
                DIM,
                format!(
                    "re-ghost with `hyp env ghost {} --only {}`",
                    path.display(),
                    keys.join(",")
                )
            )
        );
        anstream::eprintln!();
    }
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

    let unghost_hint = if path == Path::new(".env") {
        "hint: hyp env unghost --config".to_owned()
    } else {
        format!("hint: hyp env unghost --config --file {}", path.display())
    };
    let file_flag = if path == Path::new(".env") {
        String::new()
    } else {
        format!(" --file {}", path.display())
    };
    for entry in entries {
        let (key_style, status_style, detail) = match entry {
            EnvKeyStatus::GhostedReady { placeholder, .. } => (BOLD, OK, paint(GHOST, placeholder)),
            EnvKeyStatus::GhostedConfig { .. } => (BOLD, WARN, paint(DIM, &unghost_hint)),
            EnvKeyStatus::GhostedMissing { placeholder, .. } => (
                BOLD,
                WARN,
                paint(
                    DIM,
                    format!("hint: hyp secret set {}", term::ghost_name(placeholder)),
                ),
            ),
            EnvKeyStatus::GhostedExpired { placeholder, .. } => (
                BOLD,
                WARN,
                paint(
                    DIM,
                    format!(
                        "hint: re-import the lease, or hyp secret set {}",
                        term::ghost_name(placeholder)
                    ),
                ),
            ),
            EnvKeyStatus::PlaintextExposed { signal, .. } => (
                BOLD,
                ERR,
                paint(DIM, format!("{} · hint: run hyp env ghost", signal.label())),
            ),
            EnvKeyStatus::Config { signal, .. } => (DIM, DIM, paint(DIM, signal.label())),
            EnvKeyStatus::Suggested { key } => (
                BOLD,
                WARN,
                paint(
                    DIM,
                    format!("`hyp run` hides it · if config: hyp env plain {key}{file_flag}"),
                ),
            ),
            EnvKeyStatus::Unknown { .. } => (
                DIM,
                DIM,
                paint(
                    DIM,
                    "stays in the file · `hyp run` hides it from the command",
                ),
            ),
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

// ---------------------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------------------

/// How an assignment's value is written on its line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Quoting {
    Unquoted,
    Single,
    Double,
}

struct ParsedAssignmentLine<'a> {
    key: &'a str,
    value: Option<SecretValue>,
    /// Byte span within the original line covering ONLY the value characters to replace
    /// (inside quotes for quoted values; trimmed value bytes for unquoted values).
    value_span: std::ops::Range<usize>,
    quoting: Quoting,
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

    let (value, rel_span, quoting) = parse_value_with_span(raw_value, key, line_no)?;
    Ok(ParsedAssignmentLine {
        key,
        value,
        value_span: (raw_value_offset + rel_span.start)..(raw_value_offset + rel_span.end),
        quoting,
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
    key: &str,
    line_no: usize,
) -> Result<(Option<SecretValue>, std::ops::Range<usize>, Quoting)> {
    let ws_prefix = raw_value.len() - raw_value.trim_start().len();
    let val = &raw_value[ws_prefix..];
    if val.is_empty() {
        return Ok((None, ws_prefix..ws_prefix, Quoting::Unquoted));
    }

    if let Some(rest) = val.strip_prefix('\'') {
        let Some(close_idx) = rest.find('\'') else {
            bail!(
                "{}",
                EnvFileError::UnterminatedQuote {
                    line: line_no,
                    quote: '\'',
                    key: key.to_owned(),
                }
            );
        };
        let inner = &rest[..close_idx];
        let after_quote = &rest[close_idx + 1..];
        let trailing = after_quote.trim();
        if !trailing.is_empty() && !trailing.starts_with('#') {
            bail!(
                "{}",
                EnvFileError::TrailingCharactersAfterQuote {
                    line: line_no,
                    key: key.to_owned(),
                }
            );
        }
        let span = (ws_prefix + 1)..(ws_prefix + 1 + close_idx);
        if inner.is_empty() {
            return Ok((None, span, Quoting::Single));
        }
        return Ok((Some(SecretValue::new(inner)), span, Quoting::Single));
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
                                key: key.to_owned(),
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
                    key: key.to_owned(),
                }
            );
        };

        let after_quote = &rest[close_idx + 1..];
        let trailing = after_quote.trim();
        if !trailing.is_empty() && !trailing.starts_with('#') {
            bail!(
                "{}",
                EnvFileError::TrailingCharactersAfterQuote {
                    line: line_no,
                    key: key.to_owned(),
                }
            );
        }
        let span = (ws_prefix + 1)..(ws_prefix + 1 + close_idx);
        if out.is_empty() {
            return Ok((None, span, Quoting::Double));
        }
        return Ok((
            Some(SecretValue::new(std::mem::take(&mut *out))),
            span,
            Quoting::Double,
        ));
    }

    if val.starts_with('#') {
        return Ok((None, ws_prefix..ws_prefix, Quoting::Unquoted));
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
        return Ok((None, span, Quoting::Unquoted));
    }

    Ok((Some(SecretValue::new(unquoted)), span, Quoting::Unquoted))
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
    fn ghost_publish_refuses_an_edit_after_the_snapshot() {
        let dir = tempfile::tempdir().expect("create project directory");
        let path = dir.path().join(".env");
        fs::write(&path, "API_TOKEN=original\n").expect("write original .env");
        let (raw, fingerprint) = read_ghost_snapshot(&path, "pass the env file").expect("snapshot");
        let plan =
            plan_ghost_dotenv(&raw, &GhostFilter::All, &Choices::default()).expect("plan ghosting");
        let edited = "API_TOKEN=updated-by-editor\n";
        fs::write(&path, edited).expect("save editor changes");

        let err = atomic_write_preserving_perms(
            &path,
            plan.rewritten.as_bytes(),
            false,
            Some(fingerprint),
        )
        .expect_err("stale snapshot must not be published");

        assert!(err.to_string().contains("changed on disk during ghosting"));
        assert_eq!(fs::read_to_string(&path).expect("read edited .env"), edited);
    }

    #[cfg(unix)]
    #[test]
    fn ghost_publish_refuses_an_editor_replacement_with_matching_size_and_mtime() {
        let dir = tempfile::tempdir().expect("create project directory");
        let path = dir.path().join(".env");
        fs::write(&path, "API_TOKEN=original\n").expect("write original .env");
        let (_, fingerprint) = read_ghost_snapshot(&path, "pass the env file").expect("snapshot");
        let mut replacement = NamedTempFile::new_in(dir.path()).expect("create editor temp file");
        let edited = "API_TOKEN=modified\n";
        replacement
            .write_all(edited.as_bytes())
            .expect("write edit");
        replacement
            .as_file()
            .set_modified(fingerprint.modified)
            .expect("match original modification time");
        replacement.persist(&path).expect("publish editor changes");

        let err = atomic_write_preserving_perms(
            &path,
            b"API_TOKEN=HYP_GHOST_API_TOKEN\n",
            false,
            Some(fingerprint),
        )
        .expect_err("replaced file must not be overwritten");

        assert!(err.to_string().contains("changed on disk during ghosting"));
        assert_eq!(fs::read_to_string(&path).expect("read edited .env"), edited);
    }

    #[test]
    fn read_env_file_enforces_four_mib_limit() {
        const LIMIT: u64 = 4 * 1024 * 1024;
        let file = NamedTempFile::new().unwrap();
        file.as_file().set_len(LIMIT).unwrap();
        assert_eq!(
            read_env_file(file.path(), "test hint").unwrap().len() as u64,
            LIMIT
        );

        file.as_file().set_len(LIMIT + 1).unwrap();
        let error = read_env_file(file.path(), "test hint").unwrap_err();
        assert!(error.to_string().contains("exceeds the 4 MiB limit"));
    }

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

        let plan = plan_ghost_dotenv(input, &GhostFilter::Smart, &Choices::default())
            .expect("plan should succeed");
        assert!(plan.changed);
        assert_eq!(
            plan.rewritten.as_str(),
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
        let second = plan_ghost_dotenv(&plan.rewritten, &GhostFilter::Smart, &Choices::default())
            .expect("second plan");
        assert!(!second.changed);
        assert!(second.secrets_to_store.is_empty());
        assert_eq!(second.rewritten.as_str(), plan.rewritten.as_str());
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
        let plan = plan_ghost_dotenv(input, &GhostFilter::Smart, &Choices::default())
            .expect("plan should succeed");
        assert_eq!(
            plan.rewritten.as_str(),
            "# header\r\nAPI_KEY=HYP_GHOST_API_KEY"
        );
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
        let statuses = inspect_dotenv_status(input, &vault, &Choices::default())
            .expect("inspect should succeed");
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
                    signal: SecretSignal::ValueFormat,
                },
                EnvKeyStatus::Config {
                    key: "APP_ENV".to_owned(),
                    signal: ConfigSignal::KnownSetting,
                },
                EnvKeyStatus::Config {
                    key: "NEXT_PUBLIC_APP_NAME".to_owned(),
                    signal: ConfigSignal::PublicPrefix,
                },
                EnvKeyStatus::Unknown {
                    key: "DATABASE_URL".to_owned(),
                },
                EnvKeyStatus::PlaintextExposed {
                    key: "NEXT_PUBLIC_LEAK".to_owned(),
                    signal: SecretSignal::ValueFormat,
                },
            ]
        );
    }

    #[test]
    fn syntax_error_never_leaks_secret_value() {
        let input = "API_KEY=\"super_secret_unterminated_value";
        let err = plan_ghost_dotenv(input, &GhostFilter::Smart, &Choices::default())
            .err()
            .expect("should fail on unterminated quote");
        let msg = format!("{err:#}");
        assert!(!msg.contains("super_secret_unterminated_value"));
    }

    /// What a launch passes to the child in plaintext without asking anyone.
    #[test]
    fn launch_keeps_unambiguous_non_secrets_plain() {
        use ConfigSignal::{KnownSetting, PublicPrefix};
        for (key, value, signal) in [
            ("PORT", "3000", KnownSetting),
            ("HOST", "0.0.0.0", KnownSetting),
            ("NODE_ENV", "development", KnownSetting),
            ("APP_ENV", "e2e", KnownSetting),
            ("DEBUG", "1", KnownSetting),
            ("DEBUG", "express:*,-express:router", KnownSetting),
            ("RUST_LOG", "info,tower=debug", KnownSetting),
            ("log_level", "info", KnownSetting),
            ("TZ", "Europe/Berlin", KnownSetting),
            ("LANG", "en_US.UTF-8", KnownSetting),
            ("GOOGLE_CLIENT_ID", "123-abc.apps.example", KnownSetting),
            ("NEXT_PUBLIC_SITE_NAME", "Acme", PublicPrefix),
            ("VITE_FLAG", "false", PublicPrefix),
        ] {
            assert_eq!(
                classify(key, value),
                Classification::Config(signal),
                "{key}={value}"
            );
        }
    }

    /// Looks like config, but a PIN or door code looks the same: a human decides.
    #[test]
    fn lookalike_config_is_only_suggested() {
        use SuggestSignal::{CommonSetting, PlainLiteral};
        for (key, value, signal) in [
            ("DOOR", "4821", PlainLiteral),
            ("FEATURE_FLAG", "false", PlainLiteral),
            ("ENABLE_CACHE", "TRUE", PlainLiteral),
            ("USE_SSL", "Yes", PlainLiteral),
            ("WORKERS", "4", PlainLiteral),
            ("OFFSET", "-1", PlainLiteral),
            ("DB_PORT", "5432", PlainLiteral),
            ("PING_INTERVAL", "30", PlainLiteral),
            ("MAX_UPLOAD_MB", "65535", PlainLiteral),
            ("PORT", "99999", PlainLiteral),
            ("RAILS_ENV", "production", CommonSetting),
            ("RUST_BACKTRACE", "full", CommonSetting),
            ("CI", "true", CommonSetting),
        ] {
            assert_eq!(
                classify(key, value),
                Classification::Suggested(signal),
                "{key}={value}"
            );
        }
        // A known name with a value that setting cannot take is not vouched for.
        for (key, value) in [
            ("NODE_ENV", "correct horse"),
            ("LOG_LEVEL", "hunter2"),
            ("PORT", "hunter2"),
            ("HOST", "a b"),
        ] {
            assert_eq!(
                classify(key, value),
                Classification::Unknown,
                "{key}={value}"
            );
        }
    }

    /// Everything a launch hides: credentials by name or value, and anything unsure.
    #[test]
    fn launch_ghosts_secrets_and_anything_unsure() {
        // Named like a credential: no value makes it plain.
        for (key, value) in [
            ("PASSWORD", "false"),
            ("PASSWORD", "1"),
            ("PGPASSWORD", "true"),
            ("DB_PASS", "0"),
            ("API_KEY", "123"),
            ("STRIPE_SECRET", "off"),
            ("GITHUB_TOKEN", "42"),
            ("SECRET", "yes"),
            ("BASIC_AUTH", "1"),
            ("SENTRY_DSN", "7"),
        ] {
            assert!(classify(key, value).is_secret(), "{key}={value}");
        }
        // Wider hints that stop a boolean / small number even being suggested.
        for (key, value) in [
            ("PASS", "false"),
            ("PWD", "1234"),
            ("DBPW", "1234"),
            ("PIN", "4821"),
            ("ADMINPIN", "4821"),
            ("CARD_CVV", "123"),
            ("OTP", "99999"),
            ("PASSCODE", "1234"),
            ("RECOVERY_CODE", "12345"),
            ("AUTHTOKEN", "12345"),
            ("SECRETKEY", "true"),
            ("SESSION", "12345"),
            ("HASH_SALT", "7"),
            ("WALLET_SEED", "1"),
            ("PRIVATEKEY", "no"),
            ("MASTERKEY", "10000"),
        ] {
            assert_eq!(
                classify(key, value),
                Classification::Unknown,
                "{key}={value}"
            );
        }
        // Not a boolean or small number, under a name nothing recognizes.
        for (key, value) in [
            ("FEATURE_FLAG", "maybe"),
            ("BUILD_NUMBER", "100000"),
            ("LUCKY", "0042"),
            ("LIMIT", "-"),
            ("RATIO", "1.5"),
            ("SIZE", "1234567890"),
            ("FLAG", " true"),
            ("HANDLE", "hunter2"),
            ("SOMETHING", "correct horse battery staple"),
            ("DIGEST", "9f86d081884c7d659a2feaa0c55ad015"),
        ] {
            assert_eq!(
                classify(key, value),
                Classification::Unknown,
                "{key}={value}"
            );
        }
        // Credential-shaped values win over a harmless or well-known name.
        for (key, value) in [
            ("FEATURE_FLAG", "sk_live_abc123"),
            ("PORT", "ghp_Kj8mP2xQ9vR4tY7wZ3nB6cF1hL5sD0gA"),
            ("NODE_ENV", "AKIAIOSFODNN7EXAMPLE"),
            ("DEBUG", "postgres://u:pw@db/app"),
            ("DATABASE_URL", "postgresql://app:hunter2@db.internal/app"),
            ("CACHE", "redis://:hunter2@127.0.0.1:6379"),
            ("ENABLE_THING", "Kj8mP2xQ9vR4tY7wZ3nB6cF1hL5sD0gA"),
        ] {
            assert!(classify(key, value).is_secret(), "{key}={value}");
        }
    }

    #[test]
    fn unknown_values_stay_in_the_file_but_not_in_the_child() {
        let verdict = classify("HANDLE", "hunter2");
        assert!(!verdict.is_secret(), "`hyp env ghost` leaves it on disk");
        assert!(!verdict.is_positive_config(), "`hyp run` hides it");
    }

    #[test]
    fn unconfirmed_values_are_never_handed_back_by_unghost() {
        let data = tempfile::tempdir().expect("data");
        let dotenv = data.path().join(".env");
        let none = Choices::default();
        let confirmed = |key: &str, value: &str| {
            crate::plain::record(
                data.path(),
                &[Candidate {
                    file: dotenv.clone(),
                    key: key.to_owned(),
                    shape: ValueShape::of(value),
                }],
                true,
            )
            .expect("record");
            Choices::load(data.path(), &dotenv).expect("load")
        };

        for placeholder in ["HYP_GHOST_ADMIN_PIN", "HYP_GHOST_DOOR"] {
            classify_ghosted_entry("PORT", placeholder, "4821", &none).expect_err(placeholder);
        }
        assert_eq!(
            classify_ghosted_entry("DOOR", "HYP_GHOST_DOOR", "4821", &none),
            Err(SecretSignal::NotConfirmed)
        );
        let choices = confirmed("DOOR", "4821");
        assert_eq!(
            classify_ghosted_entry("DOOR", "HYP_GHOST_DOOR", "4821", &choices),
            Ok(ConfigSignal::Confirmed)
        );
        // Confirming one name does not cover another name's vault value.
        classify_ghosted_entry("DOOR", "HYP_GHOST_ADMIN_PIN", "4821", &choices).expect_err("alias");
        // A confirmation never outranks a credential shape.
        let choices = confirmed("HANDLE", "sk_live_abc123");
        assert_eq!(
            classify_ghosted_entry("HANDLE", "HYP_GHOST_HANDLE", "sk_live_abc123", &choices),
            Err(SecretSignal::ValueFormat)
        );
    }

    #[test]
    fn smart_ghost_hides_suggestions_until_confirmed() {
        let data = tempfile::tempdir().expect("data");
        let dotenv = data.path().join(".env");
        let input = "DOOR=4821\nPORT=3000\nHANDLE=hunter2\n";
        let none = Choices::default();

        let plan = plan_ghost_dotenv(input, &GhostFilter::Smart, &none).expect("plan");
        assert_eq!(
            plan.rewritten.as_str(),
            "DOOR=HYP_GHOST_DOOR\nPORT=3000\nHANDLE=hunter2\n"
        );
        let undecided = unanswered(input, &GhostFilter::Smart, &none, &dotenv).expect("unanswered");
        let names: Vec<&str> = undecided.iter().map(|c| c.key.as_str()).collect();
        assert_eq!(names, ["DOOR"]);

        crate::plain::record(data.path(), &undecided, true).expect("record");
        let choices = Choices::load(data.path(), &dotenv).expect("load");
        let plan = plan_ghost_dotenv(input, &GhostFilter::Smart, &choices).expect("plan");
        assert!(!plan.changed);
        assert_eq!(plan.actions[0], skipped("DOOR", SkipReason::ConfirmedPlain));

        // The same name with a value of another shape is undecided again.
        let changed = "DOOR=open-sesame-1\n";
        let plan = plan_ghost_dotenv(changed, &GhostFilter::Smart, &choices).expect("plan");
        assert_eq!(plan.rewritten.as_str(), "DOOR=HYP_GHOST_DOOR\n");
        assert_eq!(
            unanswered(changed, &GhostFilter::Smart, &choices, &dotenv)
                .expect("unanswered")
                .len(),
            1
        );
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
            "PGPASSWORD",
            "PGPASS",
            "MYSQL_PWD",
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
        // Public OAuth client IDs stay plaintext config even when high-entropy, while client
        // secrets remain classified as secrets.
        assert_eq!(
            classify(
                "GOOGLE_CLIENT_ID",
                "123456789012-a1b2c3d4e5f6g7h8i9j0.apps.googleusercontent.com"
            ),
            Classification::Config(ConfigSignal::KnownSetting)
        );
        assert!(classify("GOOGLE_CLIENT_SECRET", "GOCSPX-randomSecretValue123456").is_secret());
    }

    #[test]
    fn classify_value_prefix_wins_over_config_and_public_keys() {
        for value in [
            "sk-proj-abc123def456ghi789",
            "sk-ant-api03-abcdefghijklmnop",
            "sk-0123456789abcdefghij",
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
        // Public prefixes WITHOUT credential suffixes stay config.
        for key in ["NEXT_PUBLIC_APP_URL", "VITE_APP_TITLE", "PUBLIC_ORIGIN"] {
            assert_eq!(
                classify(key, "public-client-value"),
                Classification::Config(ConfigSignal::PublicPrefix),
                "{key}"
            );
        }
        // Credential-name rules take precedence over public prefixes so leaked keys stay ghosted.
        for key in ["NEXT_PUBLIC_API_KEY", "VITE_PUBLIC_TOKEN", "PUBLIC_KEY"] {
            assert_eq!(
                classify(key, "public-client-value"),
                Classification::Secret(SecretSignal::KeyName),
                "{key}"
            );
        }
        for (key, value) in [
            ("APP_NAME", "hyperion"),
            ("NEXTAUTH_URL", "http://localhost"),
        ] {
            assert_eq!(
                classify(key, value),
                Classification::Unknown,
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
            ("SENTRY_URL", "https://deadbeef1234@o123.ingest.sentry.io/1"),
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
            "postgres://user:@localhost/db",
            "postgres://localhost/user:pass@in-path",
            "https://host:8080/users/@me",
            "not a url",
        ] {
            assert_eq!(
                classify("DATABASE_URL", value),
                Classification::Unknown,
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
        let plan =
            plan_ghost_dotenv(input, &GhostFilter::Smart, &Choices::default()).expect("smart plan");
        assert!(plan.changed);
        assert_eq!(
            plan.rewritten.as_str(),
            "\
APP_ENV=dev
PORT=3000
OPENAI_API_KEY=HYP_GHOST_OPENAI_API_KEY
NEXT_PUBLIC_FOO=HYP_GHOST_NEXT_PUBLIC_FOO
NEXT_PUBLIC_APP_NAME=Hyperion
DATABASE_URL=postgres://hyp_ghost:HYP_GHOST_DATABASE_URL@127.0.0.1:15432/app?sslmode=disable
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
        let plan = plan_ghost_dotenv(config_only, &GhostFilter::Smart, &Choices::default())
            .expect("config-only plan");
        assert!(!plan.changed);
        assert!(plan.secrets_to_store.is_empty());
        assert_eq!(plan.rewritten.as_str(), config_only);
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
        let plan = plan_ghost_dotenv(FILTER_INPUT, &GhostFilter::All, &Choices::default())
            .expect("--all plan");
        assert_eq!(
            plan.rewritten.as_str(),
            "\
PORT=HYP_GHOST_PORT
DATABASE_URL=postgres://hyp_ghost:HYP_GHOST_DATABASE_URL@127.0.0.1:15432/db?sslmode=disable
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
        let plan =
            plan_ghost_dotenv(FILTER_INPUT, &filter, &Choices::default()).expect("--only plan");
        assert_eq!(
            plan.rewritten.as_str(),
            "\
PORT=HYP_GHOST_PORT
DATABASE_URL=postgres://hyp_ghost:HYP_GHOST_DATABASE_URL@127.0.0.1:15432/db?sslmode=disable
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
        let plan =
            plan_ghost_dotenv(FILTER_INPUT, &filter, &Choices::default()).expect("--skip plan");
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
            let err = plan_ghost_dotenv(FILTER_INPUT, &filter, &Choices::default())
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

    // -----------------------------------------------------------------------------------
    // `sk-` prefix
    // -----------------------------------------------------------------------------------

    #[test]
    fn classify_sk_dash_needs_sixteen_characters_after_the_prefix() {
        // Locale tags and short `sk-` words stay config.
        for (key, value) in [
            ("LANG", "sk-SK"),
            ("APP_LOCALE", "sk-SK"),
            ("DEFAULT_LOCALE", "sk-sk"),
            ("APP_NAME", "sk-dashboard"),
            // 15 characters after `sk-`: one short of a key.
            ("APP_NAME", "sk-abcdefghijklmno"),
        ] {
            assert!(
                !classify(key, value).is_secret(),
                "{key}={value} must stay config"
            );
        }
        // Real-shaped OpenAI and Anthropic keys match the format rule under any key.
        for value in [
            "sk-abcdefghijklmnop",
            "sk-proj-Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z",
            "sk-ant-api03-Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zAb3dEf6hIj9k-AA",
            "sk-Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zAb3dEf6hIj9kLm2n",
        ] {
            for key in ["LANG", "NEXT_PUBLIC_FOO", "APP_NAME", "OPENAI_API_KEY"] {
                assert_eq!(
                    classify(key, value),
                    Classification::Secret(SecretSignal::ValueFormat),
                    "{key}={value}"
                );
            }
        }
    }

    // -----------------------------------------------------------------------------------
    // High-entropy rule
    // -----------------------------------------------------------------------------------

    /// Random-looking API keys with prefixes no format rule knows, 32 to 84 characters.
    const RANDOM_KEYS: &[&str] = &[
        // base62, 32
        "Kj8mP2xQ9vR4tY7wZ3nB6cF1hL5sD0gA",
        // base64, 32
        "T6IaXqA2h9Uz0+T1SaQ6dDwxlGejkc5b",
        // base64, 40 (AWS-secret-key shaped)
        "NjjNMu1GqbeB6veWzSmA3y/nXL/cPZKcuzPrR2BI",
        // base62, 64
        "z1vkqFbYP7AKbdSwLiLiiq1rzKzlNfoFalHuG5P6C7ROUopuFRE9oTAvJN6U6PrP",
        // unknown vendor prefix + base62
        "acme_live_9fQ2xLmP4tRw8ZkV3nYb7HcJ1sDgE5uA",
        // base64url, 32
        "q8Xw-2LrT_9mVz4Kp7Nc1BfYh3Jd6Gs0",
        // lowercase base36, 32
        "k3j9x0m2p7q4w8e1r5t6y0u2i9o3a7s4",
        // JWT
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
    ];

    #[test]
    fn classify_flags_random_values_under_any_key() {
        // The rule runs before the config-key rules, so a token under HOST or a public
        // prefix is still ghosted.
        for value in RANDOM_KEYS {
            for key in [
                "HOST",
                "PORT",
                "NEXT_PUBLIC_X",
                "VITE_X",
                "APP_NAME",
                "BUILD_REF",
            ] {
                assert_eq!(
                    classify(key, value),
                    Classification::Secret(SecretSignal::HighEntropy),
                    "{key}={value}"
                );
            }
        }
        // Known formats and URL credentials keep their own, more specific reason.
        assert_eq!(
            classify("HOST", "ghp_Kj8mP2xQ9vR4tY7wZ3nB6cF1hL5sD0gA"),
            Classification::Secret(SecretSignal::ValueFormat)
        );
        assert_eq!(
            classify("HOST", "postgres://u:Kj8mP2xQ9vR4tY7wZ3nB6cF1@db/app"),
            Classification::Secret(SecretSignal::UrlCredentials)
        );
    }

    #[test]
    fn classify_keeps_ordinary_config_out_of_the_entropy_rule() {
        let config_values: &[(&str, &[&str])] = &[
            (
                // `:` is outside the token alphabet, so no URL can match.
                "URLs without passwords",
                &[
                    "https://api.example.com/v1/projects/Kj8mP2xQ9vR4tY7wZ3nB6cF1",
                    "postgres://localhost:5432/app_development",
                    "redis://cache.internal:6379/0",
                ],
            ),
            (
                "file paths",
                &[
                    "/var/lib/postgresql/16/main/pg_hba.conf",
                    "/usr/local/share/hyperion/config.toml",
                    "./node_modules/.bin/vite",
                    "config/environments/production2024/settings.yml",
                    "/Users/alice/Library/Application_Support/Code",
                    "~/.config/hyperion/profiles/default2",
                ],
            ),
            (
                "semver strings",
                &[
                    "1.2.3",
                    "2.31.4-rc.12+linux.x86_64.musl",
                    "v1.27.3-gke.100+build.4f9c2e1",
                    "1.0.0-alpha.1+exp.sha.5114f85",
                ],
            ),
            (
                "UUID-like build ids",
                &[
                    "f47ac10b-58cc-4372-a567-0e02b2c3d479",
                    "C9BF9E57-1685-4C89-BAFB-FF5AF830BE8A",
                    // Evenly spread: entropy 4.06 and switch-dense, so only the UUID shape
                    // check keeps it config.
                    "a1b2c3d4-e5f6-0789-a1b2-c3d4e5f60789",
                    "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                ],
            ),
            (
                "base64 of short words",
                &[
                    "aGVsbG8=",
                    "aGVsbG8gd29ybGQ=",
                    "ZGV2ZWxvcG1lbnQ=",
                    "cHJvZHVjdGlvbg==",
                    "bG9jYWxob3N0OjMwMDA=",
                ],
            ),
            (
                "repeated characters",
                &[
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "0000000000000000000000000000000000000000",
                    "abababababababababababababab",
                    "aaaaaaaaaaaabbbbbbbbbbbbcccccccccccc",
                ],
            ),
            (
                "hostnames, image refs and names",
                &[
                    "api-v2.staging.eu-west-1.example.internal",
                    "us-central1-docker.pkg.dev/my-proj/repo",
                    "ghcr.io/aetosdios27/hyperion-cli",
                    "redis-master.default.svc.cluster.local",
                    "HyperionAgentSecurityDashboard",
                    "MyApp2024ProductionBuild",
                    "my_service_name_v2_production_worker",
                ],
            ),
        ];

        for (category, values) in config_values {
            for value in *values {
                assert!(!looks_random(value), "{category}: {value}");
                for (key, expected) in [
                    ("BUILD_ID", Classification::Unknown),
                    (
                        "GOOGLE_CLIENT_ID",
                        Classification::Config(ConfigSignal::KnownSetting),
                    ),
                    (
                        "NEXT_PUBLIC_BUILD_ID",
                        Classification::Config(ConfigSignal::PublicPrefix),
                    ),
                ] {
                    assert_eq!(classify(key, value), expected, "{category}: {key}={value}");
                }
            }
        }
    }

    #[test]
    fn looks_random_shape_checks_are_each_load_bearing() {
        // Entropy alone would flag these; each one is kept out by a different check.
        let path = "/var/lib/postgresql/16/main/pg_hba.conf";
        assert!(shannon_entropy(path.as_bytes()) >= RANDOM_MIN_BITS_PER_CHAR);
        let (switches, alnum) = class_switches(path.as_bytes());
        assert!(switches * RANDOM_CHARS_PER_SWITCH < alnum, "word-shaped");
        assert!(!looks_random(path));

        let version = "v1.27.3-gke.100+build.4f9c2e1";
        assert!(shannon_entropy(version.as_bytes()) >= RANDOM_MIN_BITS_PER_CHAR);
        let (switches, alnum) = class_switches(version.as_bytes());
        assert!(switches * RANDOM_CHARS_PER_SWITCH >= alnum);
        assert!(is_version_like(version.as_bytes()));
        assert!(!looks_random(version));

        let uuid = "a1b2c3d4-e5f6-0789-a1b2-c3d4e5f60789";
        assert!(shannon_entropy(uuid.as_bytes()) >= RANDOM_MIN_BITS_PER_CHAR);
        let (switches, alnum) = class_switches(uuid.as_bytes());
        assert!(switches * RANDOM_CHARS_PER_SWITCH >= alnum);
        assert!(is_canonical_uuid(uuid.as_bytes()));
        assert!(!looks_random(uuid));

        // Spaces and short values never match, however random.
        assert!(!looks_random("Kj8mP2xQ 9vR4tY7wZ3nB6cF1hL5sD0gA"));
        assert!(!looks_random("Kj8mP2xQ9vR4tY7wZ3nB6cF"));
        assert!(looks_random("Kj8mP2xQ9vR4tY7wZ3nB6cF1"));
    }

    #[test]
    fn entropy_and_switch_helpers() {
        assert_eq!(shannon_entropy(b""), 0.0);
        assert_eq!(shannon_entropy(b"aaaa"), 0.0);
        assert_eq!(shannon_entropy(b"abababab"), 1.0);
        assert_eq!(shannon_entropy(b"0123456789abcdef"), 4.0);
        // A capitalized word is one class run; lower->upper, letter<->digit are switches.
        assert_eq!(class_switches(b"Hyperion"), (0, 8));
        assert_eq!(class_switches(b"HyperionAgent"), (1, 13));
        assert_eq!(class_switches(b"a1B"), (2, 3));
        // Separators end a run.
        assert_eq!(class_switches(b"abc-123"), (0, 6));
        assert!(is_version_like(b"10.24.1"));
        assert!(is_version_like(b"V2.0"));
        assert!(!is_version_like(b"v.1"));
        assert!(!is_version_like(b"1."));
        assert!(!is_version_like(b"eyJ.1"));
        assert!(!is_canonical_uuid(b"f47ac10b-58cc-4372-a567-0e02b2c3d47"));
        assert!(!is_canonical_uuid(b"f47ac10b-58cc-4372-a567-0e02b2c3d47g"));
    }

    // -----------------------------------------------------------------------------------
    // hyp env unghost
    // -----------------------------------------------------------------------------------

    fn vault_with(entries: &[(&str, &str)]) -> InMemoryVault {
        let vault = InMemoryVault::new();
        for (placeholder, value) in entries {
            vault
                .set(placeholder, SecretValue::new(*value))
                .expect("set vault");
        }
        vault
    }

    fn named(keys_: &[&str], allow_secret: bool) -> UnghostSelection {
        UnghostSelection::from_args(&keys(keys_), false, allow_secret).expect("named selection")
    }

    const OPENAI_REAL: &str = "sk-proj-Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z";

    #[test]
    fn unghost_config_restores_config_values_and_keeps_secrets_and_missing_ones() {
        let vault = vault_with(&[
            ("HYP_GHOST_PORT", "3000"),
            ("HYP_GHOST_NODE_ENV", "development"),
            ("HYP_GHOST_OPENAI_API_KEY", OPENAI_REAL),
            ("HYP_GHOST_BUILD_REF", "Kj8mP2xQ9vR4tY7wZ3nB6cF1hL5sD0gA"),
        ]);
        let input = "\
# app
PORT=HYP_GHOST_PORT
export NODE_ENV=\"HYP_GHOST_NODE_ENV\" # env
OPENAI_API_KEY=HYP_GHOST_OPENAI_API_KEY
BUILD_REF=HYP_GHOST_BUILD_REF
UNKNOWN=HYP_GHOST_UNKNOWN
APP_NAME=hyperion
EMPTY=
";
        let plan = plan_unghost_dotenv(
            input,
            &UnghostSelection::Config,
            &vault,
            &Choices::default(),
        )
        .expect("--config plan");
        assert!(plan.changed);
        assert_eq!(
            plan.rewritten.as_str(),
            "\
# app
PORT=3000
export NODE_ENV=\"development\" # env
OPENAI_API_KEY=HYP_GHOST_OPENAI_API_KEY
BUILD_REF=HYP_GHOST_BUILD_REF
UNKNOWN=HYP_GHOST_UNKNOWN
APP_NAME=hyperion
EMPTY=
"
        );
        assert_eq!(
            plan.actions,
            vec![
                UnghostLineAction::Restored {
                    key: "PORT".to_owned(),
                    placeholder: "HYP_GHOST_PORT".to_owned(),
                    signal: ConfigSignal::KnownSetting,
                },
                UnghostLineAction::Restored {
                    key: "NODE_ENV".to_owned(),
                    placeholder: "HYP_GHOST_NODE_ENV".to_owned(),
                    signal: ConfigSignal::KnownSetting,
                },
                UnghostLineAction::Kept {
                    key: "OPENAI_API_KEY".to_owned(),
                    placeholder: "HYP_GHOST_OPENAI_API_KEY".to_owned(),
                    reason: KeepReason::Secret(SecretSignal::ValueFormat),
                },
                UnghostLineAction::Kept {
                    key: "BUILD_REF".to_owned(),
                    placeholder: "HYP_GHOST_BUILD_REF".to_owned(),
                    reason: KeepReason::Secret(SecretSignal::HighEntropy),
                },
                UnghostLineAction::Kept {
                    key: "UNKNOWN".to_owned(),
                    placeholder: "HYP_GHOST_UNKNOWN".to_owned(),
                    reason: KeepReason::MissingInVault,
                },
            ]
        );
        assert_eq!(
            UnghostCounts::tally(&plan.actions),
            UnghostCounts {
                restored: 2,
                secrets: 0,
                kept: 3,
                plaintext: 0,
            }
        );

        // Nothing left to restore: a second pass changes nothing.
        let again = plan_unghost_dotenv(
            &plan.rewritten,
            &UnghostSelection::Config,
            &vault,
            &Choices::default(),
        )
        .expect("second --config plan");
        assert!(!again.changed);
        assert_eq!(again.rewritten.as_str(), plan.rewritten.as_str());
    }

    #[test]
    fn unghost_undoes_an_old_ghost_all_rewrite_byte_for_byte_for_config() {
        let original = "\
PORT=3000
NODE_ENV=\"production\" # inline
export LOG_LEVEL='debug'
OPENAI_API_KEY=sk-proj-Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z
";
        // The pre-smart-filter `hyp env ghost` ghosted everything, like `--all` does today.
        let ghosted = plan_ghost_dotenv(original, &GhostFilter::All, &Choices::default())
            .expect("ghost --all");
        let vault = InMemoryVault::new();
        for (placeholder, secret) in ghosted.secrets_to_store {
            vault.set(&placeholder, secret).expect("store");
        }

        let restored = plan_unghost_dotenv(
            &ghosted.rewritten,
            &UnghostSelection::Config,
            &vault,
            &Choices::default(),
        )
        .expect("unghost --config");
        assert_eq!(
            restored.rewritten.as_str(),
            "\
PORT=3000
NODE_ENV=\"production\" # inline
export LOG_LEVEL='debug'
OPENAI_API_KEY=HYP_GHOST_OPENAI_API_KEY
"
        );
    }

    #[test]
    fn unghost_named_keys_refuse_secrets_unless_allowed() {
        let vault = vault_with(&[
            ("HYP_GHOST_PORT", "3000"),
            ("HYP_GHOST_OPENAI_API_KEY", OPENAI_REAL),
            ("HYP_GHOST_STRIPE_KEY", "sk_live_stripe_value_123"),
        ]);
        let input = "\
PORT=HYP_GHOST_PORT
OPENAI_API_KEY=HYP_GHOST_OPENAI_API_KEY
STRIPE_KEY=HYP_GHOST_STRIPE_KEY
";

        let err = plan_unghost_dotenv(
            input,
            &named(&["PORT", "OPENAI_API_KEY"], false),
            &vault,
            &Choices::default(),
        )
        .err()
        .expect("secret without --allow-secret must fail");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("refusing to write secret values to disk in plaintext"),
            "{msg}"
        );
        assert!(
            msg.contains("OPENAI_API_KEY (known credential format)"),
            "{msg}"
        );
        assert!(!msg.contains(OPENAI_REAL), "{msg}");

        let plan = plan_unghost_dotenv(
            input,
            &named(&["PORT", "OPENAI_API_KEY"], true),
            &vault,
            &Choices::default(),
        )
        .expect("--allow-secret plan");
        assert_eq!(
            plan.rewritten.as_str(),
            format!("PORT=3000\nOPENAI_API_KEY={OPENAI_REAL}\nSTRIPE_KEY=HYP_GHOST_STRIPE_KEY\n")
        );
        assert_eq!(
            plan.actions,
            vec![
                UnghostLineAction::Restored {
                    key: "PORT".to_owned(),
                    placeholder: "HYP_GHOST_PORT".to_owned(),
                    signal: ConfigSignal::KnownSetting,
                },
                UnghostLineAction::RestoredSecret {
                    key: "OPENAI_API_KEY".to_owned(),
                    placeholder: "HYP_GHOST_OPENAI_API_KEY".to_owned(),
                    signal: SecretSignal::ValueFormat,
                },
                UnghostLineAction::Kept {
                    key: "STRIPE_KEY".to_owned(),
                    placeholder: "HYP_GHOST_STRIPE_KEY".to_owned(),
                    reason: KeepReason::NotNamed,
                },
            ]
        );
        assert_eq!(UnghostCounts::tally(&plan.actions).secrets, 1);
    }

    #[test]
    fn unghost_fails_closed_on_missing_vault_values_and_unknown_keys() {
        let vault = vault_with(&[("HYP_GHOST_PORT", "3000")]);
        let input = "PORT=HYP_GHOST_PORT\nUNKNOWN=HYP_GHOST_UNKNOWN\nAPP_NAME=hyperion\n";

        let err = plan_unghost_dotenv(
            input,
            &named(&["PORT", "UNKNOWN"], false),
            &vault,
            &Choices::default(),
        )
        .err()
        .expect("missing vault value must fail");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("no vault value to restore for: UNKNOWN (HYP_GHOST_UNKNOWN)"),
            "{msg}"
        );

        for key in ["NOPE", "port", "EMPTY"] {
            let err = plan_unghost_dotenv(
                &format!("{input}EMPTY=\n"),
                &named(&["PORT", key], false),
                &vault,
                &Choices::default(),
            )
            .err()
            .expect("unknown key must fail");
            let msg = format!("{err:#}");
            assert!(
                msg.contains(&format!("named key(s) with no value in this file: {key}")),
                "{msg}"
            );
        }

        // A named key that is already plaintext is reported, not an error.
        let plan = plan_unghost_dotenv(
            input,
            &named(&["PORT", "APP_NAME"], false),
            &vault,
            &Choices::default(),
        )
        .expect("plaintext named key");
        assert!(plan.actions.contains(&UnghostLineAction::AlreadyPlaintext {
            key: "APP_NAME".to_owned()
        }));
        assert_eq!(UnghostCounts::tally(&plan.actions).plaintext, 1);
    }

    #[test]
    fn unghost_writes_values_that_read_back_exactly() {
        let vault = vault_with(&[
            ("HYP_GHOST_PLAIN", "plain-value"),
            ("HYP_GHOST_HASHY", "abc#def"),
            ("HYP_GHOST_COMMENTY", "hello world # not a comment"),
            ("HYP_GHOST_SPACED", " padded "),
            ("HYP_GHOST_QUOTEY", "\"quoted\" and 'single'"),
            ("HYP_GHOST_MOTD", "it's fine"),
            ("HYP_GHOST_SINGLE", "plain words"),
            ("HYP_GHOST_BANNER", "line1\nline2\t\"x\" \\path"),
            ("HYP_GHOST_MULTI", "a\r\nb"),
        ]);
        let input = "\
PLAIN=HYP_GHOST_PLAIN
HASHY=HYP_GHOST_HASHY
COMMENTY=HYP_GHOST_COMMENTY # keep me
SPACED=HYP_GHOST_SPACED
QUOTEY=HYP_GHOST_QUOTEY
MOTD='HYP_GHOST_MOTD'
SINGLE='HYP_GHOST_SINGLE'
BANNER=\"HYP_GHOST_BANNER\"
MULTI=HYP_GHOST_MULTI
";
        let selection = named(
            &[
                "PLAIN", "HASHY", "COMMENTY", "SPACED", "QUOTEY", "MOTD", "SINGLE", "BANNER",
                "MULTI",
            ],
            true,
        );
        let plan =
            plan_unghost_dotenv(input, &selection, &vault, &Choices::default()).expect("plan");
        assert_eq!(
            plan.rewritten.as_str(),
            "\
PLAIN=plain-value
HASHY=abc#def
COMMENTY=\"hello world # not a comment\" # keep me
SPACED=\" padded \"
QUOTEY=\"\\\"quoted\\\" and 'single'\"
MOTD=\"it's fine\"
SINGLE='plain words'
BANNER=\"line1\\nline2\\t\\\"x\\\" \\\\path\"
MULTI=\"a\\r\\nb\"
"
        );

        // `hyp run` loads files with hyperion-core's parser: it must read the same values.
        let loaded = hyperion_core::parse_dotenv(&plan.rewritten).expect("core parser");
        let loaded: Vec<(&str, &str)> = loaded
            .iter()
            .map(|(key, value)| (key.as_str(), value.expose()))
            .collect();
        assert_eq!(
            loaded,
            vec![
                ("PLAIN", "plain-value"),
                ("HASHY", "abc#def"),
                ("COMMENTY", "hello world # not a comment"),
                ("SPACED", " padded "),
                ("QUOTEY", "\"quoted\" and 'single'"),
                ("MOTD", "it's fine"),
                ("SINGLE", "plain words"),
                ("BANNER", "line1\nline2\t\"x\" \\path"),
                ("MULTI", "a\r\nb"),
            ]
        );
    }

    #[test]
    fn unghost_fails_instead_of_writing_a_value_that_reads_back_differently() {
        // An empty value cannot be written so that it reads back as present.
        let vault = vault_with(&[("HYP_GHOST_PUBLIC_NAME", "")]);
        let err = plan_unghost_dotenv(
            "PUBLIC_NAME=HYP_GHOST_PUBLIC_NAME\n",
            &UnghostSelection::Config,
            &vault,
            &Choices::default(),
        )
        .err()
        .expect("lossy write must fail");
        assert!(
            format!("{err:#}").contains("so that it reads back unchanged"),
            "{err:#}"
        );
    }

    #[test]
    fn unghost_placeholder_alias_does_not_bypass_allow_secret() {
        let vault = vault_with(&[("HYP_GHOST_DB_PASSWORD", "hunter2")]);
        let plan = plan_unghost_dotenv(
            "PORT=HYP_GHOST_DB_PASSWORD\n",
            &UnghostSelection::Config,
            &vault,
            &Choices::default(),
        )
        .expect("config plan");
        assert!(
            !plan.changed,
            "aliased secret must remain ghosted under --config"
        );

        let named_err = plan_unghost_dotenv(
            "PORT=HYP_GHOST_DB_PASSWORD\n",
            &UnghostSelection::Keys {
                keys: keys(&["PORT"]).into_iter().collect(),
                allow_secret: false,
            },
            &vault,
            &Choices::default(),
        )
        .err()
        .expect("aliased secret must require --allow-secret");
        assert!(
            format!("{named_err:#}")
                .to_ascii_lowercase()
                .contains("secret"),
            "expected secret refusal error, got: {named_err:#}"
        );
    }

    #[test]
    fn unghost_selection_from_args_validates_combinations() {
        assert_eq!(
            UnghostSelection::from_args(&[], true, false).expect("--config"),
            UnghostSelection::Config
        );
        assert_eq!(
            UnghostSelection::from_args(&keys(&["PORT", "PORT", "HOST"]), false, true)
                .expect("keys"),
            UnghostSelection::Keys {
                keys: ["HOST", "PORT"].iter().map(|k| (*k).to_owned()).collect(),
                allow_secret: true,
            }
        );
        let err =
            UnghostSelection::from_args(&[], false, false).expect_err("no keys and no --config");
        assert!(format!("{err:#}").contains("no keys to restore"));
        assert!(UnghostSelection::from_args(&[], false, true).is_err());
        assert!(UnghostSelection::from_args(&keys(&["PORT"]), true, false).is_err());
        assert!(UnghostSelection::from_args(&[], true, true).is_err());
    }

    #[test]
    fn inspect_status_flags_ghosted_config_and_random_plaintext() {
        let vault = vault_with(&[
            ("HYP_GHOST_PORT", "3000"),
            ("HYP_GHOST_STRIPE_KEY", "sk_live_stripe_value_123"),
        ]);
        let input = "\
PORT=HYP_GHOST_PORT
STRIPE_KEY=HYP_GHOST_STRIPE_KEY
HOST=Kj8mP2xQ9vR4tY7wZ3nB6cF1hL5sD0gA
LANG=sk-SK
";
        let statuses = inspect_dotenv_status(input, &vault, &Choices::default()).expect("inspect");
        assert_eq!(
            statuses,
            vec![
                EnvKeyStatus::GhostedConfig {
                    key: "PORT".to_owned(),
                    placeholder: "HYP_GHOST_PORT".to_owned(),
                    signal: ConfigSignal::KnownSetting,
                },
                EnvKeyStatus::GhostedReady {
                    key: "STRIPE_KEY".to_owned(),
                    placeholder: "HYP_GHOST_STRIPE_KEY".to_owned(),
                },
                EnvKeyStatus::PlaintextExposed {
                    key: "HOST".to_owned(),
                    signal: SecretSignal::HighEntropy,
                },
                EnvKeyStatus::Config {
                    key: "LANG".to_owned(),
                    signal: ConfigSignal::KnownSetting,
                },
            ]
        );
        assert_eq!(SecretSignal::HighEntropy.label(), "random-looking value");
    }

    #[test]
    fn unghost_allow_secret_refused_inside_active_session() {
        use std::ffi::OsStr;
        let err = check_unghost_allow_secret_allowed(true, Some(OsStr::new("1")))
            .expect_err("must refuse --allow-secret inside HYPERION_ACTIVE=1");
        assert!(
            format!("{err:#}").contains(
                "refusing `hyp env unghost --allow-secret` inside an active Hyperion session"
            ),
            "{err:#}"
        );
        // Non-secret unghost or outside active session remain allowed.
        check_unghost_allow_secret_allowed(false, Some(OsStr::new("1"))).expect("non-secret ok");
        check_unghost_allow_secret_allowed(true, None).expect("outside session ok");
        check_unghost_allow_secret_allowed(true, Some(OsStr::new("0"))).expect("inactive ok");
    }
}
