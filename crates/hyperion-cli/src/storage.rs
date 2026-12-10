use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use hyperion_core::{
    CompositeVault, DefaultsConfig, DotenvEntry, EncryptedFileVault, ExpiryCheckingVault,
    FallbackVault, GHOST_PLACEHOLDER_PREFIX, HyperionConfig, InMemoryVault, KeyringVault,
    PolicyEngine, PolicyPreset, SecretExpiryStore, SecretValue, SecretVault,
    env_key_to_ghost_placeholder, is_valid_placeholder, parse_config_toml, parse_dotenv_entries,
};
use rand::RngCore;
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use crate::dotenv::{SourceLine, describe_parse_error, ghost_reference};
use crate::env_cmd::classify;

pub const CONFIG_FILENAME: &str = "hyperion.toml";
pub const AUDIT_DB_FILENAME: &str = "audit.db";
/// Audit credentials are written per control port (`control-<port>.token`) so concurrent daemons
/// (`hyp up` plus any number of `hyp <agent>` sessions) never overwrite each other's credential.
pub const CONTROL_TOKEN_PREFIX: &str = "control-";
pub const CONTROL_TOKEN_SUFFIX: &str = ".token";
pub const VAULT_FILE_FILENAME: &str = "vault.enc";
pub const VAULT_KEY_FILENAME: &str = "vault.key";
pub const KEYRING_SERVICE_NAME: &str = "hyperion";
pub const DISABLE_KEYRING_ENV: &str = "HYPERION_NO_KEYRING";
pub const NO_ENV_FILE_ENV: &str = "HYPERION_NO_ENV_FILE";
pub const DEFAULT_DOTENV_FILENAME: &str = ".env";
pub const LOCAL_DOTENV_FILENAME: &str = ".env.local";

pub const STARTER_CONFIG_TOML: &str = r#"# Hyperion Policy Configuration
version = 1

[defaults]
unmatched_action = "allow"
escalation_timeout_secs = 300
max_request_body_bytes = 1048576
max_response_body_bytes = 4194304

# Example: Freeze-and-Escalate Stripe charges before they execute.
# [[rules]]
# id = "freeze-stripe-charges"
# description = "Require operator approval before creating Stripe charges"
# action = "freeze"
# hosts = ["api.stripe.com"]
# methods = ["POST"]
# paths = ["/v1/charges*", "/v1/payment_intents*"]
# timeout_secs = 300

# Example: Freeze destructive GitHub repository mutations.
# [[rules]]
# id = "freeze-github-delete"
# description = "Require operator approval for GitHub DELETE requests"
# action = "freeze"
# hosts = ["api.github.com"]
# methods = ["DELETE"]
# paths = ["/repos/*"]
# timeout_secs = 300
"#;

/// Resolves the Hyperion data directory (`--dir` / `HYPERION_HOME` or `~/.hyperion`).
pub fn resolve_data_dir(explicit: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(dir) = explicit {
        return Ok(dir);
    }
    if let Some(dir) = std::env::var_os("HYPERION_HOME").filter(|dir| !dir.is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    let home = dirs::home_dir()
        .context("could not determine home directory; pass --dir or set HYPERION_HOME")?;
    Ok(home.join(".hyperion"))
}

/// Path of the audit credential file for the control plane listening on `port`.
pub fn control_token_path(dir: &Path, port: u16) -> PathBuf {
    dir.join(format!(
        "{CONTROL_TOKEN_PREFIX}{port}{CONTROL_TOKEN_SUFFIX}"
    ))
}

/// All audit credential files currently present in `dir`.
pub fn list_control_token_paths(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                n.strip_prefix(CONTROL_TOKEN_PREFIX)
                    .and_then(|rest| rest.strip_suffix(CONTROL_TOKEN_SUFFIX))
                    .is_some_and(|port| port.parse::<u16>().is_ok())
            })
        })
        .collect()
}

/// Persists the 32-byte audit credential for the control plane on `port` to
/// `<dir>/control-<port>.token` with owner-only `0o600` permissions on Unix.
pub fn write_control_token(dir: &Path, port: u16, token: &str) -> Result<PathBuf> {
    ensure_data_dir(dir)?;
    let path = control_token_path(dir, port);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("failed to create control token at {}", path.display()))?;
        file.write_all(token.as_bytes())
            .with_context(|| format!("failed to write control token at {}", path.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to flush control token at {}", path.display()))?;
        enforce_file_0600(&path)?;
    }

    #[cfg(not(unix))]
    {
        fs::write(&path, token.as_bytes())
            .with_context(|| format!("failed to write control token at {}", path.display()))?;
    }

    Ok(path)
}

/// Data-dir-wide liveness lock: every daemon holds it *shared* from before it loads the CA
/// until it exits, so `hyp doctor` can tell whether any daemon of this data dir is live or
/// starting (S27). Only ever probed exclusively for an instant.
pub const DAEMON_LIVENESS_LOCK_FILENAME: &str = "daemon.lock";

fn open_lock_file(path: &Path) -> Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .with_context(|| format!("failed to open lock {}", path.display()))
}

/// Locks `<dir>/<name>` (shared or exclusive), retrying for at most `timeout`. Fails closed.
fn lock_with_timeout(
    dir: &Path,
    name: &str,
    shared: bool,
    timeout: std::time::Duration,
) -> Result<fs::File> {
    ensure_data_dir(dir)?;
    let path = dir.join(name);
    let file = open_lock_file(&path)?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let attempt = if shared {
            file.try_lock_shared()
        } else {
            file.try_lock()
        };
        match attempt {
            Ok(()) => return Ok(file),
            Err(fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(fs::TryLockError::WouldBlock) => {
                bail!("timed out waiting for lock {}", path.display())
            }
            Err(fs::TryLockError::Error(err)) => {
                return Err(err).with_context(|| format!("failed to lock {}", path.display()));
            }
        }
    }
}

/// Registers a daemon as live for this data dir (shared liveness lock; hold for its lifetime).
pub fn acquire_daemon_liveness_lock(dir: &Path, timeout: std::time::Duration) -> Result<fs::File> {
    lock_with_timeout(dir, DAEMON_LIVENESS_LOCK_FILENAME, true, timeout)
}

/// Excludes daemons of this data dir (exclusive liveness lock) for as long as the returned file
/// is held. Fails immediately if one is running, rather than waiting for it to exit.
pub fn acquire_daemon_exclusion_lock(dir: &Path) -> Result<fs::File> {
    lock_with_timeout(
        dir,
        DAEMON_LIVENESS_LOCK_FILENAME,
        false,
        std::time::Duration::ZERO,
    )
    .map_err(|_| {
        anyhow::anyhow!(
            "a Hyperion session is running from {}. Press Ctrl+C in the terminal running `hyp up`, `hyp gateway`, or `hyp run` before hydrating a lease bundle so its host scopes apply.",
            dir.display()
        )
    })
}

/// Whether any daemon of this data dir is live or starting. Indeterminate results count as
/// live, so callers err on the side of warning.
pub fn any_daemon_live(dir: &Path) -> bool {
    let Ok(file) = open_lock_file(&dir.join(DAEMON_LIVENESS_LOCK_FILENAME)) else {
        return true;
    };
    match file.try_lock() {
        Ok(()) => {
            let _ = file.unlock();
            false
        }
        Err(_) => true,
    }
}

/// Path of the liveness lock held by the daemon whose control plane listens on `port`.
pub fn control_lock_path(dir: &Path, port: u16) -> PathBuf {
    dir.join(format!("{CONTROL_TOKEN_PREFIX}{port}.lock"))
}

/// Takes the exclusive per-daemon liveness lock `<dir>/control-<port>.lock` and returns the
/// open handle; the lock is held for as long as the handle lives and is released by the OS
/// when the daemon exits or crashes. Lets `hyp doctor` tell whether *this* data dir's daemon is
/// running without any network probe (and so without sending the audit credential).
pub fn acquire_daemon_lock(dir: &Path, port: u16) -> Result<fs::File> {
    ensure_data_dir(dir)?;
    let path = control_lock_path(dir, port);
    let mut opts = OpenOptions::new();
    opts.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(&path)
        .with_context(|| format!("failed to open daemon lock {}", path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(fs::TryLockError::WouldBlock) => bail!(
            "another Hyperion daemon for this data dir already holds {}",
            path.display()
        ),
        Err(fs::TryLockError::Error(err)) => {
            Err(err).with_context(|| format!("failed to lock {}", path.display()))
        }
    }
}

/// Whether a live daemon for this data dir holds the liveness lock for `port`. A missing lock
/// file or an unheld lock (crashed daemon) is not live; an indeterminate lock error is
/// reported as live so callers err on the side of warning.
pub fn is_daemon_lock_held(dir: &Path, port: u16) -> bool {
    let Ok(file) = fs::File::open(control_lock_path(dir, port)) else {
        return false;
    };
    match file.try_lock_shared() {
        Ok(()) => {
            let _ = file.unlock();
            false
        }
        Err(fs::TryLockError::WouldBlock) => true,
        Err(fs::TryLockError::Error(_)) => true,
    }
}

/// Reads `<dir>/control-<port>.token` (bounded to 256 bytes, trimmed, zeroized).
pub fn read_control_token(dir: &Path, port: u16) -> Result<Option<Zeroizing<String>>> {
    let path = control_token_path(dir, port);
    let file = match fs::File::open(&path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("failed to read control token {}", path.display()));
        }
    };
    let mut raw = Zeroizing::new(Vec::new());
    file.take(257)
        .read_to_end(&mut raw)
        .with_context(|| format!("failed to read control token {}", path.display()))?;
    if raw.len() > 256 {
        bail!(
            "control token file {} is unexpectedly large",
            path.display()
        );
    }
    let text = String::from_utf8(std::mem::take(&mut *raw))
        .with_context(|| format!("control token file {} is not valid UTF-8", path.display()))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    Ok(Some(Zeroizing::new(trimmed.to_owned())))
}

/// Ensures the data directory exists with `0o700` permissions on Unix.
pub fn ensure_data_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)
        .with_context(|| format!("failed to create data directory {}", dir.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("failed to set 0700 permissions on {}", dir.display()))?;
    }

    Ok(())
}

/// Normalizes and validates a secret name, returning `(NORMALIZED_NAME, HYP_GHOST_<NAME>)`.
///
/// Accepts either `STRIPE_API_KEY` or `HYP_GHOST_STRIPE_API_KEY` (case-insensitive)
/// and enforces `[A-Z][A-Z0-9_]{0,63}`.
pub fn normalize_secret_name(raw: &str) -> Result<(String, String)> {
    let upper = raw.trim().to_ascii_uppercase();
    let stripped = upper
        .strip_prefix(GHOST_PLACEHOLDER_PREFIX)
        .unwrap_or(upper.as_str());

    let placeholder = format!("{GHOST_PLACEHOLDER_PREFIX}{stripped}");
    if !is_valid_placeholder(&placeholder) {
        bail!(
            "invalid secret name '{raw}': must match [A-Z][A-Z0-9_]{{0,63}} (letters, digits, underscores, starting with a letter)"
        );
    }

    Ok((stripped.to_owned(), placeholder))
}

/// Parses a `--secret ENV_VAR=SECRET_NAME` binding into `(ENV_VAR, NORMALIZED_NAME, HYP_GHOST_<NAME>)`.
pub fn parse_secret_binding(spec: &str) -> Result<(String, String, String)> {
    let Some((env_var, secret_name)) = spec.split_once('=') else {
        bail!("invalid --secret '{spec}': expected ENV_VAR=SECRET_NAME");
    };
    let env_var = env_var.trim();
    if env_var.is_empty()
        || env_var.contains('=')
        || env_var.contains('\0')
        || !env_var
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        bail!("invalid environment variable name '{env_var}' in --secret '{spec}'");
    }

    let (normalized_name, placeholder) = normalize_secret_name(secret_name)?;
    Ok((env_var.to_owned(), normalized_name, placeholder))
}

/// RAII guard holding exclusive cross-process advisory lock(s) over the vault.
///
/// Serializes `hyp env ghost` and `hyp secret set` across both per-`data_dir` encrypted
/// fallback vaults and the per-user OS keyring backend.
pub struct VaultLock {
    _files: Vec<fs::File>,
}

/// Acquires exclusive cross-process lock(s) for mutating the Hyperion vault.
///
/// Always locks `<dir>/vault.lock`, and when the OS keyring backend is active (i.e.
/// `HYPERION_NO_KEYRING` is unset), also locks the shared per-user `~/.hyperion/keyring.lock`
/// in deterministic path order so processes using different `--dir` flags still serialize
/// writes to the shared OS keyring without deadlock.
#[cfg(unix)]
pub fn acquire_vault_lock(dir: &Path) -> Result<VaultLock> {
    use std::os::unix::fs::OpenOptionsExt;

    ensure_data_dir(dir)?;
    let mut paths: Vec<PathBuf> = vec![dir.join("vault.lock")];

    if std::env::var_os(DISABLE_KEYRING_ENV).is_none() {
        let uid = rustix::process::getuid().as_raw();
        // Fixed OS path keyed strictly by UID (independent of $HOME, $TMPDIR, and --dir).
        let run_user_dir = PathBuf::from(format!("/run/user/{uid}"));
        let keyring_lock = if run_user_dir.is_dir() {
            run_user_dir.join("hyperion-keyring.lock")
        } else {
            PathBuf::from(format!("/tmp/hyperion-keyring-{uid}.lock"))
        };
        if keyring_lock != paths[0] {
            paths.push(keyring_lock);
        }
    }
    paths.sort();

    let mut files = Vec::with_capacity(paths.len());
    for lock_path in paths {
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .with_context(|| format!("failed to open vault lock {}", lock_path.display()))?;
        rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive).with_context(|| {
            format!(
                "failed to acquire exclusive lock on {}",
                lock_path.display()
            )
        })?;
        files.push(file);
    }

    Ok(VaultLock { _files: files })
}

#[cfg(not(unix))]
pub fn acquire_vault_lock(_dir: &Path) -> Result<VaultLock> {
    bail!("atomic cross-process vault locking is only supported on Unix platforms");
}

/// Opens the encrypted vault at `<dir>/vault.enc` using `<dir>/vault.key`.
/// Ordinary writes also update the OS keyring when available.
///
/// When `HYPERION_NO_KEYRING` is set (for isolated tests or headless environments), uses the
/// encrypted local file vault directly without touching the host OS keyring.
pub fn open_vault(dir: &Path) -> Result<Box<dyn SecretVault>> {
    ensure_data_dir(dir)?;
    let key = load_or_create_vault_key(&dir.join(VAULT_KEY_FILENAME))?;
    let file_vault = EncryptedFileVault::new(dir.join(VAULT_FILE_FILENAME), *key);
    let expiries = SecretExpiryStore::new(dir.join("secret-expiries.json"));

    if std::env::var_os(DISABLE_KEYRING_ENV).is_some() {
        return Ok(Box::new(ExpiryCheckingVault::new(file_vault, expiries)));
    }

    // Leased secrets stay in this data dir's file vault: the keyring is shared by every
    // HYPERION_HOME, but lease expiry is recorded per data dir.
    let file_vault = Arc::new(file_vault);
    let keyring_vault = KeyringVault::new(KEYRING_SERVICE_NAME);
    let fallback = FallbackVault::new(Box::new(keyring_vault), Box::new(Arc::clone(&file_vault)));
    Ok(Box::new(
        ExpiryCheckingVault::new(fallback, expiries).with_leased_store(Box::new(file_vault)),
    ))
}

/// Opens the configured secret vault in read-only mode without creating `dir`, creating
/// `vault.key`, or modifying permissions on existing files.
///
/// Used for `--dry-run` previews and read-only status inspection so a fresh `--dir` stays
/// completely untouched on disk.
pub fn open_vault_readonly(dir: &Path) -> Result<Box<dyn SecretVault>> {
    let key_path = dir.join(VAULT_KEY_FILENAME);
    let fallback: Box<dyn SecretVault> = match load_vault_key_readonly(&key_path)? {
        Some(key) => Box::new(EncryptedFileVault::new(dir.join(VAULT_FILE_FILENAME), *key)),
        None => Box::new(InMemoryVault::new()),
    };
    let expiries = SecretExpiryStore::new(dir.join("secret-expiries.json"));

    if std::env::var_os(DISABLE_KEYRING_ENV).is_some() {
        return Ok(Box::new(ExpiryCheckingVault::new(fallback, expiries)));
    }

    let fallback: Arc<dyn SecretVault> = Arc::from(fallback);
    let keyring_vault = KeyringVault::new(KEYRING_SERVICE_NAME);
    let combined = FallbackVault::new(Box::new(keyring_vault), Box::new(Arc::clone(&fallback)));
    Ok(Box::new(
        ExpiryCheckingVault::new(combined, expiries).with_leased_store(Box::new(fallback)),
    ))
}

/// Loads an existing 32-byte encryption key without creating any file or mutating permissions.
/// Returns `Ok(None)` if `key_path` does not exist.
fn load_vault_key_readonly(key_path: &Path) -> Result<Option<Zeroizing<[u8; 32]>>> {
    use std::io::Read as _;

    let file = match fs::File::open(key_path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("failed to read vault key {}", key_path.display()));
        }
    };
    let mut raw = Zeroizing::new(Vec::with_capacity(33));
    file.take(33)
        .read_to_end(&mut raw)
        .with_context(|| format!("failed to read vault key {}", key_path.display()))?;
    if raw.len() != 32 {
        bail!(
            "corrupted vault key at {}: expected 32 bytes",
            key_path.display()
        );
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(raw.as_slice());
    Ok(Some(key))
}

/// Loads a 32-byte encryption key from `key_path` or creates a fresh random key with `0o600` perms.
pub fn load_or_create_vault_key(key_path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    use std::io::Read as _;

    if key_path.exists() {
        enforce_file_0600(key_path)?;
        let file = fs::File::open(key_path)
            .with_context(|| format!("failed to read vault key {}", key_path.display()))?;
        let mut raw = Zeroizing::new(Vec::with_capacity(33));
        file.take(33)
            .read_to_end(&mut raw)
            .with_context(|| format!("failed to read vault key {}", key_path.display()))?;
        if raw.len() != 32 {
            bail!(
                "corrupted vault key at {}: expected 32 bytes",
                key_path.display()
            );
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(raw.as_slice());
        return Ok(key);
    }

    let mut key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(key.as_mut());
    write_restricted_key_file(key_path, key.as_slice())?;
    Ok(key)
}

fn write_restricted_key_file(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("failed to create vault key {}", path.display()))?;
        file.write_all(bytes)
            .with_context(|| format!("failed to write vault key {}", path.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to sync vault key {}", path.display()))?;
        enforce_file_0600(path)?;
    }

    #[cfg(not(unix))]
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .with_context(|| format!("failed to create vault key {}", path.display()))?;
        file.write_all(bytes)
            .with_context(|| format!("failed to write vault key {}", path.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to sync vault key {}", path.display()))?;
    }

    Ok(())
}

fn enforce_file_0600(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed to set 0600 permissions on {}", path.display()))?;
    }

    #[cfg(not(unix))]
    {
        let _ = path;
    }

    Ok(())
}

/// Environment variable name to `HYP_GHOST_*` placeholder bindings.
pub type GhostEnvBindings = Vec<(String, String)>;

/// Environment variable name to plaintext value, for `.env` assignments that
/// [`crate::env_cmd::classify`] calls non-secret config (`PORT=3000`). `hyperion run` passes
/// these to the child as-is so config keeps working.
pub type ConfigEnvVars = Vec<(String, SecretValue)>;

/// Outcome of loading `.env` secrets (explicit `--env-file` or auto-detected `./.env` / `./.env.local`).
pub struct LoadedEnvVault {
    pub vault: std::sync::Arc<dyn SecretVault>,
    pub bindings: GhostEnvBindings,
    /// Non-secret config values to pass through to a child process as plaintext.
    pub config_env: ConfigEnvVars,
    /// Path of the auto-loaded dotenv file (`./.env` or `./.env.local`) when loaded without `--env-file`.
    pub auto_loaded_dotenv: Option<PathBuf>,
    /// Non-fatal single-line warning when an auto-detected dotenv file could not be loaded.
    pub auto_dotenv_warning: Option<AutoDotenvWarning>,
    /// Where each binding that came from a dotenv file was assigned, by env var name.
    pub sources: EnvSources,
    /// `.env.<name>` files left out because there was nothing to auto-load and no `--env-file`.
    pub unloaded_variants: Vec<String>,
}

/// Env var name to the dotenv line that bound it.
pub type EnvSources = std::collections::HashMap<String, SourceLine>;

/// Why an auto-detected dotenv file was skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoDotenvWarning {
    pub file: PathBuf,
    /// `file:line: ...` where known; never a value or raw line.
    pub reason: String,
}

/// Loads `.env` file(s) into an ephemeral in-memory overlay wrapped around `base_vault`.
///
/// Each plaintext value goes through [`crate::env_cmd::classify`]: secrets stay strictly in
/// zeroized RAM for the session behind `HYP_GHOST_*` placeholders and are never written to
/// disk, while non-secret config is returned as plaintext. Returns
/// `(composite_vault, env_var_to_placeholder_bindings, config_env_vars)`.
pub fn load_env_file_vault(
    env_files: &[PathBuf],
    base_vault: Box<dyn SecretVault>,
) -> Result<(
    std::sync::Arc<dyn SecretVault>,
    GhostEnvBindings,
    ConfigEnvVars,
)> {
    if env_files.is_empty() {
        return Ok((std::sync::Arc::from(base_vault), Vec::new(), Vec::new()));
    }

    let staged = stage_env_files(env_files, DotenvSource::Explicit)?;
    let composite = CompositeVault::new(staged.vault, base_vault);
    Ok((
        std::sync::Arc::new(composite),
        staged.bindings,
        staged.config_env,
    ))
}

/// Like [`load_env_file_vault`], but when `env_files` is empty and `no_env_file` is `false`,
/// auto-detects a readable regular `./.env` file in the current working directory (falling back
/// to `./.env.local` for Next.js / Vite / Vercel repos when `./.env` is absent).
///
/// Explicit `--env-file` errors fail hard; auto-detected dotenv read/parse errors produce
/// a non-fatal warning in [`LoadedEnvVault::auto_dotenv_warning`] and fall back to `base_vault`.
pub fn load_env_file_vault_with_auto(
    env_files: &[PathBuf],
    no_env_file: bool,
    base_vault: Box<dyn SecretVault>,
) -> Result<LoadedEnvVault> {
    let nothing_loaded = |base_vault: Box<dyn SecretVault>| LoadedEnvVault {
        vault: std::sync::Arc::from(base_vault),
        bindings: Vec::new(),
        config_env: Vec::new(),
        auto_loaded_dotenv: None,
        auto_dotenv_warning: None,
        sources: EnvSources::new(),
        unloaded_variants: Vec::new(),
    };
    let loaded = |staged: StagedEnv, base_vault: Box<dyn SecretVault>, auto: Option<PathBuf>| {
        LoadedEnvVault {
            vault: std::sync::Arc::new(CompositeVault::new(staged.vault, base_vault)),
            bindings: staged.bindings,
            config_env: staged.config_env,
            auto_loaded_dotenv: auto,
            auto_dotenv_warning: None,
            sources: staged.sources,
            unloaded_variants: Vec::new(),
        }
    };

    if !env_files.is_empty() {
        let staged = stage_env_files(env_files, DotenvSource::Explicit)?;
        return Ok(loaded(staged, base_vault, None));
    }
    if no_env_file {
        return Ok(nothing_loaded(base_vault));
    }

    let cwd = Path::new(".");
    let Some(auto_path) = crate::dotenv::auto_dotenv(cwd).map(PathBuf::from) else {
        // Never guess an environment; say which files were left out instead.
        return Ok(LoadedEnvVault {
            unloaded_variants: crate::dotenv::variant_dotenvs(cwd),
            ..nothing_loaded(base_vault)
        });
    };
    match stage_env_files(std::slice::from_ref(&auto_path), DotenvSource::RegularFile) {
        Ok(staged) if staged.bindings.is_empty() && staged.config_env.is_empty() => {
            Ok(nothing_loaded(base_vault))
        }
        Ok(staged) => Ok(loaded(staged, base_vault, Some(auto_path))),
        Err(err) => {
            // The root cause is an io::Error or a located message from `stage_env_files`,
            // neither of which contains secret values or raw line contents.
            let reason = err.root_cause().to_string().replace(['\r', '\n'], " ");
            Ok(LoadedEnvVault {
                auto_dotenv_warning: Some(AutoDotenvWarning {
                    file: auto_path,
                    reason,
                }),
                ..nothing_loaded(base_vault)
            })
        }
    }
}

/// Returns `true` for environment variables managed by Hyperion itself to enforce proxy
/// routing and CA trust. Auto-loaded `.env` config and explicit `--secret` bindings must never
/// overwrite these, or a local `.env` (e.g. `NO_PROXY=*`) could bypass proxy enforcement.
pub fn is_hyperion_managed_env_var(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "HTTP_PROXY"
            | "HTTPS_PROXY"
            | "NO_PROXY"
            | "ALL_PROXY"
            | "SSL_CERT_FILE"
            | "NODE_EXTRA_CA_CERTS"
            | "NODE_USE_ENV_PROXY"
            | "REQUESTS_CA_BUNDLE"
            | "CURL_CA_BUNDLE"
            | "AWS_CA_BUNDLE"
            | "PIP_CERT"
            | "GIT_SSL_CAINFO"
            | "DENO_CERT"
    ) || upper.starts_with("HYPERION_")
}

/// What a dotenv path may point at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DotenvSource {
    /// A regular file: auto-detected dotenv files, and every file `hyp env` inspects or
    /// rewrites.
    RegularFile,
    /// A path the user passed as `--env-file`: also a pipe (`<(op inject ...)`) or a character
    /// device (`/dev/stdin`).
    Explicit,
}

impl DotenvSource {
    fn accepts(self, kind: fs::FileType) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if self == Self::Explicit && (kind.is_fifo() || kind.is_char_device()) {
                return true;
            }
        }
        kind.is_file()
    }

    fn expected(self) -> &'static str {
        match self {
            Self::RegularFile => "a regular file",
            Self::Explicit => "a regular file, pipe or character device",
        }
    }
}

pub(crate) fn read_dotenv_file(
    file: fs::File,
    path: &Path,
    source: DotenvSource,
) -> Result<Zeroizing<String>> {
    const MAX_DOTENV_BYTES: usize = 4 * 1024 * 1024;

    let metadata = file
        .metadata()
        .with_context(|| format!("failed to inspect dotenv file {}", path.display()))?;
    if !source.accepts(metadata.file_type()) {
        bail!(
            "dotenv file {} must be {}",
            path.display(),
            source.expected()
        );
    }

    let mut raw = Zeroizing::new(Vec::new());
    file.take(MAX_DOTENV_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .with_context(|| format!("failed to read dotenv file {}", path.display()))?;
    if raw.len() > MAX_DOTENV_BYTES {
        bail!("dotenv file {} exceeds the 4 MiB limit", path.display());
    }
    let content = std::str::from_utf8(&raw)
        .with_context(|| format!("dotenv file {} is not valid UTF-8", path.display()))?;
    Ok(Zeroizing::new(content.to_owned()))
}

struct StagedEnv {
    vault: InMemoryVault,
    bindings: GhostEnvBindings,
    config_env: ConfigEnvVars,
    sources: EnvSources,
}

fn stage_env_files(env_files: &[PathBuf], source_kind: DotenvSource) -> Result<StagedEnv> {
    enum StagedEntry {
        Ghost(String),
        Plaintext {
            placeholder: String,
            secret: SecretValue,
        },
        Config(SecretValue),
    }

    let mut ordered_keys: Vec<String> = Vec::new();
    let mut final_entries: std::collections::HashMap<String, StagedEntry> =
        std::collections::HashMap::new();
    let mut sources = EnvSources::new();

    for path in env_files {
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        if source_kind == DotenvSource::RegularFile {
            use std::os::unix::fs::OpenOptionsExt;
            // Opening a FIFO without this flag can block before we can check its type. An
            // explicit pipe must block, so a slow writer is waited for rather than cut off.
            options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
        }
        let file = options
            .open(path)
            .with_context(|| format!("failed to read --env-file {}", path.display()))?;
        let raw = read_dotenv_file(file, path, source_kind)?;
        let parsed = parse_dotenv_entries(&raw).map_err(|err| {
            anyhow::anyhow!(describe_parse_error(path, &err))
                .context(format!("failed to parse --env-file {}", path.display()))
        })?;

        for DotenvEntry {
            key: env_key,
            value: secret,
            line,
        } in parsed
        {
            if is_hyperion_managed_env_var(&env_key) {
                // Never allow `.env` to override Hyperion's proxy, NO_PROXY, or CA trust vars.
                continue;
            }
            let source = SourceLine {
                file: path.clone(),
                line,
            };
            let entry = if let Some(placeholder) = ghost_reference(secret.expose()) {
                StagedEntry::Ghost(placeholder)
            } else if classify(&env_key, secret.expose()).is_positive_config() {
                // Only pass values through as plaintext config when we have positive evidence
                // (known setting, public prefix, or a boolean / small number under a harmless
                // name). Unrecognized keys stay ghosted (fail-closed) so credentials like `SESSION=<hex>`
                // are never handed to the child in plaintext.
                StagedEntry::Config(secret)
            } else {
                let placeholder = env_key_to_ghost_placeholder(&env_key).map_err(|_| {
                    anyhow::anyhow!(
                        "{source}: cannot map env key '{env_key}' to a valid HYP_GHOST_* placeholder"
                    )
                })?;
                StagedEntry::Plaintext {
                    placeholder,
                    secret,
                }
            };
            if !final_entries.contains_key(&env_key) {
                ordered_keys.push(env_key.clone());
            }
            sources.insert(env_key.clone(), source);
            final_entries.insert(env_key, entry);
        }
    }

    // Detect placeholder collisions across the final bindings before populating the ephemeral vault:
    // a plaintext binding and a ghost binding (or two plaintext bindings with different values)
    // must never silently shadow or delete each other.
    let mut ghost_placeholders: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    for entry in final_entries.values() {
        if let StagedEntry::Ghost(ph) = entry {
            ghost_placeholders.insert(ph.clone());
        }
    }

    let ephemeral = InMemoryVault::new();
    let mut bindings: Vec<(String, String)> = Vec::with_capacity(ordered_keys.len());
    let mut config_env: ConfigEnvVars = Vec::new();

    for env_key in ordered_keys {
        let Some(entry) = final_entries.remove(&env_key) else {
            continue;
        };
        match entry {
            StagedEntry::Ghost(ph) => {
                bindings.push((env_key, ph));
            }
            StagedEntry::Config(value) => {
                config_env.push((env_key, value));
            }
            StagedEntry::Plaintext {
                placeholder,
                secret,
            } => {
                let at = sources
                    .get(&env_key)
                    .map(|source| format!("{source}: {env_key}: "))
                    .unwrap_or_default();
                if ghost_placeholders.contains(&placeholder) {
                    bail!(
                        "{at}placeholder conflict for {placeholder}: both a plaintext assignment and a ghost reference target {placeholder}"
                    );
                }
                match ephemeral.get(&placeholder) {
                    Ok(existing) if existing != secret => {
                        bail!(
                            "{at}placeholder conflict for {placeholder}: multiple env keys map to {placeholder} with different values"
                        );
                    }
                    Ok(_) | Err(hyperion_core::VaultError::NotFound { .. }) => {}
                    Err(err) => {
                        return Err(err).with_context(|| {
                            format!("failed to check staged placeholder {placeholder}")
                        });
                    }
                }
                ephemeral
                    .set(&placeholder, secret)
                    .with_context(|| format!("failed to stage ghost placeholder {placeholder}"))?;
                bindings.push((env_key, placeholder));
            }
        }
    }

    Ok(StagedEnv {
        vault: ephemeral,
        bindings,
        config_env,
        sources,
    })
}

/// Loaded policy engine plus metadata about the source config and active presets.
pub struct LoadedPolicy {
    pub engine: PolicyEngine,
    pub config_path: Option<PathBuf>,
    pub presets: Vec<PolicyPreset>,
    pub default_preset_auto_applied: bool,
}

/// Loads `PolicyEngine` from an explicit `--config` path, or auto-discovers
/// `./hyperion.toml` then `<dir>/hyperion.toml`, falling back to default `version = 1` config.
pub fn load_policy_engine(
    explicit_config: Option<&Path>,
    data_dir: &Path,
) -> Result<(PolicyEngine, Option<PathBuf>)> {
    load_policy_engine_with_presets(explicit_config, data_dir, &[])
}

/// Like [`load_policy_engine`], appending any built-in `--preset` rules after user rules.
pub fn load_policy_engine_with_presets(
    explicit_config: Option<&Path>,
    data_dir: &Path,
    preset_names: &[String],
) -> Result<(PolicyEngine, Option<PathBuf>)> {
    let loaded = load_policy_engine_with_options(explicit_config, data_dir, preset_names, true)?;
    Ok((loaded.engine, loaded.config_path))
}

/// Loads `PolicyEngine` with optional built-in presets and smart default-preset auto-application.
///
/// When `explicit_config` is `None`, `preset_names` is empty, `no_default_preset` is `false`,
/// and the loaded config defines zero custom `[[rules]]`, [`PolicyPreset::Default`] is merged
/// automatically so dangerous writes are protected out of the box.
pub fn load_policy_engine_with_options(
    explicit_config: Option<&Path>,
    data_dir: &Path,
    preset_names: &[String],
    no_default_preset: bool,
) -> Result<LoadedPolicy> {
    let mut presets = Vec::with_capacity(preset_names.len());
    for name in preset_names {
        let preset = PolicyPreset::parse(name).with_context(|| {
            format!(
                "unknown --preset '{name}' (valid presets: default, stripe, github, cloud, messaging, demo)"
            )
        })?;
        presets.push(preset);
    }

    let (base_config, loaded_path) = if let Some(path) = explicit_config {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read policy config {}", path.display()))?;
        let cfg = parse_config_toml(&raw)
            .with_context(|| format!("failed to parse policy config {}", path.display()))?;
        (cfg, Some(path.to_path_buf()))
    } else if PathBuf::from(CONFIG_FILENAME).is_file() {
        // Repo-local policy: an agent with workspace write access could weaken it, so it loads
        // only when its exact bytes are pinned by the user (`hyp policy trust`). Fail closed.
        let cwd_config = PathBuf::from(CONFIG_FILENAME);
        let raw = crate::policy_cmd::read_trusted_repo_policy(&cwd_config, data_dir)?;
        let cfg = parse_config_toml(&raw)
            .with_context(|| format!("failed to parse policy config {}", cwd_config.display()))?;
        (cfg, Some(cwd_config))
    } else if data_dir.join(CONFIG_FILENAME).is_file() {
        let dir_config = data_dir.join(CONFIG_FILENAME);
        let raw = fs::read_to_string(&dir_config)
            .with_context(|| format!("failed to read policy config {}", dir_config.display()))?;
        let cfg = parse_config_toml(&raw)
            .with_context(|| format!("failed to parse policy config {}", dir_config.display()))?;
        (cfg, Some(dir_config))
    } else {
        (
            HyperionConfig {
                version: 1,
                defaults: DefaultsConfig::default(),
                rules: Vec::new(),
                secrets: std::collections::BTreeMap::new(),
                leases: hyperion_core::LeasesConfig::default(),
                notifications: None,
                ssh_agent: hyperion_core::SshAgentConfig::default(),
                git_guard: hyperion_core::GitGuardConfig::default(),
                aws: Default::default(),
            },
            None,
        )
    };

    let mut base_config = base_config;
    merge_lease_host_scopes(&mut base_config, data_dir)?;

    let default_preset_auto_applied = explicit_config.is_none()
        && presets.is_empty()
        && !no_default_preset
        && base_config.rules.is_empty();
    if default_preset_auto_applied {
        presets.push(PolicyPreset::Default);
    }

    let engine = PolicyEngine::from_config_with_presets(base_config, &presets)
        .context("failed to build policy engine")?;
    Ok(LoadedPolicy {
        engine,
        config_path: loaded_path,
        presets,
        default_preset_auto_applied,
    })
}

/// True when every host matched by `inner` is also matched by `outer` (exact names and `*.suffix`
/// wildcards, as [`hyperion_core::host_matches_pattern`] understands them).
fn host_pattern_subset(inner: &str, outer: &str) -> bool {
    let norm = |p: &str| p.trim().trim_end_matches('.').to_ascii_lowercase();
    let (inner, outer) = (norm(inner), norm(outer));
    match (inner.strip_prefix("*."), outer.strip_prefix("*.")) {
        (None, _) => hyperion_core::host_matches_pattern(&inner, &outer),
        (Some(a), Some(b)) => !b.is_empty() && (a == b || a.ends_with(&format!(".{b}"))),
        (Some(_), None) => false,
    }
}

/// Hosts allowed by both pattern lists (exactly, for exact and `*.suffix` patterns).
fn intersect_host_patterns(a: &[String], b: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for x in a {
        for y in b {
            let keep = if host_pattern_subset(x, y) {
                Some(x)
            } else if host_pattern_subset(y, x) {
                Some(y)
            } else {
                None
            };
            if let Some(pattern) = keep
                && !out.contains(pattern)
            {
                out.push(pattern.clone());
            }
        }
    }
    out
}

/// Applies host scopes restored from signed lease bundles (`<dir>/secret-scopes.json`) as
/// `[secrets.<NAME>] hosts`. The signed scope is an upper bound: when the local policy scopes
/// the same secret, only hosts allowed by both remain (possibly none). A corrupted scope store
/// fails closed.
fn merge_lease_host_scopes(config: &mut HyperionConfig, data_dir: &Path) -> Result<()> {
    let scopes =
        hyperion_core::LeaseScopeStore::new(data_dir.join(hyperion_core::LEASE_SCOPES_FILENAME))
            .load()
            .context("failed to read leased secret host scopes")?;
    for (placeholder, hosts) in scopes {
        if hosts.is_empty() {
            continue;
        }
        let explicit = config
            .secrets
            .iter_mut()
            .find(|(name, _)| hyperion_core::normalize_secret_scope_key(name) == placeholder);
        match explicit {
            Some((_, scope)) => scope.hosts = intersect_host_patterns(&hosts, &scope.hosts),
            None => {
                config.secrets.insert(
                    placeholder,
                    hyperion_core::SecretScopeConfig {
                        hosts,
                        allow_body: None,
                    },
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stage_error(path: &Path, source: DotenvSource) -> String {
        let error = stage_env_files(&[path.to_path_buf()], source)
            .map(drop)
            .expect_err("staging must fail");
        format!("{error:#}")
    }

    #[test]
    fn stage_env_files_rejects_oversized_dotenv() {
        let file = tempfile::NamedTempFile::new().unwrap();
        file.as_file().set_len(4 * 1024 * 1024 + 1).unwrap();
        let error = stage_error(file.path(), DotenvSource::Explicit);
        assert!(error.contains("exceeds the 4 MiB limit"), "{error}");
    }

    /// A FIFO that receives `content` once a reader opens it.
    #[cfg(unix)]
    fn fed_fifo(dir: &Path, content: Vec<u8>) -> (PathBuf, std::thread::JoinHandle<()>) {
        let fifo = dir.join("env.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        let path = fifo.clone();
        let writer = std::thread::spawn(move || {
            let mut pipe = OpenOptions::new().write(true).open(path).unwrap();
            // Fails with a broken pipe once an over-limit reader gives up.
            let _ = pipe.write_all(&content);
        });
        (fifo, writer)
    }

    #[cfg(unix)]
    #[test]
    fn stage_env_files_reads_an_explicit_fifo() {
        let dir = tempfile::tempdir().unwrap();
        let (fifo, writer) = fed_fifo(dir.path(), b"PORT=3000\nAPI_KEY=from-a-pipe\n".to_vec());
        let staged = stage_env_files(&[fifo], DotenvSource::Explicit).expect("read the FIFO");
        writer.join().unwrap();
        assert_eq!(staged.config_env.len(), 1);
        assert_eq!(staged.bindings.len(), 1);
        let secret = staged.vault.get("HYP_GHOST_API_KEY").unwrap();
        assert_eq!(secret.expose(), "from-a-pipe");
    }

    #[cfg(unix)]
    #[test]
    fn stage_env_files_caps_an_explicit_fifo_and_character_device() {
        let dir = tempfile::tempdir().unwrap();
        let (fifo, writer) = fed_fifo(dir.path(), vec![b'#'; 4 * 1024 * 1024 + 1]);
        for path in [fifo, PathBuf::from("/dev/zero")] {
            let error = stage_error(&path, DotenvSource::Explicit);
            assert!(error.contains("exceeds the 4 MiB limit"), "{error}");
        }
        writer.join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn stage_env_files_rejects_directories_and_sockets() {
        let dir = tempfile::tempdir().unwrap();
        for source in [DotenvSource::Explicit, DotenvSource::RegularFile] {
            let error = stage_error(dir.path(), source);
            assert!(error.contains("must be a regular file"), "{error}");
        }
        let socket = dir.path().join("env.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        stage_error(&socket, DotenvSource::Explicit);
    }

    #[cfg(unix)]
    #[test]
    fn auto_detected_dotenv_must_be_a_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join(".env");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        // No writer: this must fail at once instead of waiting for one.
        let error = stage_error(&fifo, DotenvSource::RegularFile);
        assert!(error.contains("must be a regular file"), "{error}");
    }

    #[test]
    fn resolve_data_dir_honors_hyperion_home_and_explicit_path() {
        check_resolve_data_dir(
            "configured-hyperion-home",
            Path::new("configured-hyperion-home"),
        );
    }

    #[test]
    fn resolve_data_dir_uses_default_for_empty_hyperion_home() {
        let default = dirs::home_dir().expect("home directory").join(".hyperion");
        check_resolve_data_dir("", &default);
    }

    fn check_resolve_data_dir(hyperion_home: &str, expected: &Path) {
        // Set the environment in a child so it cannot race with other unit tests.
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", "storage::tests::resolve_data_dir_child"])
            .env("HYPERION_HOME", hyperion_home)
            .env("HYP_TEST_EXPECTED_DATA_DIR", expected)
            .output()
            .expect("run data directory test");
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn resolve_data_dir_child() {
        let Some(expected) = std::env::var_os("HYP_TEST_EXPECTED_DATA_DIR") else {
            return;
        };
        let explicit = PathBuf::from("explicit-hyperion-home");
        assert_eq!(resolve_data_dir(Some(explicit.clone())).unwrap(), explicit);
        assert_eq!(resolve_data_dir(None).unwrap(), PathBuf::from(expected));
    }

    #[test]
    fn bundle_hydration_is_excluded_while_a_daemon_is_live() {
        let dir = tempfile::tempdir().expect("tempdir");
        let daemon = acquire_daemon_liveness_lock(dir.path(), std::time::Duration::ZERO)
            .expect("daemon lock");
        assert!(acquire_daemon_exclusion_lock(dir.path()).is_err());
        drop(daemon);
        let hydrating = acquire_daemon_exclusion_lock(dir.path()).expect("no daemon");
        assert!(
            acquire_daemon_liveness_lock(dir.path(), std::time::Duration::ZERO).is_err(),
            "a daemon cannot start mid-hydration"
        );
        drop(hydrating);
    }

    #[test]
    fn restored_lease_scopes_bound_any_local_scope_for_the_same_secret() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = dir.path().join("explicit.toml");
        fs::write(
            &config,
            "version = 1\n[secrets.MINE]\nhosts = [\"mine.example\"]\n",
        )
        .expect("write policy");
        let store = hyperion_core::LeaseScopeStore::new(
            dir.path().join(hyperion_core::LEASE_SCOPES_FILENAME),
        );
        store
            .set_hosts("HYP_GHOST_LEASED", &["api.leased.example".to_owned()])
            .expect("leased scope");
        store
            .set_hosts("HYP_GHOST_MINE", &["other.example".to_owned()])
            .expect("disjoint scope");

        let (engine, _) = load_policy_engine(Some(&config), dir.path()).expect("policy");
        assert_eq!(
            engine.secret_scopes()["HYP_GHOST_LEASED"].hosts,
            vec!["api.leased.example".to_owned()]
        );
        assert!(
            engine.secret_scopes()["HYP_GHOST_MINE"].hosts.is_empty(),
            "a local scope can never widen the signed one: disjoint scopes allow no host"
        );
        assert_eq!(
            intersect_host_patterns(
                &["*.stripe.com".to_owned()],
                &[
                    "api.stripe.com".to_owned(),
                    "evil.com".to_owned(),
                    "*.x.stripe.com".to_owned()
                ]
            ),
            vec!["api.stripe.com".to_owned(), "*.x.stripe.com".to_owned()]
        );

        fs::write(
            dir.path().join(hyperion_core::LEASE_SCOPES_FILENAME),
            "{not json",
        )
        .expect("corrupt");
        assert!(
            load_policy_engine(Some(&config), dir.path()).is_err(),
            "a corrupted scope store fails closed"
        );
    }

    #[test]
    fn policy_config_errors_report_position_without_echoing_source() {
        let canary = "https://hooks.slack.com/services/T0/B0/SECRETCANARY";
        let cases = [
            // Syntax error: unterminated string on the line holding the webhook URL.
            format!("version = 1\n[notifications]\nslack_webhook_url = \"{canary}\n"),
            // Type mismatch: a string where a number is expected.
            format!("version = 1\n[notifications]\ntimeout_secs = \"{canary}\"\n"),
        ];
        for toml in &cases {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join(CONFIG_FILENAME);
            fs::write(&path, toml).expect("write config");
            // Explicit --config, then data-dir discovery.
            for explicit in [Some(path.as_path()), None] {
                let Err(err) = load_policy_engine_with_options(explicit, dir.path(), &[], true)
                else {
                    panic!("malformed config must fail: {toml}");
                };
                let rendered = format!("{err:#} | {err:?}");
                assert!(!rendered.contains("SECRETCANARY"), "leaked: {rendered}");
                assert!(
                    rendered.contains("line 3, column"),
                    "no position: {rendered}"
                );
            }
        }
    }
}

#[cfg(test)]
mod daemon_lock_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn liveness_lock_is_shared_and_probe_leaves_no_lock_behind() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(!any_daemon_live(dir.path()));

        // Liveness: shared holders are visible to the probe, and the probe leaves no lock behind.
        let d1 = acquire_daemon_liveness_lock(dir.path(), Duration::from_millis(100)).expect("d1");
        let d2 = acquire_daemon_liveness_lock(dir.path(), Duration::from_millis(100)).expect("d2");
        assert!(any_daemon_live(dir.path()));
        drop((d1, d2));
        assert!(!any_daemon_live(dir.path()));
        assert!(acquire_daemon_liveness_lock(dir.path(), Duration::from_millis(100)).is_ok());
    }
}
