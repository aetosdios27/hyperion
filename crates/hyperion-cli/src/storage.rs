use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use hyperion_core::{
    DefaultsConfig, EncryptedFileVault, FallbackVault, GHOST_PLACEHOLDER_PREFIX, HyperionConfig,
    KeyringVault, PolicyEngine, SecretVault, is_valid_placeholder,
};
use rand::RngCore;
use rand::rngs::OsRng;
use zeroize::Zeroizing;

pub const CONFIG_FILENAME: &str = "hyperion.toml";
pub const AUDIT_DB_FILENAME: &str = "audit.db";
pub const VAULT_FILE_FILENAME: &str = "vault.enc";
pub const VAULT_KEY_FILENAME: &str = "vault.key";
pub const KEYRING_SERVICE_NAME: &str = "hyperion";
pub const DISABLE_KEYRING_ENV: &str = "HYPERION_NO_KEYRING";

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
    let home = dirs::home_dir()
        .context("could not determine home directory; pass --dir or set HYPERION_HOME")?;
    Ok(home.join(".hyperion"))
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

/// Opens the configured secret vault (`FallbackVault`: OS keyring with `EncryptedFileVault`
/// fallback under `<dir>/vault.enc` keyed by `<dir>/vault.key`).
///
/// When `HYPERION_NO_KEYRING` is set (for isolated tests or headless environments), uses the
/// encrypted local file vault directly without touching the host OS keyring.
pub fn open_vault(dir: &Path) -> Result<Box<dyn SecretVault>> {
    ensure_data_dir(dir)?;
    let key = load_or_create_vault_key(&dir.join(VAULT_KEY_FILENAME))?;
    let file_vault = EncryptedFileVault::new(dir.join(VAULT_FILE_FILENAME), *key);

    if std::env::var_os(DISABLE_KEYRING_ENV).is_some() {
        return Ok(Box::new(file_vault));
    }

    let keyring_vault = KeyringVault::new(KEYRING_SERVICE_NAME);
    Ok(Box::new(FallbackVault::new(
        Box::new(keyring_vault),
        Box::new(file_vault),
    )))
}

/// Loads a 32-byte encryption key from `key_path` or creates a fresh random key with `0o600` perms.
pub fn load_or_create_vault_key(key_path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    if key_path.exists() {
        enforce_file_0600(key_path)?;
        let raw = Zeroizing::new(
            fs::read(key_path)
                .with_context(|| format!("failed to read vault key {}", key_path.display()))?,
        );
        if raw.len() != 32 {
            bail!(
                "corrupted vault key at {}: expected 32 bytes, found {}",
                key_path.display(),
                raw.len()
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

/// Loads `PolicyEngine` from an explicit `--config` path, or auto-discovers
/// `./hyperion.toml` then `<dir>/hyperion.toml`, falling back to default `version = 1` config.
pub fn load_policy_engine(
    explicit_config: Option<&Path>,
    data_dir: &Path,
) -> Result<(PolicyEngine, Option<PathBuf>)> {
    if let Some(path) = explicit_config {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read policy config {}", path.display()))?;
        let engine = PolicyEngine::from_toml(&raw)
            .with_context(|| format!("failed to parse policy config {}", path.display()))?;
        return Ok((engine, Some(path.to_path_buf())));
    }

    let cwd_config = PathBuf::from(CONFIG_FILENAME);
    if cwd_config.is_file() {
        let raw = fs::read_to_string(&cwd_config)
            .with_context(|| format!("failed to read policy config {}", cwd_config.display()))?;
        let engine = PolicyEngine::from_toml(&raw)
            .with_context(|| format!("failed to parse policy config {}", cwd_config.display()))?;
        return Ok((engine, Some(cwd_config)));
    }

    let dir_config = data_dir.join(CONFIG_FILENAME);
    if dir_config.is_file() {
        let raw = fs::read_to_string(&dir_config)
            .with_context(|| format!("failed to read policy config {}", dir_config.display()))?;
        let engine = PolicyEngine::from_toml(&raw)
            .with_context(|| format!("failed to parse policy config {}", dir_config.display()))?;
        return Ok((engine, Some(dir_config)));
    }

    let default_engine = PolicyEngine::from_config(HyperionConfig {
        version: 1,
        defaults: DefaultsConfig::default(),
        rules: Vec::new(),
    })
    .context("failed to construct default policy engine")?;
    Ok((default_engine, None))
}
