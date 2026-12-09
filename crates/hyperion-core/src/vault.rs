use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::RngCore;
use rand::rngs::OsRng;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::ghost::{SecretValue, is_valid_placeholder};

const FILE_MAGIC: &[u8; 8] = b"HYPV1\0\0\0";
const NONCE_LEN: usize = 12;
const KEYRING_INDEX_KEY: &str = "__hyperion_secret_index__";

/// Vault key of the webhook signing secret (`hyperion notify set-secret`). It sits outside the
/// `HYP_GHOST_*` namespace, so Ghost substitution, which only resolves placeholders, can never
/// put it into an agent's request.
pub const NOTIFY_SIGNING_SECRET_KEY: &str = "HYPERION_NOTIFY_SIGNING_SECRET";

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("invalid ghost placeholder name '{0}'")]
    InvalidPlaceholder(String),

    #[error("secret not found for placeholder '{0}'")]
    NotFound(String),

    #[error(
        "leased secret '{placeholder}' expired at {expires_at_ms} ms; renew with `hyp env hydrate --from-bundle <file>` or `hyp secret set`"
    )]
    Expired {
        placeholder: String,
        expires_at_ms: i64,
    },

    #[error("vault backend unavailable: {0}")]
    BackendUnavailable(String),

    #[error("vault I/O error: {0}")]
    Io(String),

    #[error("vault cryptographic error: {0}")]
    Crypto(String),

    #[error("vault store corrupted: {0}")]
    CorruptedStore(String),

    #[error("vault lock poisoned")]
    LockPoisoned,
}

pub trait SecretVault: Send + Sync {
    fn get(&self, placeholder: &str) -> Result<SecretValue, VaultError>;
    fn set(&self, placeholder: &str, value: SecretValue) -> Result<(), VaultError>;
    fn set_with_expiry(
        &self,
        placeholder: &str,
        value: SecretValue,
        expires_at_ms: i64,
    ) -> Result<(), VaultError> {
        let _ = (placeholder, value, expires_at_ms);
        Err(VaultError::BackendUnavailable(
            "expiry metadata unsupported".to_owned(),
        ))
    }
    fn remove(&self, placeholder: &str) -> Result<bool, VaultError>;
    fn list(&self) -> Result<Vec<String>, VaultError>;
}

impl<T: SecretVault + ?Sized> SecretVault for Box<T> {
    fn get(&self, placeholder: &str) -> Result<SecretValue, VaultError> {
        (**self).get(placeholder)
    }

    fn set(&self, placeholder: &str, value: SecretValue) -> Result<(), VaultError> {
        (**self).set(placeholder, value)
    }

    fn set_with_expiry(
        &self,
        placeholder: &str,
        value: SecretValue,
        expires_at_ms: i64,
    ) -> Result<(), VaultError> {
        (**self).set_with_expiry(placeholder, value, expires_at_ms)
    }

    fn remove(&self, placeholder: &str) -> Result<bool, VaultError> {
        (**self).remove(placeholder)
    }

    fn list(&self) -> Result<Vec<String>, VaultError> {
        (**self).list()
    }
}

impl<T: SecretVault + ?Sized> SecretVault for std::sync::Arc<T> {
    fn get(&self, placeholder: &str) -> Result<SecretValue, VaultError> {
        (**self).get(placeholder)
    }

    fn set(&self, placeholder: &str, value: SecretValue) -> Result<(), VaultError> {
        (**self).set(placeholder, value)
    }

    fn set_with_expiry(
        &self,
        placeholder: &str,
        value: SecretValue,
        expires_at_ms: i64,
    ) -> Result<(), VaultError> {
        (**self).set_with_expiry(placeholder, value, expires_at_ms)
    }

    fn remove(&self, placeholder: &str) -> Result<bool, VaultError> {
        (**self).remove(placeholder)
    }

    fn list(&self) -> Result<Vec<String>, VaultError> {
        (**self).list()
    }
}

fn validate_placeholder(placeholder: &str) -> Result<(), VaultError> {
    if is_valid_placeholder(placeholder) || placeholder == NOTIFY_SIGNING_SECRET_KEY {
        Ok(())
    } else {
        Err(VaultError::InvalidPlaceholder(placeholder.to_owned()))
    }
}

#[derive(Default)]
pub struct InMemoryVault {
    entries: RwLock<BTreeMap<String, SecretValue>>,
}

impl fmt::Debug for InMemoryVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.entries.read().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("InMemoryVault")
            .field("entry_count", &count)
            .finish()
    }
}

impl InMemoryVault {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretVault for InMemoryVault {
    fn get(&self, placeholder: &str) -> Result<SecretValue, VaultError> {
        validate_placeholder(placeholder)?;
        let guard = self.entries.read().map_err(|_| VaultError::LockPoisoned)?;
        guard
            .get(placeholder)
            .cloned()
            .ok_or_else(|| VaultError::NotFound(placeholder.to_owned()))
    }

    fn set(&self, placeholder: &str, value: SecretValue) -> Result<(), VaultError> {
        validate_placeholder(placeholder)?;
        let mut guard = self.entries.write().map_err(|_| VaultError::LockPoisoned)?;
        guard.insert(placeholder.to_owned(), value);
        Ok(())
    }

    fn remove(&self, placeholder: &str) -> Result<bool, VaultError> {
        validate_placeholder(placeholder)?;
        let mut guard = self.entries.write().map_err(|_| VaultError::LockPoisoned)?;
        Ok(guard.remove(placeholder).is_some())
    }

    fn list(&self) -> Result<Vec<String>, VaultError> {
        let guard = self.entries.read().map_err(|_| VaultError::LockPoisoned)?;
        Ok(guard.keys().cloned().collect())
    }
}

pub struct EncryptedFileVault {
    path: PathBuf,
    key: Zeroizing<[u8; 32]>,
    io_lock: Mutex<()>,
}

impl fmt::Debug for EncryptedFileVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedFileVault")
            .field("path", &self.path)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

const MAX_VAULT_WRITE_BYTES: usize = 16 * 1024 * 1024;
const MAX_VAULT_READ_BYTES: usize = 64 * 1024 * 1024;

impl EncryptedFileVault {
    pub fn new(path: impl Into<PathBuf>, key: [u8; 32]) -> Self {
        Self {
            path: path.into(),
            key: Zeroizing::new(key),
            io_lock: Mutex::new(()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn load_map(&self) -> Result<BTreeMap<String, String>, VaultError> {
        use std::io::Read as _;

        let max_bytes = u64::try_from(MAX_VAULT_READ_BYTES).unwrap_or(u64::MAX);
        let file = match fs::File::open(&self.path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(err) => return Err(VaultError::Io(err.kind().to_string())),
        };
        let mut raw = Vec::new();
        file.take(max_bytes.saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|e| VaultError::Io(e.kind().to_string()))?;
        if raw.len() > MAX_VAULT_READ_BYTES {
            return Err(VaultError::CorruptedStore(
                "encrypted vault file exceeds maximum allowed size".to_owned(),
            ));
        }
        if raw.len() < FILE_MAGIC.len() + NONCE_LEN + 16 {
            return Err(VaultError::CorruptedStore(
                "encrypted vault file is truncated".to_owned(),
            ));
        }
        if &raw[..FILE_MAGIC.len()] != FILE_MAGIC {
            return Err(VaultError::CorruptedStore(
                "invalid encrypted vault file header".to_owned(),
            ));
        }

        let nonce_start = FILE_MAGIC.len();
        let ciphertext_start = nonce_start + NONCE_LEN;
        let nonce = Nonce::from_slice(&raw[nonce_start..ciphertext_start]);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(self.key.as_slice()));

        let plaintext = Zeroizing::new(
            cipher
                .decrypt(nonce, &raw[ciphertext_start..])
                .map_err(|_| VaultError::Crypto("authentication failed".to_owned()))?,
        );

        let map: BTreeMap<String, String> = serde_json::from_slice(plaintext.as_slice())
            .map_err(|_| VaultError::CorruptedStore("invalid vault payload".to_owned()))?;
        Ok(map)
    }

    fn save_map(
        &self,
        map: &BTreeMap<String, String>,
        enforce_write_cap: bool,
    ) -> Result<(), VaultError> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| VaultError::Io(e.kind().to_string()))?;
        }

        let plaintext = Zeroizing::new(
            serde_json::to_vec(map)
                .map_err(|_| VaultError::CorruptedStore("failed to encode vault".to_owned()))?,
        );

        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(self.key.as_slice()));

        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_slice())
            .map_err(|_| VaultError::Crypto("encryption failed".to_owned()))?;

        let total_len = FILE_MAGIC
            .len()
            .saturating_add(NONCE_LEN)
            .saturating_add(ciphertext.len());
        if enforce_write_cap && total_len > MAX_VAULT_WRITE_BYTES {
            return Err(VaultError::Io(
                "encrypted vault exceeds maximum allowed size (16 MiB); remove unused secrets first"
                    .to_owned(),
            ));
        }

        let mut blob = Vec::with_capacity(total_len);
        blob.extend_from_slice(FILE_MAGIC);
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&ciphertext);

        let mut tmp_name = self
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("vault")
            .to_owned();
        let mut suffix_bytes = [0u8; 6];
        OsRng.fill_bytes(&mut suffix_bytes);
        tmp_name.push('.');
        for b in suffix_bytes {
            tmp_name.push_str(&format!("{b:02x}"));
        }
        tmp_name.push_str(".tmp");

        let tmp_path = match self.path.parent() {
            Some(parent) => parent.join(tmp_name),
            None => PathBuf::from(tmp_name),
        };

        let mut file = open_restricted_file(&tmp_path)?;
        file.write_all(&blob)
            .map_err(|e| VaultError::Io(e.kind().to_string()))?;
        file.sync_all()
            .map_err(|e| VaultError::Io(e.kind().to_string()))?;
        drop(file);

        fs::rename(&tmp_path, &self.path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            VaultError::Io(e.kind().to_string())
        })?;
        set_restricted_permissions(&self.path)?;
        #[cfg(target_os = "linux")]
        {
            // Persist the rename as well as the encrypted file's contents.
            let parent = self.path.parent().filter(|p| !p.as_os_str().is_empty());
            fs::File::open(parent.unwrap_or(Path::new(".")))
                .and_then(|dir| dir.sync_all())
                .map_err(|e| VaultError::Io(e.kind().to_string()))?;
        }
        Ok(())
    }
}

impl SecretVault for EncryptedFileVault {
    fn get(&self, placeholder: &str) -> Result<SecretValue, VaultError> {
        validate_placeholder(placeholder)?;
        let _guard = self.io_lock.lock().map_err(|_| VaultError::LockPoisoned)?;
        let mut map = self.load_map()?;
        map.remove(placeholder)
            .map(SecretValue::new)
            .ok_or_else(|| VaultError::NotFound(placeholder.to_owned()))
    }

    fn set(&self, placeholder: &str, value: SecretValue) -> Result<(), VaultError> {
        validate_placeholder(placeholder)?;
        let _guard = self.io_lock.lock().map_err(|_| VaultError::LockPoisoned)?;
        let mut map = self.load_map()?;
        map.insert(placeholder.to_owned(), value.expose().to_owned());
        self.save_map(&map, true)
    }

    fn remove(&self, placeholder: &str) -> Result<bool, VaultError> {
        validate_placeholder(placeholder)?;
        let _guard = self.io_lock.lock().map_err(|_| VaultError::LockPoisoned)?;
        let mut map = self.load_map()?;
        let removed = map.remove(placeholder).is_some();
        if removed {
            self.save_map(&map, false)?;
        }
        Ok(removed)
    }

    fn list(&self) -> Result<Vec<String>, VaultError> {
        let _guard = self.io_lock.lock().map_err(|_| VaultError::LockPoisoned)?;
        let map = self.load_map()?;
        Ok(map.into_keys().collect())
    }
}

#[cfg(unix)]
fn open_restricted_file(path: &Path) -> Result<fs::File, VaultError> {
    use std::os::unix::fs::OpenOptionsExt;

    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| VaultError::Io(e.kind().to_string()))
}

#[cfg(not(unix))]
fn open_restricted_file(path: &Path) -> Result<fs::File, VaultError> {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .map_err(|e| VaultError::Io(e.kind().to_string()))
}

#[cfg(unix)]
fn set_restricted_permissions(path: &Path) -> Result<(), VaultError> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| VaultError::Io(e.kind().to_string()))
}

#[cfg(not(unix))]
fn set_restricted_permissions(_path: &Path) -> Result<(), VaultError> {
    Ok(())
}

#[derive(Debug, Clone)]
pub struct KeyringVault {
    service: String,
}

impl KeyringVault {
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    fn map_keyring_error(placeholder: &str, err: keyring::Error) -> VaultError {
        match err {
            keyring::Error::NoEntry => VaultError::NotFound(placeholder.to_owned()),
            keyring::Error::NoStorageAccess(_) | keyring::Error::PlatformFailure(_) => {
                VaultError::BackendUnavailable("OS keyring backend unavailable".to_owned())
            }
            keyring::Error::Ambiguous(_)
            | keyring::Error::BadEncoding(_)
            | keyring::Error::TooLong(_, _)
            | keyring::Error::Invalid(_, _) => {
                VaultError::CorruptedStore("keyring entry invalid".to_owned())
            }
            _ => VaultError::BackendUnavailable("OS keyring error".to_owned()),
        }
    }

    fn read_index(&self) -> Result<Vec<String>, VaultError> {
        let entry = keyring::Entry::new(&self.service, KEYRING_INDEX_KEY)
            .map_err(|e| Self::map_keyring_error(KEYRING_INDEX_KEY, e))?;
        match entry.get_password() {
            Ok(raw) => serde_json::from_str(&raw)
                .map_err(|_| VaultError::CorruptedStore("invalid keyring index".to_owned())),
            Err(keyring::Error::NoEntry) => Ok(Vec::new()),
            Err(other) => Err(Self::map_keyring_error(KEYRING_INDEX_KEY, other)),
        }
    }

    fn write_index(&self, keys: &[String]) -> Result<(), VaultError> {
        let entry = keyring::Entry::new(&self.service, KEYRING_INDEX_KEY)
            .map_err(|e| Self::map_keyring_error(KEYRING_INDEX_KEY, e))?;
        let serialized = serde_json::to_string(keys)
            .map_err(|_| VaultError::CorruptedStore("failed to encode keyring index".to_owned()))?;
        entry
            .set_password(&serialized)
            .map_err(|e| Self::map_keyring_error(KEYRING_INDEX_KEY, e))
    }
}

impl SecretVault for KeyringVault {
    fn get(&self, placeholder: &str) -> Result<SecretValue, VaultError> {
        validate_placeholder(placeholder)?;
        let entry = keyring::Entry::new(&self.service, placeholder)
            .map_err(|e| Self::map_keyring_error(placeholder, e))?;
        let password = entry
            .get_password()
            .map_err(|e| Self::map_keyring_error(placeholder, e))?;
        Ok(SecretValue::new(password))
    }

    fn set(&self, placeholder: &str, value: SecretValue) -> Result<(), VaultError> {
        validate_placeholder(placeholder)?;
        let entry = keyring::Entry::new(&self.service, placeholder)
            .map_err(|e| Self::map_keyring_error(placeholder, e))?;
        entry
            .set_password(value.expose())
            .map_err(|e| Self::map_keyring_error(placeholder, e))?;

        let mut index = self.read_index()?;
        if !index.iter().any(|k| k == placeholder) {
            index.push(placeholder.to_owned());
            index.sort();
            self.write_index(&index)?;
        }
        Ok(())
    }

    fn remove(&self, placeholder: &str) -> Result<bool, VaultError> {
        validate_placeholder(placeholder)?;
        let entry = keyring::Entry::new(&self.service, placeholder)
            .map_err(|e| Self::map_keyring_error(placeholder, e))?;
        let removed = match entry.delete_credential() {
            Ok(()) => true,
            Err(keyring::Error::NoEntry) => false,
            Err(other) => return Err(Self::map_keyring_error(placeholder, other)),
        };

        if removed {
            let mut index = self.read_index()?;
            index.retain(|k| k != placeholder);
            self.write_index(&index)?;
        }
        Ok(removed)
    }

    fn list(&self) -> Result<Vec<String>, VaultError> {
        self.read_index()
    }
}

pub struct FallbackVault {
    primary: Box<dyn SecretVault>,
    durable: Box<dyn SecretVault>,
    mutation_lock: Mutex<()>,
}

impl fmt::Debug for FallbackVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FallbackVault").finish_non_exhaustive()
    }
}

impl FallbackVault {
    pub fn new(primary: Box<dyn SecretVault>, durable: Box<dyn SecretVault>) -> Self {
        Self {
            primary,
            durable,
            mutation_lock: Mutex::new(()),
        }
    }
}

impl SecretVault for FallbackVault {
    fn get(&self, placeholder: &str) -> Result<SecretValue, VaultError> {
        match self.durable.get(placeholder) {
            // Older versions could leave a secret only in the keyring. Read it
            // without side effects (including in dry runs) until the next set.
            Err(missing @ VaultError::NotFound(_)) => match self.primary.get(placeholder) {
                Err(VaultError::BackendUnavailable(_)) => Err(missing),
                other => other,
            },
            other => other,
        }
    }

    fn set(&self, placeholder: &str, value: SecretValue) -> Result<(), VaultError> {
        let _guard = self
            .mutation_lock
            .lock()
            .map_err(|_| VaultError::LockPoisoned)?;
        // Ghosting may replace the last plaintext copy as soon as this returns.
        self.durable.set(placeholder, value.clone())?;
        let _ = self.primary.set(placeholder, value);
        Ok(())
    }

    fn remove(&self, placeholder: &str) -> Result<bool, VaultError> {
        let _guard = self
            .mutation_lock
            .lock()
            .map_err(|_| VaultError::LockPoisoned)?;
        // Keep the authoritative copy until any stale keyring copy is gone.
        let primary_removed = self.primary.remove(placeholder)?;
        let durable_removed = self.durable.remove(placeholder)?;
        Ok(primary_removed || durable_removed)
    }

    fn list(&self) -> Result<Vec<String>, VaultError> {
        let mut keys = self.durable.list()?;
        match self.primary.list() {
            Ok(primary_keys) => keys.extend(primary_keys),
            Err(VaultError::BackendUnavailable(_)) => {}
            Err(err) => return Err(err),
        }
        keys.sort();
        keys.dedup();
        Ok(keys)
    }
}

/// Wraps any [`SecretVault`] and enforces per-placeholder UTC expiry timestamps stored in
/// [`crate::bundle::SecretExpiryStore`].
///
/// Expired leased secrets fail closed with [`VaultError::Expired`] at wire-substitution time,
/// and direct `set`/`remove` calls clear any stale expiry metadata for that placeholder.
///
/// Leased (expiring) secrets can be pinned to a data-dir-scoped store with
/// [`ExpiryCheckingVault::with_leased_store`]. The expiry store is per data dir, but the OS
/// keyring is shared by every data dir, so a leased secret written to the keyring would be
/// readable, unexpired, from any other `HYPERION_HOME`. With a leased store, leased secrets
/// never touch `inner` and are read back only while this data dir records an expiry for them.
pub struct ExpiryCheckingVault<V> {
    inner: V,
    expiries: crate::bundle::SecretExpiryStore,
    leased: Option<Box<dyn SecretVault>>,
}

impl<V> fmt::Debug for ExpiryCheckingVault<V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExpiryCheckingVault")
            .field("expiries_path", &self.expiries.path())
            .finish()
    }
}

impl<V> ExpiryCheckingVault<V> {
    pub fn new(inner: V, expiries: crate::bundle::SecretExpiryStore) -> Self {
        Self {
            inner,
            expiries,
            leased: None,
        }
    }

    /// Stores leased (expiring) secrets in `leased` (a data-dir-scoped vault) instead of `inner`.
    #[must_use]
    pub fn with_leased_store(mut self, leased: Box<dyn SecretVault>) -> Self {
        self.leased = Some(leased);
        self
    }

    pub fn expiry_store(&self) -> &crate::bundle::SecretExpiryStore {
        &self.expiries
    }
}

fn current_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(i64::MAX)
}

impl<V: SecretVault> ExpiryCheckingVault<V> {
    fn leased_store(&self) -> &dyn SecretVault {
        match &self.leased {
            Some(leased) => leased.as_ref(),
            None => &self.inner,
        }
    }

    fn recorded_expiry(&self, placeholder: &str) -> Result<Option<i64>, VaultError> {
        self.expiries
            .get_expiry(placeholder)
            .map_err(|err| VaultError::Io(format!("failed to check secret expiry metadata: {err}")))
    }
}

impl<V: SecretVault> SecretVault for ExpiryCheckingVault<V> {
    fn get(&self, placeholder: &str) -> Result<SecretValue, VaultError> {
        validate_placeholder(placeholder)?;
        match self.recorded_expiry(placeholder)? {
            Some(expires_at_ms)
                if crate::bundle::is_secret_expired(expires_at_ms, current_unix_ms()) =>
            {
                Err(VaultError::Expired {
                    placeholder: placeholder.to_owned(),
                    expires_at_ms,
                })
            }
            Some(_) => self.leased_store().get(placeholder),
            None => self.inner.get(placeholder),
        }
    }

    fn set(&self, placeholder: &str, value: SecretValue) -> Result<(), VaultError> {
        if let Some(leased) = &self.leased
            && self.recorded_expiry(placeholder)?.is_some()
        {
            leased.remove(placeholder)?;
        }
        self.inner.set(placeholder, value)?;
        let _ = self.expiries.clear_expiry(placeholder);
        Ok(())
    }

    fn set_with_expiry(
        &self,
        placeholder: &str,
        value: SecretValue,
        expires_at_ms: i64,
    ) -> Result<(), VaultError> {
        validate_placeholder(placeholder)?;
        // Drop any previous value FIRST, so a renewed deadline can never be published while the
        // old (possibly expired) value is still readable, even if the new write then fails.
        self.leased_store().remove(placeholder)?;
        // Record expiry metadata next (fail-closed): if this fails or the process crashes
        // before writing the secret, no unexpiring secret can ever exist in the vault.
        self.expiries
            .set_expiry(placeholder, expires_at_ms)
            .map_err(|err| {
                VaultError::Io(format!("failed to record secret expiry metadata: {err}"))
            })?;
        self.leased_store().set(placeholder, value)
    }

    fn remove(&self, placeholder: &str) -> Result<bool, VaultError> {
        let mut removed = self.inner.remove(placeholder)?;
        if let Some(leased) = &self.leased {
            removed |= leased.remove(placeholder)?;
        }
        let _ = self.expiries.clear_expiry(placeholder);
        Ok(removed)
    }

    fn list(&self) -> Result<Vec<String>, VaultError> {
        let mut all = self.inner.list()?;
        if let Some(leased) = &self.leased {
            all.extend(leased.list()?);
            all.sort();
            all.dedup();
        }
        Ok(all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    struct UnavailableVault;

    impl SecretVault for UnavailableVault {
        fn get(&self, _placeholder: &str) -> Result<SecretValue, VaultError> {
            Err(VaultError::BackendUnavailable("no dbus".to_owned()))
        }

        fn set(&self, _placeholder: &str, _value: SecretValue) -> Result<(), VaultError> {
            Err(VaultError::BackendUnavailable("no dbus".to_owned()))
        }

        fn remove(&self, _placeholder: &str) -> Result<bool, VaultError> {
            Err(VaultError::BackendUnavailable("no dbus".to_owned()))
        }

        fn list(&self) -> Result<Vec<String>, VaultError> {
            Err(VaultError::BackendUnavailable("no dbus".to_owned()))
        }
    }

    #[test]
    fn in_memory_vault_crud_and_validation() {
        let vault = InMemoryVault::new();
        assert!(matches!(
            vault.set("BAD_NAME", SecretValue::new("x")),
            Err(VaultError::InvalidPlaceholder(_))
        ));

        vault
            .set("HYP_GHOST_OPENAI", SecretValue::new("sk-123"))
            .expect("set");
        assert_eq!(
            vault.get("HYP_GHOST_OPENAI").expect("get").expose(),
            "sk-123"
        );
        assert_eq!(vault.list().expect("list"), vec!["HYP_GHOST_OPENAI"]);
        assert!(vault.remove("HYP_GHOST_OPENAI").expect("remove"));
        assert!(!vault.remove("HYP_GHOST_OPENAI").expect("remove again"));
        assert!(matches!(
            vault.get("HYP_GHOST_OPENAI"),
            Err(VaultError::NotFound(_))
        ));
    }

    #[test]
    fn encrypted_file_vault_roundtrip_tamper_wrong_key_and_permissions() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("vault.enc");
        let key = [11u8; 32];

        let vault = EncryptedFileVault::new(&path, key);
        vault
            .set("HYP_GHOST_STRIPE", SecretValue::new("sk_live_secret_value"))
            .expect("set");

        // Verify file on disk does not contain plaintext secret
        let raw = fs::read(&path).expect("read raw");
        assert!(
            !String::from_utf8_lossy(&raw).contains("sk_live_secret_value"),
            "plaintext secret must never appear on disk"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Reopen with same key
        let reopened = EncryptedFileVault::new(&path, key);
        assert_eq!(
            reopened.get("HYP_GHOST_STRIPE").expect("get").expose(),
            "sk_live_secret_value"
        );
        assert_eq!(reopened.list().expect("list"), vec!["HYP_GHOST_STRIPE"]);

        // Wrong key fails authentication
        let wrong = EncryptedFileVault::new(&path, [99u8; 32]);
        assert!(matches!(
            wrong.get("HYP_GHOST_STRIPE"),
            Err(VaultError::Crypto(_))
        ));

        // Tampered ciphertext fails authentication
        let mut tampered = fs::read(&path).expect("read");
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        fs::write(&path, &tampered).expect("write tampered");
        assert!(matches!(
            reopened.get("HYP_GHOST_STRIPE"),
            Err(VaultError::Crypto(_))
        ));

        // Corrupted / truncated file fails cleanly
        fs::write(&path, b"short").expect("write short");
        assert!(matches!(
            reopened.get("HYP_GHOST_STRIPE"),
            Err(VaultError::CorruptedStore(_))
        ));
    }

    #[test]
    fn fallback_vault_falls_back_when_primary_unavailable() {
        let fallback =
            FallbackVault::new(Box::new(UnavailableVault), Box::new(InMemoryVault::new()));
        fallback
            .set("HYP_GHOST_GITHUB", SecretValue::new("ghp_abc"))
            .expect("set via fallback");
        assert_eq!(
            fallback.get("HYP_GHOST_GITHUB").expect("get").expose(),
            "ghp_abc"
        );
        assert_eq!(fallback.list().expect("list"), vec!["HYP_GHOST_GITHUB"]);
        assert!(matches!(
            fallback.remove("HYP_GHOST_GITHUB"),
            Err(VaultError::BackendUnavailable(_))
        ));
        assert_eq!(
            fallback.get("HYP_GHOST_GITHUB").expect("retained").expose(),
            "ghp_abc"
        );
    }

    #[test]
    fn mirrored_secret_survives_reboot_and_primary_recovery()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        let path = dir.path().join("vault.enc");
        let file = || Box::new(EncryptedFileVault::new(&path, [7; 32]));
        let primary = std::sync::Arc::new(InMemoryVault::new());
        let key = "HYP_GHOST_TEST";
        let online = FallbackVault::new(Box::new(primary.clone()), file());
        primary.set(key, SecretValue::new("legacy"))?;
        assert_eq!(online.get(key)?.expose(), "legacy");
        online.set(key, SecretValue::new("persisted"))?;
        assert_eq!(primary.get(key)?.expose(), "persisted");

        let rebooted = FallbackVault::new(Box::new(InMemoryVault::new()), file());
        assert_eq!(rebooted.get(key)?.expose(), "persisted");
        FallbackVault::new(Box::new(UnavailableVault), file())
            .set(key, SecretValue::new("rotated"))?;
        assert_eq!(online.get(key)?.expose(), "rotated");
        Ok(())
    }

    #[test]
    fn mirrored_list_unions_keys_and_remove_clears_both_copies() -> Result<(), VaultError> {
        let primary = std::sync::Arc::new(InMemoryVault::new());
        let durable = std::sync::Arc::new(InMemoryVault::new());
        let vault = FallbackVault::new(Box::new(primary.clone()), Box::new(durable.clone()));
        primary.set("HYP_GHOST_A", SecretValue::new("a"))?;
        durable.set("HYP_GHOST_C", SecretValue::new("c"))?;
        vault.set("HYP_GHOST_B", SecretValue::new("b"))?;
        assert_eq!(vault.list()?, ["HYP_GHOST_A", "HYP_GHOST_B", "HYP_GHOST_C"]);
        for key in vault.list()? {
            assert!(vault.remove(&key)?);
            assert!(!vault.remove(&key)?);
            assert!(matches!(vault.get(&key), Err(VaultError::NotFound(_))));
        }
        assert!(primary.list()?.is_empty());
        assert!(durable.list()?.is_empty());
        Ok(())
    }

    #[test]
    fn failed_durable_write_leaves_keyring_untouched() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        let primary = std::sync::Arc::new(InMemoryVault::new());
        let vault = FallbackVault::new(
            Box::new(primary.clone()),
            Box::new(EncryptedFileVault::new(dir.path(), [7; 32])),
        );
        assert!(
            vault
                .set("HYP_GHOST_TEST", SecretValue::new("value"))
                .is_err()
        );
        assert!(primary.list()?.is_empty());
        Ok(())
    }

    #[test]
    fn two_data_dirs_sharing_one_keyring_keep_independent_leased_ttls() {
        let keyring = std::sync::Arc::new(InMemoryVault::new());
        let open_dir = |dir: &std::path::Path| {
            let local = std::sync::Arc::new(InMemoryVault::new());
            let combined = FallbackVault::new(
                Box::new(std::sync::Arc::clone(&keyring)),
                Box::new(std::sync::Arc::clone(&local)),
            );
            ExpiryCheckingVault::new(
                combined,
                crate::bundle::SecretExpiryStore::new(dir.join("secret-expiries.json")),
            )
            .with_leased_store(Box::new(local))
        };
        let (dir_a, dir_b) = (tempdir().expect("a"), tempdir().expect("b"));
        let (vault_a, vault_b) = (open_dir(dir_a.path()), open_dir(dir_b.path()));
        let future = current_unix_ms() + 3_600_000;

        // A hydrates a lease that is already expired; B hydrates the same name, unexpired.
        vault_a
            .set_with_expiry("HYP_GHOST_LEASED", SecretValue::new("sk_from_a"), 1)
            .expect("lease into A");
        vault_b
            .set_with_expiry("HYP_GHOST_LEASED", SecretValue::new("sk_from_b"), future)
            .expect("lease into B");

        assert!(
            matches!(
                keyring.get("HYP_GHOST_LEASED"),
                Err(VaultError::NotFound(_))
            ),
            "leased secrets never reach the shared keyring"
        );
        assert!(matches!(
            vault_a.get("HYP_GHOST_LEASED"),
            Err(VaultError::Expired { .. })
        ));
        assert_eq!(
            vault_b.get("HYP_GHOST_LEASED").expect("B lease").expose(),
            "sk_from_b"
        );

        // A third dir with no lease sees nothing, not an unexpiring copy.
        let dir_c = tempdir().expect("c");
        assert!(matches!(
            open_dir(dir_c.path()).get("HYP_GHOST_LEASED"),
            Err(VaultError::NotFound(_))
        ));

        // A renewal whose value write fails must not revive the expired value.
        struct FailingSet(InMemoryVault);
        impl SecretVault for FailingSet {
            fn get(&self, p: &str) -> Result<SecretValue, VaultError> {
                self.0.get(p)
            }
            fn set(&self, _: &str, _: SecretValue) -> Result<(), VaultError> {
                Err(VaultError::Io("disk full".to_owned()))
            }
            fn remove(&self, p: &str) -> Result<bool, VaultError> {
                self.0.remove(p)
            }
            fn list(&self) -> Result<Vec<String>, VaultError> {
                self.0.list()
            }
        }
        let stale = InMemoryVault::new();
        stale
            .set("HYP_GHOST_RENEW", SecretValue::new("sk_expired"))
            .expect("seed");
        let renew_dir = tempdir().expect("renew");
        let renewing = ExpiryCheckingVault::new(
            InMemoryVault::new(),
            crate::bundle::SecretExpiryStore::new(renew_dir.path().join("secret-expiries.json")),
        )
        .with_leased_store(Box::new(FailingSet(stale)));
        assert!(
            renewing
                .set_with_expiry("HYP_GHOST_RENEW", SecretValue::new("sk_new"), future)
                .is_err()
        );
        assert!(
            renewing.get("HYP_GHOST_RENEW").is_err(),
            "the old value must not be served under the renewed deadline"
        );

        // Replacing a lease with a normal secret drops the leased copy and its expiry.
        vault_a
            .set("HYP_GHOST_LEASED", SecretValue::new("sk_plain"))
            .expect("plain set");
        assert_eq!(
            vault_a.get("HYP_GHOST_LEASED").expect("plain").expose(),
            "sk_plain"
        );
        assert_eq!(
            vault_a.list().expect("list"),
            vec!["HYP_GHOST_LEASED".to_owned()]
        );
    }

    #[test]
    fn expiry_checking_vault_set_with_expiry_records_expiry_first_and_enforces_ttl() {
        let dir = tempdir().expect("tempdir");
        let expiries =
            crate::bundle::SecretExpiryStore::new(dir.path().join("secret-expiries.json"));
        let vault = ExpiryCheckingVault::new(InMemoryVault::new(), expiries.clone());

        let future_ms = current_unix_ms().saturating_add(60_000);
        vault
            .set_with_expiry(
                "HYP_GHOST_STRIPE",
                SecretValue::new("sk_test_leased"),
                future_ms,
            )
            .expect("set_with_expiry succeeds");

        assert_eq!(
            expiries.get_expiry("HYP_GHOST_STRIPE").expect("get_expiry"),
            Some(future_ms)
        );
        assert_eq!(
            vault.get("HYP_GHOST_STRIPE").expect("valid lease").expose(),
            "sk_test_leased"
        );

        // Already-expired lease fails closed on get.
        vault
            .set_with_expiry("HYP_GHOST_EXPIRED", SecretValue::new("sk_old"), 1)
            .expect("set_with_expiry");
        assert!(matches!(
            vault.get("HYP_GHOST_EXPIRED"),
            Err(VaultError::Expired { .. })
        ));

        // Fail-closed: if expiry store path is a directory so writing expiry fails, inner vault
        // must NOT receive the secret.
        let bad_expiry_path = dir.path().join("not-a-file");
        fs::create_dir(&bad_expiry_path).expect("create dir");
        let failing_vault = ExpiryCheckingVault::new(
            InMemoryVault::new(),
            crate::bundle::SecretExpiryStore::new(bad_expiry_path),
        );
        assert!(
            failing_vault
                .set_with_expiry("HYP_GHOST_NEVER", SecretValue::new("sk_nope"), future_ms)
                .is_err()
        );
        assert!(
            failing_vault.list().expect("list").is_empty(),
            "inner vault must stay empty when expiry persistence fails"
        );
    }
}
