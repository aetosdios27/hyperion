//! SSH-pubkey encrypted TTL lease bundles (`.hyp-lease`) and local secret expiry metadata.
//!
//! Lease bundles encrypt a JSON [`LeaseBundlePayload`] to one or more OpenSSH public keys
//! (`ssh-ed25519` or `ssh-rsa`) using `age` (`age-encryption.org/v1`). Recipients decrypt the
//! bundle locally with their SSH private key, hydrate the leased secrets into their local
//! Hyperion vault, and record the bundle's `expires_at_ms` in [`SecretExpiryStore`] so the
//! proxy fails closed once a leased secret expires.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// Current wire format version for [`LeaseBundlePayload`].
pub const LEASE_BUNDLE_VERSION: u32 = 1;

/// Maximum allowed size (in bytes) of a serialized or encrypted lease bundle (4 MiB).
pub const MAX_LEASE_BUNDLE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum allowed size (in bytes) of an SSH private key file read from disk (256 KiB).
const MAX_IDENTITY_FILE_BYTES: usize = 256 * 1024;

/// Maximum allowed size (in bytes) of `secret-expiries.json` (1 MiB).
const MAX_EXPIRY_STORE_BYTES: usize = 1024 * 1024;

/// Typed error returned by lease bundle encryption, decryption, and expiry store operations.
///
/// Error messages never contain real secret values.
#[derive(Debug, Error)]
pub enum BundleError {
    #[error("invalid SSH recipient public key: {0}")]
    InvalidRecipient(String),

    #[error("invalid SSH private key identity: {0}")]
    InvalidIdentity(String),

    #[error("failed to encrypt lease bundle: {0}")]
    EncryptionFailed(String),

    #[error("failed to decrypt lease bundle: {0}")]
    DecryptionFailed(String),

    #[error("invalid lease bundle payload: {0}")]
    InvalidPayload(String),

    #[error("lease bundle expired (expires_at_ms={expires_at_ms}, now_ms={now_ms})")]
    Expired { expires_at_ms: i64, now_ms: i64 },

    #[error("lease bundle contains no secrets")]
    EmptySecrets,

    #[error("lease bundle exceeds maximum allowed size ({0} bytes)")]
    TooLarge(usize),

    #[error("lease bundle I/O error: {0}")]
    Io(String),
}

/// A single secret carried inside a [`LeaseBundlePayload`].
///
/// `value` is zeroized on drop and redacted in [`fmt::Debug`] so real secret material is never
/// accidentally printed or retained in freed memory.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeasedSecretEntry {
    pub value: String,
    pub allowed_hosts: Vec<String>,
    pub env_key: Option<String>,
}

impl fmt::Debug for LeasedSecretEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeasedSecretEntry")
            .field("value", &"[REDACTED]")
            .field("allowed_hosts", &self.allowed_hosts)
            .field("env_key", &self.env_key)
            .finish()
    }
}

impl Drop for LeasedSecretEntry {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

/// Plaintext payload encrypted inside a `.hyp-lease` bundle.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeaseBundlePayload {
    pub version: u32,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    pub issuer: Option<String>,
    pub secrets: BTreeMap<String, LeasedSecretEntry>,
}

/// Pure, Kani-verifiable expiry check for leased secrets.
///
/// Fails closed when `expires_at_ms <= 0` or `now_ms >= expires_at_ms`.
#[must_use]
pub const fn is_secret_expired(expires_at_ms: i64, now_ms: i64) -> bool {
    expires_at_ms <= 0 || now_ms >= expires_at_ms
}

/// Parses a single OpenSSH public key line (`ssh-ed25519 ...` or `ssh-rsa ...`) into an
/// `age::ssh::Recipient`.
pub fn parse_ssh_recipient(pubkey_line: &str) -> Result<age::ssh::Recipient, BundleError> {
    let trimmed = pubkey_line.trim();
    if trimmed.is_empty() {
        return Err(BundleError::InvalidRecipient(
            "public key line is empty".to_owned(),
        ));
    }
    trimmed
        .parse::<age::ssh::Recipient>()
        .map_err(|err| BundleError::InvalidRecipient(format!("{err:?}")))
}

/// Encrypts `payload` into an `age` binary ciphertext addressed to all `recipient_pubkeys`.
pub fn encrypt_lease_bundle(
    payload: &LeaseBundlePayload,
    recipient_pubkeys: &[String],
) -> Result<Vec<u8>, BundleError> {
    if payload.version != LEASE_BUNDLE_VERSION {
        return Err(BundleError::InvalidPayload(format!(
            "unsupported lease bundle version {} (expected {})",
            payload.version, LEASE_BUNDLE_VERSION
        )));
    }
    if payload.secrets.is_empty() {
        return Err(BundleError::EmptySecrets);
    }
    if payload.created_at_ms <= 0 || payload.expires_at_ms <= payload.created_at_ms {
        return Err(BundleError::InvalidPayload(format!(
            "expires_at_ms ({}) must be greater than created_at_ms ({}) and positive",
            payload.expires_at_ms, payload.created_at_ms
        )));
    }
    if recipient_pubkeys.is_empty() {
        return Err(BundleError::InvalidRecipient(
            "at least one SSH recipient public key is required".to_owned(),
        ));
    }

    let mut parsed_recipients = Vec::with_capacity(recipient_pubkeys.len());
    for line in recipient_pubkeys {
        parsed_recipients.push(parse_ssh_recipient(line)?);
    }

    let plaintext = Zeroizing::new(
        serde_json::to_vec(payload)
            .map_err(|err| BundleError::InvalidPayload(format!("JSON encode failed: {err}")))?,
    );
    if plaintext.len() > MAX_LEASE_BUNDLE_BYTES {
        return Err(BundleError::TooLarge(plaintext.len()));
    }

    let encryptor = age::Encryptor::with_recipients(
        parsed_recipients
            .iter()
            .map(|recipient| recipient as &dyn age::Recipient),
    )
    .map_err(|err| BundleError::EncryptionFailed(err.to_string()))?;

    let mut ciphertext = Vec::new();
    let mut writer = encryptor
        .wrap_output(&mut ciphertext)
        .map_err(|err| BundleError::EncryptionFailed(err.to_string()))?;
    writer
        .write_all(&plaintext)
        .map_err(|err| BundleError::EncryptionFailed(err.to_string()))?;
    writer
        .finish()
        .map_err(|err| BundleError::EncryptionFailed(err.to_string()))?;

    if ciphertext.len() > MAX_LEASE_BUNDLE_BYTES {
        return Err(BundleError::TooLarge(ciphertext.len()));
    }

    Ok(ciphertext)
}

/// Decrypts an `age`-encrypted lease bundle using an OpenSSH private key PEM string and
/// enforces both version validation and fail-closed TTL expiration against `now_ms`.
pub fn decrypt_lease_bundle(
    ciphertext: &[u8],
    identity_pem: &str,
    now_ms: i64,
) -> Result<LeaseBundlePayload, BundleError> {
    if ciphertext.len() > MAX_LEASE_BUNDLE_BYTES {
        return Err(BundleError::TooLarge(ciphertext.len()));
    }
    if ciphertext.is_empty() {
        return Err(BundleError::DecryptionFailed(
            "ciphertext is empty".to_owned(),
        ));
    }

    let identity = age::ssh::Identity::from_buffer(Cursor::new(identity_pem.as_bytes()), None)
        .map_err(|err| BundleError::InvalidIdentity(err.to_string()))?;

    match &identity {
        age::ssh::Identity::Unencrypted(_) => {}
        age::ssh::Identity::Encrypted(_) => {
            return Err(BundleError::InvalidIdentity(
                "passphrase-encrypted SSH private keys are not supported".to_owned(),
            ));
        }
        age::ssh::Identity::Unsupported(unsupported) => {
            return Err(BundleError::InvalidIdentity(format!(
                "unsupported SSH private key: {unsupported:?}"
            )));
        }
    }

    let decryptor = age::Decryptor::new_buffered(ciphertext)
        .map_err(|err| BundleError::DecryptionFailed(err.to_string()))?;
    let reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|err| BundleError::DecryptionFailed(err.to_string()))?;

    let max_read = (MAX_LEASE_BUNDLE_BYTES as u64).saturating_add(1);
    let mut plaintext = Zeroizing::new(Vec::new());
    reader
        .take(max_read)
        .read_to_end(&mut plaintext)
        .map_err(|err| BundleError::DecryptionFailed(err.to_string()))?;

    if plaintext.len() > MAX_LEASE_BUNDLE_BYTES {
        return Err(BundleError::TooLarge(plaintext.len()));
    }

    let payload: LeaseBundlePayload = serde_json::from_slice(&plaintext).map_err(|err| {
        BundleError::InvalidPayload(format!(
            "malformed lease bundle JSON at line {} column {}",
            err.line(),
            err.column()
        ))
    })?;

    if payload.version != LEASE_BUNDLE_VERSION {
        return Err(BundleError::InvalidPayload(format!(
            "unsupported lease bundle version {} (expected {})",
            payload.version, LEASE_BUNDLE_VERSION
        )));
    }
    if payload.secrets.is_empty() {
        return Err(BundleError::EmptySecrets);
    }
    if is_secret_expired(payload.expires_at_ms, now_ms) {
        return Err(BundleError::Expired {
            expires_at_ms: payload.expires_at_ms,
            now_ms,
        });
    }

    Ok(payload)
}

/// Reads an SSH private key from `key_path` (bounded to 256 KiB, zeroized on drop) and
/// decrypts `ciphertext` with [`decrypt_lease_bundle`].
pub fn decrypt_lease_bundle_from_key_path(
    ciphertext: &[u8],
    key_path: &Path,
    now_ms: i64,
) -> Result<LeaseBundlePayload, BundleError> {
    let file = fs::File::open(key_path).map_err(|err| {
        BundleError::Io(format!(
            "failed to open SSH key '{}': {err}",
            key_path.display()
        ))
    })?;

    let max_read = (MAX_IDENTITY_FILE_BYTES as u64).saturating_add(1);
    let mut raw = Zeroizing::new(Vec::new());
    file.take(max_read).read_to_end(&mut raw).map_err(|err| {
        BundleError::Io(format!(
            "failed to read SSH key '{}': {err}",
            key_path.display()
        ))
    })?;

    if raw.len() > MAX_IDENTITY_FILE_BYTES {
        return Err(BundleError::InvalidIdentity(format!(
            "SSH key '{}' exceeds maximum allowed size ({MAX_IDENTITY_FILE_BYTES} bytes)",
            key_path.display()
        )));
    }

    let pem_bytes = std::mem::take(&mut *raw);
    let pem = Zeroizing::new(String::from_utf8(pem_bytes).map_err(|_| {
        BundleError::InvalidIdentity(format!(
            "SSH key '{}' is not valid UTF-8",
            key_path.display()
        ))
    })?);

    decrypt_lease_bundle(ciphertext, &pem, now_ms)
}

/// Persistent JSON metadata store tracking per-placeholder TTL expiries
/// (`<hyperion_dir>/secret-expiries.json`, mode `0600` on Unix).
///
/// Stores only placeholder names and Unix epoch millisecond expiry timestamps — never secret
/// values.
#[derive(Debug, Clone)]
pub struct SecretExpiryStore {
    path: PathBuf,
    io_lock: Arc<Mutex<()>>,
}

impl SecretExpiryStore {
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            io_lock: Arc::new(Mutex::new(())),
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Loads the placeholder -> `expires_at_ms` map. Returns an empty map if the file does not
    /// exist yet.
    pub fn load(&self) -> Result<BTreeMap<String, i64>, BundleError> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| BundleError::Io("expiry store lock poisoned".to_owned()))?;
        self.load_unlocked()
    }

    fn load_unlocked(&self) -> Result<BTreeMap<String, i64>, BundleError> {
        let file = match fs::File::open(&self.path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(BTreeMap::new());
            }
            Err(err) => {
                return Err(BundleError::Io(format!(
                    "failed to open expiry store '{}': {err}",
                    self.path.display()
                )));
            }
        };

        let max_read = (MAX_EXPIRY_STORE_BYTES as u64).saturating_add(1);
        let mut bytes = Vec::new();
        file.take(max_read).read_to_end(&mut bytes).map_err(|err| {
            BundleError::Io(format!(
                "failed to read expiry store '{}': {err}",
                self.path.display()
            ))
        })?;

        if bytes.len() > MAX_EXPIRY_STORE_BYTES {
            return Err(BundleError::TooLarge(bytes.len()));
        }

        serde_json::from_slice(&bytes).map_err(|err| {
            BundleError::InvalidPayload(format!(
                "corrupted expiry store '{}': {err}",
                self.path.display()
            ))
        })
    }

    /// Records or updates the expiry timestamp (`expires_at_ms`) for `placeholder`.
    pub fn set_expiry(&self, placeholder: &str, expires_at_ms: i64) -> Result<(), BundleError> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| BundleError::Io("expiry store lock poisoned".to_owned()))?;
        let mut map = self.load_unlocked()?;
        map.insert(placeholder.to_owned(), expires_at_ms);
        self.save_unlocked(&map)
    }

    /// Removes any recorded expiry timestamp for `placeholder`.
    pub fn clear_expiry(&self, placeholder: &str) -> Result<(), BundleError> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| BundleError::Io("expiry store lock poisoned".to_owned()))?;
        let mut map = self.load_unlocked()?;
        if map.remove(placeholder).is_some() {
            self.save_unlocked(&map)?;
        }
        Ok(())
    }

    /// Returns the recorded expiry timestamp for `placeholder`, if any.
    pub fn get_expiry(&self, placeholder: &str) -> Result<Option<i64>, BundleError> {
        let map = self.load()?;
        Ok(map.get(placeholder).copied())
    }

    /// Returns `Ok(Some(expires_at_ms))` if `placeholder` has a recorded TTL that is expired
    /// at `now_ms`, or `Ok(None)` if it is still valid or has no recorded TTL.
    pub fn is_placeholder_expired(
        &self,
        placeholder: &str,
        now_ms: i64,
    ) -> Result<Option<i64>, BundleError> {
        let Some(expires_at_ms) = self.get_expiry(placeholder)? else {
            return Ok(None);
        };
        if is_secret_expired(expires_at_ms, now_ms) {
            Ok(Some(expires_at_ms))
        } else {
            Ok(None)
        }
    }

    fn save_unlocked(&self, map: &BTreeMap<String, i64>) -> Result<(), BundleError> {
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|err| {
                BundleError::Io(format!(
                    "failed to create expiry store directory '{}': {err}",
                    parent.display()
                ))
            })?;
        }

        let encoded = serde_json::to_vec_pretty(map)
            .map_err(|err| BundleError::InvalidPayload(format!("JSON encode failed: {err}")))?;

        let stem = self
            .path
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("secret-expiries");
        let mut suffix_bytes = [0u8; 6];
        OsRng.fill_bytes(&mut suffix_bytes);
        let mut tmp_name = format!("{stem}.");
        for byte in suffix_bytes {
            let _ = fmt::Write::write_fmt(&mut tmp_name, format_args!("{byte:02x}"));
        }
        tmp_name.push_str(".tmp");

        let tmp_path = parent.join(tmp_name);
        write_restricted_new_file(&tmp_path, &encoded)?;
        fs::rename(&tmp_path, &self.path).map_err(|err| {
            let _ = fs::remove_file(&tmp_path);
            BundleError::Io(format!(
                "failed to replace expiry store '{}': {err}",
                self.path.display()
            ))
        })?;
        Ok(())
    }
}

fn write_restricted_new_file(path: &Path, bytes: &[u8]) -> Result<(), BundleError> {
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(path).map_err(|err| {
        BundleError::Io(format!(
            "failed to open '{}' for writing: {err}",
            path.display()
        ))
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(path);
            return Err(BundleError::Io(format!(
                "failed to set permissions on '{}': {err}",
                path.display()
            )));
        }
    }

    if let Err(err) = file.write_all(bytes) {
        let _ = fs::remove_file(path);
        return Err(BundleError::Io(format!(
            "failed to write '{}': {err}",
            path.display()
        )));
    }
    if let Err(err) = file.sync_all() {
        let _ = fs::remove_file(path);
        return Err(BundleError::Io(format!(
            "failed to sync '{}': {err}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Throwaway test-only OpenSSH ed25519 keypairs (generated exclusively for unit tests).
    const ALICE_PUB: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDHhxYV8db7JwOaFnGkLVg25S5UlZDod2vchhlZKWWmZ alice@test";
    const ALICE_PRIV: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACAx4cWFfHW+ycDmhZxpC1YNuUuVJWQ6Hdr3IYZWSllpmQAAAJDNfpIQzX6S
EAAAAAtzc2gtZWQyNTUxOQAAACAx4cWFfHW+ycDmhZxpC1YNuUuVJWQ6Hdr3IYZWSllpmQ
AAAEAxdemx4gBDRJDx4tGPnNxgjZFpJwYzMiV0qI7+9EcQwjHhxYV8db7JwOaFnGkLVg25
S5UlZDod2vchhlZKWWmZAAAACmFsaWNlQHRlc3QBAgM=
-----END OPENSSH PRIVATE KEY-----
";

    const BOB_PUB: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDZHWzmsBIbQOyb68AJbblz8UixBiow91akxIHzHR+WZ bob@test";
    const BOB_PRIV: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACA2R1s5rASG0Dsm+vACW25c/FIsQYqMPdWpMSB8x0flmQAAAJCaV6Hwmleh
8AAAAAtzc2gtZWQyNTUxOQAAACA2R1s5rASG0Dsm+vACW25c/FIsQYqMPdWpMSB8x0flmQ
AAAECz86/tI2L3+ts/lr9FS80Q8VYT28QB/euc+geLke6CkjZHWzmsBIbQOyb68AJbblz8
UixBiow91akxIHzHR+WZAAAACGJvYkB0ZXN0AQIDBAU=
-----END OPENSSH PRIVATE KEY-----
";

    fn sample_payload(created_at_ms: i64, expires_at_ms: i64) -> LeaseBundlePayload {
        let mut secrets = BTreeMap::new();
        secrets.insert(
            "HYP_GHOST_STRIPE_API_KEY".to_owned(),
            LeasedSecretEntry {
                value: "sk_test_super_secret_12345".to_owned(),
                allowed_hosts: vec!["api.stripe.com".to_owned()],
                env_key: Some("STRIPE_API_KEY".to_owned()),
            },
        );
        LeaseBundlePayload {
            version: LEASE_BUNDLE_VERSION,
            created_at_ms,
            expires_at_ms,
            issuer: Some("alice".to_owned()),
            secrets,
        }
    }

    #[test]
    fn is_secret_expired_fail_closed_boundaries() {
        assert!(is_secret_expired(0, 0));
        assert!(is_secret_expired(-1, 0));
        assert!(is_secret_expired(1_000, 1_000));
        assert!(is_secret_expired(1_000, 1_001));
        assert!(!is_secret_expired(1_000, 999));
    }

    #[test]
    fn debug_redacts_secret_value() {
        let entry = LeasedSecretEntry {
            value: "sk_live_never_leak_me".to_owned(),
            allowed_hosts: vec!["api.stripe.com".to_owned()],
            env_key: Some("STRIPE_API_KEY".to_owned()),
        };
        let rendered = format!("{entry:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("sk_live_never_leak_me"));
    }

    #[test]
    fn encrypt_and_decrypt_roundtrip_single_and_multi_recipient() {
        let payload = sample_payload(1_700_000_000_000, 1_700_003_600_000);
        let ciphertext =
            encrypt_lease_bundle(&payload, &[ALICE_PUB.to_owned(), BOB_PUB.to_owned()])
                .expect("encrypt succeeds");

        let decrypted_alice = decrypt_lease_bundle(&ciphertext, ALICE_PRIV, 1_700_000_001_000)
            .expect("alice decrypts");
        assert_eq!(decrypted_alice, payload);

        let decrypted_bob =
            decrypt_lease_bundle(&ciphertext, BOB_PRIV, 1_700_000_001_000).expect("bob decrypts");
        assert_eq!(decrypted_bob, payload);
    }

    #[test]
    fn decrypt_rejects_expired_bundle() {
        let payload = sample_payload(1_700_000_000_000, 1_700_000_010_000);
        let ciphertext =
            encrypt_lease_bundle(&payload, &[ALICE_PUB.to_owned()]).expect("encrypt succeeds");

        let err = decrypt_lease_bundle(&ciphertext, ALICE_PRIV, 1_700_000_010_000)
            .expect_err("expired bundle must be rejected");
        assert!(matches!(
            err,
            BundleError::Expired {
                expires_at_ms: 1_700_000_010_000,
                now_ms: 1_700_000_010_000,
            }
        ));
    }

    #[test]
    fn decrypt_rejects_wrong_ssh_key() {
        let payload = sample_payload(1_700_000_000_000, 1_700_003_600_000);
        let ciphertext =
            encrypt_lease_bundle(&payload, &[ALICE_PUB.to_owned()]).expect("encrypt succeeds");

        let err = decrypt_lease_bundle(&ciphertext, BOB_PRIV, 1_700_000_001_000)
            .expect_err("wrong key must fail");
        assert!(matches!(err, BundleError::DecryptionFailed(_)));
    }

    #[test]
    fn decrypt_rejects_tampered_ciphertext() {
        let payload = sample_payload(1_700_000_000_000, 1_700_003_600_000);
        let mut ciphertext =
            encrypt_lease_bundle(&payload, &[ALICE_PUB.to_owned()]).expect("encrypt succeeds");
        let last = ciphertext.len() - 1;
        ciphertext[last] ^= 0xFF;

        let err = decrypt_lease_bundle(&ciphertext, ALICE_PRIV, 1_700_000_001_000)
            .expect_err("tampered ciphertext must fail");
        assert!(matches!(err, BundleError::DecryptionFailed(_)));
    }

    #[test]
    fn encrypt_rejects_empty_secrets_and_invalid_ttl() {
        let empty = LeaseBundlePayload {
            version: LEASE_BUNDLE_VERSION,
            created_at_ms: 1_000,
            expires_at_ms: 2_000,
            issuer: None,
            secrets: BTreeMap::new(),
        };
        assert!(matches!(
            encrypt_lease_bundle(&empty, &[ALICE_PUB.to_owned()]),
            Err(BundleError::EmptySecrets)
        ));

        let bad_ttl = sample_payload(2_000, 2_000);
        assert!(matches!(
            encrypt_lease_bundle(&bad_ttl, &[ALICE_PUB.to_owned()]),
            Err(BundleError::InvalidPayload(_))
        ));
    }

    #[test]
    fn decrypt_from_key_path_roundtrip() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let key_path = tmp.path().join("id_ed25519");
        fs::write(&key_path, ALICE_PRIV).expect("write key");

        let payload = sample_payload(1_700_000_000_000, 1_700_003_600_000);
        let ciphertext =
            encrypt_lease_bundle(&payload, &[ALICE_PUB.to_owned()]).expect("encrypt succeeds");

        let decrypted =
            decrypt_lease_bundle_from_key_path(&ciphertext, &key_path, 1_700_000_001_000)
                .expect("decrypt from path");
        assert_eq!(decrypted, payload);
    }

    #[test]
    fn secret_expiry_store_roundtrip() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = SecretExpiryStore::new(tmp.path().join("secret-expiries.json"));

        assert!(store.load().expect("missing file -> empty").is_empty());
        assert_eq!(
            store
                .is_placeholder_expired("HYP_GHOST_STRIPE_API_KEY", 1_000)
                .expect("check"),
            None
        );

        store
            .set_expiry("HYP_GHOST_STRIPE_API_KEY", 5_000)
            .expect("set expiry");
        assert_eq!(
            store
                .get_expiry("HYP_GHOST_STRIPE_API_KEY")
                .expect("get expiry"),
            Some(5_000)
        );
        assert_eq!(
            store
                .is_placeholder_expired("HYP_GHOST_STRIPE_API_KEY", 4_999)
                .expect("not expired yet"),
            None
        );
        assert_eq!(
            store
                .is_placeholder_expired("HYP_GHOST_STRIPE_API_KEY", 5_000)
                .expect("expired at boundary"),
            Some(5_000)
        );

        store
            .clear_expiry("HYP_GHOST_STRIPE_API_KEY")
            .expect("clear expiry");
        assert_eq!(
            store
                .get_expiry("HYP_GHOST_STRIPE_API_KEY")
                .expect("cleared"),
            None
        );
    }

    #[test]
    fn secret_expiry_store_concurrent_writes_are_serialized_and_clean() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store_path = tmp.path().join("secret-expiries.json");
        let store = SecretExpiryStore::new(store_path.clone());

        let mut handles = Vec::new();
        for i in 0..8 {
            let store_clone = store.clone();
            handles.push(std::thread::spawn(move || {
                let key = format!("HYP_GHOST_KEY_{i}");
                store_clone
                    .set_expiry(&key, 10_000 + i64::from(i))
                    .expect("concurrent set_expiry");
            }));
        }
        for handle in handles {
            handle.join().expect("thread join");
        }

        let map = store.load().expect("load final map");
        assert_eq!(map.len(), 8);
        for i in 0..8 {
            let key = format!("HYP_GHOST_KEY_{i}");
            assert_eq!(map.get(&key), Some(&(10_000 + i64::from(i))));
        }

        // No leftover `.tmp` files in the directory.
        let leftover_tmps: Vec<_> = fs::read_dir(tmp.path())
            .expect("read_dir")
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("tmp"))
            .collect();
        assert!(leftover_tmps.is_empty(), "leftover tmp files found");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&store_path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
