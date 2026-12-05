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

    #[error("lease bundle signature rejected: {0}")]
    BadSignature(String),

    #[error("invalid lease host scope for {placeholder}: {reason}")]
    InvalidHostScope {
        placeholder: String,
        reason: &'static str,
    },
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
    /// `SHA256:` fingerprint of the ssh-ed25519 key that signs the outer envelope. Binding it
    /// inside the ciphertext stops a third party from stripping the signature and re-signing.
    #[serde(default)]
    pub signer_fingerprint: Option<String>,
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

/// Reads an OpenSSH private key file (bounded to 256 KiB, zeroized on drop).
pub fn read_ssh_identity_file(key_path: &Path) -> Result<Zeroizing<String>, BundleError> {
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
    Ok(Zeroizing::new(String::from_utf8(pem_bytes).map_err(
        |_| {
            BundleError::InvalidIdentity(format!(
                "SSH key '{}' is not valid UTF-8",
                key_path.display()
            ))
        },
    )?))
}

/// Reads an SSH private key from `key_path` (bounded to 256 KiB, zeroized on drop) and
/// decrypts `ciphertext` with [`decrypt_lease_bundle`].
pub fn decrypt_lease_bundle_from_key_path(
    ciphertext: &[u8],
    key_path: &Path,
    now_ms: i64,
) -> Result<LeaseBundlePayload, BundleError> {
    let pem = read_ssh_identity_file(key_path)?;
    decrypt_lease_bundle(ciphertext, &pem, now_ms)
}

// ---------------------------------------------------------------------------------------------
// Signed `.hyp-lease` envelopes
// ---------------------------------------------------------------------------------------------

/// First line of a signed `.hyp-lease` envelope.
pub const SIGNED_LEASE_MAGIC: &str = "HYPERION-LEASE-SIGNED-V1";
/// Upper bound for the text header in front of the ciphertext.
pub const MAX_SIGNED_LEASE_HEADER_BYTES: usize = 4096;
/// Upper bound for a whole signed envelope on disk.
pub const MAX_SIGNED_LEASE_BUNDLE_BYTES: usize =
    MAX_LEASE_BUNDLE_BYTES + MAX_SIGNED_LEASE_HEADER_BYTES;
/// Most hosts one leased secret may be scoped to.
pub const MAX_LEASE_HOSTS_PER_SECRET: usize = 64;

const SIGNATURE_DOMAIN: &[u8] = b"hyperion-lease-bundle-signature-v1\0";
const SSH_ED25519: &str = "ssh-ed25519";
const OPENSSH_KEY_MAGIC: &[u8] = b"openssh-key-v1\0";

/// An ssh-ed25519 signing key loaded from an unencrypted OpenSSH private key.
pub struct SshEd25519Signer {
    key_pair: aws_lc_rs::signature::Ed25519KeyPair,
    public: [u8; 32],
}

impl fmt::Debug for SshEd25519Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshEd25519Signer")
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

struct SshReader<'a> {
    bytes: &'a [u8],
}

impl<'a> SshReader<'a> {
    fn u32(&mut self) -> Option<u32> {
        let (head, rest) = self.bytes.split_first_chunk::<4>()?;
        self.bytes = rest;
        Some(u32::from_be_bytes(*head))
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.u32()?).ok()?;
        if len > self.bytes.len() {
            return None;
        }
        let (head, rest) = self.bytes.split_at(len);
        self.bytes = rest;
        Some(head)
    }
}

fn ssh_string(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

fn ssh_ed25519_blob(public: &[u8; 32]) -> Vec<u8> {
    let mut blob = Vec::with_capacity(51);
    ssh_string(&mut blob, SSH_ED25519.as_bytes());
    ssh_string(&mut blob, public);
    blob
}

/// OpenSSH-style `SHA256:<base64 no padding>` fingerprint of an ssh-ed25519 public key.
#[must_use]
pub fn ssh_ed25519_fingerprint(public: &[u8; 32]) -> String {
    use base64::Engine as _;
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(ssh_ed25519_blob(public));
    format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
    )
}

fn parse_ssh_ed25519_public_line(line: &str) -> Result<[u8; 32], BundleError> {
    use base64::Engine as _;
    let mut parts = line.split_ascii_whitespace();
    if parts.next() != Some(SSH_ED25519) {
        return Err(BundleError::BadSignature(
            "signer key is not ssh-ed25519".to_owned(),
        ));
    }
    let blob = parts
        .next()
        .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok())
        .ok_or_else(|| BundleError::BadSignature("signer key is not valid base64".to_owned()))?;
    let mut reader = SshReader { bytes: &blob };
    let key_type = reader.string();
    let public = reader.string();
    match (key_type, public) {
        (Some(t), Some(pk)) if t == SSH_ED25519.as_bytes() && reader.bytes.is_empty() => pk
            .try_into()
            .map_err(|_| BundleError::BadSignature("signer key has the wrong length".to_owned())),
        _ => Err(BundleError::BadSignature(
            "signer key blob is malformed".to_owned(),
        )),
    }
}

impl SshEd25519Signer {
    /// Loads an unencrypted `-----BEGIN OPENSSH PRIVATE KEY-----` ssh-ed25519 key.
    pub fn from_openssh_private_key(pem: &str) -> Result<Self, BundleError> {
        use base64::Engine as _;
        let invalid = |reason: &str| BundleError::InvalidIdentity(reason.to_owned());
        let body: String = pem
            .lines()
            .map(str::trim)
            .skip_while(|line| *line != "-----BEGIN OPENSSH PRIVATE KEY-----")
            .skip(1)
            .take_while(|line| *line != "-----END OPENSSH PRIVATE KEY-----")
            .collect();
        let body = Zeroizing::new(body);
        let raw = Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(body.as_bytes())
                .map_err(|_| invalid("signing key is not an OpenSSH private key"))?,
        );
        let rest = raw
            .strip_prefix(OPENSSH_KEY_MAGIC)
            .ok_or_else(|| invalid("signing key is not an OpenSSH private key"))?;
        let mut reader = SshReader { bytes: rest };
        let cipher = reader.string().ok_or_else(|| invalid("truncated key"))?;
        let kdf = reader.string().ok_or_else(|| invalid("truncated key"))?;
        let _kdf_options = reader.string().ok_or_else(|| invalid("truncated key"))?;
        if cipher != b"none" || kdf != b"none" {
            return Err(invalid(
                "passphrase-encrypted SSH private keys are not supported",
            ));
        }
        if reader.u32() != Some(1) {
            return Err(invalid("signing key file must hold exactly one key"));
        }
        let _public_blob = reader.string().ok_or_else(|| invalid("truncated key"))?;
        let private = reader.string().ok_or_else(|| invalid("truncated key"))?;
        let mut private = SshReader { bytes: private };
        let (check1, check2) = (private.u32(), private.u32());
        if check1.is_none() || check1 != check2 {
            return Err(invalid("signing key check bytes disagree"));
        }
        if private.string() != Some(SSH_ED25519.as_bytes()) {
            return Err(invalid(
                "only ssh-ed25519 keys can sign lease bundles (use --identity)",
            ));
        }
        let public: [u8; 32] = private
            .string()
            .and_then(|pk| pk.try_into().ok())
            .ok_or_else(|| invalid("malformed ssh-ed25519 public key"))?;
        let secret = private
            .string()
            .filter(|sk| sk.len() == 64 && sk[32..] == public)
            .ok_or_else(|| invalid("malformed ssh-ed25519 private key"))?;
        let key_pair =
            aws_lc_rs::signature::Ed25519KeyPair::from_seed_and_public_key(&secret[..32], &public)
                .map_err(|_| invalid("ssh-ed25519 private key does not match its public key"))?;
        Ok(Self { key_pair, public })
    }

    /// Loads the signer from a private key file on disk.
    pub fn from_key_path(key_path: &Path) -> Result<Self, BundleError> {
        Self::from_openssh_private_key(&read_ssh_identity_file(key_path)?)
    }

    #[must_use]
    pub fn fingerprint(&self) -> String {
        ssh_ed25519_fingerprint(&self.public)
    }

    #[must_use]
    pub fn public_key_line(&self) -> String {
        use base64::Engine as _;
        format!(
            "{SSH_ED25519} {}",
            base64::engine::general_purpose::STANDARD.encode(ssh_ed25519_blob(&self.public))
        )
    }
}

fn signed_message(public: &[u8; 32], ciphertext: &[u8]) -> Vec<u8> {
    let blob = ssh_ed25519_blob(public);
    let mut msg = Vec::with_capacity(SIGNATURE_DOMAIN.len() + blob.len() + 4 + ciphertext.len());
    msg.extend_from_slice(SIGNATURE_DOMAIN);
    ssh_string(&mut msg, &blob);
    msg.extend_from_slice(ciphertext);
    msg
}

/// Rejects host scopes that are empty, oversized or not plain host patterns.
pub fn validate_lease_host_scopes(payload: &LeaseBundlePayload) -> Result<(), BundleError> {
    for (placeholder, entry) in &payload.secrets {
        let bad = |reason| BundleError::InvalidHostScope {
            placeholder: placeholder.clone(),
            reason,
        };
        if entry.allowed_hosts.len() > MAX_LEASE_HOSTS_PER_SECRET {
            return Err(bad("too many hosts"));
        }
        for host in &entry.allowed_hosts {
            if host.is_empty() || host.len() > 253 {
                return Err(bad("host pattern is empty or longer than 253 bytes"));
            }
            if !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'*' | b'_'))
            {
                return Err(bad("host pattern has characters outside [a-z0-9.-_*]"));
            }
        }
    }
    Ok(())
}

/// Encrypts `payload` to `recipient_pubkeys` and signs the ciphertext with `signer`, producing a
/// signed `.hyp-lease` envelope. The signer fingerprint is also bound inside the ciphertext.
pub fn seal_signed_lease_bundle(
    payload: &LeaseBundlePayload,
    recipient_pubkeys: &[String],
    signer: &SshEd25519Signer,
) -> Result<Vec<u8>, BundleError> {
    use base64::Engine as _;
    validate_lease_host_scopes(payload)?;
    let mut bound = payload.clone();
    bound.signer_fingerprint = Some(signer.fingerprint());
    let ciphertext = encrypt_lease_bundle(&bound, recipient_pubkeys)?;
    let signature = signer
        .key_pair
        .sign(&signed_message(&signer.public, &ciphertext));
    let header = format!(
        "{SIGNED_LEASE_MAGIC}\nsigner {}\nsignature {}\n\n",
        signer.public_key_line(),
        base64::engine::general_purpose::STANDARD.encode(signature.as_ref())
    );
    let mut out = Vec::with_capacity(header.len() + ciphertext.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// A verified, decrypted lease bundle and the fingerprint of the key that signed it.
#[derive(Debug)]
pub struct VerifiedLeaseBundle {
    pub payload: LeaseBundlePayload,
    pub signer_fingerprint: String,
}

/// Verifies a signed `.hyp-lease` envelope, then decrypts it. Nothing is decrypted unless the
/// signature verifies (and, when `expected_signer` is given, the signer fingerprint matches).
/// Unsigned bundles, tampered headers or ciphertext, re-signed bundles and invalid host scopes
/// are all rejected.
pub fn open_signed_lease_bundle(
    envelope: &[u8],
    identity_pem: &str,
    now_ms: i64,
    expected_signer: Option<&str>,
) -> Result<VerifiedLeaseBundle, BundleError> {
    use base64::Engine as _;
    if envelope.len() > MAX_SIGNED_LEASE_BUNDLE_BYTES {
        return Err(BundleError::TooLarge(envelope.len()));
    }
    let unsigned = || BundleError::BadSignature("bundle is not signed".to_owned());
    let window = &envelope[..envelope.len().min(MAX_SIGNED_LEASE_HEADER_BYTES)];
    let header_end = window
        .windows(2)
        .position(|w| w == b"\n\n")
        .ok_or_else(unsigned)?;
    let header = std::str::from_utf8(&envelope[..header_end]).map_err(|_| unsigned())?;
    let ciphertext = &envelope[header_end + 2..];
    let mut lines = header.split('\n');
    if lines.next() != Some(SIGNED_LEASE_MAGIC) {
        return Err(unsigned());
    }
    let signer_line = lines
        .next()
        .and_then(|l| l.strip_prefix("signer "))
        .ok_or_else(unsigned)?;
    let signature = lines
        .next()
        .and_then(|l| l.strip_prefix("signature "))
        .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok())
        .ok_or_else(unsigned)?;
    if lines.next().is_some() {
        return Err(BundleError::BadSignature(
            "unexpected header lines".to_owned(),
        ));
    }
    let public = parse_ssh_ed25519_public_line(signer_line)?;
    let fingerprint = ssh_ed25519_fingerprint(&public);
    aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ED25519, &public)
        .verify(&signed_message(&public, ciphertext), &signature)
        .map_err(|_| {
            BundleError::BadSignature("signature does not verify (bundle tampered)".to_owned())
        })?;
    if let Some(expected) = expected_signer
        && expected.trim() != fingerprint
    {
        return Err(BundleError::BadSignature(format!(
            "signed by {fingerprint}, expected {}",
            expected.trim()
        )));
    }

    let payload = decrypt_lease_bundle(ciphertext, identity_pem, now_ms)?;
    if payload.signer_fingerprint.as_deref() != Some(fingerprint.as_str()) {
        return Err(BundleError::BadSignature(
            "signer does not match the key bound inside the bundle (re-signed)".to_owned(),
        ));
    }
    validate_lease_host_scopes(&payload)?;
    Ok(VerifiedLeaseBundle {
        payload,
        signer_fingerprint: fingerprint,
    })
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
        load_json_map(&self.path, "expiry store")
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
        save_json_map(&self.path, map, "secret-expiries")
    }
}

/// File name of the per-placeholder lease host scope store inside `<hyperion_dir>`.
pub const LEASE_SCOPES_FILENAME: &str = "secret-scopes.json";

/// Persistent JSON store of the host scopes restored from lease bundles
/// (`<hyperion_dir>/secret-scopes.json`, mode `0600`). Holds placeholder names and host
/// patterns only, never secret values.
#[derive(Debug, Clone)]
pub struct LeaseScopeStore {
    path: PathBuf,
    io_lock: Arc<Mutex<()>>,
}

impl LeaseScopeStore {
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            io_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Loads the placeholder -> host patterns map (empty when the file does not exist).
    pub fn load(&self) -> Result<BTreeMap<String, Vec<String>>, BundleError> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| BundleError::Io("scope store lock poisoned".to_owned()))?;
        load_json_map(&self.path, "scope store")
    }

    /// Records `hosts` for `placeholder`; an empty list removes the entry.
    pub fn set_hosts(&self, placeholder: &str, hosts: &[String]) -> Result<(), BundleError> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| BundleError::Io("scope store lock poisoned".to_owned()))?;
        let mut map: BTreeMap<String, Vec<String>> = load_json_map(&self.path, "scope store")?;
        let changed = if hosts.is_empty() {
            map.remove(placeholder).is_some()
        } else {
            map.insert(placeholder.to_owned(), hosts.to_vec());
            true
        };
        if changed {
            save_json_map(&self.path, &map, "secret-scopes")?;
        }
        Ok(())
    }
}

fn load_json_map<T: serde::de::DeserializeOwned>(
    path: &Path,
    what: &str,
) -> Result<BTreeMap<String, T>, BundleError> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(BTreeMap::new());
        }
        Err(err) => {
            return Err(BundleError::Io(format!(
                "failed to open {what} '{}': {err}",
                path.display()
            )));
        }
    };

    let max_read = (MAX_EXPIRY_STORE_BYTES as u64).saturating_add(1);
    let mut bytes = Vec::new();
    file.take(max_read).read_to_end(&mut bytes).map_err(|err| {
        BundleError::Io(format!("failed to read {what} '{}': {err}", path.display()))
    })?;

    if bytes.len() > MAX_EXPIRY_STORE_BYTES {
        return Err(BundleError::TooLarge(bytes.len()));
    }

    serde_json::from_slice(&bytes).map_err(|err| {
        BundleError::InvalidPayload(format!("corrupted {what} '{}': {err}", path.display()))
    })
}

fn save_json_map<T: Serialize>(
    path: &Path,
    map: &BTreeMap<String, T>,
    default_stem: &str,
) -> Result<(), BundleError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent).map_err(|err| {
            BundleError::Io(format!(
                "failed to create directory '{}': {err}",
                parent.display()
            ))
        })?;
    }

    let encoded = serde_json::to_vec_pretty(map)
        .map_err(|err| BundleError::InvalidPayload(format!("JSON encode failed: {err}")))?;

    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(default_stem);
    let mut suffix_bytes = [0u8; 6];
    OsRng.fill_bytes(&mut suffix_bytes);
    let mut tmp_name = format!("{stem}.");
    for byte in suffix_bytes {
        let _ = fmt::Write::write_fmt(&mut tmp_name, format_args!("{byte:02x}"));
    }
    tmp_name.push_str(".tmp");

    let tmp_path = parent.join(tmp_name);
    write_restricted_new_file(&tmp_path, &encoded)?;
    fs::rename(&tmp_path, path).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        BundleError::Io(format!("failed to replace '{}': {err}", path.display()))
    })?;
    Ok(())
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
            signer_fingerprint: None,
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
            signer_fingerprint: None,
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

    const ALICE_FP: &str = "SHA256:ICQIv+e6JjCaONKpWCjDtwS/p85pdYAWr0zGbCPD+0s";

    fn signed_bundle_for_bob() -> Vec<u8> {
        let alice = SshEd25519Signer::from_openssh_private_key(ALICE_PRIV).expect("alice signer");
        seal_signed_lease_bundle(
            &sample_payload(1_700_000_000_000, 1_700_003_600_000),
            &[BOB_PUB.to_owned()],
            &alice,
        )
        .expect("seal")
    }

    #[test]
    fn signer_fingerprint_and_public_key_match_openssh() {
        let alice = SshEd25519Signer::from_openssh_private_key(ALICE_PRIV).expect("alice signer");
        assert_eq!(alice.fingerprint(), ALICE_FP, "same as `ssh-keygen -l`");
        assert!(ALICE_PUB.starts_with(&alice.public_key_line()));
        assert!(!format!("{alice:?}").contains("BEGIN"));
    }

    #[test]
    fn signed_bundle_round_trips_with_signer_and_host_scopes() {
        let opened = open_signed_lease_bundle(
            &signed_bundle_for_bob(),
            BOB_PRIV,
            1_700_000_001_000,
            Some(ALICE_FP),
        )
        .expect("verify and decrypt");
        assert_eq!(opened.signer_fingerprint, ALICE_FP);
        assert_eq!(opened.payload.signer_fingerprint.as_deref(), Some(ALICE_FP));
        assert_eq!(
            opened.payload.secrets["HYP_GHOST_STRIPE_API_KEY"].allowed_hosts,
            vec!["api.stripe.com".to_owned()]
        );
    }

    #[test]
    fn unsigned_tampered_resigned_or_unexpected_bundles_are_rejected() {
        let now = 1_700_000_001_000;
        let signed = signed_bundle_for_bob();
        let bad_sig = |res: Result<VerifiedLeaseBundle, BundleError>| {
            assert!(matches!(res, Err(BundleError::BadSignature(_))), "{res:?}");
        };

        // Unsigned: a raw age bundle (the old format) is refused.
        let raw = encrypt_lease_bundle(
            &sample_payload(1_700_000_000_000, 1_700_003_600_000),
            &[BOB_PUB.to_owned()],
        )
        .expect("encrypt");
        bad_sig(open_signed_lease_bundle(&raw, BOB_PRIV, now, None));

        // Tampered ciphertext: one flipped byte fails the signature before decryption.
        let mut flipped = signed.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0x01;
        bad_sig(open_signed_lease_bundle(&flipped, BOB_PRIV, now, None));

        // Tampered header: swapping in another signer key breaks verification.
        let header_end = signed
            .windows(2)
            .position(|w| w == b"\n\n")
            .expect("header");
        let header = std::str::from_utf8(&signed[..header_end]).expect("utf8");
        let alice_line = header.lines().nth(1).expect("signer line");
        let bob_key = BOB_PUB.rsplit_once(' ').map_or(BOB_PUB, |(k, _)| k);
        let swapped = [
            header
                .replace(alice_line, &format!("signer {bob_key}"))
                .as_bytes(),
            &signed[header_end..],
        ]
        .concat();
        bad_sig(open_signed_lease_bundle(&swapped, BOB_PRIV, now, None));

        // Re-signed: Mallory strips Alice's signature and signs the same ciphertext herself.
        let mallory = SshEd25519Signer::from_openssh_private_key(BOB_PRIV).expect("mallory signer");
        let ciphertext = &signed[header_end + 2..];
        let resigned = {
            use base64::Engine as _;
            let sig = mallory
                .key_pair
                .sign(&signed_message(&mallory.public, ciphertext));
            let mut out = format!(
                "{SIGNED_LEASE_MAGIC}\nsigner {}\nsignature {}\n\n",
                mallory.public_key_line(),
                base64::engine::general_purpose::STANDARD.encode(sig.as_ref())
            )
            .into_bytes();
            out.extend_from_slice(ciphertext);
            out
        };
        bad_sig(open_signed_lease_bundle(&resigned, BOB_PRIV, now, None));

        // Pinned signer mismatch.
        bad_sig(open_signed_lease_bundle(
            &signed,
            BOB_PRIV,
            now,
            Some("SHA256:not-alice"),
        ));
    }

    #[test]
    fn invalid_host_scopes_are_refused_when_sealing() {
        let alice = SshEd25519Signer::from_openssh_private_key(ALICE_PRIV).expect("alice signer");
        let mut payload = sample_payload(1_700_000_000_000, 1_700_003_600_000);
        if let Some(entry) = payload.secrets.get_mut("HYP_GHOST_STRIPE_API_KEY") {
            entry.allowed_hosts = vec!["evil.com/path".to_owned()];
        }
        assert!(matches!(
            seal_signed_lease_bundle(&payload, &[BOB_PUB.to_owned()], &alice),
            Err(BundleError::InvalidHostScope { .. })
        ));
    }

    #[test]
    fn lease_scope_store_round_trips_and_clears() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = LeaseScopeStore::new(tmp.path().join(LEASE_SCOPES_FILENAME));
        assert!(store.load().expect("empty").is_empty());
        store
            .set_hosts("HYP_GHOST_X", &["api.x.com".to_owned()])
            .expect("set");
        assert_eq!(
            store.load().expect("load")["HYP_GHOST_X"],
            vec!["api.x.com".to_owned()]
        );
        store.set_hosts("HYP_GHOST_X", &[]).expect("clear");
        assert!(store.load().expect("load").is_empty());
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
