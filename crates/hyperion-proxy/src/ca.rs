use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use hudsucker::certificate_authority::RcgenAuthority;
use hudsucker::rustls::crypto::aws_lc_rs;
use hyperion_core::CA_BUNDLE_ENV_VARS;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::error::ProxyError;

pub const CA_CERT_FILENAME: &str = "ca.pem";
pub const CA_KEY_FILENAME: &str = "ca-key.pem";
pub const CA_BUNDLE_FILENAME: &str = "ca-bundle.pem";
pub const DEFAULT_CA_CACHE_SIZE: u64 = 1_000;

/// Manages the local self-signed Hyperion MITM root CA and combined trust bundle.
pub struct LocalCa {
    cert_pem_path: PathBuf,
    key_pem_path: PathBuf,
    bundle_pem_path: PathBuf,
    cert_pem: String,
    key_pem: Zeroizing<String>,
}

impl fmt::Debug for LocalCa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalCa")
            .field("cert_pem_path", &self.cert_pem_path)
            .field("key_pem_path", &self.key_pem_path)
            .field("key_pem", &"[REDACTED]")
            .finish()
    }
}

impl LocalCa {
    /// Validates an existing CA certificate and private key in `dir` strictly read-only
    /// (without creating directories, generating keys, or mutating file permissions).
    ///
    /// Bounds PEM reads to 256 KiB, zeroizes the private key buffer, and verifies that the
    /// certificate and key parse and cryptographically match.
    pub fn validate_readonly(dir: impl AsRef<Path>) -> Result<(), ProxyError> {
        use std::io::Read as _;

        const MAX_CA_PEM_BYTES: u64 = 256 * 1024;

        let dir = dir.as_ref();
        let cert_pem_path = dir.join(CA_CERT_FILENAME);
        let key_pem_path = dir.join(CA_KEY_FILENAME);

        let mut cert_bytes = Vec::new();
        fs::File::open(&cert_pem_path)
            .map_err(ProxyError::CaIo)?
            .take(MAX_CA_PEM_BYTES + 1)
            .read_to_end(&mut cert_bytes)
            .map_err(ProxyError::CaIo)?;
        if (cert_bytes.len() as u64) > MAX_CA_PEM_BYTES {
            return Err(ProxyError::CaIo(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "CA certificate exceeds maximum allowed size",
            )));
        }
        let cert_pem = String::from_utf8(cert_bytes).map_err(|_| {
            ProxyError::CaIo(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "CA certificate is not valid UTF-8",
            ))
        })?;

        let mut key_bytes = Zeroizing::new(Vec::new());
        fs::File::open(&key_pem_path)
            .map_err(ProxyError::CaIo)?
            .take(MAX_CA_PEM_BYTES + 1)
            .read_to_end(&mut key_bytes)
            .map_err(ProxyError::CaIo)?;
        if (key_bytes.len() as u64) > MAX_CA_PEM_BYTES {
            return Err(ProxyError::CaIo(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "CA private key exceeds maximum allowed size",
            )));
        }
        let key_pem = Zeroizing::new(String::from_utf8(std::mem::take(&mut *key_bytes)).map_err(
            |_| {
                ProxyError::CaIo(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "CA private key is not valid UTF-8",
                ))
            },
        )?);

        let key_pair = KeyPair::from_pem(&key_pem).map_err(ProxyError::CaParse)?;
        let _issuer = Issuer::from_ca_cert_pem(&cert_pem, key_pair).map_err(ProxyError::CaParse)?;

        // Cryptographically verify that the certificate's public key matches the private key.
        // (`Issuer::from_ca_cert_pem` parses both independently without checking key agreement.)
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        let cert_der = CertificateDer::from_pem_slice(cert_pem.as_bytes()).map_err(|_| {
            ProxyError::CaIo(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "CA certificate PEM could not be decoded",
            ))
        })?;
        let key_der = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(|_| {
            ProxyError::CaIo(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "CA private key PEM could not be decoded",
            ))
        })?;
        let signing_key = aws_lc_rs::default_provider()
            .key_provider
            .load_private_key(key_der)
            .map_err(|_| {
                ProxyError::CaIo(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "CA private key could not be loaded",
                ))
            })?;
        let certified = rustls::sign::CertifiedKey::new(vec![cert_der], signing_key);
        certified.keys_match().map_err(|_| {
            ProxyError::CaIo(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "CA certificate public key does not match private key",
            ))
        })?;

        Ok(())
    }

    /// Returns `true` if the existing `ca.pem` in `dir` has the legacy rcgen default
    /// `4096-01-01` GeneralizedTime expiry (which strict TLS stacks can reject).
    pub fn is_legacy_unbounded_expiry(dir: impl AsRef<Path>) -> Result<bool, ProxyError> {
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        use std::io::Read as _;

        const MAX_CA_PEM_BYTES: u64 = 256 * 1024;
        let cert_path = dir.as_ref().join(CA_CERT_FILENAME);
        let mut cert_bytes = Vec::new();
        fs::File::open(&cert_path)
            .map_err(ProxyError::CaIo)?
            .take(MAX_CA_PEM_BYTES + 1)
            .read_to_end(&mut cert_bytes)
            .map_err(ProxyError::CaIo)?;
        if (cert_bytes.len() as u64) > MAX_CA_PEM_BYTES {
            return Err(ProxyError::CaIo(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "CA certificate exceeds maximum allowed size",
            )));
        }
        let cert_der = CertificateDer::from_pem_slice(&cert_bytes).map_err(|_| {
            ProxyError::CaIo(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "CA certificate PEM could not be decoded",
            ))
        })?;
        Ok(cert_der.as_ref().windows(8).any(|w| w == b"40960101"))
    }

    /// Rotates the local MITM root CA in `dir`, replacing `ca.pem`, `ca-key.pem`, and `ca-bundle.pem`.
    pub fn rotate(dir: impl AsRef<Path>) -> Result<Self, ProxyError> {
        let dir = dir.as_ref();
        fs::create_dir_all(dir).map_err(ProxyError::CaIo)?;

        let cert_pem_path = dir.join(CA_CERT_FILENAME);
        let key_pem_path = dir.join(CA_KEY_FILENAME);
        let bundle_pem_path = dir.join(CA_BUNDLE_FILENAME);

        let (cert_pem, key_pem) = generate_ca_pem()?;
        write_private_key(&key_pem_path, &key_pem)?;
        fs::write(&cert_pem_path, cert_pem.as_bytes()).map_err(ProxyError::CaIo)?;
        write_combined_ca_bundle(&bundle_pem_path, &cert_pem)?;

        Ok(Self {
            cert_pem_path,
            key_pem_path,
            bundle_pem_path,
            cert_pem,
            key_pem,
        })
    }

    /// Loads an existing CA from `dir` (`ca.pem` + `ca-key.pem`) or generates a new
    /// self-signed Hyperion root CA if either file is missing, and ensures `ca-bundle.pem`
    /// (OS native roots + Mozilla webpki roots + Hyperion CA) is present and up to date.
    pub fn load_or_generate(dir: impl AsRef<Path>) -> Result<Self, ProxyError> {
        let dir = dir.as_ref();
        fs::create_dir_all(dir).map_err(ProxyError::CaIo)?;

        let cert_pem_path = dir.join(CA_CERT_FILENAME);
        let key_pem_path = dir.join(CA_KEY_FILENAME);
        let bundle_pem_path = dir.join(CA_BUNDLE_FILENAME);

        if cert_pem_path.exists() && key_pem_path.exists() {
            let cert_pem = fs::read_to_string(&cert_pem_path).map_err(ProxyError::CaIo)?;
            let key_pem =
                Zeroizing::new(fs::read_to_string(&key_pem_path).map_err(ProxyError::CaIo)?);
            enforce_key_permissions(&key_pem_path)?;

            // Validate the loaded CA certificate and key pair immediately.
            let key_pair = KeyPair::from_pem(&key_pem).map_err(ProxyError::CaParse)?;
            let _issuer =
                Issuer::from_ca_cert_pem(&cert_pem, key_pair).map_err(ProxyError::CaParse)?;

            write_combined_ca_bundle(&bundle_pem_path, &cert_pem)?;

            return Ok(Self {
                cert_pem_path,
                key_pem_path,
                bundle_pem_path,
                cert_pem,
                key_pem,
            });
        }

        Self::rotate(dir)
    }

    /// Path to the PEM-encoded root CA certificate (`ca.pem`), suitable for additive trust
    /// env vars (`NODE_EXTRA_CA_CERTS`, `DENO_CERT`).
    pub fn cert_pem_path(&self) -> &Path {
        &self.cert_pem_path
    }

    /// Path to the combined root CA bundle (`ca-bundle.pem`: OS native roots, Mozilla roots,
    /// and the Hyperion root CA), suitable for replacement trust env vars (`SSL_CERT_FILE`,
    /// `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `AWS_CA_BUNDLE`, `PIP_CERT`, `GIT_SSL_CAINFO`).
    pub fn bundle_pem_path(&self) -> &Path {
        &self.bundle_pem_path
    }

    /// Path to the PEM-encoded root CA private key (`ca-key.pem`).
    pub fn key_pem_path(&self) -> &Path {
        &self.key_pem_path
    }

    /// PEM-encoded root CA certificate contents.
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// Environment variable bindings for child processes to trust this CA.
    pub fn trust_env_vars(&self) -> [(&'static str, &Path); 4] {
        let cert_path = self.cert_pem_path();
        CA_BUNDLE_ENV_VARS.map(|name| (name, cert_path))
    }

    /// Builds a `hudsucker::certificate_authority::RcgenAuthority` backed by `rustls`.
    pub fn build_authority(&self, cache_size: u64) -> Result<RcgenAuthority, ProxyError> {
        let key_pair = KeyPair::from_pem(&self.key_pem).map_err(ProxyError::CaParse)?;
        let issuer =
            Issuer::from_ca_cert_pem(&self.cert_pem, key_pair).map_err(ProxyError::CaParse)?;

        Ok(RcgenAuthority::new(
            issuer,
            cache_size.max(1),
            aws_lc_rs::default_provider(),
        ))
    }
}

fn generate_ca_pem() -> Result<(String, Zeroizing<String>), ProxyError> {
    let mut params = CertificateParams::default();
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::days(1);
    params.not_after = now + Duration::days(3650);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];

    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Hyperion Local MITM CA");
    dn.push(DnType::OrganizationName, "Hyperion");
    params.distinguished_name = dn;

    let key_pair = KeyPair::generate().map_err(ProxyError::CaGeneration)?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(ProxyError::CaGeneration)?;

    let cert_pem = cert.pem();
    let key_pem = Zeroizing::new(key_pair.serialize_pem());
    Ok((cert_pem, key_pem))
}

fn append_der_as_pem(out: &mut String, der: &[u8]) {
    let b64 = BASE64_STANDARD.encode(der);
    out.push_str("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END CERTIFICATE-----\n");
}

fn write_combined_ca_bundle(bundle_path: &Path, hyperion_ca_pem: &str) -> Result<(), ProxyError> {
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut bundle = String::with_capacity(256 * 1024);

    // 1. OS / native trusted roots (including any corporate/system roots installed on the host).
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let der = cert.as_ref().to_vec();
        if seen.insert(der.clone()) {
            append_der_as_pem(&mut bundle, &der);
        }
    }

    // 2. Mozilla webpki root CAs (ensures public HTTPS works even in minimal containers).
    for cert in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        let der = cert.as_ref().to_vec();
        if seen.insert(der.clone()) {
            append_der_as_pem(&mut bundle, &der);
        }
    }

    // 3. Hyperion's local MITM root CA.
    bundle.push_str(hyperion_ca_pem);
    if !bundle.ends_with('\n') {
        bundle.push('\n');
    }

    // Skip the write when nothing changed, and otherwise replace atomically (temp + rename):
    // concurrent `hyp run` sessions' children may be reading this file at any moment.
    if fs::read(bundle_path).is_ok_and(|existing| existing == bundle.as_bytes()) {
        return Ok(());
    }
    let tmp_path = bundle_path.with_extension(format!("pem.tmp.{}", std::process::id()));
    fs::write(&tmp_path, bundle.as_bytes()).map_err(ProxyError::CaIo)?;
    fs::rename(&tmp_path, bundle_path).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        ProxyError::CaIo(err)
    })
}

fn write_private_key(path: &Path, key_pem: &str) -> Result<(), ProxyError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(ProxyError::CaIo)?;
        file.write_all(key_pem.as_bytes())
            .map_err(ProxyError::CaIo)?;
        file.sync_all().map_err(ProxyError::CaIo)?;
        enforce_key_permissions(path)?;
    }

    #[cfg(not(unix))]
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .map_err(ProxyError::CaIo)?;
        file.write_all(key_pem.as_bytes())
            .map_err(ProxyError::CaIo)?;
        file.sync_all().map_err(ProxyError::CaIo)?;
    }

    Ok(())
}

fn enforce_key_permissions(path: &Path) -> Result<(), ProxyError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let perms = fs::Permissions::from_mode(0o600);
        fs::set_permissions(path, perms).map_err(ProxyError::CaIo)?;
    }

    #[cfg(not(unix))]
    {
        let _ = path;
    }

    Ok(())
}
