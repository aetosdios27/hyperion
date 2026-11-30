use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use hudsucker::certificate_authority::RcgenAuthority;
use hudsucker::rustls::crypto::aws_lc_rs;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use zeroize::Zeroizing;

use crate::error::ProxyError;

pub const CA_CERT_FILENAME: &str = "ca.pem";
pub const CA_KEY_FILENAME: &str = "ca-key.pem";
pub const DEFAULT_CA_CACHE_SIZE: u64 = 1_000;

/// Manages the local self-signed Hyperion MITM root CA.
pub struct LocalCa {
    cert_pem_path: PathBuf,
    key_pem_path: PathBuf,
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
    /// Loads an existing CA from `dir` (`ca.pem` + `ca-key.pem`) or generates a new
    /// self-signed Hyperion root CA if either file is missing.
    pub fn load_or_generate(dir: impl AsRef<Path>) -> Result<Self, ProxyError> {
        let dir = dir.as_ref();
        fs::create_dir_all(dir).map_err(ProxyError::CaIo)?;

        let cert_pem_path = dir.join(CA_CERT_FILENAME);
        let key_pem_path = dir.join(CA_KEY_FILENAME);

        if cert_pem_path.exists() && key_pem_path.exists() {
            let cert_pem = fs::read_to_string(&cert_pem_path).map_err(ProxyError::CaIo)?;
            let key_pem =
                Zeroizing::new(fs::read_to_string(&key_pem_path).map_err(ProxyError::CaIo)?);
            enforce_key_permissions(&key_pem_path)?;

            // Validate the loaded CA certificate and key pair immediately.
            let key_pair = KeyPair::from_pem(&key_pem).map_err(ProxyError::CaParse)?;
            let _issuer =
                Issuer::from_ca_cert_pem(&cert_pem, key_pair).map_err(ProxyError::CaParse)?;

            return Ok(Self {
                cert_pem_path,
                key_pem_path,
                cert_pem,
                key_pem,
            });
        }

        let (cert_pem, key_pem) = generate_ca_pem()?;
        write_private_key(&key_pem_path, &key_pem)?;
        fs::write(&cert_pem_path, cert_pem.as_bytes()).map_err(ProxyError::CaIo)?;

        Ok(Self {
            cert_pem_path,
            key_pem_path,
            cert_pem,
            key_pem,
        })
    }

    /// Path to the PEM-encoded root CA certificate (`ca.pem`), suitable for
    /// `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, and `CURL_CA_BUNDLE`.
    pub fn cert_pem_path(&self) -> &Path {
        &self.cert_pem_path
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
        [
            ("SSL_CERT_FILE", cert_path),
            ("NODE_EXTRA_CA_CERTS", cert_path),
            ("REQUESTS_CA_BUNDLE", cert_path),
            ("CURL_CA_BUNDLE", cert_path),
        ]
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
