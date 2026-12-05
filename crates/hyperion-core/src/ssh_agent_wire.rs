//! Bounded parser and encoder for the ssh-agent wire protocol (draft-miller-ssh-agent).
//!
//! Hyperion sits between an agent child and the user's real ssh-agent. Only identity listing,
//! signing and the `session-bind@openssh.com` extension are ever forwarded; every other request
//! (key loading, removal, locking, unknown extensions) is answered with `SSH_AGENT_FAILURE`.
//! Every length is checked against the bytes actually present, so no input can make the parser
//! allocate more than the frame it was handed.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Upper bound on one agent message (OpenSSH uses the same 256 KiB `AGENT_MAX_LEN`).
pub const MAX_AGENT_FRAME_BYTES: usize = 256 * 1024;
/// Upper bound on the identities a single `IDENTITIES_ANSWER` may list.
pub const MAX_AGENT_IDENTITIES: usize = 1_024;

pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENT_SUCCESS: u8 = 6;
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
pub const SSH_AGENTC_ADD_IDENTITY: u8 = 17;
pub const SSH_AGENTC_REMOVE_IDENTITY: u8 = 18;
pub const SSH_AGENTC_REMOVE_ALL_IDENTITIES: u8 = 19;
pub const SSH_AGENTC_ADD_SMARTCARD_KEY: u8 = 20;
pub const SSH_AGENTC_REMOVE_SMARTCARD_KEY: u8 = 21;
pub const SSH_AGENTC_LOCK: u8 = 22;
pub const SSH_AGENTC_UNLOCK: u8 = 23;
pub const SSH_AGENTC_ADD_ID_CONSTRAINED: u8 = 25;
pub const SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED: u8 = 26;
pub const SSH_AGENTC_EXTENSION: u8 = 27;
pub const SSH_AGENT_EXTENSION_FAILURE: u8 = 28;

pub const SESSION_BIND_EXTENSION: &str = "session-bind@openssh.com";

const SSH_MSG_USERAUTH_REQUEST: u8 = 50;
const USERAUTH_SERVICE: &[u8] = b"ssh-connection";
const USERAUTH_METHOD_PUBLICKEY: &[u8] = b"publickey";
const USERAUTH_METHOD_HOSTBOUND: &[u8] = b"publickey-hostbound-v00@openssh.com";
/// Exchange hashes are digests: anything longer than SHA-512 output is not a session id.
const MAX_SESSION_ID_BYTES: usize = 64;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SshWireError {
    #[error("ssh-agent frame truncated")]
    Truncated,
    #[error("ssh-agent frame length {len} outside 1..={max}")]
    BadFrameLength { len: usize, max: usize },
    #[error("ssh-agent message has trailing bytes")]
    TrailingBytes,
    #[error("malformed ssh-agent message: {0}")]
    Malformed(&'static str),
}

/// Cursor over SSH wire encoding (RFC 4251 §5): `uint32`, `byte`, `boolean` and `string`.
#[derive(Debug, Clone, Copy)]
pub struct SshReader<'a> {
    buf: &'a [u8],
}

impl<'a> SshReader<'a> {
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    pub const fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn u8(&mut self) -> Result<u8, SshWireError> {
        let (&b, rest) = self.buf.split_first().ok_or(SshWireError::Truncated)?;
        self.buf = rest;
        Ok(b)
    }

    pub fn u32(&mut self) -> Result<u32, SshWireError> {
        let Some((head, rest)) = self.buf.split_first_chunk::<4>() else {
            return Err(SshWireError::Truncated);
        };
        self.buf = rest;
        Ok(u32::from_be_bytes(*head))
    }

    pub fn bool(&mut self) -> Result<bool, SshWireError> {
        Ok(self.u8()? != 0)
    }

    /// A length-prefixed byte string. The length is checked against the remaining input
    /// before anything is sliced, so a hostile length can never over-read or allocate.
    pub fn string(&mut self) -> Result<&'a [u8], SshWireError> {
        let len = usize::try_from(self.u32()?).map_err(|_| SshWireError::Truncated)?;
        if len > self.buf.len() {
            return Err(SshWireError::Truncated);
        }
        let (head, rest) = self.buf.split_at(len);
        self.buf = rest;
        Ok(head)
    }

    pub fn finish(&self) -> Result<(), SshWireError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(SshWireError::TrailingBytes)
        }
    }
}

/// `(msg_type, payload, bytes consumed)` for one complete frame.
pub type AgentFrame<'a> = (u8, &'a [u8], usize);

/// Splits one complete agent frame off the front of `buf`.
///
/// Returns `Ok(None)` when more bytes are needed, or `(msg_type, payload, consumed)`.
/// A zero or oversized declared length is rejected before any payload is awaited.
pub fn split_agent_frame(buf: &[u8]) -> Result<Option<AgentFrame<'_>>, SshWireError> {
    let Some((len_bytes, rest)) = buf.split_first_chunk::<4>() else {
        return Ok(None);
    };
    let len = check_frame_len(u32::from_be_bytes(*len_bytes))?;
    if rest.len() < len {
        return Ok(None);
    }
    let body = &rest[..len];
    let (msg_type, payload) = body.split_first().ok_or(SshWireError::Truncated)?;
    Ok(Some((*msg_type, payload, 4 + len)))
}

/// Validates a declared frame length (type byte + payload).
pub fn check_frame_len(declared: u32) -> Result<usize, SshWireError> {
    let len = usize::try_from(declared).unwrap_or(usize::MAX);
    if len == 0 || len > MAX_AGENT_FRAME_BYTES {
        return Err(SshWireError::BadFrameLength {
            len,
            max: MAX_AGENT_FRAME_BYTES,
        });
    }
    Ok(len)
}

/// Encodes `msg_type || payload` as one length-prefixed agent frame.
pub fn encode_agent_frame(msg_type: u8, payload: &[u8]) -> Result<Vec<u8>, SshWireError> {
    let len = payload.len().saturating_add(1);
    if len > MAX_AGENT_FRAME_BYTES {
        return Err(SshWireError::BadFrameLength {
            len,
            max: MAX_AGENT_FRAME_BYTES,
        });
    }
    let len_u32 = u32::try_from(len).map_err(|_| SshWireError::Malformed("frame too large"))?;
    let mut out = Vec::with_capacity(4 + len);
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.push(msg_type);
    out.extend_from_slice(payload);
    Ok(out)
}

/// The canonical one-byte `SSH_AGENT_FAILURE` frame.
pub const fn failure_frame() -> [u8; 5] {
    [0, 0, 0, 1, SSH_AGENT_FAILURE]
}

pub fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Why a request is refused without ever reaching the real agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeniedRequest {
    AddIdentity,
    RemoveIdentity,
    RemoveAll,
    Smartcard,
    Lock,
    Unlock,
    Extension,
    Unknown,
}

impl DeniedRequest {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AddIdentity => "add-identity",
            Self::RemoveIdentity => "remove-identity",
            Self::RemoveAll => "remove-all-identities",
            Self::Smartcard => "smartcard",
            Self::Lock => "lock",
            Self::Unlock => "unlock",
            Self::Extension => "extension",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignRequest<'a> {
    pub key_blob: &'a [u8],
    pub data: &'a [u8],
    pub flags: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionBind<'a> {
    pub host_key: &'a [u8],
    pub session_id: &'a [u8],
    pub signature: &'a [u8],
    pub is_forwarding: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentRequest<'a> {
    RequestIdentities,
    Sign(SignRequest<'a>),
    SessionBind(SessionBind<'a>),
    Denied(DeniedRequest),
}

/// Classifies one client request. Messages Hyperion forwards are parsed strictly (trailing
/// bytes are malformed); everything else maps to [`AgentRequest::Denied`] without parsing.
pub fn parse_agent_request(msg_type: u8, payload: &[u8]) -> Result<AgentRequest<'_>, SshWireError> {
    let mut r = SshReader::new(payload);
    match msg_type {
        SSH_AGENTC_REQUEST_IDENTITIES => {
            r.finish()?;
            Ok(AgentRequest::RequestIdentities)
        }
        SSH_AGENTC_SIGN_REQUEST => {
            let key_blob = r.string()?;
            let data = r.string()?;
            let flags = r.u32()?;
            r.finish()?;
            if key_blob.is_empty() {
                return Err(SshWireError::Malformed("empty key blob"));
            }
            Ok(AgentRequest::Sign(SignRequest {
                key_blob,
                data,
                flags,
            }))
        }
        SSH_AGENTC_EXTENSION => {
            let name = r.string()?;
            if name != SESSION_BIND_EXTENSION.as_bytes() {
                return Ok(AgentRequest::Denied(DeniedRequest::Extension));
            }
            let host_key = r.string()?;
            let session_id = r.string()?;
            let signature = r.string()?;
            let is_forwarding = r.bool()?;
            r.finish()?;
            if host_key.is_empty()
                || session_id.is_empty()
                || session_id.len() > MAX_SESSION_ID_BYTES
            {
                return Err(SshWireError::Malformed("bad session-bind"));
            }
            Ok(AgentRequest::SessionBind(SessionBind {
                host_key,
                session_id,
                signature,
                is_forwarding,
            }))
        }
        SSH_AGENTC_ADD_IDENTITY | SSH_AGENTC_ADD_ID_CONSTRAINED => {
            Ok(AgentRequest::Denied(DeniedRequest::AddIdentity))
        }
        SSH_AGENTC_REMOVE_IDENTITY => Ok(AgentRequest::Denied(DeniedRequest::RemoveIdentity)),
        SSH_AGENTC_REMOVE_ALL_IDENTITIES => Ok(AgentRequest::Denied(DeniedRequest::RemoveAll)),
        SSH_AGENTC_ADD_SMARTCARD_KEY
        | SSH_AGENTC_REMOVE_SMARTCARD_KEY
        | SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED => {
            Ok(AgentRequest::Denied(DeniedRequest::Smartcard))
        }
        SSH_AGENTC_LOCK => Ok(AgentRequest::Denied(DeniedRequest::Lock)),
        SSH_AGENTC_UNLOCK => Ok(AgentRequest::Denied(DeniedRequest::Unlock)),
        _ => Ok(AgentRequest::Denied(DeniedRequest::Unknown)),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentIdentity {
    pub key_blob: Vec<u8>,
    pub comment: Vec<u8>,
}

/// Parses an `SSH_AGENT_IDENTITIES_ANSWER` payload (after the type byte).
pub fn parse_identities_answer(payload: &[u8]) -> Result<Vec<AgentIdentity>, SshWireError> {
    let mut r = SshReader::new(payload);
    let count = usize::try_from(r.u32()?).unwrap_or(usize::MAX);
    if count > MAX_AGENT_IDENTITIES {
        return Err(SshWireError::Malformed("too many identities"));
    }
    let mut out = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        let key_blob = r.string()?.to_vec();
        let comment = r.string()?.to_vec();
        out.push(AgentIdentity { key_blob, comment });
    }
    r.finish()?;
    Ok(out)
}

/// Builds a complete `SSH_AGENT_IDENTITIES_ANSWER` frame.
pub fn encode_identities_answer(ids: &[AgentIdentity]) -> Result<Vec<u8>, SshWireError> {
    let count = u32::try_from(ids.len()).map_err(|_| SshWireError::Malformed("too many"))?;
    let mut payload = Vec::new();
    payload.extend_from_slice(&count.to_be_bytes());
    for id in ids {
        put_string(&mut payload, &id.key_blob);
        put_string(&mut payload, &id.comment);
    }
    encode_agent_frame(SSH_AGENT_IDENTITIES_ANSWER, &payload)
}

/// The SSH userauth request a client asks the agent to sign (RFC 4252 §7), including the
/// OpenSSH `publickey-hostbound-v00@openssh.com` variant that names the server host key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserauthSignData<'a> {
    pub session_id: &'a [u8],
    pub user: &'a [u8],
    pub service: &'a [u8],
    pub pk_algorithm: &'a [u8],
    pub pk_blob: &'a [u8],
    /// Present only for the hostbound method.
    pub hostbound_key: Option<&'a [u8]>,
}

/// Parses sign-request data as an SSH userauth request made with `signing_key`, validating
/// the full shape the way OpenSSH's `parse_userauth_request` does: message 50, service
/// `ssh-connection`, method `publickey` or `publickey-hostbound-v00@openssh.com`, has-signature
/// flag exactly 1, a signature algorithm compatible with the embedded key, the embedded key
/// equal to `signing_key`, and no trailing bytes. Anything else (git commit signing, arbitrary
/// blobs, near-misses) returns `None`, so the caller cannot learn a destination host from it.
pub fn parse_userauth_sign_data<'a>(
    data: &'a [u8],
    signing_key: &[u8],
) -> Option<UserauthSignData<'a>> {
    let mut r = SshReader::new(data);
    let session_id = r.string().ok()?;
    if session_id.is_empty() || session_id.len() > MAX_SESSION_ID_BYTES {
        return None;
    }
    if r.u8().ok()? != SSH_MSG_USERAUTH_REQUEST {
        return None;
    }
    let user = r.string().ok()?;
    if user.contains(&0) {
        return None;
    }
    let service = r.string().ok()?;
    if service != USERAUTH_SERVICE {
        return None;
    }
    let method = r.string().ok()?;
    let hostbound = if method == USERAUTH_METHOD_PUBLICKEY {
        false
    } else if method == USERAUTH_METHOD_HOSTBOUND {
        true
    } else {
        return None;
    };
    if r.u8().ok()? != 1 {
        return None;
    }
    let pk_algorithm = r.string().ok()?;
    let pk_blob = r.string().ok()?;
    if pk_blob != signing_key
        || !is_well_formed_public_key(pk_blob)
        || !sig_alg_matches_key(pk_algorithm, pk_blob)
    {
        return None;
    }
    let hostbound_key = if hostbound {
        Some(r.string().ok()?).filter(|k| !k.is_empty())
    } else {
        None
    };
    if hostbound && hostbound_key.is_none() {
        return None;
    }
    r.finish().ok()?;
    Some(UserauthSignData {
        session_id,
        user,
        service,
        pk_algorithm,
        pk_blob,
        hostbound_key,
    })
}

/// Fully parses a plain public key blob (ed25519, ECDSA, RSA and their FIDO `sk-` forms),
/// rejecting trailing bytes. Certificates and other types are not accepted.
fn is_well_formed_public_key(blob: &[u8]) -> bool {
    let mut r = SshReader::new(blob);
    let Ok(key_type) = r.string() else {
        return false;
    };
    let ec_point = |r: &mut SshReader<'_>, curve: &[u8], len: usize| {
        r.string().ok() == Some(curve)
            && r.string()
                .is_ok_and(|q| q.len() == len && q.first() == Some(&4))
    };
    // FIDO application strings are C strings to OpenSSH: an interior NUL is ambiguous.
    let sk_application = |r: &mut SshReader<'_>| r.string().is_ok_and(|app| !app.contains(&0));
    let ok = match key_type {
        b"ssh-ed25519" => r.string().is_ok_and(|pk| pk.len() == 32),
        b"sk-ssh-ed25519@openssh.com" => {
            r.string().is_ok_and(|pk| pk.len() == 32) && sk_application(&mut r)
        }
        b"ecdsa-sha2-nistp256" => ec_point(&mut r, b"nistp256", 65),
        b"ecdsa-sha2-nistp384" => ec_point(&mut r, b"nistp384", 97),
        b"ecdsa-sha2-nistp521" => ec_point(&mut r, b"nistp521", 133),
        b"sk-ecdsa-sha2-nistp256@openssh.com" => {
            ec_point(&mut r, b"nistp256", 65) && sk_application(&mut r)
        }
        b"ssh-rsa" => {
            r.string().is_ok_and(|e| !e.is_empty()) && r.string().is_ok_and(|n| !n.is_empty())
        }
        _ => false,
    };
    ok && r.finish().is_ok()
}

/// The userauth signature algorithm must belong to the embedded key's type (RSA keys may use
/// the SHA-2 algorithm names, as in OpenSSH's `sshkey_check_sigtype`).
fn sig_alg_matches_key(alg: &[u8], key_blob: &[u8]) -> bool {
    let Some(key_type) = ssh_key_type(key_blob) else {
        return false;
    };
    match key_type.as_bytes() {
        b"ssh-rsa" => matches!(alg, b"ssh-rsa" | b"rsa-sha2-256" | b"rsa-sha2-512"),
        b"ssh-rsa-cert-v01@openssh.com" => matches!(
            alg,
            b"ssh-rsa-cert-v01@openssh.com"
                | b"rsa-sha2-256-cert-v01@openssh.com"
                | b"rsa-sha2-512-cert-v01@openssh.com"
        ),
        other => alg == other,
    }
}

/// OpenSSH-style `SHA256:<base64 without padding>` fingerprint of a public key blob.
pub fn ssh_key_fingerprint(key_blob: &[u8]) -> String {
    let digest = Sha256::digest(key_blob);
    format!("SHA256:{}", STANDARD_NO_PAD.encode(digest))
}

/// The key type name at the front of a public key blob (`ssh-ed25519`, ...).
pub fn ssh_key_type(key_blob: &[u8]) -> Option<&str> {
    let mut r = SshReader::new(key_blob);
    std::str::from_utf8(r.string().ok()?).ok()
}

/// True when `fp` looks like an OpenSSH SHA-256 fingerprint.
pub fn is_valid_ssh_fingerprint(fp: &str) -> bool {
    fp.strip_prefix("SHA256:").is_some_and(|b64| {
        b64.len() == 43
            && b64
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    })
}

/// Verifies the server's signature over the session identifier in a `session-bind` message,
/// which proves the session id belongs to a key exchange with `host_key`. Only ed25519,
/// ECDSA (P-256/P-384/P-521) and RSA with SHA-2 are accepted; anything else (certificates,
/// `ssh-rsa` SHA-1 signatures, unknown types) is reported unverified.
pub fn verify_session_bind(bind: &SessionBind<'_>) -> bool {
    verify_host_signature(bind.host_key, bind.session_id, bind.signature)
}

fn verify_host_signature(host_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ECDSA_P521_SHA512_FIXED, ED25519,
        RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA512, RsaPublicKeyComponents,
        UnparsedPublicKey,
    };

    let mut key = SshReader::new(host_key);
    let Ok(key_type) = key.string() else {
        return false;
    };
    let mut sig = SshReader::new(signature);
    let (Ok(sig_type), Ok(sig_blob)) = (sig.string(), sig.string()) else {
        return false;
    };
    if sig.finish().is_err() {
        return false;
    }

    match key_type {
        b"ssh-ed25519" => {
            let Ok(pk) = key.string() else { return false };
            if key.finish().is_err() || pk.len() != 32 || sig_type != b"ssh-ed25519" {
                return false;
            }
            UnparsedPublicKey::new(&ED25519, pk)
                .verify(message, sig_blob)
                .is_ok()
        }
        b"ecdsa-sha2-nistp256" | b"ecdsa-sha2-nistp384" | b"ecdsa-sha2-nistp521" => {
            let (Ok(curve), Ok(point)) = (key.string(), key.string()) else {
                return false;
            };
            if key.finish().is_err() || sig_type != key_type {
                return false;
            }
            let (alg, width, expected_curve): (_, usize, &[u8]) = match key_type {
                b"ecdsa-sha2-nistp256" => (&ECDSA_P256_SHA256_FIXED, 32, b"nistp256"),
                b"ecdsa-sha2-nistp384" => (&ECDSA_P384_SHA384_FIXED, 48, b"nistp384"),
                _ => (&ECDSA_P521_SHA512_FIXED, 66, b"nistp521"),
            };
            if curve != expected_curve {
                return false;
            }
            let mut inner = SshReader::new(sig_blob);
            let (Ok(r), Ok(s)) = (inner.string(), inner.string()) else {
                return false;
            };
            if inner.finish().is_err() {
                return false;
            }
            let (Some(r), Some(s)) = (fixed_width(r, width), fixed_width(s, width)) else {
                return false;
            };
            let mut fixed = r;
            fixed.extend_from_slice(&s);
            UnparsedPublicKey::new(alg, point)
                .verify(message, &fixed)
                .is_ok()
        }
        b"ssh-rsa" => {
            let (Ok(e), Ok(n)) = (key.string(), key.string()) else {
                return false;
            };
            if key.finish().is_err() {
                return false;
            }
            let params = match sig_type {
                b"rsa-sha2-256" => &RSA_PKCS1_2048_8192_SHA256,
                b"rsa-sha2-512" => &RSA_PKCS1_2048_8192_SHA512,
                _ => return false,
            };
            let components = RsaPublicKeyComponents {
                n: strip_leading_zeros(n),
                e: strip_leading_zeros(e),
            };
            components.verify(params, message, sig_blob).is_ok()
        }
        _ => false,
    }
}

fn strip_leading_zeros(mut bytes: &[u8]) -> &[u8] {
    while let [0, rest @ ..] = bytes {
        bytes = rest;
    }
    bytes
}

/// Converts an SSH `mpint` to a big-endian integer of exactly `width` bytes.
fn fixed_width(mpint: &[u8], width: usize) -> Option<Vec<u8>> {
    let trimmed = strip_leading_zeros(mpint);
    if trimmed.is_empty() || trimmed.len() > width {
        return None;
    }
    let mut out = vec![0u8; width - trimmed.len()];
    out.extend_from_slice(trimmed);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn string(b: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        put_string(&mut out, b);
        out
    }

    pub(crate) fn ed25519_blob(pk: &[u8]) -> Vec<u8> {
        let mut out = string(b"ssh-ed25519");
        out.extend(string(pk));
        out
    }

    fn userauth(session: &[u8], hostbound: Option<&[u8]>) -> Vec<u8> {
        let mut out = string(session);
        out.push(SSH_MSG_USERAUTH_REQUEST);
        out.extend(string(b"git"));
        out.extend(string(b"ssh-connection"));
        out.extend(string(if hostbound.is_some() {
            USERAUTH_METHOD_HOSTBOUND
        } else {
            USERAUTH_METHOD_PUBLICKEY
        }));
        out.push(1);
        out.extend(string(b"ssh-ed25519"));
        out.extend(string(&ed25519_blob(&[7u8; 32])));
        if let Some(h) = hostbound {
            out.extend(string(h));
        }
        out
    }

    #[test]
    fn frames_split_and_reject_bad_lengths() {
        let frame = encode_agent_frame(SSH_AGENTC_REQUEST_IDENTITIES, &[]).expect("encode");
        assert_eq!(frame, vec![0, 0, 0, 1, 11]);
        let (t, p, used) = split_agent_frame(&frame).expect("ok").expect("complete");
        assert_eq!((t, p, used), (11, &[][..], 5));
        assert_eq!(split_agent_frame(&frame[..3]), Ok(None));
        assert_eq!(split_agent_frame(&frame[..4]), Ok(None));
        assert!(split_agent_frame(&[0, 0, 0, 0]).is_err());
        assert!(split_agent_frame(&[0xff, 0xff, 0xff, 0xff]).is_err());
        let over = u32::try_from(MAX_AGENT_FRAME_BYTES + 1).expect("fits");
        assert!(split_agent_frame(&over.to_be_bytes()).is_err());
        assert!(encode_agent_frame(1, &vec![0u8; MAX_AGENT_FRAME_BYTES]).is_err());
    }

    #[test]
    fn requests_are_classified_and_management_is_denied() {
        assert_eq!(
            parse_agent_request(SSH_AGENTC_REQUEST_IDENTITIES, &[]),
            Ok(AgentRequest::RequestIdentities)
        );
        assert!(parse_agent_request(SSH_AGENTC_REQUEST_IDENTITIES, &[0]).is_err());
        for (t, kind) in [
            (17, DeniedRequest::AddIdentity),
            (25, DeniedRequest::AddIdentity),
            (18, DeniedRequest::RemoveIdentity),
            (19, DeniedRequest::RemoveAll),
            (20, DeniedRequest::Smartcard),
            (22, DeniedRequest::Lock),
            (23, DeniedRequest::Unlock),
            (1, DeniedRequest::Unknown),
            (255, DeniedRequest::Unknown),
        ] {
            assert_eq!(
                parse_agent_request(t, b"junk"),
                Ok(AgentRequest::Denied(kind))
            );
        }
        let ext = string(b"query");
        assert_eq!(
            parse_agent_request(SSH_AGENTC_EXTENSION, &ext),
            Ok(AgentRequest::Denied(DeniedRequest::Extension))
        );
    }

    #[test]
    fn sign_request_parses_strictly() {
        let mut p = string(&ed25519_blob(&[7u8; 32]));
        p.extend(string(b"data"));
        p.extend(0u32.to_be_bytes());
        let AgentRequest::Sign(s) = parse_agent_request(SSH_AGENTC_SIGN_REQUEST, &p).expect("ok")
        else {
            panic!("not a sign request");
        };
        assert_eq!(s.data, b"data");
        p.push(0);
        assert_eq!(
            parse_agent_request(SSH_AGENTC_SIGN_REQUEST, &p),
            Err(SshWireError::TrailingBytes)
        );
        // Declared string length beyond the payload.
        assert_eq!(
            parse_agent_request(SSH_AGENTC_SIGN_REQUEST, &[0, 0, 0, 9, 1]),
            Err(SshWireError::Truncated)
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn ua(
        session: &[u8],
        msg: u8,
        service: &[u8],
        method: &[u8],
        flag: u8,
        alg: &[u8],
        key: &[u8],
        hostbound: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut out = string(session);
        out.push(msg);
        out.extend(string(b"git"));
        out.extend(string(service));
        out.extend(string(method));
        out.push(flag);
        out.extend(string(alg));
        out.extend(string(key));
        if let Some(h) = hostbound {
            out.extend(string(h));
        }
        out
    }

    #[test]
    fn userauth_data_is_recognised_and_other_data_is_not() {
        let key = ed25519_blob(&[7u8; 32]);
        let plain = userauth(&[1u8; 32], None);
        let parsed = parse_userauth_sign_data(&plain, &key).expect("userauth");
        assert_eq!(parsed.user, b"git");
        assert_eq!(parsed.hostbound_key, None);
        let hb = userauth(&[1u8; 32], Some(b"hostkey"));
        assert_eq!(
            parse_userauth_sign_data(&hb, &key)
                .expect("hostbound")
                .hostbound_key,
            Some(&b"hostkey"[..])
        );
        assert!(parse_userauth_sign_data(b"SSHSIG\0\0\0\x03git", &key).is_none());
        let mut trailing = plain.clone();
        trailing.push(0);
        assert!(parse_userauth_sign_data(&trailing, &key).is_none());
        assert!(parse_userauth_sign_data(&userauth(&[], None), &key).is_none());
        // Signing with a different key than the one embedded.
        assert!(parse_userauth_sign_data(&plain, &ed25519_blob(&[8u8; 32])).is_none());
    }

    #[test]
    fn userauth_rejects_nul_users_and_malformed_embedded_keys() {
        let key = ed25519_blob(&[7u8; 32]);
        let sid = [1u8; 32];
        let pk = USERAUTH_METHOD_PUBLICKEY;
        let good = ua(
            &sid,
            50,
            b"ssh-connection",
            pk,
            1,
            b"ssh-ed25519",
            &key,
            None,
        );
        assert!(parse_userauth_sign_data(&good, &key).is_some());
        // Interior NUL in the user name.
        let mut nul_user = string(&sid);
        nul_user.push(50);
        nul_user.extend(string(b"g\0it"));
        nul_user.extend_from_slice(&good[sid.len() + 4 + 1 + 4 + 3..]);
        assert!(parse_userauth_sign_data(&nul_user, &key).is_none());
        // Embedded key with trailing bytes, a short ed25519 key, and an unsupported type.
        let mut trailing = key.clone();
        trailing.push(0);
        let short = ed25519_blob(&[7u8; 31]);
        let mut dss = string(b"ssh-dss");
        dss.extend(string(b"p"));
        let mut sk_nul = string(b"sk-ssh-ed25519@openssh.com");
        sk_nul.extend(string(&[7u8; 32]));
        sk_nul.extend(string(b"ssh:\0evil"));
        let mut sk_ok = string(b"sk-ssh-ed25519@openssh.com");
        sk_ok.extend(string(&[7u8; 32]));
        sk_ok.extend(string(b"ssh:"));
        assert!(is_well_formed_public_key(&sk_ok));
        for bad in [trailing, short, dss, sk_nul] {
            let alg = ssh_key_type(&bad).unwrap_or("x").as_bytes().to_vec();
            let data = ua(&sid, 50, b"ssh-connection", pk, 1, &alg, &bad, None);
            assert!(parse_userauth_sign_data(&data, &bad).is_none());
        }
    }

    #[test]
    fn userauth_shape_is_validated_like_openssh() {
        let key = ed25519_blob(&[7u8; 32]);
        let sid = [1u8; 32];
        let ok = |d: &[u8]| parse_userauth_sign_data(d, &key).is_some();
        let pk = USERAUTH_METHOD_PUBLICKEY;
        assert!(ok(&ua(
            &sid,
            50,
            b"ssh-connection",
            pk,
            1,
            b"ssh-ed25519",
            &key,
            None
        )));
        assert!(!ok(&ua(
            &sid,
            51,
            b"ssh-connection",
            pk,
            1,
            b"ssh-ed25519",
            &key,
            None
        )));
        assert!(!ok(&ua(
            &sid,
            50,
            b"ssh-userauth",
            pk,
            1,
            b"ssh-ed25519",
            &key,
            None
        )));
        assert!(!ok(&ua(
            &sid,
            50,
            b"ssh-connection",
            b"password",
            1,
            b"ssh-ed25519",
            &key,
            None
        )));
        assert!(!ok(&ua(
            &sid,
            50,
            b"ssh-connection",
            pk,
            2,
            b"ssh-ed25519",
            &key,
            None
        )));
        assert!(!ok(&ua(
            &sid,
            50,
            b"ssh-connection",
            pk,
            0,
            b"ssh-ed25519",
            &key,
            None
        )));
        assert!(!ok(&ua(
            &sid,
            50,
            b"ssh-connection",
            pk,
            1,
            b"rsa-sha2-256",
            &key,
            None
        )));
        // RSA keys accept SHA-2 algorithm names.
        let mut rsa = string(b"ssh-rsa");
        rsa.extend(string(&[1, 0, 1]));
        rsa.extend(string(&[0xc5; 64]));
        assert!(
            parse_userauth_sign_data(
                &ua(
                    &sid,
                    50,
                    b"ssh-connection",
                    pk,
                    1,
                    b"rsa-sha2-512",
                    &rsa,
                    None
                ),
                &rsa
            )
            .is_some()
        );
        assert!(
            parse_userauth_sign_data(
                &ua(
                    &sid,
                    50,
                    b"ssh-connection",
                    pk,
                    1,
                    b"ssh-ed25519",
                    &rsa,
                    None
                ),
                &rsa
            )
            .is_none()
        );
    }

    #[test]
    fn identities_roundtrip_and_count_is_bounded() {
        let ids = vec![
            AgentIdentity {
                key_blob: ed25519_blob(&[1u8; 32]),
                comment: b"a".to_vec(),
            },
            AgentIdentity {
                key_blob: ed25519_blob(&[2u8; 32]),
                comment: b"b".to_vec(),
            },
        ];
        let frame = encode_identities_answer(&ids).expect("encode");
        let (t, payload, _) = split_agent_frame(&frame).expect("ok").expect("frame");
        assert_eq!(t, SSH_AGENT_IDENTITIES_ANSWER);
        assert_eq!(parse_identities_answer(payload).expect("parse"), ids);
        assert!(parse_identities_answer(&u32::MAX.to_be_bytes()).is_err());
        assert!(parse_identities_answer(&2u32.to_be_bytes()).is_err());
    }

    #[test]
    fn fingerprints_match_openssh_format() {
        let fp = ssh_key_fingerprint(b"x");
        assert!(is_valid_ssh_fingerprint(&fp), "{fp}");
        assert!(!is_valid_ssh_fingerprint("MD5:aa"));
        assert!(!is_valid_ssh_fingerprint("SHA256:short"));
        assert_eq!(ssh_key_type(&ed25519_blob(&[0; 32])), Some("ssh-ed25519"));
    }

    #[test]
    fn ed25519_session_bind_signature_is_verified() {
        use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
        let kp = Ed25519KeyPair::generate().expect("keypair");
        let host_key = ed25519_blob(kp.public_key().as_ref());
        let session_id = [9u8; 32];
        let mut sig = string(b"ssh-ed25519");
        sig.extend(string(kp.sign(&session_id).as_ref()));
        let bind = SessionBind {
            host_key: &host_key,
            session_id: &session_id,
            signature: &sig,
            is_forwarding: false,
        };
        assert!(verify_session_bind(&bind));
        let other = [8u8; 32];
        assert!(!verify_session_bind(&SessionBind {
            session_id: &other,
            ..bind.clone()
        }));
        assert!(!verify_session_bind(&SessionBind {
            signature: b"garbage",
            ..bind
        }));
    }

    #[test]
    fn ecdsa_p256_session_bind_signature_is_verified() {
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
        let rng = SystemRandom::new();
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).expect("gen");
        let kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).expect("kp");
        let mut host_key = string(b"ecdsa-sha2-nistp256");
        host_key.extend(string(b"nistp256"));
        host_key.extend(string(kp.public_key().as_ref()));
        let session_id = [3u8; 32];
        let fixed = kp.sign(&rng, &session_id).expect("sign");
        let (r, s) = fixed.as_ref().split_at(32);
        let mpint = |v: &[u8]| {
            let mut m = Vec::new();
            if v[0] & 0x80 != 0 {
                m.push(0);
            }
            m.extend_from_slice(v);
            string(&m)
        };
        let mut inner = mpint(r);
        inner.extend(mpint(s));
        let mut sig = string(b"ecdsa-sha2-nistp256");
        sig.extend(string(&inner));
        let bind = SessionBind {
            host_key: &host_key,
            session_id: &session_id,
            signature: &sig,
            is_forwarding: false,
        };
        assert!(verify_session_bind(&bind));
        assert!(!verify_session_bind(&SessionBind {
            session_id: &[4u8; 32],
            ..bind
        }));
    }

    #[test]
    fn unsupported_host_key_types_are_never_verified() {
        let mut key = string(b"ssh-dss");
        key.extend(string(b"x"));
        let mut sig = string(b"ssh-dss");
        sig.extend(string(b"y"));
        assert!(!verify_host_signature(&key, b"sid", &sig));
        assert!(!verify_host_signature(b"", b"sid", &sig));
    }

    proptest! {
        #[test]
        fn split_frame_never_panics_and_respects_bounds(buf in proptest::collection::vec(any::<u8>(), 0..512)) {
            if let Ok(Some((_, payload, used))) = split_agent_frame(&buf) {
                prop_assert!(used <= buf.len());
                prop_assert!(payload.len() < MAX_AGENT_FRAME_BYTES);
                prop_assert_eq!(used, payload.len() + 5);
            }
        }

        #[test]
        fn request_parser_never_panics(t in any::<u8>(), payload in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = parse_agent_request(t, &payload);
            let _ = parse_userauth_sign_data(&payload, &payload);
            let _ = parse_identities_answer(&payload);
            let _ = verify_host_signature(&payload, b"sid", &payload);
        }

        #[test]
        fn sign_request_roundtrips(key in proptest::collection::vec(any::<u8>(), 1..128),
                                   data in proptest::collection::vec(any::<u8>(), 0..256),
                                   flags in any::<u32>()) {
            let mut p = string(&key);
            p.extend(string(&data));
            p.extend(flags.to_be_bytes());
            let frame = encode_agent_frame(SSH_AGENTC_SIGN_REQUEST, &p).expect("encode");
            let (t, payload, _) = split_agent_frame(&frame).expect("ok").expect("frame");
            let parsed = parse_agent_request(t, payload).expect("parse");
            prop_assert_eq!(parsed, AgentRequest::Sign(SignRequest { key_blob: &key, data: &data, flags }));
        }

        #[test]
        fn identities_roundtrip(blobs in proptest::collection::vec((proptest::collection::vec(any::<u8>(), 0..64), proptest::collection::vec(any::<u8>(), 0..16)), 0..8)) {
            let ids: Vec<AgentIdentity> = blobs.into_iter().map(|(key_blob, comment)| AgentIdentity { key_blob, comment }).collect();
            let frame = encode_identities_answer(&ids).expect("encode");
            let (_, payload, _) = split_agent_frame(&frame).expect("ok").expect("frame");
            prop_assert_eq!(parse_identities_answer(payload).expect("parse"), ids);
        }
    }
}
