use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

const DEFAULT_MAX_CONSUMED_CACHE: usize = 16_384;
const NONCE_BYTES: usize = 16;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TokenError {
    #[error("malformed capability token")]
    Malformed,

    #[error("invalid capability token signature")]
    InvalidSignature,

    #[error("capability token escalation id mismatch")]
    EscalationMismatch,

    #[error("capability token expired")]
    Expired,

    #[error("capability token already consumed")]
    Replayed,

    #[error("capability token replay cache is at capacity")]
    ReplayCacheFull,

    #[error("capability token nonce cache lock poisoned")]
    LockPoisoned,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TokenPayload {
    eid: String,
    exp: u64,
    n: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedToken {
    pub escalation_id: String,
    pub expires_at_ms: u64,
    pub nonce: String,
}

pub struct CapabilityTokenService {
    key: Zeroizing<[u8; 32]>,
    consumed_nonces: Mutex<HashMap<String, u64>>,
    max_consumed_cache: usize,
}

impl fmt::Debug for CapabilityTokenService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CapabilityTokenService")
            .field("key", &"[REDACTED]")
            .field("max_consumed_cache", &self.max_consumed_cache)
            .finish()
    }
}

impl CapabilityTokenService {
    pub fn new(key: [u8; 32]) -> Self {
        Self::with_max_cache(key, DEFAULT_MAX_CONSUMED_CACHE)
    }

    pub fn with_max_cache(key: [u8; 32], max_consumed_cache: usize) -> Self {
        Self {
            key: Zeroizing::new(key),
            consumed_nonces: Mutex::new(HashMap::new()),
            max_consumed_cache: max_consumed_cache.max(1),
        }
    }

    pub fn generate() -> Self {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        Self::new(key)
    }

    pub fn mint(&self, escalation_id: &str, expires_at_ms: u64) -> Result<String, TokenError> {
        if escalation_id.is_empty() {
            return Err(TokenError::Malformed);
        }

        let mut nonce_bytes = [0u8; NONCE_BYTES];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = encode_hex(&nonce_bytes);

        let payload = TokenPayload {
            eid: escalation_id.to_owned(),
            exp: expires_at_ms,
            n: nonce,
        };

        let payload_bytes = serde_json::to_vec(&payload).map_err(|_| TokenError::Malformed)?;
        let mac_bytes = self.compute_mac(&payload_bytes)?;

        let mut token = URL_SAFE_NO_PAD.encode(&payload_bytes);
        token.push('.');
        token.push_str(&URL_SAFE_NO_PAD.encode(mac_bytes));
        Ok(token)
    }

    pub fn verify_view(
        &self,
        token: &str,
        expected_escalation_id: &str,
        now_ms: u64,
    ) -> Result<VerifiedToken, TokenError> {
        let (payload_b64, mac_b64) = token.split_once('.').ok_or(TokenError::Malformed)?;
        if mac_b64.contains('.') || payload_b64.is_empty() || mac_b64.is_empty() {
            return Err(TokenError::Malformed);
        }

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| TokenError::Malformed)?;
        let provided_mac = URL_SAFE_NO_PAD
            .decode(mac_b64)
            .map_err(|_| TokenError::Malformed)?;

        let expected_mac = self.compute_mac(&payload_bytes)?;
        if provided_mac.len() != expected_mac.len()
            || provided_mac.ct_eq(&expected_mac).unwrap_u8() != 1
        {
            return Err(TokenError::InvalidSignature);
        }

        let payload: TokenPayload =
            serde_json::from_slice(&payload_bytes).map_err(|_| TokenError::Malformed)?;

        if !is_valid_hex_nonce(&payload.n) {
            return Err(TokenError::Malformed);
        }

        if payload.eid != expected_escalation_id {
            return Err(TokenError::EscalationMismatch);
        }

        if now_ms > payload.exp {
            return Err(TokenError::Expired);
        }

        Ok(VerifiedToken {
            escalation_id: payload.eid,
            expires_at_ms: payload.exp,
            nonce: payload.n,
        })
    }

    pub fn verify_and_consume(
        &self,
        token: &str,
        expected_escalation_id: &str,
        now_ms: u64,
    ) -> Result<VerifiedToken, TokenError> {
        let verified = self.verify_view(token, expected_escalation_id, now_ms)?;

        let mut cache = self
            .consumed_nonces
            .lock()
            .map_err(|_| TokenError::LockPoisoned)?;

        // Prune expired nonces so memory remains bounded.
        cache.retain(|_, exp| *exp >= now_ms);

        if cache.contains_key(&verified.nonce) {
            return Err(TokenError::Replayed);
        }

        if cache.len() >= self.max_consumed_cache {
            return Err(TokenError::ReplayCacheFull);
        }

        cache.insert(verified.nonce.clone(), verified.expires_at_ms);
        Ok(verified)
    }

    fn compute_mac(&self, payload: &[u8]) -> Result<[u8; 32], TokenError> {
        let mut mac =
            HmacSha256::new_from_slice(self.key.as_slice()).map_err(|_| TokenError::Malformed)?;
        mac.update(payload);
        let result = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&result);
        Ok(out)
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn is_valid_hex_nonce(nonce: &str) -> bool {
    nonce.len() == NONCE_BYTES * 2 && nonce.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mint_verify_view_and_single_use_consume() {
        let svc = CapabilityTokenService::new([7u8; 32]);
        let token = svc.mint("esc_123", 2_000).expect("mint");

        // Verify canonical JSON structure in payload segment
        let (payload_b64, _) = token.split_once('.').expect("dot");
        let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64).expect("b64");
        let payload_str = std::str::from_utf8(&payload_bytes).expect("utf8");
        assert!(payload_str.starts_with(r#"{"eid":"esc_123","exp":2000,"n":""#));

        // verify_view is non-consuming and idempotent
        let v1 = svc.verify_view(&token, "esc_123", 1_500).expect("view 1");
        let v2 = svc.verify_view(&token, "esc_123", 2_000).expect("view 2");
        assert_eq!(v1, v2);

        // verify_and_consume succeeds once then rejects replay
        let c1 = svc
            .verify_and_consume(&token, "esc_123", 2_000)
            .expect("consume 1");
        assert_eq!(c1.escalation_id, "esc_123");

        let replay = svc.verify_and_consume(&token, "esc_123", 2_000);
        assert_eq!(replay, Err(TokenError::Replayed));
    }

    #[test]
    fn rejects_expired_mismatched_tampered_and_malformed_tokens() {
        let svc = CapabilityTokenService::new([42u8; 32]);
        let token = svc.mint("esc_abc", 1_000).expect("mint");

        // Expired
        assert_eq!(
            svc.verify_view(&token, "esc_abc", 1_001),
            Err(TokenError::Expired)
        );

        // Wrong escalation id
        assert_eq!(
            svc.verify_view(&token, "esc_other", 500),
            Err(TokenError::EscalationMismatch)
        );

        // Tampered payload
        let (payload_b64, mac_b64) = token.split_once('.').expect("dot");
        let mut tampered_payload = URL_SAFE_NO_PAD.decode(payload_b64).expect("b64");
        tampered_payload[0] ^= 0x01;
        let tampered = format!("{}.{}", URL_SAFE_NO_PAD.encode(tampered_payload), mac_b64);
        assert_eq!(
            svc.verify_view(&tampered, "esc_abc", 500),
            Err(TokenError::InvalidSignature)
        );

        // Tampered MAC
        let mut tampered_mac = URL_SAFE_NO_PAD.decode(mac_b64).expect("b64");
        tampered_mac[0] ^= 0xff;
        let bad_sig = format!("{}.{}", payload_b64, URL_SAFE_NO_PAD.encode(tampered_mac));
        assert_eq!(
            svc.verify_view(&bad_sig, "esc_abc", 500),
            Err(TokenError::InvalidSignature)
        );

        // Malformed formats
        assert_eq!(
            svc.verify_view("nodot", "esc_abc", 500),
            Err(TokenError::Malformed)
        );
        assert_eq!(
            svc.verify_view("a.b.c", "esc_abc", 500),
            Err(TokenError::Malformed)
        );
        assert_eq!(
            svc.verify_view(".abc", "esc_abc", 500),
            Err(TokenError::Malformed)
        );
    }

    #[test]
    fn prunes_expired_and_fails_closed_when_nonce_cache_is_full() {
        let svc = CapabilityTokenService::with_max_cache([9u8; 32], 2);
        let t1 = svc.mint("esc_1", 100).expect("t1");
        let t2 = svc.mint("esc_2", 200).expect("t2");
        let t3 = svc.mint("esc_3", 300).expect("t3");

        svc.verify_and_consume(&t1, "esc_1", 50).expect("c1");
        svc.verify_and_consume(&t2, "esc_2", 50).expect("c2");

        // Cache is at capacity (2) with unexpired nonces; consuming t3 MUST fail closed
        // instead of evicting t1 (which would allow t1 to be replayed).
        assert_eq!(
            svc.verify_and_consume(&t3, "esc_3", 50),
            Err(TokenError::ReplayCacheFull)
        );
        // Unexpired t1 and t2 remain tracked and still reject replays.
        assert_eq!(
            svc.verify_and_consume(&t1, "esc_1", 50),
            Err(TokenError::Replayed)
        );
        assert_eq!(
            svc.verify_and_consume(&t2, "esc_2", 50),
            Err(TokenError::Replayed)
        );

        // Once t1 expires (now = 101 > 100), pruning frees a slot and t3 succeeds.
        svc.verify_and_consume(&t3, "esc_3", 101)
            .expect("c3 after prune");

        let cache = svc.consumed_nonces.lock().expect("lock");
        assert_eq!(cache.len(), 2);
        drop(cache);

        // Debug output never contains key material
        let dbg = format!("{svc:?}");
        assert!(dbg.contains("[REDACTED]"));
    }
}
