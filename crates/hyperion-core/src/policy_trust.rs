//! Policy anti-tamper: repo-local `./hyperion.toml` is only honoured when its SHA-256 digest is
//! pinned in the user-owned trust store (`~/.hyperion/trusted-policies.json`), and, when a
//! `hyperion.lock` sits next to it, the lock agrees too.
//!
//! An agent with workspace write access can edit `./hyperion.toml` (and `hyperion.lock`), but it
//! cannot make the user-owned trust store vouch for the edit. Everything here is pure so the
//! verdict can be unit-, property- and Kani-checked.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// File name of the user-owned trust store inside the Hyperion data dir.
pub const TRUSTED_POLICIES_FILENAME: &str = "trusted-policies.json";
/// File name of the optional repo-committed digest pin next to `hyperion.toml`.
pub const POLICY_LOCK_FILENAME: &str = "hyperion.lock";
/// Upper bound for policy, lock and trust-store reads.
pub const MAX_POLICY_TRUST_FILE_BYTES: u64 = 1024 * 1024;

const LOCK_PREFIX: &str = "sha256:";

/// SHA-256 of a policy file's exact bytes.
#[must_use]
pub fn policy_digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Lowercase hex encoding of a digest.
#[must_use]
pub fn digest_hex(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
    }
    out
}

/// Parses exactly 64 hex characters (either case) into a digest.
#[must_use]
pub fn parse_digest_hex(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = char::from(pair[0]).to_digit(16)?;
        let lo = char::from(pair[1]).to_digit(16)?;
        out[i] = u8::try_from(hi * 16 + lo).ok()?;
    }
    Some(out)
}

/// Contents of `hyperion.lock`: a single `sha256:<hex>` line.
#[must_use]
pub fn render_policy_lock(digest: &[u8; 32]) -> String {
    format!("{LOCK_PREFIX}{}\n", digest_hex(digest))
}

/// Parses `hyperion.lock`. Anything other than one `sha256:<64 hex>` line is `None`, which
/// callers must treat as a tampered lock (fail closed), not as "no lock".
#[must_use]
pub fn parse_policy_lock(raw: &str) -> Option<[u8; 32]> {
    parse_digest_hex(raw.trim().strip_prefix(LOCK_PREFIX)?)
}

/// User-owned map of canonical policy path -> pinned SHA-256 hex.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedPolicies {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub policies: BTreeMap<String, String>,
}

impl TrustedPolicies {
    /// The pinned digest for `canonical_path`, if any. A malformed entry counts as unpinned.
    #[must_use]
    pub fn pinned(&self, canonical_path: &str) -> Option<[u8; 32]> {
        self.policies
            .get(canonical_path)
            .and_then(|hex| parse_digest_hex(hex))
    }

    /// Pins `digest` for `canonical_path`, replacing any earlier pin.
    pub fn pin(&mut self, canonical_path: &str, digest: &[u8; 32]) {
        self.version = 1;
        self.policies
            .insert(canonical_path.to_owned(), digest_hex(digest));
    }
}

/// What the repo-local lock file said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockState {
    /// No `hyperion.lock` next to the policy.
    Absent,
    /// A well-formed lock pinning this digest.
    Pinned([u8; 32]),
    /// A lock that exists but does not parse.
    Malformed,
}

/// Verdict for a repo-local policy file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyTrust {
    /// Pinned in the user trust store, and any lock agrees.
    Trusted,
    /// Never trusted by the user.
    Untrusted,
    /// Trusted once, but the bytes (or the lock) no longer match the pin.
    Tampered {
        pinned_hex: String,
        actual_hex: String,
    },
}

/// The trust predicate alone (no formatting), so it can be model-checked: true only when the
/// user pin equals `actual` AND the lock, if present, equals `actual`.
#[must_use]
pub fn is_policy_trusted(actual: &[u8; 32], pinned: Option<&[u8; 32]>, lock: LockState) -> bool {
    let lock_ok = match lock {
        LockState::Absent => true,
        LockState::Pinned(locked) => locked == *actual,
        LockState::Malformed => false,
    };
    matches!(pinned, Some(pin) if pin == actual) && lock_ok
}

/// Decides whether a repo-local policy with digest `actual` may be loaded.
#[must_use]
pub fn verify_policy_trust(
    actual: &[u8; 32],
    pinned: Option<&[u8; 32]>,
    lock: LockState,
) -> PolicyTrust {
    match pinned {
        None => PolicyTrust::Untrusted,
        Some(_) if is_policy_trusted(actual, pinned, lock) => PolicyTrust::Trusted,
        Some(pin) => PolicyTrust::Tampered {
            pinned_hex: digest_hex(pin),
            actual_hex: digest_hex(actual),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_exact_pin_with_an_agreeing_lock_is_trusted() {
        let good = policy_digest(b"version = 1\n");
        let edited = policy_digest(b"version = 1\n# weakened\n");
        assert_eq!(
            verify_policy_trust(&good, Some(&good), LockState::Absent),
            PolicyTrust::Trusted
        );
        assert_eq!(
            verify_policy_trust(&good, Some(&good), LockState::Pinned(good)),
            PolicyTrust::Trusted
        );
        assert_eq!(
            verify_policy_trust(&good, None, LockState::Pinned(good)),
            PolicyTrust::Untrusted,
            "a repo lock alone never establishes trust"
        );
        assert!(matches!(
            verify_policy_trust(&edited, Some(&good), LockState::Absent),
            PolicyTrust::Tampered { .. }
        ));
        assert!(matches!(
            verify_policy_trust(&good, Some(&good), LockState::Pinned(edited)),
            PolicyTrust::Tampered { .. }
        ));
        assert!(matches!(
            verify_policy_trust(&good, Some(&good), LockState::Malformed),
            PolicyTrust::Tampered { .. }
        ));
    }

    #[test]
    fn digest_hex_and_lock_round_trip_and_reject_garbage() {
        let d = policy_digest(b"x");
        assert_eq!(parse_digest_hex(&digest_hex(&d)), Some(d));
        assert_eq!(parse_policy_lock(&render_policy_lock(&d)), Some(d));
        assert_eq!(parse_policy_lock(&digest_hex(&d)), None, "prefix required");
        assert_eq!(parse_digest_hex("zz"), None);
        assert_eq!(parse_digest_hex(&"g".repeat(64)), None);
        let mut store = TrustedPolicies::default();
        store.pin("/repo/hyperion.toml", &d);
        assert_eq!(store.pinned("/repo/hyperion.toml"), Some(d));
        assert_eq!(store.pinned("/other/hyperion.toml"), None);
    }
}
