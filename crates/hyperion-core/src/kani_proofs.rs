//! Bounded formal verification harnesses for `hyperion-core` state-machine invariants.
//!
//! Run with:
//! ```bash
//! cargo kani -p hyperion-core
//! ```
//!
//! Scope of these 6 harnesses:
//! - `proof_escalation_terminal_status_partition`: exhaustive over all 6 `EscalationStatus` variants.
//! - `proof_lease_status_precedence_and_boundary`: exhaustive over all 64-bit `created_at_ms`,
//!   `expires_at_ms`, `now_ms`, and `Option<u64>` `revoked_at_ms`.
//! - `proof_lease_revoked_and_expired_always_fail_closed`: exhaustive over all 64-bit timestamps,
//!   revocation states, and all 8 built-in `CapabilityScope` variants (single-scope lease) against
//!   a fixed `GET api.github.com/repos/org/repo` request.
//! - `proof_lease_empty_scopes_always_fail_closed`: exhaustive over all 64-bit timestamps and
//!   revocation states for an empty-scope lease against a fixed `GET api.github.com/repos/org/repo`
//!   request.
//! - `tls_client_hello_sni_parser_bounded_and_unmatched_splices`: bounded symbolic 64-byte TLS
//!   ClientHello SNI parser panic/OOB freedom + unmatched/missing SNI splicing invariants.
//! - `pg_sql_classifier_and_lease_expiry_zero_false_negatives`: zero false negatives for canonical
//!   destructive SQL mutations and exhaustive 64-bit fail-closed secret expiry bounds.
//!
//! String/byte-stream invariants (streaming redaction, `.env` parsing, host matching, relay path
//! isolation, compressed-response fail-closed, read-only scope write rejection, fragmented TLS
//! ClientHello SNI parsing, and Postgres wire/comment obfuscation) are tested via adversarial
//! `proptest` suites in `crates/hyperion-core/tests/formal_properties.rs`.

use std::collections::BTreeMap;

use crate::bundle::is_secret_expired;
use crate::lease::{
    CapabilityScope, Lease, LeaseDecision, LeaseDenyReason, LeaseStatus, LeasesConfig,
};
use crate::pg_sql::classify_destructive_sql;
use crate::policy::{DefaultsConfig, HyperionConfig, RequestMeta};
use crate::protocol::EscalationStatus;
use crate::sni::{SniDecision, decide_sni_action, parse_client_hello_sni};

fn symbolic_escalation_status() -> EscalationStatus {
    match kani::any::<u8>() % 6 {
        0 => EscalationStatus::Pending,
        1 => EscalationStatus::Approved,
        2 => EscalationStatus::EditedAndApproved,
        3 => EscalationStatus::Denied,
        4 => EscalationStatus::TimedOut,
        _ => EscalationStatus::Cancelled,
    }
}

fn symbolic_builtin_scope() -> CapabilityScope {
    match kani::any::<u8>() % 8 {
        0 => CapabilityScope::GithubRead,
        1 => CapabilityScope::GithubPr,
        2 => CapabilityScope::StripeRead,
        3 => CapabilityScope::StripeWrite,
        4 => CapabilityScope::VercelPreview,
        5 => CapabilityScope::VercelProd,
        6 => CapabilityScope::CloudflareRead,
        _ => CapabilityScope::ResendSend,
    }
}

/// Theorem 1: `EscalationStatus::is_terminal` partitions `Pending` from all decided/terminal
/// states without overlap or omission.
#[kani::proof]
fn proof_escalation_terminal_status_partition() {
    let status = symbolic_escalation_status();
    let expected_terminal = !matches!(status, EscalationStatus::Pending);
    assert_eq!(status.is_terminal(), expected_terminal);
}

/// Theorem 2: For ALL 64-bit timestamps and a single-scope `Lease` holding any of the 8 built-in
/// capability scopes, a revoked or expired `Lease` MUST fail closed (`Deny`), never `Allow`,
/// when evaluating the fixed `GET api.github.com/repos/org/repo` request.
#[kani::proof]
#[kani::unwind(4)]
fn proof_lease_revoked_and_expired_always_fail_closed() {
    let created_at_ms: u64 = kani::any();
    let expires_at_ms: u64 = kani::any();
    let now_ms: u64 = kani::any();
    let is_revoked: bool = kani::any();
    let revoked_at_ms = if is_revoked {
        Some(kani::any::<u64>())
    } else {
        None
    };

    let lease = Lease {
        id: String::new(),
        subject: String::new(),
        scopes: vec![symbolic_builtin_scope()],
        created_at_ms,
        expires_at_ms,
        revoked_at_ms,
        token_hash: String::new(),
    };

    let req = RequestMeta {
        method: String::from("GET"),
        host: String::from("api.github.com"),
        path: String::from("/repos/org/repo"),
        headers: BTreeMap::new(),
        body_text: None,
        scheme: None,
        port: None,
    };

    if is_revoked {
        assert_eq!(lease.status_at(now_ms), LeaseStatus::Revoked);
        assert_eq!(
            lease.evaluate(&req, now_ms),
            LeaseDecision::Deny {
                reason: LeaseDenyReason::Revoked
            }
        );
    } else if now_ms >= expires_at_ms {
        assert_eq!(lease.status_at(now_ms), LeaseStatus::Expired);
        assert_eq!(
            lease.evaluate(&req, now_ms),
            LeaseDecision::Deny {
                reason: LeaseDenyReason::Expired
            }
        );
    } else {
        assert_eq!(lease.status_at(now_ms), LeaseStatus::Active);
    }
}

/// Theorem 3: A `Lease` with no granted scopes ALWAYS fails closed across all 64-bit
/// timestamps and revocation states (`Revoked` > `Expired` > `ScopeMismatch`) when evaluating
/// the fixed `GET api.github.com/repos/org/repo` request.
#[kani::proof]
#[kani::unwind(4)]
fn proof_lease_empty_scopes_always_fail_closed() {
    let created_at_ms: u64 = kani::any();
    let expires_at_ms: u64 = kani::any();
    let now_ms: u64 = kani::any();
    let revoked_at_ms: Option<u64> = if kani::any() {
        Some(kani::any::<u64>())
    } else {
        None
    };

    let lease = Lease {
        id: String::new(),
        subject: String::new(),
        scopes: Vec::new(),
        created_at_ms,
        expires_at_ms,
        revoked_at_ms,
        token_hash: String::new(),
    };

    let req = RequestMeta {
        method: String::from("GET"),
        host: String::from("api.github.com"),
        path: String::from("/repos/org/repo"),
        headers: BTreeMap::new(),
        body_text: None,
        scheme: None,
        port: None,
    };

    let decision = lease.evaluate(&req, now_ms);
    if revoked_at_ms.is_some() {
        assert_eq!(
            decision,
            LeaseDecision::Deny {
                reason: LeaseDenyReason::Revoked
            }
        );
    } else if now_ms >= expires_at_ms {
        assert_eq!(
            decision,
            LeaseDecision::Deny {
                reason: LeaseDenyReason::Expired
            }
        );
    } else {
        assert_eq!(
            decision,
            LeaseDecision::Deny {
                reason: LeaseDenyReason::ScopeMismatch
            }
        );
    }
}

/// Theorem 4: `Lease::status_at` enforces strict precedence: `Revoked` beats `Expired`,
/// and `Expired` triggers at the exact boundary `now_ms == expires_at_ms` for all `u64`.
#[kani::proof]
fn proof_lease_status_precedence_and_boundary() {
    let created_at_ms: u64 = kani::any();
    let expires_at_ms: u64 = kani::any();
    let now_ms: u64 = kani::any();
    let revoked_at_ms: Option<u64> = if kani::any() {
        Some(kani::any::<u64>())
    } else {
        None
    };

    let lease = Lease {
        id: String::new(),
        subject: String::new(),
        scopes: Vec::new(),
        created_at_ms,
        expires_at_ms,
        revoked_at_ms,
        token_hash: String::new(),
    };

    let status = lease.status_at(now_ms);
    if revoked_at_ms.is_some() {
        assert_eq!(status, LeaseStatus::Revoked);
    } else if now_ms >= expires_at_ms {
        assert_eq!(status, LeaseStatus::Expired);
    } else {
        assert_eq!(status, LeaseStatus::Active);
    }
}

/// Theorem 5: `parse_client_hello_sni` never panics or reads out-of-bounds on any bounded
/// symbolic byte slice up to 64 bytes, and `decide_sni_action` splices unmatched or missing SNI
/// hosts under default `Allow` policy when no capability lease is active.
#[kani::proof]
#[kani::unwind(66)]
fn tls_client_hello_sni_parser_bounded_and_unmatched_splices() {
    let buf: [u8; 64] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());

    let _status = parse_client_hello_sni(&buf[..len]);

    let default_allow_config = HyperionConfig {
        version: 1,
        defaults: DefaultsConfig::default(),
        rules: Vec::new(),
        secrets: BTreeMap::new(),
        leases: LeasesConfig::default(),
        notifications: None,
        ssh_agent: crate::SshAgentConfig::default(),
        git_guard: crate::GitGuardConfig::default(),
        aws: Default::default(),
    };
    let placeholders = vec![String::from("HYP_GHOST_STRIPE_API_KEY")];

    assert_eq!(
        decide_sni_action(
            Some("unmatched.example.com"),
            &placeholders,
            &default_allow_config,
            &[],
            false,
        ),
        SniDecision::Splice
    );
    assert_eq!(
        decide_sni_action(None, &placeholders, &default_allow_config, &[], false),
        SniDecision::Splice
    );
}

/// Theorem 6: `classify_destructive_sql` has zero false negatives across all canonical
/// destructive SQL mutation classes, and `is_secret_expired` always fails closed (`true`)
/// for every 64-bit `(expires_at_ms, now_ms)` pair where `expires_at_ms <= 0 || now_ms >= expires_at_ms`.
#[kani::proof]
#[kani::unwind(40)]
fn pg_sql_classifier_and_lease_expiry_zero_false_negatives() {
    let destructive_samples = [
        "DROP TABLE users;",
        "DROP DATABASE prod;",
        "DROP SCHEMA public;",
        "TRUNCATE users;",
        "ALTER TABLE users DROP COLUMN email;",
        "DELETE FROM users;",
        "UPDATE users SET role = 'admin';",
    ];
    let idx: usize = kani::any();
    kani::assume(idx < destructive_samples.len());
    assert!(classify_destructive_sql(destructive_samples[idx]).is_some());

    let expires_at_ms: i64 = kani::any();
    let now_ms: i64 = kani::any();
    let expired = is_secret_expired(expires_at_ms, now_ms);
    if expires_at_ms <= 0 || now_ms >= expires_at_ms {
        assert!(expired);
    } else {
        assert!(!expired);
    }
}

/// v0.4 anti-tamper: for ALL 32-byte digests, a repo policy is trusted only when the user pin
/// equals its digest, and any lock agrees. A modified file (digest != pin) is never accepted.
#[kani::proof]
#[kani::unwind(34)]
fn proof_policy_trust_never_accepts_a_mismatched_digest() {
    use crate::policy_trust::{LockState, is_policy_trusted};
    let actual: [u8; 32] = kani::any();
    let pin: [u8; 32] = kani::any();
    let locked: [u8; 32] = kani::any();
    let has_pin: bool = kani::any();
    let lock = match kani::any::<u8>() % 3 {
        0 => LockState::Absent,
        1 => LockState::Pinned(locked),
        _ => LockState::Malformed,
    };
    let trusted = is_policy_trusted(&actual, has_pin.then_some(&pin), lock);
    if trusted {
        assert!(has_pin && pin == actual);
        assert!(!matches!(lock, LockState::Malformed));
        if let LockState::Pinned(l) = lock {
            assert!(l == actual);
        }
    }
    if has_pin && pin != actual {
        assert!(!trusted);
    }
}
