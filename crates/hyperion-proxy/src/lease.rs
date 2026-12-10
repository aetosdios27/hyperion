//! Capability Lease enforcement for outbound requests.
//!
//! Every ingress path (the MITM proxy today, other egress front-ends later) uses the same
//! two steps, in this order, before any policy evaluation or Ghost Credential substitution:
//!
//! 1. [`PresentedLease::take_from`] removes every `X-Hyperion-Lease` header from the request,
//!    so the raw token can never be forwarded upstream, persisted with an escalation, or logged.
//! 2. [`LeaseGate::authorize`] checks the request against the session-bound lease (if any) and
//!    the presented lease (if any), live against the [`AuditLedger`], so a revocation takes
//!    effect on the very next request.
//!
//! Leases only ever narrow authority: an `Ok` from the gate means "not vetoed by a lease",
//! after which the normal `allow` / `freeze` / `deny` policy still applies.
//!
//! In gateway mode a lease also authenticates the connection itself: the client presents it
//! as proxy credentials, [`LeaseGate::authenticate`] checks it is live, and every request on
//! that connection is then checked against it with [`LeaseGate::authorize_bound`].

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use http::header::HeaderName;
use http::{HeaderMap, StatusCode};
use hyperion_core::{
    Amount, AuditLedger, BudgetDecision, CustomLeaseScope, HoldDenial, Lease, LeaseDecision,
    LeaseDenyReason, LeaseHold, LeaseStatus, LedgerError, LlmUsage, PriceTable, RequestClass,
    RequestMeta, classify_request, is_well_formed_lease_token, sanitize_untrusted_line,
};
use serde::Serialize;
use tracing::error;
use zeroize::Zeroizing;

use crate::spend::Reserved;

/// Request header a client uses to present a Capability Lease token (`hyp_lease_...`).
pub const LEASE_HEADER: HeaderName = HeaderName::from_static("x-hyperion-lease");

/// Synthetic audit `rule_id` recorded when a request is rejected by lease enforcement.
pub const LEASE_AUDIT_RULE_ID: &str = "capability-lease";

/// Machine-readable `error` value in a lease rejection response body.
pub const LEASE_DENIED_ERROR: &str = "capability_lease_denied";

const AUDIT_MESSAGE_PREFIX: &str = "capability lease denied (";

/// Longest header value considered at all; anything longer is malformed without inspection.
const MAX_LEASE_HEADER_BYTES: usize = 256;

/// A lease token presented on a request, already removed from that request's headers.
pub enum PresentedLease {
    /// No `X-Hyperion-Lease` header was sent.
    Absent,
    /// Exactly one syntactically well-formed token was sent.
    Token(Zeroizing<String>),
    /// The header was sent but is unusable (repeated, non-ASCII, wrong shape, oversized).
    Malformed,
}

impl PresentedLease {
    /// Removes every `X-Hyperion-Lease` header from `headers` and classifies what was sent.
    ///
    /// Stripping happens unconditionally, including for malformed values, so a caller that
    /// forwards `headers` afterwards can never leak a lease token upstream.
    pub fn take_from(headers: &mut HeaderMap) -> Self {
        let values: Vec<_> = match headers.entry(LEASE_HEADER) {
            http::header::Entry::Occupied(entry) => entry.remove_entry_mult().1.collect(),
            http::header::Entry::Vacant(_) => return Self::Absent,
        };

        let [value] = values.as_slice() else {
            return Self::Malformed;
        };
        if value.len() > MAX_LEASE_HEADER_BYTES {
            return Self::Malformed;
        }
        let Ok(text) = value.to_str() else {
            return Self::Malformed;
        };
        let token = text.trim();
        if !is_well_formed_lease_token(token) {
            return Self::Malformed;
        }
        Self::Token(Zeroizing::new(token.to_owned()))
    }

    pub const fn is_absent(&self) -> bool {
        matches!(self, Self::Absent)
    }
}

impl fmt::Debug for PresentedLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent => f.write_str("Absent"),
            Self::Token(_) => f.write_str("Token([REDACTED])"),
            Self::Malformed => f.write_str("Malformed"),
        }
    }
}

/// A placed hold, and the request body to forward instead if it was clamped.
pub(crate) type Reservation = (Reserved, Option<Vec<u8>>);

/// Why a lease vetoed a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseRejectReason {
    /// The presented lease credential was repeated, non-ASCII, oversized, or not a lease token.
    Malformed,
    /// No lease matches the presented token (or the session lease ID no longer exists).
    Unknown,
    Revoked,
    Expired,
    /// The lease is active but none of its scopes cover this method / host / path.
    ScopeMismatch,
    SpendLimitExceeded,
    TokenLimitExceeded,
    /// A dollar cap applies and the requested model has no known price.
    UnknownModel,
    /// Too many requests are already in flight under a capped lease.
    TooManyInFlight,
    /// A cap applies and the request's cost cannot be bounded up front.
    UnboundedCost,
    /// The ledger could not be read; enforcement fails closed.
    Unverifiable,
}

impl LeaseRejectReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Unknown => "unknown",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
            Self::ScopeMismatch => "scope_mismatch",
            Self::SpendLimitExceeded => "spend_limit_exceeded",
            Self::TokenLimitExceeded => "token_limit_exceeded",
            Self::UnknownModel => "unknown_model",
            Self::TooManyInFlight => "too_many_in_flight",
            Self::UnboundedCost => "unbounded_cost",
            Self::Unverifiable => "unverifiable",
        }
    }

    /// Recovers the reason from an audit row's `error` text written by
    /// [`LeaseRejection::audit_message`].
    pub fn from_audit_message(error: &str) -> Option<Self> {
        let rest = error.strip_prefix(AUDIT_MESSAGE_PREFIX)?;
        let (code, _) = rest.split_once(')')?;
        [
            Self::Malformed,
            Self::Unknown,
            Self::Revoked,
            Self::Expired,
            Self::ScopeMismatch,
            Self::SpendLimitExceeded,
            Self::TokenLimitExceeded,
            Self::UnknownModel,
            Self::TooManyInFlight,
            Self::UnboundedCost,
            Self::Unverifiable,
        ]
        .into_iter()
        .find(|reason| reason.as_str() == code)
    }

    /// Human-readable explanation. Never contains token material.
    pub const fn message(self) -> &'static str {
        match self {
            Self::Malformed => "presented lease credential is not a single valid lease token",
            Self::Unknown => "capability lease not recognized",
            Self::Revoked => "capability lease has been revoked",
            Self::Expired => "capability lease has expired",
            Self::ScopeMismatch => "request is outside the capability lease's scopes",
            Self::SpendLimitExceeded => "capability lease budget exceeded: dollar limit reached",
            Self::TokenLimitExceeded => "capability lease budget exceeded: token limit reached",
            Self::UnknownModel => {
                "capability lease has a dollar limit and the model has no known price"
            }
            Self::TooManyInFlight => "capability lease has too many requests in flight",
            Self::UnboundedCost => {
                "capability lease has a budget and this request's cost cannot be bounded"
            }
            Self::Unverifiable => "capability lease could not be verified",
        }
    }
}

impl fmt::Display for LeaseRejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<LeaseDenyReason> for LeaseRejectReason {
    fn from(reason: LeaseDenyReason) -> Self {
        match reason {
            LeaseDenyReason::Revoked => Self::Revoked,
            LeaseDenyReason::Expired => Self::Expired,
            LeaseDenyReason::ScopeMismatch => Self::ScopeMismatch,
        }
    }
}

/// A lease veto: which lease (when known) and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseRejection {
    /// ID of the lease that rejected the request, if the presented token resolved to one.
    pub lease_id: Option<String>,
    pub reason: LeaseRejectReason,
    /// A more specific message than the reason's. Never contains secret material.
    pub detail: Option<String>,
}

impl LeaseRejection {
    /// The explanation shown to the client and written to the audit log.
    pub fn message(&self) -> &str {
        self.detail.as_deref().unwrap_or(self.reason.message())
    }

    /// Text for the audit row's `error` column.
    pub fn audit_message(&self) -> String {
        format!("{AUDIT_MESSAGE_PREFIX}{}): {}", self.reason, self.message())
    }

    pub const fn status(&self) -> StatusCode {
        match self.reason {
            LeaseRejectReason::SpendLimitExceeded => StatusCode::PAYMENT_REQUIRED,
            LeaseRejectReason::TokenLimitExceeded | LeaseRejectReason::TooManyInFlight => {
                StatusCode::TOO_MANY_REQUESTS
            }
            _ => StatusCode::FORBIDDEN,
        }
    }

    /// JSON body returned to the client. Never echoes the token.
    pub fn response_json(&self) -> Vec<u8> {
        #[derive(Serialize)]
        struct Body<'a> {
            error: &'static str,
            reason: LeaseRejectReason,
            message: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            lease_id: Option<&'a str>,
        }
        let body = Body {
            error: LEASE_DENIED_ERROR,
            reason: self.reason,
            message: self.message(),
            lease_id: self.lease_id.as_deref(),
        };
        serde_json::to_vec(&body)
            .unwrap_or_else(|_| format!(r#"{{"error":"{LEASE_DENIED_ERROR}"}}"#).into_bytes())
    }
}

/// A lease that authorized a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseGrant {
    pub lease_id: String,
    pub matched_scope: String,
}

pub(crate) struct AuthorizedLeases {
    pub primary: LeaseGrant,
    pub ids: Vec<String>,
    pub limited: bool,
}

impl AuthorizedLeases {
    fn include(grants: &mut Option<Self>, grant: LeaseGrant, limited: bool) {
        if let Some(grants) = grants {
            if !grants.ids.contains(&grant.lease_id) {
                grants.ids.push(grant.lease_id.clone());
            }
            grants.primary = grant;
            grants.limited |= limited;
        } else {
            *grants = Some(Self {
                ids: vec![grant.lease_id.clone()],
                primary: grant,
                limited,
            });
        }
    }
}

/// Evaluates requests against Capability Leases stored in the [`AuditLedger`].
#[derive(Clone)]
pub struct LeaseGate {
    ledger: Arc<AuditLedger>,
    session_lease_id: Option<String>,
    custom_scopes: Arc<BTreeMap<String, CustomLeaseScope>>,
    accounting_failed: Arc<AtomicBool>,
    prices: Arc<PriceTable>,
}

impl LeaseGate {
    pub fn new(ledger: Arc<AuditLedger>) -> Self {
        Self {
            ledger,
            session_lease_id: None,
            custom_scopes: Arc::new(BTreeMap::new()),
            accounting_failed: Arc::new(AtomicBool::new(false)),
            prices: Arc::new(PriceTable::default()),
        }
    }

    /// Configures declarative `[leases.scopes.<name>]` definitions from `hyperion.toml`
    /// so `policy:<name>` lease scopes resolve against the active policy.
    pub fn with_custom_scopes(mut self, custom_scopes: BTreeMap<String, CustomLeaseScope>) -> Self {
        self.custom_scopes = Arc::new(custom_scopes);
        self
    }

    /// Configures `[leases.prices]` overrides used to price holds and charges.
    pub fn with_prices(mut self, prices: PriceTable) -> Self {
        self.prices = Arc::new(prices);
        self
    }

    /// Binds a lease to every request through this gate, whether or not the client sends
    /// `X-Hyperion-Lease`.
    pub fn with_session_lease(mut self, lease_id: impl Into<String>) -> Self {
        self.session_lease_id = Some(lease_id.into());
        self
    }

    pub fn session_lease_id(&self) -> Option<&str> {
        self.session_lease_id.as_deref()
    }

    /// Returns `true` if a request through this gate must be lease-checked.
    pub fn applies_to(&self, presented: &PresentedLease) -> bool {
        self.applies_to_bound(None, presented)
    }

    /// Like [`LeaseGate::applies_to`], for a request that also carries a connection-bound
    /// lease (`bound_lease_id`, from gateway proxy credentials).
    pub fn applies_to_bound(
        &self,
        bound_lease_id: Option<&str>,
        presented: &PresentedLease,
    ) -> bool {
        self.session_lease_id.is_some() || bound_lease_id.is_some() || !presented.is_absent()
    }

    /// Authenticates a lease token presented as gateway proxy credentials and returns its ID.
    ///
    /// The lease must exist and be neither revoked nor expired at `now_ms`. Scopes are not
    /// checked here because a `CONNECT` carries no method or path; every request later sent
    /// on the connection is checked against the lease with [`LeaseGate::authorize_bound`].
    pub fn authenticate(&self, token: &str, now_ms: u64) -> Result<String, LeaseRejection> {
        let lease = match self.ledger.find_lease_by_token(token) {
            Ok(Some(lease)) => lease,
            Ok(None) => return Err(rejection(None, LeaseRejectReason::Unknown)),
            Err(err) => {
                error!(error = %err, "gateway credential lease lookup failed; failing closed");
                return Err(rejection(None, LeaseRejectReason::Unverifiable));
            }
        };
        match lease.status_at(now_ms) {
            LeaseStatus::Active => Ok(lease.id),
            LeaseStatus::Revoked => Err(rejection(Some(&lease.id), LeaseRejectReason::Revoked)),
            LeaseStatus::Expired => Err(rejection(Some(&lease.id), LeaseRejectReason::Expired)),
        }
    }

    /// Checks whether a previously authenticated bound lease (`lease_id`) is still active
    /// in the ledger at `now_ms`. Used before body buffering on inner tunnel requests so a
    /// revoked or expired tunnel cannot force the proxy to buffer request bodies.
    pub fn check_lease_liveness(&self, lease_id: &str, now_ms: u64) -> Result<(), LeaseRejection> {
        let lease = match self.ledger.get_lease(lease_id) {
            Ok(Some(lease)) => lease,
            Ok(None) => return Err(rejection(Some(lease_id), LeaseRejectReason::Unknown)),
            Err(err) => {
                error!(lease_id = %lease_id, error = %err, "bound lease liveness check failed; failing closed");
                return Err(rejection(Some(lease_id), LeaseRejectReason::Unverifiable));
            }
        };
        match lease.status_at(now_ms) {
            LeaseStatus::Active => check_budget(&lease),
            LeaseStatus::Revoked => Err(rejection(Some(&lease.id), LeaseRejectReason::Revoked)),
            LeaseStatus::Expired => Err(rejection(Some(&lease.id), LeaseRejectReason::Expired)),
        }
    }

    /// Checks `meta` against the session lease (if bound) and the presented lease (if any).
    ///
    /// Both must allow the request; neither can widen what the other permits. Returns
    /// `Ok(None)` when no lease applies, `Ok(Some(grant))` naming the most specific lease
    /// that allowed it (the presented one when both apply), and `Err` on any veto,
    /// including ledger failures.
    pub fn authorize(
        &self,
        presented: &PresentedLease,
        meta: &RequestMeta,
        now_ms: u64,
    ) -> Result<Option<LeaseGrant>, LeaseRejection> {
        self.authorize_bound(None, presented, meta, now_ms)
    }

    /// Like [`LeaseGate::authorize`], additionally requiring the connection-bound lease
    /// (`bound_lease_id`, the lease that authenticated a gateway connection) to allow `meta`.
    ///
    /// Every applicable lease is read live from the ledger, so a revocation takes effect on
    /// the next request even inside an already-open tunnel. The most specific lease that
    /// allowed the request is credited: presented, then bound, then session.
    pub fn authorize_bound(
        &self,
        bound_lease_id: Option<&str>,
        presented: &PresentedLease,
        meta: &RequestMeta,
        now_ms: u64,
    ) -> Result<Option<LeaseGrant>, LeaseRejection> {
        self.authorize_with_budget(bound_lease_id, presented, meta, now_ms)
            .map(|grants| grants.map(|grants| grants.primary))
    }

    pub(crate) fn authorize_with_budget(
        &self,
        bound_lease_id: Option<&str>,
        presented: &PresentedLease,
        meta: &RequestMeta,
        now_ms: u64,
    ) -> Result<Option<AuthorizedLeases>, LeaseRejection> {
        if self.applies_to_bound(bound_lease_id, presented)
            && self.accounting_failed.load(Ordering::Acquire)
        {
            return Err(rejection(None, LeaseRejectReason::Unverifiable));
        }
        let mut grants = None;

        for lease_id in [self.session_lease_id.as_deref(), bound_lease_id]
            .into_iter()
            .flatten()
        {
            let lease = match self.ledger.get_lease(lease_id) {
                Ok(Some(lease)) => lease,
                Ok(None) => return Err(rejection(Some(lease_id), LeaseRejectReason::Unknown)),
                Err(err) => {
                    error!(lease_id = %lease_id, error = %err, "bound lease lookup failed; failing closed");
                    return Err(rejection(Some(lease_id), LeaseRejectReason::Unverifiable));
                }
            };
            AuthorizedLeases::include(
                &mut grants,
                evaluate(&lease, meta, now_ms, &self.custom_scopes)?,
                lease.budget.limits.is_limited(),
            );
        }

        match presented {
            PresentedLease::Absent => {}
            PresentedLease::Malformed => {
                return Err(rejection(None, LeaseRejectReason::Malformed));
            }
            PresentedLease::Token(token) => {
                let lease = match self.ledger.find_lease_by_token(token.as_str()) {
                    Ok(Some(lease)) => lease,
                    Ok(None) => return Err(rejection(None, LeaseRejectReason::Unknown)),
                    Err(err) => {
                        error!(error = %err, "presented lease lookup failed; failing closed");
                        return Err(rejection(None, LeaseRejectReason::Unverifiable));
                    }
                };
                AuthorizedLeases::include(
                    &mut grants,
                    evaluate(&lease, meta, now_ms, &self.custom_scopes)?,
                    lease.budget.limits.is_limited(),
                );
            }
        }

        Ok(grants)
    }

    /// Places a hold covering one request against every capped lease in `lease_ids`.
    /// Returns the body to forward in place of `body` when the output limit was clamped.
    /// `Ok(None)` means the request generates nothing and needs no hold.
    pub(crate) fn reserve(
        &self,
        lease_ids: &[String],
        (host, method, path): (&str, &str, &str),
        body: &[u8],
        now_ms: u64,
    ) -> Result<Option<Reservation>, LeaseRejection> {
        let primary = lease_ids.first().map(String::as_str);
        let generation = match classify_request(host, method, path, body) {
            None | Some(RequestClass::Free) => return Ok(None),
            Some(RequestClass::Unbounded) => {
                return Err(rejection(primary, LeaseRejectReason::UnboundedCost));
            }
            Some(RequestClass::Generation(generation)) => generation,
        };
        let quote = generation.quote(&self.prices, body.len());
        let placed = self
            .ledger
            .place_lease_hold(lease_ids, &quote, now_ms)
            .map_err(|err| {
                error!(error = %err, "failed to place lease hold; failing closed");
                rejection(primary, LeaseRejectReason::Unverifiable)
            })?;
        let hold = placed.map_err(|refusal| {
            let (reason, detail) = match refusal.denial {
                HoldDenial::SpendLimit => (
                    LeaseRejectReason::SpendLimitExceeded,
                    Some(
                        "capability lease budget exceeded: this request does not fit in the \
                         remaining dollar budget"
                            .to_owned(),
                    ),
                ),
                HoldDenial::TokenLimit => (
                    LeaseRejectReason::TokenLimitExceeded,
                    Some(
                        "capability lease budget exceeded: this request does not fit in the \
                         remaining token budget"
                            .to_owned(),
                    ),
                ),
                HoldDenial::UnknownModel => (
                    LeaseRejectReason::UnknownModel,
                    Some(match generation.model.as_deref() {
                        Some(model) => format!(
                            "capability lease has a dollar limit and there is no price for model \
                             '{}'; add it under [leases.prices] in hyperion.toml",
                            sanitize_untrusted_line(model, 128)
                        ),
                        None => "capability lease has a dollar limit and no model could be read \
                                 from the request"
                            .to_owned(),
                    }),
                ),
                HoldDenial::TooManyInFlight => (LeaseRejectReason::TooManyInFlight, None),
            };
            LeaseRejection {
                detail,
                ..rejection(Some(&refusal.lease_id), reason)
            }
        })?;
        let rewritten = match hold.output_limit {
            Some(limit) => match generation.rewrite(body, limit) {
                Some(body) => Some(body),
                None => {
                    let _ = self.release(&hold);
                    return Err(rejection(primary, LeaseRejectReason::Unverifiable));
                }
            },
            None => None,
        };
        Ok(Some((Reserved { hold, generation }, rewritten)))
    }

    pub(crate) fn prices(&self) -> &PriceTable {
        &self.prices
    }

    pub(crate) fn ledger(&self) -> &AuditLedger {
        &self.ledger
    }

    pub(crate) fn record_usage(&self, ids: &[String], usage: &LlmUsage) -> std::io::Result<()> {
        let amount = usage.amount_with(&self.prices);
        self.accounted(self.ledger.charge_leases(ids, amount))
    }

    pub(crate) fn settle(&self, hold: &LeaseHold, amount: Amount) -> std::io::Result<()> {
        self.accounted(self.ledger.settle_lease_hold(hold, amount))
    }

    pub(crate) fn release(&self, hold: &LeaseHold) -> std::io::Result<()> {
        self.accounted(self.ledger.release_lease_hold(hold))
    }

    fn accounted(&self, written: Result<(), LedgerError>) -> std::io::Result<()> {
        written.map_err(|err| {
            self.accounting_failed.store(true, Ordering::Release);
            error!(error = %err, "failed to record lease usage; lease authorization disabled");
            std::io::Error::other("lease usage could not be recorded")
        })
    }
}

impl fmt::Debug for LeaseGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LeaseGate")
            .field("session_lease_id", &self.session_lease_id)
            .finish_non_exhaustive()
    }
}

fn evaluate(
    lease: &Lease,
    meta: &RequestMeta,
    now_ms: u64,
    custom_scopes: &BTreeMap<String, CustomLeaseScope>,
) -> Result<LeaseGrant, LeaseRejection> {
    match lease.evaluate_with_scopes(meta, now_ms, custom_scopes) {
        LeaseDecision::Allow { matched_scope } => {
            check_budget(lease)?;
            Ok(LeaseGrant {
                lease_id: lease.id.clone(),
                matched_scope,
            })
        }
        LeaseDecision::Deny { reason } => Err(rejection(Some(&lease.id), reason.into())),
    }
}

fn check_budget(lease: &Lease) -> Result<(), LeaseRejection> {
    let BudgetDecision::Exceeded {
        spent_usd_micros,
        limit_usd_micros,
        ..
    } = lease.budget.decision()
    else {
        return Ok(());
    };
    let reason = if spent_usd_micros == u64::MAX
        || limit_usd_micros.is_some_and(|limit| spent_usd_micros >= limit)
    {
        LeaseRejectReason::SpendLimitExceeded
    } else {
        LeaseRejectReason::TokenLimitExceeded
    };
    Err(rejection(Some(&lease.id), reason))
}

fn rejection(lease_id: Option<&str>, reason: LeaseRejectReason) -> LeaseRejection {
    LeaseRejection {
        lease_id: lease_id.map(ToOwned::to_owned),
        reason,
        detail: None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use http::HeaderValue;
    use hyperion_core::{CapabilityScope, mint_lease};

    use super::*;

    const NOW: u64 = 1_700_000_000_000;

    fn meta(method: &str, host: &str, path: &str) -> RequestMeta {
        RequestMeta {
            method: method.to_owned(),
            host: host.to_owned(),
            path: path.to_owned(),
            headers: BTreeMap::new(),
            body_text: None,
            scheme: Some("https".to_owned()),
            port: Some(443),
        }
    }

    fn gate_with_lease(scopes: Vec<CapabilityScope>) -> (LeaseGate, String, String) {
        let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
        let minted = mint_lease("test", scopes, 60_000, NOW).expect("mint");
        ledger.insert_lease(&minted.lease).expect("insert");
        (
            LeaseGate::new(ledger),
            minted.lease.id,
            minted.token.expose().to_owned(),
        )
    }

    #[test]
    fn take_from_strips_every_lease_header_and_classifies() {
        let mut headers = HeaderMap::new();
        assert!(PresentedLease::take_from(&mut headers).is_absent());

        let token = format!("hyp_lease_{}", "a".repeat(64));
        headers.insert("x-other", HeaderValue::from_static("kept"));
        headers.insert(
            LEASE_HEADER,
            HeaderValue::from_str(&format!("  {token} ")).expect("value"),
        );
        match PresentedLease::take_from(&mut headers) {
            PresentedLease::Token(t) => assert_eq!(t.as_str(), token),
            other => panic!("expected token, got {other:?}"),
        }
        assert!(headers.get(LEASE_HEADER).is_none());
        assert_eq!(
            headers.get("x-other").map(HeaderValue::as_bytes),
            Some(&b"kept"[..])
        );

        // Repeated header is ambiguous: malformed, and every copy is stripped.
        headers.append(LEASE_HEADER, HeaderValue::from_str(&token).expect("value"));
        headers.append(LEASE_HEADER, HeaderValue::from_str(&token).expect("value"));
        assert!(matches!(
            PresentedLease::take_from(&mut headers),
            PresentedLease::Malformed
        ));
        assert!(headers.get_all(LEASE_HEADER).iter().next().is_none());

        for bad in [
            "",
            "Bearer hyp_lease_abc",
            "hyp_lease_",
            "HYP_LEASE_AAAA",
            &format!("hyp_lease_{}", "g".repeat(64)),
            &"x".repeat(MAX_LEASE_HEADER_BYTES + 1),
        ] {
            headers.insert(LEASE_HEADER, HeaderValue::from_str(bad).expect("value"));
            assert!(
                matches!(
                    PresentedLease::take_from(&mut headers),
                    PresentedLease::Malformed
                ),
                "{bad:?} must be malformed"
            );
            assert!(headers.get(LEASE_HEADER).is_none());
        }

        headers.insert(
            LEASE_HEADER,
            HeaderValue::from_bytes(b"hyp_lease_\xff").expect("opaque value"),
        );
        assert!(matches!(
            PresentedLease::take_from(&mut headers),
            PresentedLease::Malformed
        ));

        let dbg = format!("{:?}", PresentedLease::Token(Zeroizing::new(token.clone())));
        assert!(!dbg.contains(&token));
    }

    #[test]
    fn gate_without_any_lease_is_a_no_op() {
        let (gate, _, _) = gate_with_lease(vec![CapabilityScope::GithubRead]);
        let presented = PresentedLease::Absent;
        assert!(!gate.applies_to(&presented));
        assert_eq!(
            gate.authorize(&presented, &meta("POST", "evil.example", "/"), NOW),
            Ok(None)
        );
    }

    #[test]
    fn presented_lease_allows_in_scope_and_rejects_everything_else() {
        let (gate, lease_id, token) = gate_with_lease(vec![CapabilityScope::GithubRead]);
        let presented = PresentedLease::Token(Zeroizing::new(token));
        assert!(gate.applies_to(&presented));

        assert_eq!(
            gate.authorize(
                &presented,
                &meta("GET", "api.github.com", "/repos/a/b"),
                NOW
            ),
            Ok(Some(LeaseGrant {
                lease_id: lease_id.clone(),
                matched_scope: "github:read".to_owned(),
            }))
        );
        let deny = |reason| {
            Err(LeaseRejection {
                lease_id: Some(lease_id.clone()),
                reason,
                detail: None,
            })
        };
        assert_eq!(
            gate.authorize(
                &presented,
                &meta("POST", "api.github.com", "/repos/a/b"),
                NOW
            ),
            deny(LeaseRejectReason::ScopeMismatch)
        );
        assert_eq!(
            gate.authorize(
                &presented,
                &meta("GET", "api.stripe.com", "/v1/charges"),
                NOW
            ),
            deny(LeaseRejectReason::ScopeMismatch)
        );
        assert_eq!(
            gate.authorize(
                &presented,
                &meta("GET", "api.github.com", "/repos/a/b"),
                NOW + 60_000
            ),
            deny(LeaseRejectReason::Expired)
        );

        gate.ledger
            .revoke_lease(&lease_id, NOW + 1)
            .expect("revoke");
        assert_eq!(
            gate.authorize(
                &presented,
                &meta("GET", "api.github.com", "/repos/a/b"),
                NOW + 2
            ),
            deny(LeaseRejectReason::Revoked)
        );
    }

    #[test]
    fn unknown_and_malformed_tokens_fail_closed_without_a_lease_id() {
        let (gate, _, _) = gate_with_lease(vec![CapabilityScope::GithubRead]);
        let req = meta("GET", "api.github.com", "/repos/a/b");
        let unknown =
            PresentedLease::Token(Zeroizing::new(format!("hyp_lease_{}", "0".repeat(64))));
        assert_eq!(
            gate.authorize(&unknown, &req, NOW),
            Err(LeaseRejection {
                lease_id: None,
                reason: LeaseRejectReason::Unknown,
                detail: None,
            })
        );
        assert_eq!(
            gate.authorize(&PresentedLease::Malformed, &req, NOW),
            Err(LeaseRejection {
                lease_id: None,
                reason: LeaseRejectReason::Malformed,
                detail: None,
            })
        );
    }

    #[test]
    fn session_lease_applies_without_a_header_and_cannot_be_widened() {
        let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
        let session =
            mint_lease("run", vec![CapabilityScope::GithubRead], 60_000, NOW).expect("mint");
        let wide =
            mint_lease("wide", vec![CapabilityScope::StripeWrite], 60_000, NOW).expect("mint");
        ledger.insert_lease(&session.lease).expect("insert");
        ledger.insert_lease(&wide.lease).expect("insert");
        let gate = LeaseGate::new(Arc::clone(&ledger)).with_session_lease(&session.lease.id);

        let absent = PresentedLease::Absent;
        assert!(gate.applies_to(&absent));
        let gh = meta("GET", "api.github.com", "/repos/a/b");
        let stripe = meta("POST", "api.stripe.com", "/v1/charges");
        assert_eq!(
            gate.authorize(&absent, &gh, NOW)
                .map(|g| g.map(|g| g.lease_id)),
            Ok(Some(session.lease.id.clone()))
        );
        assert_eq!(
            gate.authorize(&absent, &stripe, NOW).map_err(|r| r.reason),
            Err(LeaseRejectReason::ScopeMismatch)
        );

        // A wider presented lease cannot widen the session lease.
        let wide_token = PresentedLease::Token(Zeroizing::new(wide.token.expose().to_owned()));
        assert_eq!(
            gate.authorize(&wide_token, &stripe, NOW),
            Err(LeaseRejection {
                lease_id: Some(session.lease.id.clone()),
                reason: LeaseRejectReason::ScopeMismatch,
                detail: None,
            })
        );
        // When both allow, the presented (more specific) lease is credited.
        let both =
            mint_lease("both", vec![CapabilityScope::GithubRead], 60_000, NOW).expect("mint");
        ledger.insert_lease(&both.lease).expect("insert");
        let both_token = PresentedLease::Token(Zeroizing::new(both.token.expose().to_owned()));
        assert_eq!(
            gate.authorize(&both_token, &gh, NOW)
                .map(|g| g.map(|g| g.lease_id)),
            Ok(Some(both.lease.id.clone()))
        );

        // A session lease that disappears from the ledger fails closed.
        let orphan = LeaseGate::new(ledger).with_session_lease("lease_missing");
        assert_eq!(gate_reason(&orphan, &gh), Err(LeaseRejectReason::Unknown));
    }

    fn gate_reason(gate: &LeaseGate, req: &RequestMeta) -> Result<(), LeaseRejectReason> {
        gate.authorize(&PresentedLease::Absent, req, NOW)
            .map(|_| ())
            .map_err(|r| r.reason)
    }

    #[test]
    fn rejection_json_is_clean_and_never_contains_tokens() {
        let rejection = LeaseRejection {
            lease_id: Some("lease_abc".to_owned()),
            reason: LeaseRejectReason::ScopeMismatch,
            detail: None,
        };
        let json: serde_json::Value =
            serde_json::from_slice(&rejection.response_json()).expect("json");
        assert_eq!(json["error"], LEASE_DENIED_ERROR);
        assert_eq!(json["reason"], "scope_mismatch");
        assert_eq!(json["lease_id"], "lease_abc");
        assert!(json["message"].as_str().is_some_and(|m| !m.is_empty()));

        let anonymous = LeaseRejection {
            lease_id: None,
            reason: LeaseRejectReason::Unknown,
            detail: None,
        };
        let json: serde_json::Value =
            serde_json::from_slice(&anonymous.response_json()).expect("json");
        assert!(json.get("lease_id").is_none());

        for reason in [
            LeaseRejectReason::Malformed,
            LeaseRejectReason::Unknown,
            LeaseRejectReason::Revoked,
            LeaseRejectReason::Expired,
            LeaseRejectReason::ScopeMismatch,
            LeaseRejectReason::Unverifiable,
        ] {
            let msg = LeaseRejection {
                lease_id: None,
                reason,
                detail: None,
            }
            .audit_message();
            assert_eq!(LeaseRejectReason::from_audit_message(&msg), Some(reason));
        }
        assert_eq!(
            LeaseRejectReason::from_audit_message("request denied"),
            None
        );
    }
}
