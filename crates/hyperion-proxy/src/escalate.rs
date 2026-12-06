use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::header::{HeaderName, HeaderValue};
use hyperion_core::{
    ApprovalMetadata, AuditEvent, AuditLedger, CapabilityTokenService, DecisionAction,
    DecisionRequest, DecisionResponse, EVENT_BROADCAST_CAPACITY, EscalationDetail,
    EscalationStatus, EscalationSummary, LedgerError, MAX_BODY_PREVIEW_BYTES,
    MAX_PENDING_ESCALATIONS, MAX_REQUEST_BODY_BYTES, WsServerEvent, is_hop_by_hop_header,
};
use rand::RngCore;
use rand::rngs::OsRng;
use tokio::sync::{broadcast, oneshot};

use crate::error::ProxyError;

const MAX_EDIT_HEADERS: usize = 256;
const MAX_EDIT_HEADER_VALUE_BYTES: usize = 8_192;
const MAX_DECISION_REASON_BYTES: usize = 2_048;

/// Input to [`EscalationCoordinator::freeze`].
///
/// Must contain only pre-substitution headers and body (placeholder names, never real secrets).
#[derive(Debug, Clone)]
pub struct FreezeRequest {
    pub approval: ApprovalMetadata,
    pub method: String,
    pub host: String,
    pub path: String,
    pub rule_id: Option<String>,
    pub rule_description: Option<String>,
    pub ghost_placeholders: Vec<String>,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub timeout_secs: u64,
}

/// Decision delivered from the control plane to a parked request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FreezeDecision {
    Approve,
    Edit {
        headers: Option<BTreeMap<String, String>>,
        body: Option<String>,
    },
    Deny {
        reason: Option<String>,
    },
}

/// Final resolution of a frozen request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FreezeResolution {
    Approve,
    Edit {
        headers: Option<BTreeMap<String, String>>,
        body: Option<String>,
    },
    Deny {
        reason: Option<String>,
    },
    TimedOut,
    Cancelled,
}

/// Outcome returned by [`EscalationCoordinator::freeze`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreezeOutcome {
    pub escalation_id: String,
    pub status: EscalationStatus,
    pub resolution: FreezeResolution,
    pub decided_at_ms: u64,
    pub reason: Option<String>,
    pub remember_session: bool,
}

impl FreezeOutcome {
    pub const fn is_allowed(&self) -> bool {
        matches!(
            self.resolution,
            FreezeResolution::Approve | FreezeResolution::Edit { .. }
        )
    }
}

#[derive(Debug)]
struct DeliveredDecision {
    decision: FreezeDecision,
    remember_session: bool,
}

#[derive(Debug)]
struct PendingEntry {
    tx: oneshot::Sender<DeliveredDecision>,
    /// Only HTTP escalations can be edited. Non-HTTP protocols (SQL) cannot forward an edited
    /// payload, so an Edit decision is rejected before it consumes a token or touches the ledger.
    editable: bool,
    destructive: bool,
}

/// Header marking a non-HTTP escalation (e.g. `postgres`); such escalations are not editable.
pub const PROTOCOL_HEADER: &str = "x-hyperion-protocol";

/// Coordinates Freeze-and-Escalate requests, pending queues, capability tokens,
/// persistent ledger updates, and live WebSocket broadcasts.
pub struct EscalationCoordinator {
    ledger: Arc<AuditLedger>,
    token_service: Arc<CapabilityTokenService>,
    events_tx: broadcast::Sender<WsServerEvent>,
    pending: Mutex<HashMap<String, PendingEntry>>,
    max_pending: usize,
    max_edit_body_bytes: usize,
}

impl EscalationCoordinator {
    pub fn new(ledger: Arc<AuditLedger>, token_service: Arc<CapabilityTokenService>) -> Self {
        Self::with_limits(
            ledger,
            token_service,
            MAX_PENDING_ESCALATIONS,
            MAX_REQUEST_BODY_BYTES,
        )
    }

    pub fn with_limits(
        ledger: Arc<AuditLedger>,
        token_service: Arc<CapabilityTokenService>,
        max_pending: usize,
        max_edit_body_bytes: usize,
    ) -> Self {
        let (events_tx, _) = broadcast::channel(EVENT_BROADCAST_CAPACITY);
        Self {
            ledger,
            token_service,
            events_tx,
            pending: Mutex::new(HashMap::new()),
            max_pending: max_pending.max(1),
            max_edit_body_bytes: max_edit_body_bytes.max(1),
        }
    }

    pub fn ledger(&self) -> &Arc<AuditLedger> {
        &self.ledger
    }

    pub fn token_service(&self) -> &Arc<CapabilityTokenService> {
        &self.token_service
    }

    pub fn subscribe(&self) -> broadcast::Receiver<WsServerEvent> {
        self.events_tx.subscribe()
    }

    pub fn publish_audit_event(&self, event: AuditEvent) {
        let _ = self.events_tx.send(WsServerEvent::AuditEvent { event });
    }

    pub fn pending_count(&self) -> usize {
        self.pending.lock().map(|guard| guard.len()).unwrap_or(0)
    }

    /// `true` while escalation `id` still awaits a decision (`false` on a poisoned lock).
    pub fn is_pending(&self, id: &str) -> bool {
        self.pending
            .lock()
            .is_ok_and(|guard| guard.contains_key(id))
    }

    /// Cancels all currently parked escalations by dropping their senders.
    pub fn cancel_all_pending(&self) {
        if let Ok(mut guard) = self.pending.lock() {
            guard.clear();
        }
    }

    /// Parks a request until an operator approves, edits, or denies it, or until timeout/shutdown.
    pub async fn freeze(&self, req: FreezeRequest) -> Result<FreezeOutcome, ProxyError> {
        self.freeze_with_abandon_hook(req, None).await
    }

    /// Like [`Self::freeze`], but if the returned future is dropped before resolving (for
    /// example because the agent's connection closed while the request was parked), the
    /// escalation is still finalized as `Cancelled`, its pending slot is released, and
    /// `on_abandon` is invoked with the escalation id so the caller can audit the outcome.
    /// Once cancelled, the capability link can no longer approve the request.
    pub async fn freeze_with_abandon_hook(
        &self,
        req: FreezeRequest,
        on_abandon: Option<AbandonHook>,
    ) -> Result<FreezeOutcome, ProxyError> {
        let id = generate_id("esc");
        let created_at_ms = current_time_ms();
        let editable = !req.headers.contains_key(PROTOCOL_HEADER);
        let timeout_ms = req.timeout_secs.saturating_mul(1_000);
        let expires_at_ms = created_at_ms.saturating_add(timeout_ms);

        let token = self.token_service.mint(&id, expires_at_ms)?;
        let capability_path = format!("/escalate/{id}?token={token}");

        let (body_preview, body_truncated) = build_body_preview(&req.body);
        let body_truncated = body_truncated || req.approval.body_redacted;

        let detail = EscalationDetail {
            approval: req.approval,
            id: id.clone(),
            created_at_ms,
            expires_at_ms,
            status: EscalationStatus::Pending,
            method: req.method.clone(),
            host: req.host.clone(),
            path: req.path.clone(),
            rule_id: req.rule_id.clone(),
            rule_description: req.rule_description.clone(),
            ghost_placeholders: req.ghost_placeholders.clone(),
            headers: req.headers,
            body_preview,
            body_truncated,
            decided_at_ms: None,
            decision_reason: None,
        };

        let summary = EscalationSummary {
            id: id.clone(),
            created_at_ms,
            expires_at_ms,
            method: req.method,
            host: req.host,
            path: req.path,
            rule_id: req.rule_id,
            rule_description: req.rule_description,
            ghost_placeholders: req.ghost_placeholders,
            status: EscalationStatus::Pending,
            capability_path: Some(capability_path.clone()),
        };

        let (tx, mut rx) = oneshot::channel::<DeliveredDecision>();

        {
            let mut guard = self.pending.lock().map_err(|_| ProxyError::LockPoisoned)?;
            if guard.len() >= self.max_pending {
                return Err(ProxyError::EscalationQueueFull {
                    max: self.max_pending,
                });
            }
            guard.insert(
                id.clone(),
                PendingEntry {
                    tx,
                    editable,
                    destructive: detail.is_destructive(),
                },
            );
        }

        if let Err(err) = self
            .ledger
            .upsert_escalation(&detail, Some(&capability_path))
        {
            if let Ok(mut guard) = self.pending.lock() {
                guard.remove(&id);
            }
            return Err(ProxyError::Ledger(err));
        }

        let _ = self.events_tx.send(WsServerEvent::EscalationCreated {
            escalation: summary,
        });

        // From here on, dropping this future (client disconnect, shutdown) must not leave the
        // escalation pending forever with a live approval link and a leaked pending slot.
        let mut guard = AbandonGuard {
            coordinator: self,
            id: id.clone(),
            on_abandon,
        };

        let wait_duration = Duration::from_secs(req.timeout_secs);
        let result = self.await_decision(id, wait_duration, &mut rx).await;
        guard.disarm();
        result
    }

    async fn await_decision(
        &self,
        id: String,
        wait_duration: Duration,
        rx: &mut oneshot::Receiver<DeliveredDecision>,
    ) -> Result<FreezeOutcome, ProxyError> {
        match tokio::time::timeout(wait_duration, &mut *rx).await {
            Ok(Ok(delivered)) => Ok(outcome_from_decision(id, delivered, current_time_ms())),
            Ok(Err(_closed)) => {
                self.remove_pending(&id);
                let decided_at_ms = current_time_ms();
                let reason = Some("escalation cancelled".to_owned());
                self.finalize_terminal_status(
                    &id,
                    EscalationStatus::Cancelled,
                    decided_at_ms,
                    reason.as_deref(),
                )?;
                Ok(FreezeOutcome {
                    escalation_id: id,
                    status: EscalationStatus::Cancelled,
                    resolution: FreezeResolution::Cancelled,
                    decided_at_ms,
                    reason,
                    remember_session: false,
                })
            }
            Err(_elapsed) => {
                let removed = self.remove_pending(&id);
                if removed.is_none() {
                    // `decide()` raced with the timeout and already took the sender.
                    if let Ok(delivered) = rx.try_recv() {
                        return Ok(outcome_from_decision(id, delivered, current_time_ms()));
                    }
                }
                let decided_at_ms = current_time_ms();
                let reason = Some("escalation timed out".to_owned());
                self.finalize_terminal_status(
                    &id,
                    EscalationStatus::TimedOut,
                    decided_at_ms,
                    reason.as_deref(),
                )?;
                Ok(FreezeOutcome {
                    escalation_id: id,
                    status: EscalationStatus::TimedOut,
                    resolution: FreezeResolution::TimedOut,
                    decided_at_ms,
                    reason,
                    remember_session: false,
                })
            }
        }
    }

    /// Fetches escalation details after verifying a capability token (non-consuming).
    pub fn get_detail(
        &self,
        id: &str,
        token: &str,
        now_ms: u64,
    ) -> Result<EscalationDetail, ProxyError> {
        self.token_service.verify_view(token, id, now_ms)?;
        self.get_detail_as_operator(id)
    }

    /// Fetches escalation details for an already-authenticated local operator.
    pub fn get_detail_as_operator(&self, id: &str) -> Result<EscalationDetail, ProxyError> {
        self.ledger
            .get_escalation(id)?
            .ok_or_else(|| ProxyError::EscalationNotFound(id.to_owned()))
    }

    /// Verifies and consumes a single-use capability token, validates any edit payload,
    /// atomically transitions the escalation state, and resumes the parked request.
    pub fn decide(
        &self,
        id: &str,
        token: &str,
        req: DecisionRequest,
        now_ms: u64,
    ) -> Result<DecisionResponse, ProxyError> {
        // Reject an unsupported Edit before consuming the single-use capability.
        self.reject_unsupported_edit(id, &req)?;
        // Single-use HMAC verification and nonce consumption.
        self.token_service.verify_and_consume(token, id, now_ms)?;
        self.decide_verified(id, req, now_ms)
    }

    /// Decides an escalation on behalf of an already-authenticated local operator.
    pub fn decide_as_operator(
        &self,
        id: &str,
        req: DecisionRequest,
        now_ms: u64,
    ) -> Result<DecisionResponse, ProxyError> {
        self.decide_verified(id, req, now_ms)
    }

    fn reject_unsupported_edit(&self, id: &str, req: &DecisionRequest) -> Result<(), ProxyError> {
        if req.action != DecisionAction::Edit {
            return Ok(());
        }
        let editable = self
            .pending
            .lock()
            .ok()
            .and_then(|guard| guard.get(id).map(|entry| entry.editable))
            // No live pending entry (timed out, cancelled, or unknown): there is nothing an
            // edit could apply to, so refuse before the capability is consumed.
            .unwrap_or(false);
        if editable {
            Ok(())
        } else {
            Err(ProxyError::InvalidDecision(
                "this escalation cannot be edited; approve or deny it".to_owned(),
            ))
        }
    }

    fn decide_verified(
        &self,
        id: &str,
        req: DecisionRequest,
        now_ms: u64,
    ) -> Result<DecisionResponse, ProxyError> {
        // Validate decision payload bounds before mutating ledger state.
        validate_decision_request(&req, self.max_edit_body_bytes)?;
        self.reject_unsupported_edit(id, &req)?;

        // All decision surfaces share this restriction. An approval can resume this
        // request once, but cannot grant a destructive session bypass.
        let remember = req.remember_session
            && self
                .pending
                .lock()
                .map_err(|_| ProxyError::LockPoisoned)?
                .get(id)
                .is_some_and(|entry| !entry.destructive);
        let (new_status, decision, remember_session) = match req.action {
            DecisionAction::Approve => (
                EscalationStatus::Approved,
                FreezeDecision::Approve,
                remember,
            ),
            DecisionAction::Deny => (
                EscalationStatus::Denied,
                FreezeDecision::Deny {
                    reason: req.reason.clone(),
                },
                false,
            ),
            DecisionAction::Edit => (
                EscalationStatus::EditedAndApproved,
                FreezeDecision::Edit {
                    headers: req.edited_headers,
                    body: req.edited_body,
                },
                remember,
            ),
        };

        self.ledger
            .update_escalation_status(id, new_status, now_ms, req.reason.as_deref())
            .map_err(|err| match err {
                LedgerError::EscalationNotFound(missing) => ProxyError::EscalationNotFound(missing),
                LedgerError::InvalidTransition { id, current, .. } => {
                    ProxyError::EscalationAlreadyResolved {
                        id,
                        status: current,
                    }
                }
                other => ProxyError::Ledger(other),
            })?;

        if let Some(entry) = self.remove_pending(id) {
            let _ = entry.tx.send(DeliveredDecision {
                decision,
                remember_session,
            });
        }

        let _ = self.events_tx.send(WsServerEvent::EscalationResolved {
            id: id.to_owned(),
            status: new_status,
            decided_at_ms: now_ms,
            reason: req.reason,
        });

        Ok(DecisionResponse {
            id: id.to_owned(),
            status: new_status,
            decided_at_ms: now_ms,
        })
    }

    fn remove_pending(&self, id: &str) -> Option<PendingEntry> {
        self.pending
            .lock()
            .ok()
            .and_then(|mut guard| guard.remove(id))
    }

    fn finalize_terminal_status(
        &self,
        id: &str,
        status: EscalationStatus,
        decided_at_ms: u64,
        reason: Option<&str>,
    ) -> Result<bool, ProxyError> {
        match self
            .ledger
            .update_escalation_status(id, status, decided_at_ms, reason)
        {
            Ok(()) => {
                let _ = self.events_tx.send(WsServerEvent::EscalationResolved {
                    id: id.to_owned(),
                    status,
                    decided_at_ms,
                    reason: reason.map(ToOwned::to_owned),
                });
                Ok(true)
            }
            Err(LedgerError::InvalidTransition { .. }) => Ok(false),
            Err(err) => Err(ProxyError::Ledger(err)),
        }
    }
}

/// Callback invoked with the escalation id when a parked request's future is dropped
/// before the escalation resolved.
pub type AbandonHook = Box<dyn FnOnce(&str) + Send>;

/// Reason recorded when a parked request is abandoned before a decision arrives.
pub const ABANDONED_REASON: &str = "client disconnected before escalation was decided";

/// Finalizes an escalation as `Cancelled` if the owning `freeze` future is dropped while
/// still waiting on a decision.
struct AbandonGuard<'a> {
    coordinator: &'a EscalationCoordinator,
    id: String,
    on_abandon: Option<AbandonHook>,
}

impl AbandonGuard<'_> {
    fn disarm(&mut self) {
        self.on_abandon = None;
        self.id.clear();
    }
}

impl Drop for AbandonGuard<'_> {
    fn drop(&mut self) {
        if self.id.is_empty() {
            return;
        }
        self.coordinator.remove_pending(&self.id);
        let transitioned = match self.coordinator.finalize_terminal_status(
            &self.id,
            EscalationStatus::Cancelled,
            current_time_ms(),
            Some(ABANDONED_REASON),
        ) {
            Ok(changed) => changed,
            Err(err) => {
                tracing::error!(escalation_id = %self.id, error = %err, "failed to finalize abandoned escalation");
                false
            }
        };
        if transitioned && let Some(hook) = self.on_abandon.take() {
            hook(&self.id);
        }
    }
}

fn outcome_from_decision(
    escalation_id: String,
    delivered: DeliveredDecision,
    decided_at_ms: u64,
) -> FreezeOutcome {
    match delivered.decision {
        FreezeDecision::Approve => FreezeOutcome {
            escalation_id,
            status: EscalationStatus::Approved,
            resolution: FreezeResolution::Approve,
            decided_at_ms,
            reason: None,
            remember_session: delivered.remember_session,
        },
        FreezeDecision::Edit { headers, body } => FreezeOutcome {
            escalation_id,
            status: EscalationStatus::EditedAndApproved,
            resolution: FreezeResolution::Edit { headers, body },
            decided_at_ms,
            reason: None,
            remember_session: delivered.remember_session,
        },
        FreezeDecision::Deny { reason } => FreezeOutcome {
            escalation_id,
            status: EscalationStatus::Denied,
            resolution: FreezeResolution::Deny {
                reason: reason.clone(),
            },
            decided_at_ms,
            reason,
            remember_session: false,
        },
    }
}

fn validate_decision_request(
    req: &DecisionRequest,
    max_edit_body_bytes: usize,
) -> Result<(), ProxyError> {
    if let Some(reason) = &req.reason
        && reason.len() > MAX_DECISION_REASON_BYTES
    {
        return Err(ProxyError::InvalidDecision(format!(
            "decision reason exceeds maximum length of {MAX_DECISION_REASON_BYTES} bytes"
        )));
    }

    if req.action == DecisionAction::Edit {
        if req.edited_headers.is_none() && req.edited_body.is_none() {
            return Err(ProxyError::InvalidDecision(
                "edit decision must include edited_headers or edited_body".to_owned(),
            ));
        }

        if let Some(headers) = &req.edited_headers {
            if headers.len() > MAX_EDIT_HEADERS {
                return Err(ProxyError::InvalidDecision(format!(
                    "edited_headers exceeds maximum of {MAX_EDIT_HEADERS} entries"
                )));
            }
            for (name, value) in headers {
                if name.trim().is_empty() || HeaderName::from_bytes(name.as_bytes()).is_err() {
                    return Err(ProxyError::InvalidDecision(format!(
                        "invalid header name '{name}'"
                    )));
                }
                if is_hop_by_hop_header(name) {
                    return Err(ProxyError::InvalidDecision(format!(
                        "hop-by-hop header '{name}' cannot be edited"
                    )));
                }
                if value.len() > MAX_EDIT_HEADER_VALUE_BYTES {
                    return Err(ProxyError::InvalidDecision(format!(
                        "header '{name}' value exceeds maximum length of {MAX_EDIT_HEADER_VALUE_BYTES} bytes"
                    )));
                }
                if HeaderValue::from_str(value).is_err() {
                    return Err(ProxyError::InvalidDecision(format!(
                        "invalid header value for '{name}'"
                    )));
                }
            }
        }

        if let Some(body) = &req.edited_body
            && body.len() > max_edit_body_bytes
        {
            return Err(ProxyError::InvalidDecision(format!(
                "edited_body size {} exceeds maximum of {max_edit_body_bytes} bytes",
                body.len()
            )));
        }
    }

    Ok(())
}

fn build_body_preview(body: &[u8]) -> (Option<String>, bool) {
    if body.is_empty() {
        return (None, false);
    }

    match std::str::from_utf8(body) {
        Ok(text) => {
            if text.len() <= MAX_BODY_PREVIEW_BYTES {
                (Some(text.to_owned()), false)
            } else {
                let mut end = MAX_BODY_PREVIEW_BYTES;
                while end > 0 && !text.is_char_boundary(end) {
                    end -= 1;
                }
                (Some(text[..end].to_owned()), true)
            }
        }
        Err(_) => (
            Some(format!("<non-UTF-8 binary body: {} bytes>", body.len())),
            true,
        ),
    }
}

pub(crate) fn current_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub(crate) fn generate_id(prefix: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    let mut out = String::with_capacity(prefix.len() + 1 + 32);
    out.push_str(prefix);
    out.push('_');
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use hyperion_core::{AuditLedger, CapabilityTokenService, DecisionAction, DecisionRequest};

    use super::*;

    #[test]
    fn abandon_guard_does_not_fire_hook_after_escalation_already_approved() {
        let ledger = Arc::new(AuditLedger::open_in_memory().expect("in-memory ledger"));
        let tokens = Arc::new(CapabilityTokenService::generate());
        let coord = EscalationCoordinator::new(Arc::clone(&ledger), Arc::clone(&tokens));

        let id = "esc_race_test";
        let now = current_time_ms();
        let exp = now + 60_000;
        let detail = EscalationDetail {
            approval: Default::default(),
            id: id.to_owned(),
            created_at_ms: now,
            expires_at_ms: exp,
            status: EscalationStatus::Pending,
            method: "POST".to_owned(),
            host: "api.example.com".to_owned(),
            path: "/v1/charges".to_owned(),
            rule_id: Some("freeze-charges".to_owned()),
            rule_description: None,
            ghost_placeholders: vec![],
            headers: BTreeMap::new(),
            body_preview: None,
            body_truncated: false,
            decided_at_ms: None,
            decision_reason: None,
        };
        ledger.upsert_escalation(&detail, None).expect("upsert");
        let token = tokens.mint(id, exp).expect("mint");

        let fired = Arc::new(AtomicBool::new(false));
        let fired_clone = Arc::clone(&fired);
        let guard = AbandonGuard {
            coordinator: &coord,
            id: id.to_owned(),
            on_abandon: Some(Box::new(move |_| {
                fired_clone.store(true, Ordering::SeqCst);
            })),
        };

        // Operator approves before the guard drops (simulating disconnect right after decide).
        coord
            .decide(
                id,
                &token,
                DecisionRequest {
                    action: DecisionAction::Approve,
                    edited_headers: None,
                    edited_body: None,
                    reason: None,
                    remember_session: false,
                },
                now + 10,
            )
            .expect("decide approve");

        drop(guard);

        assert!(
            !fired.load(Ordering::SeqCst),
            "on_abandon hook must not run if escalation already transitioned to Approved"
        );
        let stored = ledger
            .get_escalation(id)
            .expect("get")
            .expect("escalation exists");
        assert_eq!(stored.status, EscalationStatus::Approved);
    }

    #[test]
    fn edit_without_a_live_pending_entry_is_refused_before_the_token_is_consumed() {
        let ledger = Arc::new(AuditLedger::open_in_memory().expect("in-memory ledger"));
        let tokens = Arc::new(CapabilityTokenService::generate());
        let coord = EscalationCoordinator::new(Arc::clone(&ledger), Arc::clone(&tokens));
        let id = "esc_timed_out_edit";
        let now = current_time_ms();
        let exp = now + 60_000;
        // Ledger row exists, but no parked request (e.g. removed by timeout before its status
        // was persisted).
        ledger
            .upsert_escalation(
                &EscalationDetail {
                    approval: Default::default(),
                    id: id.to_owned(),
                    created_at_ms: now,
                    expires_at_ms: exp,
                    status: EscalationStatus::Pending,
                    method: "POST".to_owned(),
                    host: "api.example.com".to_owned(),
                    path: "/v1/charges".to_owned(),
                    rule_id: None,
                    rule_description: None,
                    ghost_placeholders: vec![],
                    headers: BTreeMap::new(),
                    body_preview: None,
                    body_truncated: false,
                    decided_at_ms: None,
                    decision_reason: None,
                },
                None,
            )
            .expect("upsert");
        let token = tokens.mint(id, exp).expect("mint");
        let edit = DecisionRequest {
            action: DecisionAction::Edit,
            edited_headers: None,
            edited_body: Some("{}".to_owned()),
            reason: None,
            remember_session: false,
        };
        assert!(matches!(
            coord.decide(id, &token, edit, now + 10),
            Err(ProxyError::InvalidDecision(_))
        ));
        assert_eq!(
            ledger.get_escalation(id).expect("get").expect("row").status,
            EscalationStatus::Pending,
            "no EditedAndApproved is recorded"
        );
        // The capability was not consumed by the refused Edit.
        assert!(tokens.verify_and_consume(&token, id, now + 20).is_ok());
    }
}
