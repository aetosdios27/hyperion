use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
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
use tokio::time::Instant;

use crate::error::ProxyError;
use crate::session::SessionStats;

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
    request: DecisionRequest,
    reply: oneshot::Sender<DecisionResponse>,
}

#[derive(Clone, Copy, Debug)]
struct Deadline {
    expires_at_ms: u64,
    instant: Instant,
}

impl Deadline {
    fn expired(self, now_ms: u64) -> bool {
        now_ms.max(current_time_ms()) >= self.expires_at_ms || Instant::now() >= self.instant
    }
}

#[derive(Debug)]
struct PendingEntry {
    tx: Option<oneshot::Sender<DeliveredDecision>>,
    /// Only HTTP escalations can be edited.
    editable: bool,
    destructive: bool,
    deadline: Deadline,
}

/// Header marking a non-HTTP escalation (e.g. `postgres`); such escalations are not editable.
pub const PROTOCOL_HEADER: &str = "x-hyperion-protocol";

/// Coordinates Freeze-and-Escalate requests, pending queues, capability tokens,
/// persistent ledger updates, and live WebSocket broadcasts.
pub struct EscalationCoordinator {
    ledger: Arc<AuditLedger>,
    token_service: Arc<CapabilityTokenService>,
    events_tx: broadcast::Sender<WsServerEvent>,
    stats: Arc<Mutex<SessionStats>>,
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
            stats: Arc::default(),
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

    /// Live totals of every published audit event. The handle outlives the coordinator, so
    /// holding it does not keep the event channel open.
    pub fn session_stats(&self) -> Arc<Mutex<SessionStats>> {
        Arc::clone(&self.stats)
    }

    pub fn publish_audit_event(&self, event: AuditEvent) {
        // Counted before the lossy broadcast. A panic mid-update leaves counters usable.
        self.stats
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .record(&event);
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
        let started_at = Instant::now();
        let created_at_ms = current_time_ms();
        let editable = !req.headers.contains_key(PROTOCOL_HEADER);
        let timeout_secs = req
            .timeout_secs
            .min(hyperion_core::MAX_ESCALATION_TIMEOUT_SECS);
        let expires_at_ms = created_at_ms.saturating_add(timeout_secs * 1_000);
        let deadline = Deadline {
            expires_at_ms,
            instant: started_at + Duration::from_secs(timeout_secs),
        };

        let token = self.token_service.mint(&id, expires_at_ms)?;
        let capability_path = format!("/escalate/{id}?token={token}");

        let (body_preview, body_truncated) = build_body_preview(&req.body);
        let body_truncated = body_truncated || req.approval.body_redacted;

        let mut detail = EscalationDetail {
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

        // Expose the same classification to dashboard clients and the decision gate.
        detail.approval.destructive = detail.is_destructive();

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
                    tx: Some(tx),
                    editable,
                    destructive: detail.is_destructive(),
                    deadline,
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

        let result = self.await_decision(id, deadline, &mut rx).await;
        guard.disarm();
        result
    }

    async fn await_decision(
        &self,
        id: String,
        deadline: Deadline,
        rx: &mut oneshot::Receiver<DeliveredDecision>,
    ) -> Result<FreezeOutcome, ProxyError> {
        let received = tokio::time::timeout_at(deadline.instant, rx).await;
        let pending = self.remove_pending(&id);
        let decided_at_ms = current_time_ms();
        let (status, resolution, reason) = if deadline.expired(decided_at_ms) {
            (
                EscalationStatus::TimedOut,
                FreezeResolution::TimedOut,
                "escalation timed out",
            )
        } else if let Ok(Ok(delivered)) = received
            && pending.is_some()
        {
            return self.deliver_decision(id, delivered, decided_at_ms);
        } else {
            (
                EscalationStatus::Cancelled,
                FreezeResolution::Cancelled,
                "escalation cancelled",
            )
        };
        self.finalize_terminal_status(&id, status, decided_at_ms, Some(reason))?;
        Ok(FreezeOutcome {
            escalation_id: id,
            status,
            resolution,
            decided_at_ms,
            reason: Some(reason.to_owned()),
            remember_session: false,
        })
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

    /// Verifies a single-use capability and waits for the parked request to accept the decision.
    pub async fn decide(
        &self,
        id: &str,
        token: &str,
        req: DecisionRequest,
        now_ms: u64,
    ) -> Result<DecisionResponse, ProxyError> {
        self.submit_decision(id, Some(token), req, now_ms).await
    }

    /// Decides an escalation on behalf of an already-authenticated local operator.
    pub async fn decide_as_operator(
        &self,
        id: &str,
        req: DecisionRequest,
        now_ms: u64,
    ) -> Result<DecisionResponse, ProxyError> {
        self.submit_decision(id, None, req, now_ms).await
    }

    async fn submit_decision(
        &self,
        id: &str,
        token: Option<&str>,
        req: DecisionRequest,
        now_ms: u64,
    ) -> Result<DecisionResponse, ProxyError> {
        let reply = self.queue_decision(id, token, req, now_ms)?;
        match reply.await {
            Ok(response) => Ok(response),
            Err(_) => Err(self.resolution_error(id)),
        }
    }

    fn queue_decision(
        &self,
        id: &str,
        token: Option<&str>,
        req: DecisionRequest,
        now_ms: u64,
    ) -> Result<oneshot::Receiver<DecisionResponse>, ProxyError> {
        validate_decision_request(&req, self.max_edit_body_bytes)?;
        let mut pending = self.pending.lock().map_err(|_| ProxyError::LockPoisoned)?;
        let entry = pending.get_mut(id);
        // Reject unsupported actions before consuming the single-use capability.
        if req.action == DecisionAction::Edit && !entry.as_ref().is_some_and(|entry| entry.editable)
        {
            return Err(ProxyError::InvalidDecision(
                "this escalation cannot be edited; approve or deny it".to_owned(),
            ));
        }
        if req.remember_session && entry.as_ref().is_some_and(|entry| entry.destructive) {
            return Err(ProxyError::InvalidDecision(
                "session approval is disabled for destructive requests".to_owned(),
            ));
        }
        if let Some(token) = token {
            self.token_service.verify_and_consume(token, id, now_ms)?;
        }
        let Some(entry) = entry else {
            drop(pending);
            return Err(self.resolution_error(id));
        };
        if entry.deadline.expired(now_ms) {
            return Err(ProxyError::EscalationAlreadyResolved {
                id: id.to_owned(),
                status: EscalationStatus::TimedOut,
            });
        }
        let Some(tx) = entry.tx.take() else {
            drop(pending);
            return Err(self.resolution_error(id));
        };
        let (reply, response) = oneshot::channel();
        if tx
            .send(DeliveredDecision {
                request: req,
                reply,
            })
            .is_err()
        {
            drop(pending);
            return Err(self.resolution_error(id));
        }
        Ok(response)
    }

    fn resolution_error(&self, id: &str) -> ProxyError {
        match self.get_detail_as_operator(id) {
            Ok(detail) => ProxyError::EscalationAlreadyResolved {
                id: detail.id,
                status: detail.status,
            },
            Err(err) => err,
        }
    }

    /// The parked request commits the outcome after checking the deadline. A decision
    /// queued before expiry can still time out if the receiver isn't scheduled in time.
    fn deliver_decision(
        &self,
        id: String,
        delivered: DeliveredDecision,
        decided_at_ms: u64,
    ) -> Result<FreezeOutcome, ProxyError> {
        let req = delivered.request;
        let (status, resolution) = match req.action {
            DecisionAction::Approve => (EscalationStatus::Approved, FreezeResolution::Approve),
            DecisionAction::Deny => (
                EscalationStatus::Denied,
                FreezeResolution::Deny {
                    reason: req.reason.clone(),
                },
            ),
            DecisionAction::Edit => (
                EscalationStatus::EditedAndApproved,
                FreezeResolution::Edit {
                    headers: req.edited_headers,
                    body: req.edited_body,
                },
            ),
        };

        if !self.finalize_terminal_status(&id, status, decided_at_ms, req.reason.as_deref())? {
            return Err(self.resolution_error(&id));
        }
        let _ = delivered.reply.send(DecisionResponse {
            id: id.clone(),
            status,
            decided_at_ms,
        });
        Ok(FreezeOutcome {
            escalation_id: id,
            status,
            resolution,
            decided_at_ms,
            reason: (req.action == DecisionAction::Deny)
                .then_some(req.reason)
                .flatten(),
            remember_session: req.action != DecisionAction::Deny && req.remember_session,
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
    fn a_lagged_subscriber_cannot_make_session_stats_undercount() {
        let coordinator = EscalationCoordinator::new(
            Arc::new(AuditLedger::open_in_memory().expect("ledger")),
            Arc::new(CapabilityTokenService::generate()),
        );
        let mut events = coordinator.subscribe();
        let published = EVENT_BROADCAST_CAPACITY * 3;
        for _ in 0..published {
            coordinator.publish_audit_event(AuditEvent {
                id: "evt".to_owned(),
                ts_ms: 1,
                method: "GET".to_owned(),
                host: "api.example.com".to_owned(),
                path: "/".to_owned(),
                action: hyperion_core::PolicyAction::Deny,
                rule_id: None,
                ghost_placeholders: Vec::new(),
                status_code: Some(403),
                escalation_id: None,
                escalation_status: None,
                latency_ms: None,
                error: None,
                lease_id: None,
            });
        }
        assert!(matches!(
            events.try_recv(),
            Err(broadcast::error::TryRecvError::Lagged(_))
        ));

        let handle = coordinator.session_stats();
        drop(coordinator);
        let stats = handle.lock().expect("stats");
        assert_eq!(stats.requests, published as u64);
        assert_eq!(stats.denied, published as u64);
    }

    #[tokio::test]
    async fn deadline_rejects_submissions_and_decisions_delivered_too_late() {
        use std::future::{Future, poll_fn};
        use std::task::Poll;

        let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
        let coordinator = EscalationCoordinator::new(
            Arc::clone(&ledger),
            Arc::new(CapabilityTokenService::generate()),
        );
        let request = FreezeRequest {
            approval: Default::default(),
            method: "POST".to_owned(),
            host: "example.com".to_owned(),
            path: "/".to_owned(),
            rule_id: None,
            rule_description: None,
            ghost_placeholders: Vec::new(),
            headers: BTreeMap::new(),
            body: Vec::new(),
            timeout_secs: 1,
        };
        let approve = DecisionRequest {
            action: DecisionAction::Approve,
            edited_headers: None,
            edited_body: None,
            reason: None,
            remember_session: false,
        };
        let mut events = coordinator.subscribe();
        let mut frozen = std::pin::pin!(coordinator.freeze(request));
        // Leave the freeze future unpolled after it registers its pending entry.
        poll_fn(|cx| {
            assert!(matches!(frozen.as_mut().poll(cx), Poll::Pending));
            Poll::Ready(())
        })
        .await;
        let WsServerEvent::EscalationCreated { escalation } = events.try_recv().expect("created")
        else {
            panic!("expected escalation");
        };
        assert!(matches!(
            coordinator
                .decide_as_operator(&escalation.id, approve.clone(), escalation.expires_at_ms)
                .await,
            Err(ProxyError::EscalationAlreadyResolved {
                status: EscalationStatus::TimedOut,
                ..
            })
        ));
        let deadline = coordinator.pending.lock().expect("pending")[&escalation.id].deadline;
        let reply = coordinator
            .queue_decision(&escalation.id, None, approve, current_time_ms())
            .expect("queue before deadline");
        tokio::time::sleep_until(deadline.instant).await;

        let outcome = frozen.await.expect("freeze outcome");
        assert_eq!(outcome.resolution, FreezeResolution::TimedOut);
        assert!(
            reply.await.is_err(),
            "late decision must never receive approval"
        );
        assert_eq!(
            ledger
                .get_escalation(&escalation.id)
                .expect("lookup")
                .expect("row")
                .status,
            EscalationStatus::TimedOut
        );
    }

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

        let fired = Arc::new(AtomicBool::new(false));
        let fired_clone = Arc::clone(&fired);
        let guard = AbandonGuard {
            coordinator: &coord,
            id: id.to_owned(),
            on_abandon: Some(Box::new(move |_| {
                fired_clone.store(true, Ordering::SeqCst);
            })),
        };

        // The parked request commits approval before the guard drops.
        coord
            .finalize_terminal_status(id, EscalationStatus::Approved, now + 10, None)
            .expect("record approval");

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
            coord.queue_decision(id, Some(&token), edit, now + 10),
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
