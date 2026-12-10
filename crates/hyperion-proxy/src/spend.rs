use std::sync::Arc;

use http::StatusCode;
use http_body::Body as _;
use http_body_util::{BodyExt, StreamBody};
use hudsucker::Body;
use hyperion_core::{
    Amount, AuditEvent, Generation, LeaseHold, LlmUsage, LlmUsageInspector, PolicyAction,
    Settlement, settlement,
};
use tokio::task::JoinHandle;
use tracing::error;

use crate::escalate::EscalationCoordinator;
use crate::lease::{LEASE_AUDIT_RULE_ID, LeaseGate};

/// A hold placed for one forwarded request.
pub(crate) struct Reserved {
    pub hold: LeaseHold,
    pub generation: Box<Generation>,
}

/// Where a metered request's cost is recorded. A reservation is resolved exactly once:
/// by the response meter, an upstream error, or, if the request is abandoned, by `Drop`,
/// which captures the whole hold.
pub(crate) struct LeaseAccount {
    gate: LeaseGate,
    coordinator: Arc<EscalationCoordinator>,
    lease_ids: Vec<String>,
    reserved: Option<Reserved>,
    /// The audit row written if the provider reports more than was held.
    overage: AuditEvent,
}

impl LeaseAccount {
    pub(crate) fn new(
        gate: LeaseGate,
        coordinator: Arc<EscalationCoordinator>,
        lease_ids: Vec<String>,
        reserved: Option<Reserved>,
        request_id: &str,
        ts_ms: u64,
        (method, host, path): (&str, &str, &str),
    ) -> Self {
        Self {
            gate,
            coordinator,
            overage: AuditEvent {
                id: format!("{request_id}-overage"),
                ts_ms,
                method: method.to_owned(),
                host: host.to_owned(),
                path: path.to_owned(),
                action: PolicyAction::Allow,
                rule_id: Some(LEASE_AUDIT_RULE_ID.to_owned()),
                ghost_placeholders: Vec::new(),
                status_code: None,
                escalation_id: None,
                escalation_status: None,
                latency_ms: None,
                error: None,
                lease_id: lease_ids.first().cloned(),
            },
            lease_ids,
            reserved,
        }
    }

    /// The output limit written into the forwarded body, if it was clamped.
    pub(crate) fn output_limit(&self) -> Option<u64> {
        self.reserved.as_ref()?.hold.output_limit
    }

    /// Records the end of the request. `rejected` means the provider refused it before
    /// generating anything.
    pub(crate) fn close(
        mut self,
        usage: Option<LlmUsage>,
        is_final: bool,
        rejected: bool,
    ) -> Option<JoinHandle<std::io::Result<()>>> {
        self.resolve(usage, is_final, rejected)
    }

    fn resolve(
        &mut self,
        usage: Option<LlmUsage>,
        is_final: bool,
        rejected: bool,
    ) -> Option<JoinHandle<std::io::Result<()>>> {
        let lease_ids = std::mem::take(&mut self.lease_ids);
        let reserved = self.reserved.take();
        if lease_ids.is_empty() || (reserved.is_none() && usage.is_none()) {
            return None;
        }
        let gate = self.gate.clone();
        let coordinator = Arc::clone(&self.coordinator);
        let overage = self.overage.clone();
        let write = move || {
            let Some(Reserved { hold, generation }) = reserved else {
                return match usage {
                    Some(usage) => gate.record_usage(&lease_ids, &usage),
                    None => Ok(()),
                };
            };
            let observed = usage.map(|usage| generation.charge(gate.prices(), &usage));
            match settlement(hold.amount, observed, is_final, rejected) {
                Settlement::Release => gate.release(&hold),
                Settlement::Charge(amount) => {
                    gate.settle(&hold, amount)?;
                    if amount.max(hold.amount) != hold.amount {
                        record_overage(&gate, &coordinator, overage, hold.amount, amount);
                    }
                    Ok(())
                }
            }
        };
        if tokio::runtime::Handle::try_current().is_ok() {
            Some(tokio::task::spawn_blocking(write))
        } else {
            // A failure is logged and disables lease authorization; the hold stays.
            let _ = write();
            None
        }
    }
}

fn record_overage(
    gate: &LeaseGate,
    coordinator: &EscalationCoordinator,
    mut event: AuditEvent,
    held: Amount,
    charged: Amount,
) {
    event.error = Some(format!(
        "capability lease hold exceeded: held {} tokens / {} micro-dollars, \
         charged {} tokens / {} micro-dollars",
        held.tokens, held.usd_micros, charged.tokens, charged.usd_micros
    ));
    if let Err(err) = gate.ledger().record_audit_event(&event) {
        error!(error = %err, "failed to record lease overage in ledger");
    }
    coordinator.publish_audit_event(event);
}

impl Drop for LeaseAccount {
    fn drop(&mut self) {
        // Never free: an abandoned request may already be generating.
        if self.reserved.is_some() {
            drop(self.resolve(None, false, false));
        }
    }
}

/// Observes the upstream body before secret redaction and keeps only bounded
/// parsing state. Every completed response commits its charge before delivery
/// completes. A dropped stream is charged its whole hold.
pub(crate) struct ResponseMeter {
    inspector: Option<LlmUsageInspector>,
    account: Option<LeaseAccount>,
    status: StatusCode,
}

impl ResponseMeter {
    pub(crate) fn new(
        inspector: Option<LlmUsageInspector>,
        account: LeaseAccount,
        status: StatusCode,
    ) -> Self {
        Self {
            inspector,
            account: Some(account),
            status,
        }
    }

    fn push(&mut self, data: &[u8]) {
        if let Some(inspector) = self.inspector.as_mut() {
            inspector.push(data);
        }
    }

    fn commit(&mut self, complete: bool) -> Option<JoinHandle<std::io::Result<()>>> {
        let account = self.account.take()?;
        let (usage, is_final) = self
            .inspector
            .take()
            .map_or((None, false), |inspector| inspector.finish_report(complete));
        // Any error status means the provider refused before generating; once a success
        // status is sent, a failure mid-stream still captures the hold.
        account.close(usage, is_final, !self.status.is_success())
    }

    async fn finish(&mut self, complete: bool) -> std::io::Result<()> {
        match self.commit(complete) {
            Some(task) => task.await.map_err(std::io::Error::other)?,
            None => Ok(()),
        }
    }

    pub(crate) async fn record(mut self, data: &[u8]) -> std::io::Result<()> {
        self.push(data);
        self.finish(true).await
    }

    pub(crate) fn wrap(self, body: Body) -> Body {
        // An empty body may never be polled, so settle it now rather than as abandoned.
        let mut meter = self;
        if body.is_end_stream() {
            drop(meter.commit(true));
        }
        let frames = futures_util::stream::unfold(Some((meter, body)), |state| async move {
            let (mut meter, mut body) = state?;
            let frame = body.frame().await;
            if let Some(Ok(frame)) = &frame
                && let Some(data) = frame.data_ref()
            {
                meter.push(data);
            }

            // Fixed-length bodies can reach end-of-stream on the last data frame.
            // Commit before releasing that frame as the consumer may never poll EOF.
            let complete = frame.is_none() || body.is_end_stream();
            if (complete || matches!(frame, Some(Err(_))))
                && let Err(err) = meter
                    .finish(complete && !matches!(frame, Some(Err(_))))
                    .await
            {
                return Some((Err(err.into()), None));
            }
            frame.map(|frame| (frame, Some((meter, body))))
        });
        Body::from(StreamBody::new(frames))
    }
}

impl Drop for ResponseMeter {
    fn drop(&mut self) {
        // A disconnected consumer cannot wait for the write.
        drop(self.commit(false));
    }
}

/// Chat Completions omits usage from SSE by default. Enable it for capped leases
/// and leave any other stream options intact.
pub(crate) fn enable_openai_stream_usage(body: &[u8]) -> Option<Vec<u8>> {
    let mut payload = serde_json::from_slice::<serde_json::Value>(body).ok()?;
    if payload["stream"].as_bool() != Some(true) {
        return None;
    }
    let options = payload
        .as_object_mut()?
        .entry("stream_options")
        .or_insert_with(|| serde_json::json!({}));
    if options.is_null() {
        *options = serde_json::json!({});
    }
    let options = options.as_object_mut()?;
    if options
        .get("include_usage")
        .and_then(serde_json::Value::as_bool)
        == Some(true)
    {
        return None;
    }
    options.insert("include_usage".to_owned(), serde_json::Value::Bool(true));
    serde_json::to_vec(&payload).ok()
}
