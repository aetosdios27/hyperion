use http_body::Body as _;
use http_body_util::{BodyExt, StreamBody};
use hudsucker::Body;
use hyperion_core::{LeaseBudgetHold, LlmUsageInspector};
use tokio::task::JoinHandle;

use crate::lease::LeaseGate;

/// Observes the upstream body before secret redaction and keeps only bounded
/// parsing state. Every completed response commits its charge before delivery
/// completes. A dropped stream can still contribute usage from complete events.
pub(crate) struct ResponseMeter {
    inspector: Option<LlmUsageInspector>,
    gate: LeaseGate,
    lease_ids: Vec<String>,
    /// Released only once this response's charge is committed.
    budget_hold: Option<LeaseBudgetHold>,
}

impl ResponseMeter {
    pub(crate) fn new(
        inspector: LlmUsageInspector,
        gate: LeaseGate,
        lease_ids: Vec<String>,
        budget_hold: Option<LeaseBudgetHold>,
    ) -> Self {
        Self {
            inspector: Some(inspector),
            gate,
            lease_ids,
            budget_hold,
        }
    }

    fn push(&mut self, data: &[u8]) {
        if let Some(inspector) = self.inspector.as_mut() {
            inspector.push(data);
        }
    }

    fn commit(&mut self, complete: bool) -> Option<JoinHandle<std::io::Result<()>>> {
        let inspector = self.inspector.take()?;
        // With nothing to charge, returning early releases the hold.
        let budget_hold = self.budget_hold.take();
        let usage = inspector.finish(complete)?;
        let lease_ids = std::mem::take(&mut self.lease_ids);
        let gate = self.gate.clone();
        Some(tokio::task::spawn_blocking(move || {
            let recorded = gate.record_usage(&lease_ids, &usage);
            drop(budget_hold);
            recorded
        }))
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
        let frames = futures_util::stream::unfold(Some((self, body)), |state| async move {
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
        if tokio::runtime::Handle::try_current().is_ok() {
            // A disconnected consumer cannot wait for the write, but any usage
            // already observed in complete SSE events should still be charged.
            drop(self.commit(false));
        }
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
