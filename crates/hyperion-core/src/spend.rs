//! Integer accounting for provider-reported LLM token usage.

use std::collections::HashMap;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::hold::Amount;
use crate::policy::normalize_host;
use crate::pricing::{ModelPrice, PriceTable};

const TOKENS_PER_MILLION: u128 = 1_000_000;
const MAX_TRACKED_LEASE_ID_BYTES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SpendLimitConfig {
    pub max_spend_usd_micros: Option<u64>,
    pub max_total_tokens: Option<u64>,
}

impl SpendLimitConfig {
    pub const fn is_limited(self) -> bool {
        self.max_spend_usd_micros.is_some() || self.max_total_tokens.is_some()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LeaseBudget {
    #[serde(flatten)]
    pub limits: SpendLimitConfig,
    #[serde(default)]
    pub spent_usd_micros: u64,
    #[serde(default)]
    pub spent_tokens: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetDecision {
    Allow,
    Exceeded {
        spent_usd_micros: u64,
        limit_usd_micros: Option<u64>,
        total_tokens: u64,
        limit_tokens: Option<u64>,
    },
}

impl LeaseBudget {
    pub fn decision(self) -> BudgetDecision {
        // At the limit there is no budget left. Saturated counters also always veto.
        if self.spent_usd_micros == u64::MAX
            || self.spent_tokens == u64::MAX
            || self
                .limits
                .max_spend_usd_micros
                .is_some_and(|limit| self.spent_usd_micros >= limit)
            || self
                .limits
                .max_total_tokens
                .is_some_and(|limit| self.spent_tokens >= limit)
        {
            BudgetDecision::Exceeded {
                spent_usd_micros: self.spent_usd_micros,
                limit_usd_micros: self.limits.max_spend_usd_micros,
                total_tokens: self.spent_tokens,
                limit_tokens: self.limits.max_total_tokens,
            }
        } else {
            BudgetDecision::Allow
        }
    }

    pub fn record(&mut self, usage: &LlmUsage) -> BudgetDecision {
        self.charge(usage.amount())
    }

    pub fn charge(&mut self, amount: Amount) -> BudgetDecision {
        self.spent_usd_micros = self.spent_usd_micros.saturating_add(amount.usd_micros);
        self.spent_tokens = self.spent_tokens.saturating_add(amount.tokens);
        self.decision()
    }
}

/// In-memory tracker for callers without a ledger. A full tracker rejects new IDs
/// until the caller removes a lease; evicting a live lease would reset its usage.
#[derive(Debug)]
pub struct SpendTracker {
    max_leases: usize,
    leases: Mutex<HashMap<String, LeaseBudget>>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SpendTrackerError {
    #[error("spend tracker is full")]
    Full,
    #[error("invalid lease ID")]
    InvalidId,
    #[error("spend tracker lock poisoned")]
    LockPoisoned,
}

impl SpendTracker {
    pub fn new(max_leases: usize) -> Self {
        Self {
            max_leases,
            leases: Mutex::new(HashMap::new()),
        }
    }

    pub fn record(
        &self,
        lease_id: &str,
        limits: SpendLimitConfig,
        usage: &LlmUsage,
    ) -> Result<BudgetDecision, SpendTrackerError> {
        if lease_id.is_empty() || lease_id.len() > MAX_TRACKED_LEASE_ID_BYTES {
            return Err(SpendTrackerError::InvalidId);
        }
        let mut leases = self
            .leases
            .lock()
            .map_err(|_| SpendTrackerError::LockPoisoned)?;
        if let Some(budget) = leases.get_mut(lease_id) {
            budget.limits = limits;
            return Ok(budget.record(usage));
        }
        if leases.len() >= self.max_leases {
            return Err(SpendTrackerError::Full);
        }
        let mut budget = LeaseBudget {
            limits,
            ..LeaseBudget::default()
        };
        let decision = budget.record(usage);
        leases.insert(lease_id.to_owned(), budget);
        Ok(decision)
    }

    pub fn budget(&self, lease_id: &str) -> Result<Option<LeaseBudget>, SpendTrackerError> {
        let leases = self
            .leases
            .lock()
            .map_err(|_| SpendTrackerError::LockPoisoned)?;
        Ok(leases.get(lease_id).copied())
    }

    pub fn remove(&self, lease_id: &str) -> Result<(), SpendTrackerError> {
        let mut leases = self
            .leases
            .lock()
            .map_err(|_| SpendTrackerError::LockPoisoned)?;
        leases.remove(lease_id);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Provider {
    Anthropic,
    OpenAi,
    Gemini,
}

impl Provider {
    pub(crate) fn from_host(host: &str) -> Option<Self> {
        match normalize_host(host).as_str() {
            "api.anthropic.com" => Some(Self::Anthropic),
            "api.openai.com" => Some(Self::OpenAi),
            "generativelanguage.googleapis.com" => Some(Self::Gemini),
            _ => None,
        }
    }
}

pub fn is_metered_llm_host(host: &str) -> bool {
    Provider::from_host(host).is_some()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmUsage {
    provider: Provider,
    pub model: Option<String>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_input_tokens: u64,
    pub cache_creation_input_tokens: u64,
}

impl LlmUsage {
    pub fn total_tokens(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.output_tokens)
            .saturating_add(self.cache_read_input_tokens)
            .saturating_add(self.cache_creation_input_tokens)
    }

    /// Estimated charge in micro-dollars, rounded up once per response.
    pub fn spend_usd_micros(&self) -> u64 {
        self.amount().usd_micros
    }

    /// This response's charge at built-in prices.
    pub fn amount(&self) -> Amount {
        let price = PriceTable::default().lookup(self.provider, self.model.as_deref());
        self.amount_at(price.unwrap_or(ModelPrice::FALLBACK))
    }

    /// This response's charge at `prices`.
    pub fn amount_with(&self, prices: &PriceTable) -> Amount {
        let price = prices.lookup(self.provider, self.model.as_deref());
        self.amount_at(price.unwrap_or(ModelPrice::FALLBACK))
    }

    pub(crate) fn amount_at(&self, price: ModelPrice) -> Amount {
        let (input, output) = (u128::from(price.input), u128::from(price.output));
        // Anthropic cache writes can cost up to 2x input, depending on TTL. Use the
        // higher rate when only the aggregate count is available.
        let numerator = u128::from(self.input_tokens) * input
            + u128::from(self.cache_read_input_tokens) * (input / 10)
            + u128::from(self.cache_creation_input_tokens) * (2 * input)
            + u128::from(self.output_tokens) * output;
        Amount {
            usd_micros: u64::try_from(numerator.div_ceil(TOKENS_PER_MILLION)).unwrap_or(u64::MAX),
            tokens: self.total_tokens(),
        }
    }
}

#[derive(Default)]
struct UsageSnapshot {
    model: Option<String>,
    input: Option<u64>,
    output: Option<u64>,
    cache_read: Option<u64>,
    cache_creation: Option<u64>,
    /// The provider's closing usage report was seen, not just a running snapshot.
    terminal: bool,
}

/// True for the event that carries a response's final token counts.
fn closes_usage(provider: Provider, value: &Value) -> bool {
    match provider {
        Provider::Anthropic => {
            value["delta"]["stop_reason"].is_string()
                && token_count(&value["usage"]["output_tokens"]).is_some()
        }
        // Chat Completions sends usage after the last choice; Responses sends it only on
        // the closing event.
        Provider::OpenAi => {
            let payload = if value["response"].is_object() {
                &value["response"]
            } else {
                value
            };
            payload["usage"].is_object()
                && payload["choices"].as_array().is_none_or(|choices| {
                    choices.is_empty() || choices.iter().any(|c| c["finish_reason"].is_string())
                })
        }
        Provider::Gemini => {
            value["usageMetadata"].is_object()
                && (value["promptFeedback"]["blockReason"].is_string()
                    || value["candidates"]
                        .as_array()
                        .is_some_and(|c| c.iter().any(|c| c["finishReason"].is_string())))
        }
    }
}

impl UsageSnapshot {
    fn observe(&mut self, provider: Provider, value: &Value) {
        self.terminal |= closes_usage(provider, value);
        let payload = match provider {
            Provider::Anthropic if value["message"].is_object() => &value["message"],
            Provider::OpenAi if value["response"].is_object() => &value["response"],
            _ => value,
        };
        let model_key = if provider == Provider::Gemini {
            "modelVersion"
        } else {
            "model"
        };
        if let Some(model) = payload[model_key]
            .as_str()
            .filter(|model| model.len() <= 128)
        {
            self.model = Some(model.to_owned());
        }
        let usage = &payload["usage"];
        let (input, output) = match provider {
            Provider::Anthropic => {
                self.cache_read = self
                    .cache_read
                    .max(token_count(&usage["cache_read_input_tokens"]));
                self.cache_creation = self
                    .cache_creation
                    .max(token_count(&usage["cache_creation_input_tokens"]));
                (
                    token_count(&usage["input_tokens"]),
                    token_count(&usage["output_tokens"]),
                )
            }
            Provider::OpenAi => (
                token_count(&usage["input_tokens"])
                    .or_else(|| token_count(&usage["prompt_tokens"])),
                token_count(&usage["output_tokens"])
                    .or_else(|| token_count(&usage["completion_tokens"])),
            ),
            Provider::Gemini => {
                let usage = &payload["usageMetadata"];
                // Thinking tokens are billed as output. Tool-use prompts add to input.
                let input = token_count(&usage["promptTokenCount"]);
                let output = token_count(&usage["candidatesTokenCount"]);
                (
                    add_counts(input, token_count(&usage["toolUsePromptTokenCount"])),
                    add_counts(output, token_count(&usage["thoughtsTokenCount"])),
                )
            }
        };
        // SSE reports cumulative totals. Retain the highest reported amount per field
        // and do not add repeated snapshots or zero out fields omitted by deltas.
        self.input = self.input.max(input);
        self.output = self.output.max(output);
    }

    fn into_usage(self, provider: Provider) -> Option<LlmUsage> {
        self.input
            .or(self.output)
            .or(self.cache_read)
            .or(self.cache_creation)?;
        Some(LlmUsage {
            provider,
            model: self.model,
            input_tokens: self.input.unwrap_or_default(),
            output_tokens: self.output.unwrap_or_default(),
            cache_read_input_tokens: self.cache_read.unwrap_or_default(),
            cache_creation_input_tokens: self.cache_creation.unwrap_or_default(),
        })
    }
}

fn token_count(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| {
        // serde_json represents numbers beyond u64 as floats. Distinguish
        // overflow from missing or malformed fields before integer accounting.
        value
            .as_f64()
            .filter(|count| *count >= u64::MAX as f64)
            .map(|_| u64::MAX)
    })
}

fn add_counts(first: Option<u64>, second: Option<u64>) -> Option<u64> {
    match (first, second) {
        (Some(a), Some(b)) => Some(a.saturating_add(b)),
        (a, b) => a.or(b),
    }
}

enum Format {
    Json {
        body: Vec<u8>,
        oversized: bool,
    },
    Sse {
        line: Vec<u8>,
        event_data: Vec<u8>,
        oversized: bool,
        skipped_line_len: usize,
    },
}

/// A bounded observer for an HTTP response. SSE is inspected one event at a time,
/// which keeps late usage visible even after an arbitrarily long response.
pub struct LlmUsageInspector {
    provider: Provider,
    snapshot: UsageSnapshot,
    format: Format,
    max_bytes: usize,
}

impl LlmUsageInspector {
    pub fn new(host: &str, content_type: &str, max_bytes: usize) -> Option<Self> {
        let provider = Provider::from_host(host)?;
        let media_type = content_type.split(';').next()?.trim();
        let format = if media_type.eq_ignore_ascii_case("text/event-stream") {
            Format::Sse {
                line: Vec::new(),
                event_data: Vec::new(),
                oversized: false,
                skipped_line_len: 0,
            }
        } else if media_type.eq_ignore_ascii_case("application/json") {
            Format::Json {
                body: Vec::new(),
                oversized: false,
            }
        } else {
            return None;
        };
        Some(Self {
            provider,
            snapshot: UsageSnapshot::default(),
            format,
            max_bytes,
        })
    }

    pub fn push(&mut self, bytes: &[u8]) {
        match &mut self.format {
            Format::Json { body, oversized } => {
                if !*oversized {
                    if body.len().saturating_add(bytes.len()) <= self.max_bytes {
                        body.extend_from_slice(bytes);
                    } else {
                        body.clear();
                        *oversized = true;
                    }
                }
            }
            Format::Sse {
                line,
                event_data,
                oversized,
                skipped_line_len,
            } => {
                for chunk in bytes.split_inclusive(|byte| *byte == b'\n') {
                    let (part, complete) = match chunk.strip_suffix(b"\n") {
                        Some(part) => (part, true),
                        None => (chunk, false),
                    };
                    if *oversized
                        || line
                            .len()
                            .saturating_add(part.len())
                            .saturating_add(event_data.len())
                            > self.max_bytes
                    {
                        *oversized = true;
                        // Track only whether the current line could be empty (LF or CRLF).
                        for byte in line.iter().chain(part) {
                            *skipped_line_len = match (*skipped_line_len, byte) {
                                (0, b'\r') => 1,
                                _ => 2,
                            };
                            if *skipped_line_len == 2 {
                                break;
                            }
                        }
                        line.clear();
                        if complete {
                            if *skipped_line_len < 2 {
                                *oversized = false;
                                event_data.clear();
                            }
                            *skipped_line_len = 0;
                        }
                        continue;
                    }
                    line.extend_from_slice(part);
                    if !complete {
                        continue;
                    }
                    let content = line.strip_suffix(b"\r").unwrap_or(line);
                    if content.is_empty() {
                        if let Ok(value) = serde_json::from_slice(event_data) {
                            self.snapshot.observe(self.provider, &value);
                        }
                        event_data.clear();
                    } else if let Some(data) = content.strip_prefix(b"data:") {
                        if !event_data.is_empty() {
                            event_data.push(b'\n');
                        }
                        event_data.extend_from_slice(data.strip_prefix(b" ").unwrap_or(data));
                    }
                    line.clear();
                }
            }
        }
    }

    /// A partial stream can contribute complete SSE events. Partial JSON documents
    /// and SSE events without their terminating blank line are discarded.
    pub fn finish(self, complete: bool) -> Option<LlmUsage> {
        self.finish_report(complete).0
    }

    /// Like [`Self::finish`], also reporting whether the usage is the response's final
    /// count: a whole JSON document, or an SSE stream whose closing report arrived.
    pub fn finish_report(mut self, complete: bool) -> (Option<LlmUsage>, bool) {
        let mut whole_document = false;
        if let Format::Json { body, oversized } = self.format {
            if !complete || oversized {
                return (None, false);
            }
            let Ok(value) = serde_json::from_slice(&body) else {
                return (None, false);
            };
            whole_document = true;
            if let (Provider::Gemini, Value::Array(chunks)) = (self.provider, &value) {
                for chunk in chunks {
                    self.snapshot.observe(self.provider, chunk);
                }
            } else {
                self.snapshot.observe(self.provider, &value);
            }
        }
        let terminal = whole_document || self.snapshot.terminal;
        let usage = self.snapshot.into_usage(self.provider);
        let is_final = terminal && usage.is_some();
        (usage, is_final)
    }
}

pub fn extract_llm_usage(host: &str, content_type: &str, body: &[u8]) -> Option<LlmUsage> {
    let mut inspector = LlmUsageInspector::new(host, content_type, body.len())?;
    inspector.push(body);
    inspector.finish(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANTHROPIC: &str = "api.anthropic.com";
    const OPENAI: &str = "api.openai.com";
    const GEMINI: &str = "generativelanguage.googleapis.com";
    const JSON: &str = "Application/Json; charset=utf-8";
    const SSE: &str = "text/event-stream";

    #[test]
    fn anthropic_json_includes_cached_tokens_and_cost() {
        let usage = extract_llm_usage(ANTHROPIC, JSON, br#"{
            "model":"claude-haiku-4-5-20251001",
            "usage":{"input_tokens":10,"output_tokens":5,"cache_read_input_tokens":30,"cache_creation_input_tokens":20}
        }"#).expect("usage");
        assert_eq!(usage.total_tokens(), 65);
        assert_eq!(usage.spend_usd_micros(), 78);
    }

    #[test]
    fn anthropic_sse_preserves_start_and_uses_cumulative_deltas() {
        let stream = concat!(
            "event: message_start\r\n",
            "data: {\"type\":\"message_start\",\r\n",
            "data: \"message\":{\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":4,\"output_tokens\":1,\"cache_read_input_tokens\":3,\"cache_creation_input_tokens\":2}}}\r\n\r\n",
            "event: message_delta\r\n",
            "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":7}}\r\n\r\n",
            "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":8}}\r\n\r\n"
        );
        let expected = extract_llm_usage(ANTHROPIC, SSE, stream.as_bytes()).expect("usage");
        assert_eq!(expected.model.as_deref(), Some("claude-sonnet-4-6"));
        assert_eq!(expected.total_tokens(), 17);
        assert_eq!(expected.output_tokens, 8);
        assert_eq!(expected.cache_creation_input_tokens, 2);
        assert_eq!(expected.spend_usd_micros(), 145);

        let mut fragmented = LlmUsageInspector::new(ANTHROPIC, SSE, 512).expect("inspector");
        for byte in stream.as_bytes() {
            fragmented.push(std::slice::from_ref(byte));
        }
        assert_eq!(fragmented.finish(true), Some(expected));
    }

    #[test]
    fn openai_chat_and_responses_usage_in_json_and_sse() {
        let chat = br#"{"model":"gpt-4o-mini-2024-07-18","usage":{"prompt_tokens":100,"completion_tokens":10}}"#;
        let response = br#"{"model":"gpt-4o-mini-2024-07-18","usage":{"input_tokens":100,"output_tokens":10}}"#;
        let expected = extract_llm_usage(OPENAI, JSON, chat).expect("usage");
        assert_eq!(expected.total_tokens(), 110);
        assert_eq!(expected.spend_usd_micros(), 21);
        assert_eq!(
            extract_llm_usage(OPENAI, JSON, response),
            Some(expected.clone())
        );

        let chat_sse = format!(
            "data: {{\"model\":\"gpt-4o-mini-2024-07-18\",\"usage\":null}}\n\ndata: {}\n\ndata: [DONE]\n\n",
            std::str::from_utf8(chat).expect("chat"),
        );
        let responses_sse = format!(
            "event: response.completed\ndata: {{\"type\":\"response.completed\",\"response\":{}}}\n\n",
            std::str::from_utf8(response).expect("response"),
        );
        for stream in [chat_sse, responses_sse] {
            assert_eq!(
                extract_llm_usage("API.OPENAI.COM.:443", SSE, stream.as_bytes()),
                Some(expected.clone())
            );
        }
    }

    #[test]
    fn gemini_counts_thinking_and_handles_stream_snapshots() {
        let first = r#"{"modelVersion":"gemini-2.5-flash","usageMetadata":{"promptTokenCount":8,"candidatesTokenCount":1}}"#;
        let last = r#"{"usageMetadata":{"promptTokenCount":8,"candidatesTokenCount":4,"thoughtsTokenCount":2,"toolUsePromptTokenCount":3}}"#;
        let standalone = br#"{"modelVersion":"gemini-2.5-flash","usageMetadata":{"promptTokenCount":8,"candidatesTokenCount":4,"thoughtsTokenCount":2,"toolUsePromptTokenCount":3}}"#;
        let expected = extract_llm_usage(GEMINI, JSON, standalone).expect("usage");
        assert_eq!(expected.input_tokens, 11);
        assert_eq!(expected.output_tokens, 6);
        assert_eq!(expected.spend_usd_micros(), 26);
        let sse = format!("data: {first}\n\ndata: {last}\n\n");
        assert_eq!(
            extract_llm_usage(GEMINI, SSE, sse.as_bytes()),
            Some(expected.clone())
        );
        let array = format!("[{first},{last}]");
        assert_eq!(
            extract_llm_usage(GEMINI, JSON, array.as_bytes()),
            Some(expected)
        );
    }

    #[test]
    fn ignores_untrusted_media_types_malformed_payloads_and_incomplete_events() {
        for (host, media, body) in [
            (OPENAI, JSON, br#"{"usage":{"input_tokens":12"#.as_slice()),
            (
                OPENAI,
                JSON,
                br#"{"usage":{"input_tokens":-3,"output_tokens":"4"}}"#,
            ),
            (OPENAI, JSON, br#"{"choices":[],"usage":null}"#),
            (OPENAI, SSE, b"data: {\"usage\":{\"input_tokens\":12}}\n"),
            (OPENAI, SSE, b"data: nope\n\ndata: [DONE]\n\n"),
            (OPENAI, "text/html", br#"{"usage":{"input_tokens":12}}"#),
            (
                "api.openai.com.example",
                JSON,
                br#"{"usage":{"input_tokens":12}}"#,
            ),
        ] {
            assert!(extract_llm_usage(host, media, body).is_none());
        }
        let mut json = LlmUsageInspector::new(OPENAI, JSON, 12).expect("inspector");
        json.push(br#"{"usage":{"input_tokens":12}}"#);
        assert!(json.finish(true).is_none());
    }

    #[test]
    fn sse_recovers_after_oversized_events_and_meters_complete_partial_stream() {
        let mut sse = LlmUsageInspector::new(OPENAI, SSE, 64).expect("inspector");
        sse.push(b"data: ");
        sse.push(&[b'x'; 1024]);
        sse.push(b"\r");
        sse.push(b"\n\r");
        sse.push(b"\ndata: {\"usage\":{\"input_tokens\":13}}\n\ndata: {\"usage\":{\"input_tokens\":50}}\n");
        assert_eq!(sse.finish(false).expect("usage").total_tokens(), 13);
    }

    #[test]
    fn costs_round_up_and_counters_saturate_instead_of_wrapping() {
        let small = extract_llm_usage(
            OPENAI,
            JSON,
            br#"{"model":"gpt-5-nano","usage":{"input_tokens":1}}"#,
        )
        .expect("usage");
        assert_eq!(small.spend_usd_micros(), 1);
        let unknown = extract_llm_usage(
            OPENAI,
            JSON,
            br#"{"model":"gpt-5-nano-audio","usage":{"input_tokens":1,"output_tokens":1}}"#,
        )
        .expect("usage");
        assert_eq!(unknown.spend_usd_micros(), 360);
        let huge = extract_llm_usage(
            OPENAI,
            JSON,
            br#"{"usage":{"input_tokens":18446744073709551616,"output_tokens":1}}"#,
        )
        .expect("usage");
        assert_eq!(huge.total_tokens(), u64::MAX);
        assert_eq!(huge.spend_usd_micros(), u64::MAX);
        let mut budget = LeaseBudget {
            spent_usd_micros: u64::MAX - 1,
            spent_tokens: u64::MAX - 1,
            ..LeaseBudget::default()
        };
        assert_eq!(
            budget.record(&unknown),
            BudgetDecision::Exceeded {
                spent_usd_micros: u64::MAX,
                limit_usd_micros: None,
                total_tokens: u64::MAX,
                limit_tokens: None,
            }
        );
        assert_eq!(budget.record(&huge), budget.decision());
    }

    #[test]
    fn only_a_closing_report_makes_streamed_usage_final() {
        let report = |host, events: &str| {
            let mut inspector = LlmUsageInspector::new(host, SSE, 4096).expect("inspector");
            inspector.push(events.as_bytes());
            inspector.finish_report(false).1
        };
        let start = "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":4,\"output_tokens\":1}}}\n\n";
        let delta = "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":9}}\n\n";
        assert!(!report(ANTHROPIC, start));
        assert!(report(ANTHROPIC, &format!("{start}{delta}")));

        let chunk =
            "data: {\"choices\":[{\"finish_reason\":null}],\"usage\":{\"prompt_tokens\":4}}\n\n";
        let last =
            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":4,\"completion_tokens\":2}}\n\n";
        assert!(!report(OPENAI, chunk));
        assert!(report(OPENAI, last));
        assert!(!report(
            OPENAI,
            "data: {\"type\":\"response.created\",\"response\":{\"usage\":null}}\n\n"
        ));

        let running = "data: {\"candidates\":[{}],\"usageMetadata\":{\"promptTokenCount\":8}}\n\n";
        let done = "data: {\"candidates\":[{\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":8}}\n\n";
        assert!(!report(GEMINI, running));
        assert!(report(GEMINI, done));
    }

    #[test]
    fn spend_tracker_keeps_live_counters_when_full() {
        let tracker = SpendTracker::new(1);
        let usage = extract_llm_usage(
            OPENAI,
            JSON,
            br#"{"model":"gpt-5-nano","usage":{"input_tokens":2}}"#,
        )
        .expect("usage");
        let limits = SpendLimitConfig {
            max_spend_usd_micros: Some(2),
            max_total_tokens: Some(4),
        };
        assert_eq!(
            tracker.record("lease_a", limits, &usage),
            Ok(BudgetDecision::Allow)
        );
        assert_eq!(
            tracker.record("lease_b", limits, &usage),
            Err(SpendTrackerError::Full)
        );
        assert_eq!(
            tracker.record("lease_a", limits, &usage),
            Ok(BudgetDecision::Exceeded {
                spent_usd_micros: 2,
                limit_usd_micros: Some(2),
                total_tokens: 4,
                limit_tokens: Some(4),
            })
        );
        assert_eq!(
            tracker
                .budget("lease_a")
                .expect("check")
                .expect("budget")
                .spent_tokens,
            4
        );
        tracker.remove("lease_a").expect("remove");
        assert_eq!(
            tracker.record("lease_b", limits, &usage),
            Ok(BudgetDecision::Allow)
        );
    }
}
