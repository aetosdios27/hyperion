//! Card-style authorization holds for capped lease budgets: what one LLM request may cost,
//! whether it fits, and what to charge once it ends. Pure functions, no clocks or sockets.
//!
//! A request is admitted only if `spent + active holds + its own hold` stays within every
//! capped lease. The hold is later replaced by the provider-reported cost, or charged in full
//! when the request ends without a usable report.

use std::collections::HashSet;
use std::fmt;

use serde::Deserialize;
use serde::de::{Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

use crate::pricing::{ModelPrice, PriceTable};
use crate::spend::{LlmUsage, Provider, SpendLimitConfig};

/// Input tokens are estimated as one per this many request bytes. English text and JSON run
/// at about 4 bytes per token, so this leans high. Image URLs and server-side history can
/// still exceed it; the excess is charged when the response reports it.
pub const INPUT_BYTES_PER_TOKEN: u64 = 3;
/// Output allowance when a request names no limit (LiteLLM's reservation default).
pub const DEFAULT_OUTPUT_ALLOWANCE: u64 = 16_384;
/// Smallest output allowance worth forwarding after clamping.
pub const MIN_OUTPUT_ALLOWANCE: u64 = 256;
/// An unsettled hold older than this is charged in full.
pub const HOLD_TTL_MS: u64 = 15 * 60 * 1000;
/// Most requests that may be in flight under one capped lease.
pub const MAX_ACTIVE_HOLDS_PER_LEASE: u64 = 64;

const MAX_MODEL_BYTES: usize = 128;
const TOKENS_PER_MILLION: u128 = 1_000_000;

/// A quantity of budget in both dimensions a lease can cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Amount {
    pub usd_micros: u64,
    pub tokens: u64,
}

impl Amount {
    pub fn saturating_add(self, other: Self) -> Self {
        Self {
            usd_micros: self.usd_micros.saturating_add(other.usd_micros),
            tokens: self.tokens.saturating_add(other.tokens),
        }
    }

    pub fn saturating_sub(self, other: Self) -> Self {
        Self {
            usd_micros: self.usd_micros.saturating_sub(other.usd_micros),
            tokens: self.tokens.saturating_sub(other.tokens),
        }
    }

    pub fn max(self, other: Self) -> Self {
        Self {
            usd_micros: self.usd_micros.max(other.usd_micros),
            tokens: self.tokens.max(other.tokens),
        }
    }
}

/// How a request to a metered provider is billed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestClass {
    /// Generates nothing: no hold.
    Free,
    /// Creates work whose cost cannot be bounded up front (batches, fine-tuning).
    Unbounded,
    Generation(Box<Generation>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LimitField {
    /// `max_tokens`
    MaxTokens,
    /// `max_tokens_to_sample`
    MaxTokensToSample,
    /// `max_completion_tokens`, or the legacy `max_tokens` when the client sent that.
    ChatCompletions,
    /// `max_output_tokens`
    Responses,
    /// `generationConfig.maxOutputTokens`
    Gemini,
}

/// The cost-relevant shape of one generating request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generation {
    provider: Provider,
    pub model: Option<String>,
    /// The body field that bounds output; `None` if it cannot be rewritten.
    field: Option<LimitField>,
    /// Output limit per choice, as sent.
    requested: Option<u64>,
    choices: u64,
    min_output: u64,
    /// Duplicate JSON keys: the provider might read a different value than we did.
    ambiguous: bool,
    input_price_multiplier: u64,
    price_multiplier: u64,
}

/// A [`Generation`] priced for admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quote {
    pub input_tokens: u64,
    pub requested: Option<u64>,
    pub choices: u64,
    pub min_output: u64,
    pub clampable: bool,
    pub force_rewrite: bool,
    pub price: ModelPrice,
    /// False when `price` is the fallback; a dollar cap then refuses the request.
    pub priced: bool,
}

/// Classifies a request to a metered provider, or `None` for any other host.
/// `body` is the request body; it need not be JSON.
pub fn classify_request(host: &str, method: &str, path: &str, body: &[u8]) -> Option<RequestClass> {
    let provider = Provider::from_host(host)?;
    if !method.eq_ignore_ascii_case("POST") {
        return Some(RequestClass::Free);
    }
    let path = path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .fold(String::new(), |path, segment| path + "/" + segment);
    if [
        "/count_tokens",
        ":countTokens",
        "/input_tokens",
        "/cancel",
        "/moderations",
    ]
    .iter()
    .any(|free| path.ends_with(free))
    {
        return Some(RequestClass::Free);
    }
    // Work that runs on after the response: batches, tuning jobs, agent runs, and
    // credentials for sessions that talk to the provider directly.
    let unbounded = [
        "/batches",
        "/fine_tuning/jobs",
        ":batchGenerateContent",
        "/runs",
        "/submit_tool_outputs",
    ]
    .iter()
    .any(|suffix| path.ends_with(suffix))
        || match provider {
            Provider::OpenAi => path.starts_with("/v1/realtime"),
            Provider::Anthropic => {
                path.starts_with("/v1/sessions") || path.starts_with("/v1/deployments")
            }
            Provider::Gemini => false,
        };
    if unbounded {
        return Some(RequestClass::Unbounded);
    }

    let json = serde_json::from_slice::<Value>(body).ok();
    let json = json.as_ref().and_then(Value::as_object);
    let gemini_method = path
        .rsplit_once(':')
        .map(|(resource, method)| (resource.rsplit('/').next(), method));
    let mut embeddings = path.ends_with("/embeddings");
    let field = if let Some((_, "generateContent" | "streamGenerateContent")) = gemini_method {
        Some(LimitField::Gemini)
    } else if let Some((_, "embedContent" | "batchEmbedContents")) = gemini_method {
        embeddings = true;
        None
    } else if path.ends_with("/chat/completions") {
        Some(LimitField::ChatCompletions)
    } else if path.ends_with("/completions") {
        Some(LimitField::MaxTokens)
    } else if provider == Provider::Anthropic && path.ends_with("/complete") {
        Some(LimitField::MaxTokensToSample)
    } else if provider == Provider::OpenAi && path.ends_with("/responses") {
        Some(LimitField::Responses)
    } else if provider == Provider::Anthropic && path.ends_with("/messages") {
        Some(LimitField::MaxTokens)
    } else {
        None
    };
    // A generating endpoint whose body we cannot read as a JSON object can't be clamped and
    // its model can't be priced, while the provider may still accept it (an agent could send
    // one on purpose), so its cost is unbounded.
    if field.is_some() && json.is_none() {
        return Some(RequestClass::Unbounded);
    }
    let model = match (provider, gemini_method) {
        (Provider::Gemini, Some((Some(model), _))) => Some(model),
        _ => json
            .and_then(|json| json.get("model"))
            .and_then(Value::as_str),
    };

    let mut generation = Generation {
        provider,
        model: model
            .filter(|model| model.len() <= MAX_MODEL_BYTES)
            .map(ToOwned::to_owned),
        // Only a JSON object can be rewritten.
        field: field.filter(|_| json.is_some()),
        requested: embeddings.then_some(0),
        choices: 1,
        min_output: MIN_OUTPUT_ALLOWANCE,
        ambiguous: json.is_some() && serde_json::from_slice::<UniqueKeys>(body).is_err(),
        input_price_multiplier: 1,
        price_multiplier: 1,
    };
    if let Some(json) = json {
        if !embeddings {
            generation.read_limits(json, field);
        }
        if provider == Provider::Anthropic {
            // A cache write can cost twice the input rate; fast mode doubles both rates.
            if body.windows(15).any(|w| w == b"\"cache_control\"") {
                generation.input_price_multiplier = 2;
            }
            if json.get("speed").and_then(Value::as_str) == Some("fast") {
                generation.price_multiplier = 2;
            }
        }
    }
    Some(RequestClass::Generation(Box::new(generation)))
}

impl Generation {
    fn read_limits(&mut self, json: &Map<String, Value>, field: Option<LimitField>) {
        // Providers also accept `2.0`, and Gemini accepts `"2"`.
        let count = |object: &Map<String, Value>, key: &str| match object.get(key)? {
            Value::String(text) => text.trim().parse::<u64>().ok(),
            value => value.as_u64().or_else(|| {
                let number = value.as_f64().filter(|number| *number >= 0.0)?;
                Some(number.ceil() as u64)
            }),
        };
        let largest = |object: &Map<String, Value>, keys: &[&str]| {
            keys.iter().filter_map(|key| count(object, key)).max()
        };
        let requested = match field {
            Some(LimitField::MaxTokens) => count(json, "max_tokens"),
            Some(LimitField::MaxTokensToSample) => count(json, "max_tokens_to_sample"),
            Some(LimitField::ChatCompletions) => {
                largest(json, &["max_tokens", "max_completion_tokens"])
            }
            Some(LimitField::Responses) => count(json, "max_output_tokens"),
            Some(LimitField::Gemini) => ["generationConfig", "generation_config"]
                .iter()
                .filter_map(|key| json.get(*key)?.as_object())
                .filter_map(|config| {
                    self.choices = self
                        .choices
                        .max(largest(config, &["candidateCount", "candidate_count"]).unwrap_or(1));
                    largest(config, &["maxOutputTokens", "max_output_tokens"])
                })
                .max(),
            None => None,
        };
        // OpenAI and Gemini may read a zero limit as unset. Anthropic uses it to pre-warm.
        self.requested =
            requested.filter(|limit| *limit > 0 || self.provider == Provider::Anthropic);
        if matches!(
            field,
            Some(LimitField::ChatCompletions | LimitField::MaxTokens)
        ) && self.provider != Provider::Anthropic
        {
            self.choices = largest(json, &["n", "best_of"]).unwrap_or(1).max(1);
            // Legacy completions generate once per prompt in a batch.
            if field == Some(LimitField::MaxTokens)
                && let Some(prompts) = json.get("prompt").and_then(Value::as_array)
                && prompts
                    .first()
                    .is_some_and(|p| p.is_string() || p.is_array())
            {
                let prompts = u64::try_from(prompts.len()).unwrap_or(u64::MAX);
                self.choices = self.choices.saturating_mul(prompts);
            }
        }
        if let Some(budget) = json
            .get("thinking")
            .and_then(|thinking| thinking.get("budget_tokens"))
            .and_then(Value::as_u64)
        {
            self.min_output = self.min_output.max(budget.saturating_add(1));
        }
    }

    /// Prices this request. `body_len` is the size of the body actually sent.
    pub fn quote(&self, prices: &PriceTable, body_len: usize) -> Quote {
        let known = prices.lookup(self.provider, self.model.as_deref());
        let base = known.unwrap_or(ModelPrice::FALLBACK);
        Quote {
            input_tokens: u64::try_from(body_len)
                .unwrap_or(u64::MAX)
                .div_ceil(INPUT_BYTES_PER_TOKEN),
            requested: self.requested,
            choices: self.choices,
            min_output: self.min_output,
            clampable: self.field.is_some(),
            force_rewrite: self.ambiguous,
            price: ModelPrice {
                input: base
                    .input
                    .saturating_mul(self.input_price_multiplier * self.price_multiplier),
                output: base.output.saturating_mul(self.price_multiplier),
            },
            priced: known.is_some(),
        }
    }

    /// What a provider-reported `usage` costs for this request. A response naming a model
    /// with no price is charged at the requested model's price.
    pub fn charge(&self, prices: &PriceTable, usage: &LlmUsage) -> Amount {
        let base = prices
            .lookup(self.provider, usage.model.as_deref())
            .or_else(|| prices.lookup(self.provider, self.model.as_deref()))
            .unwrap_or(ModelPrice::FALLBACK);
        usage.amount_at(ModelPrice {
            input: base.input.saturating_mul(self.price_multiplier),
            output: base.output.saturating_mul(self.price_multiplier),
        })
    }

    /// Returns `body` with its output limit set to `limit` per choice.
    pub fn rewrite(&self, body: &[u8], limit: u64) -> Option<Vec<u8>> {
        let mut json = serde_json::from_slice::<Value>(body).ok()?;
        let object = json.as_object_mut()?;
        let set = |object: &mut Map<String, Value>, key: &str| {
            object.insert(key.to_owned(), limit.into());
        };
        match self.field? {
            LimitField::MaxTokens => set(object, "max_tokens"),
            LimitField::MaxTokensToSample => set(object, "max_tokens_to_sample"),
            LimitField::Responses => set(object, "max_output_tokens"),
            LimitField::ChatCompletions => {
                let legacy = object.contains_key("max_tokens");
                if legacy {
                    set(object, "max_tokens");
                }
                if !legacy || object.contains_key("max_completion_tokens") {
                    set(object, "max_completion_tokens");
                }
            }
            LimitField::Gemini => {
                // Keep the client's spelling: sending both would be rejected.
                let mut keys: Vec<_> = ["generationConfig", "generation_config"]
                    .into_iter()
                    .filter(|key| object.contains_key(*key))
                    .collect();
                if keys.is_empty() {
                    keys.push("generationConfig");
                }
                for key in keys {
                    let config = object.entry(key).or_insert(Value::Null);
                    if !config.is_object() {
                        *config = Value::Object(Map::new());
                    }
                    let config = config.as_object_mut()?;
                    let snake = config.contains_key("max_output_tokens");
                    if snake {
                        set(config, "max_output_tokens");
                    }
                    if !snake || config.contains_key("maxOutputTokens") {
                        set(config, "maxOutputTokens");
                    }
                }
            }
        }
        serde_json::to_vec(&json).ok()
    }
}

/// One capped lease's budget at the moment of admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BudgetState {
    pub limits: SpendLimitConfig,
    pub spent: Amount,
    pub held: Amount,
    pub active_holds: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldDenial {
    SpendLimit,
    TokenLimit,
    /// A dollar cap applies and the model has no price.
    UnknownModel,
    TooManyInFlight,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Approval {
    pub hold: Amount,
    /// Set when the outgoing body must carry this output limit per choice.
    pub rewrite: Option<u64>,
}

/// Cost of the input estimate plus `output` tokens, rounded up.
fn cost(quote: &Quote, output: u64) -> Amount {
    let micros = u128::from(quote.input_tokens) * u128::from(quote.price.input)
        + u128::from(output) * u128::from(quote.price.output);
    Amount {
        usd_micros: u64::try_from(micros.div_ceil(TOKENS_PER_MILLION)).unwrap_or(u64::MAX),
        tokens: quote.input_tokens.saturating_add(output),
    }
}

/// The most output tokens one lease can still afford, or the cap the input alone exceeds.
fn affordable_output(budget: &BudgetState, quote: &Quote) -> Result<(u64, HoldDenial), HoldDenial> {
    let used = budget.spent.saturating_add(budget.held);
    let mut best = (u64::MAX, HoldDenial::TokenLimit);
    if let Some(limit) = budget.limits.max_total_tokens {
        let left = limit
            .saturating_sub(used.tokens)
            .checked_sub(quote.input_tokens)
            .ok_or(HoldDenial::TokenLimit)?;
        best = (left, HoldDenial::TokenLimit);
    }
    if let Some(limit) = budget.limits.max_spend_usd_micros {
        let left = (u128::from(limit.saturating_sub(used.usd_micros)) * TOKENS_PER_MILLION)
            .checked_sub(u128::from(quote.input_tokens) * u128::from(quote.price.input))
            .ok_or(HoldDenial::SpendLimit)?;
        let output = left
            .checked_div(u128::from(quote.price.output))
            .map_or(u64::MAX, |tokens| u64::try_from(tokens).unwrap_or(u64::MAX));
        if output < best.0 {
            best = (output, HoldDenial::SpendLimit);
        }
    }
    Ok(best)
}

/// Decides whether a request fits every capped lease, clamping its output if it has to.
/// A refusal names the index of the lease that refused.
pub fn admit(budgets: &[BudgetState], quote: &Quote) -> Result<Approval, (usize, HoldDenial)> {
    let choices = quote.choices.max(1);
    // The tightest lease: output tokens per choice, its index, and the cap that binds.
    let mut tightest = (u64::MAX, 0, HoldDenial::TokenLimit);
    for (index, budget) in budgets.iter().enumerate() {
        if budget.active_holds >= MAX_ACTIVE_HOLDS_PER_LEASE {
            return Err((index, HoldDenial::TooManyInFlight));
        }
        if budget.limits.max_spend_usd_micros.is_some() && !quote.priced {
            return Err((index, HoldDenial::UnknownModel));
        }
        let (output, cap) = affordable_output(budget, quote).map_err(|cap| (index, cap))?;
        if output / choices < tightest.0 {
            tightest = (output / choices, index, cap);
        }
    }
    let (fits, index, cap) = tightest;
    let wanted = quote.requested.unwrap_or(DEFAULT_OUTPUT_ALLOWANCE);
    let (output, rewrite) = if wanted <= fits {
        let rewrite = quote.clampable && (quote.requested.is_none() || quote.force_rewrite);
        (wanted, rewrite)
    } else if quote.clampable && fits >= quote.min_output {
        (fits, true)
    } else {
        return Err((index, cap));
    };
    Ok(Approval {
        hold: cost(quote, output.saturating_mul(choices)),
        rewrite: rewrite.then_some(output),
    })
}

/// How a hold ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settlement {
    Release,
    Charge(Amount),
}

/// Settles `hold` once its request ends. `observed` is the cost of whatever usage was
/// reported, `is_final` whether that was the closing report, and `rejected` whether the
/// provider refused the request before generating (connect error or `4xx`).
/// Without a final report the hold is never discounted.
pub fn settlement(
    hold: Amount,
    observed: Option<Amount>,
    is_final: bool,
    rejected: bool,
) -> Settlement {
    match observed {
        Some(actual) if is_final || rejected => Settlement::Charge(actual),
        Some(partial) => Settlement::Charge(partial.max(hold)),
        None if rejected => Settlement::Release,
        None => Settlement::Charge(hold),
    }
}

/// A JSON value in which no object repeats a key.
struct UniqueKeys;

impl<'de> Deserialize<'de> for UniqueKeys {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(UniqueKeys)
    }
}

impl<'de> Visitor<'de> for UniqueKeys {
    type Value = Self;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON without duplicate keys")
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_i64<E>(self, _: i64) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_u64<E>(self, _: u64) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_str<E>(self, _: &str) -> Result<Self, E> {
        Ok(self)
    }
    fn visit_unit<E>(self) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self, A::Error> {
        while seq.next_element::<Self>()?.is_some() {}
        Ok(self)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self, A::Error> {
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key) {
                return Err(A::Error::custom("duplicate key"));
            }
            map.next_value::<Self>()?;
        }
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const OPENAI: &str = "api.openai.com";
    const ANTHROPIC: &str = "api.anthropic.com";
    const GEMINI: &str = "generativelanguage.googleapis.com";

    fn generation(host: &str, path: &str, body: &str) -> Generation {
        match classify_request(host, "POST", path, body.as_bytes()) {
            Some(RequestClass::Generation(generation)) => *generation,
            other => panic!("expected a generation for {path}, got {other:?}"),
        }
    }

    fn quote(requested: Option<u64>) -> Quote {
        Quote {
            input_tokens: 100,
            requested,
            choices: 1,
            min_output: MIN_OUTPUT_ALLOWANCE,
            clampable: true,
            force_rewrite: false,
            price: ModelPrice {
                input: 1_000_000,
                output: 2_000_000,
            },
            priced: true,
        }
    }

    fn token_budget(limit: u64) -> BudgetState {
        BudgetState {
            limits: SpendLimitConfig {
                max_spend_usd_micros: None,
                max_total_tokens: Some(limit),
            },
            ..BudgetState::default()
        }
    }

    fn dollar_budget(limit: u64) -> BudgetState {
        BudgetState {
            limits: SpendLimitConfig {
                max_spend_usd_micros: Some(limit),
                max_total_tokens: None,
            },
            ..BudgetState::default()
        }
    }

    #[test]
    fn only_generating_requests_are_held() {
        let class = |method, path| classify_request(OPENAI, method, path, b"{}");
        assert_eq!(class("GET", "/v1/models"), Some(RequestClass::Free));
        for free in [
            "/v1/messages/count_tokens",
            "/v1/responses/input_tokens",
            "/v1/responses/resp_1/cancel",
            "/v1beta/models/gemini-2.5-pro:countTokens",
            "/v1/moderations",
        ] {
            assert_eq!(class("POST", free), Some(RequestClass::Free), "{free}");
        }
        for unbounded in [
            "/v1/batches",
            "//v1//messages/batches/",
            "/v1/fine_tuning/jobs",
            "/v1beta/models/gemini-2.5-pro:batchGenerateContent",
            "/v1/threads/runs",
            "/v1/realtime/client_secrets",
        ] {
            assert_eq!(
                class("POST", unbounded),
                Some(RequestClass::Unbounded),
                "{unbounded}"
            );
        }
        assert_eq!(classify_request("example.com", "POST", "/v1", b"{}"), None);
    }

    #[test]
    fn unreadable_generation_bodies_are_unbounded() {
        for body in [&b"not json"[..], b"[]", b"\x1f\x8b\x08gzip"] {
            assert_eq!(
                classify_request(OPENAI, "POST", "/v1/chat/completions", body),
                Some(RequestClass::Unbounded)
            );
        }
    }

    #[test]
    fn output_limit_is_read_and_rewritten_per_api_shape() {
        for (host, path, body, requested, choices, rewritten) in [
            (
                ANTHROPIC,
                "/v1/messages",
                r#"{"max_tokens":900}"#,
                Some(900),
                1,
                r#"{"max_tokens":7}"#,
            ),
            (
                OPENAI,
                "/v1/chat/completions",
                r#"{"n":3}"#,
                None,
                3,
                r#"{"max_completion_tokens":7,"n":3}"#,
            ),
            (
                OPENAI,
                "/v1/chat/completions",
                r#"{"max_tokens":50}"#,
                Some(50),
                1,
                r#"{"max_tokens":7}"#,
            ),
            (
                OPENAI,
                "/v1/completions",
                r#"{"best_of":2,"max_tokens":50,"prompt":["a","b"]}"#,
                Some(50),
                4,
                r#"{"best_of":2,"max_tokens":7,"prompt":["a","b"]}"#,
            ),
            (
                OPENAI,
                "/v1/responses",
                r#"{"max_output_tokens":0}"#,
                None,
                1,
                r#"{"max_output_tokens":7}"#,
            ),
            (
                GEMINI,
                "/v1beta/models/gemini-2.5-flash:streamGenerateContent",
                r#"{"generation_config":{"candidate_count":2,"max_output_tokens":9}}"#,
                Some(9),
                2,
                r#"{"generation_config":{"candidate_count":2,"max_output_tokens":7}}"#,
            ),
            (
                GEMINI,
                "/v1beta/models/gemini-2.5-flash:generateContent",
                r#"{"generationConfig":{"candidateCount":"2","maxOutputTokens":"9"}}"#,
                Some(9),
                2,
                r#"{"generationConfig":{"candidateCount":"2","maxOutputTokens":7}}"#,
            ),
            (
                GEMINI,
                "/v1beta/models/gemini-2.5-flash:generateContent",
                "{}",
                None,
                1,
                r#"{"generationConfig":{"maxOutputTokens":7}}"#,
            ),
        ] {
            let generation = generation(host, path, body);
            assert_eq!(generation.requested, requested, "{path} {body}");
            assert_eq!(generation.choices, choices, "{path} {body}");
            let out = generation.rewrite(body.as_bytes(), 7).expect("rewrite");
            assert_eq!(String::from_utf8_lossy(&out), rewritten, "{path} {body}");
        }
        assert_eq!(
            generation(
                GEMINI,
                "/v1beta/models/gemini-2.5-pro:generateContent",
                "{}"
            )
            .model,
            Some("gemini-2.5-pro".to_owned())
        );
    }

    #[test]
    fn embeddings_cannot_be_clamped() {
        let embeddings = generation(OPENAI, "/v1/embeddings", r#"{"model":"x"}"#);
        assert_eq!(embeddings.requested, Some(0));
        assert_eq!(embeddings.field, None);
    }

    #[test]
    fn duplicate_keys_force_a_rewrite_and_thinking_raises_the_floor() {
        let doubled = r#"{"max_tokens":999999,"max_tokens":5}"#;
        let generation_ = generation(ANTHROPIC, "/v1/messages", doubled);
        let quote = generation_.quote(&PriceTable::default(), doubled.len());
        assert!(quote.force_rewrite);
        let approval = admit(&[token_budget(1_000)], &quote).expect("fits");
        assert_eq!(approval.rewrite, Some(5));

        let thinking = generation(
            ANTHROPIC,
            "/v1/messages",
            r#"{"max_tokens":4000,"thinking":{"budget_tokens":2000}}"#,
        );
        assert_eq!(thinking.min_output, 2001);
    }

    #[test]
    fn cache_writes_and_fast_mode_raise_the_held_price() {
        let body = r#"{"model":"claude-opus-5-5","speed":"fast","cache_control":{}}"#;
        let quote =
            generation(ANTHROPIC, "/v1/messages", body).quote(&PriceTable::default(), body.len());
        assert_eq!(
            quote.price,
            ModelPrice {
                input: 16_000_000,
                output: 40_000_000
            }
        );
    }

    #[test]
    fn settlement_table() {
        let amount = |tokens| Amount {
            usd_micros: tokens,
            tokens,
        };
        for (observed, is_final, rejected, expected) in [
            (Some(40), true, false, Settlement::Charge(amount(40))),
            (Some(140), true, false, Settlement::Charge(amount(140))),
            (Some(40), false, false, Settlement::Charge(amount(100))),
            (Some(140), false, false, Settlement::Charge(amount(140))),
            (None, false, false, Settlement::Charge(amount(100))),
            (None, false, true, Settlement::Release),
            (Some(4), false, true, Settlement::Charge(amount(4))),
        ] {
            assert_eq!(
                settlement(amount(100), observed.map(amount), is_final, rejected),
                expected,
                "{observed:?} final={is_final} rejected={rejected}"
            );
        }
    }

    #[test]
    fn admission_table() {
        let approve = |budgets: &[BudgetState], quote: &Quote| {
            admit(budgets, quote).map(|a| (a.hold.tokens, a.hold.usd_micros, a.rewrite))
        };
        // Fits as requested.
        assert_eq!(
            approve(&[token_budget(600)], &quote(Some(500))),
            Ok((600, 1100, None))
        );
        // One token short: clamp.
        assert_eq!(
            approve(&[token_budget(599)], &quote(Some(500))),
            Ok((599, 1098, Some(499)))
        );
        // No limit at all: the default is injected.
        assert_eq!(
            approve(&[token_budget(1_000_000)], &quote(None)),
            Ok((16_484, 32_868, Some(DEFAULT_OUTPUT_ALLOWANCE)))
        );
        // Exactly the minimum fits, one less does not.
        assert_eq!(
            approve(&[token_budget(356)], &quote(None)),
            Ok((356, 612, Some(MIN_OUTPUT_ALLOWANCE)))
        );
        assert_eq!(
            approve(&[token_budget(355)], &quote(None)),
            Err((0, HoldDenial::TokenLimit))
        );
        // The tightest of several leases binds, and names itself.
        assert_eq!(
            approve(&[token_budget(10_000), dollar_budget(50)], &quote(None)),
            Err((1, HoldDenial::SpendLimit))
        );
        // Holds count like spending.
        let mut busy = token_budget(1_000);
        busy.held.tokens = 400;
        busy.spent.tokens = 100;
        assert_eq!(
            approve(&[busy], &quote(Some(500))),
            Ok((500, 900, Some(400)))
        );
        // Without a rewritable field the whole allowance must fit.
        let mut fixed = quote(None);
        fixed.clampable = false;
        assert_eq!(
            approve(&[token_budget(16_000)], &fixed),
            Err((0, HoldDenial::TokenLimit))
        );
        // Unpriced models are refused by dollar caps only.
        let mut unpriced = quote(Some(500));
        unpriced.priced = false;
        assert_eq!(
            approve(&[dollar_budget(u64::MAX)], &unpriced),
            Err((0, HoldDenial::UnknownModel))
        );
        assert!(approve(&[token_budget(600)], &unpriced).is_ok());
        // Bounded concurrency.
        let mut full = token_budget(u64::MAX);
        full.active_holds = MAX_ACTIVE_HOLDS_PER_LEASE;
        assert_eq!(
            approve(&[full], &quote(Some(1))),
            Err((0, HoldDenial::TooManyInFlight))
        );
    }

    proptest! {
        /// Whatever is admitted keeps `spent + held + hold` within every cap.
        #[test]
        fn admitted_holds_never_exceed_a_cap(
            input in 0u64..100_000,
            requested in proptest::option::of(0u64..1_000_000),
            choices in 1u64..8,
            price_in in 1u64..200_000_000,
            price_out in 1u64..400_000_000,
            usd in 0u64..1_000_000_000,
            tokens in 0u64..2_000_000,
            used_usd in 0u64..1_000_000,
            used_tokens in 0u64..1_000_000,
        ) {
            let quote = Quote {
                input_tokens: input,
                requested,
                choices,
                min_output: MIN_OUTPUT_ALLOWANCE,
                clampable: true,
                force_rewrite: false,
                price: ModelPrice { input: price_in, output: price_out },
                priced: true,
            };
            let budget = BudgetState {
                limits: SpendLimitConfig {
                    max_spend_usd_micros: Some(usd),
                    max_total_tokens: Some(tokens),
                },
                spent: Amount { usd_micros: used_usd, tokens: used_tokens },
                ..BudgetState::default()
            };
            if let Ok(approval) = admit(&[budget], &quote) {
                prop_assert!(used_usd.saturating_add(approval.hold.usd_micros) <= usd);
                prop_assert!(used_tokens.saturating_add(approval.hold.tokens) <= tokens);
                if let (Some(limit), Some(wanted)) = (approval.rewrite, requested) {
                    prop_assert!(limit <= wanted);
                }
            }
        }
    }
}
