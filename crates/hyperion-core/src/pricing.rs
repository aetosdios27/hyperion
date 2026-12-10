//! Model price table for lease accounting. Pure data and pure functions.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::spend::Provider;

/// Longest accepted price, in USD per million tokens.
const MAX_USD_PER_MILLION: f64 = 100_000.0;

/// Micro-dollars per million tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModelPrice {
    pub input: u64,
    pub output: u64,
}

impl ModelPrice {
    /// Charged when a response names a model with no entry. Deliberately high.
    pub const FALLBACK: Self = Self::dollars(60, 300);

    const fn dollars(input: u64, output: u64) -> Self {
        Self::micros(input * 1_000_000, output * 1_000_000)
    }

    const fn micros(input: u64, output: u64) -> Self {
        Self { input, output }
    }
}

/// A `hyperion.toml` price in USD per million tokens, held as micro-dollars.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "f64", into = "f64")]
pub struct UsdPerMillion(u64);

impl TryFrom<f64> for UsdPerMillion {
    type Error = &'static str;

    fn try_from(usd: f64) -> Result<Self, Self::Error> {
        if usd > 0.0 && usd <= MAX_USD_PER_MILLION {
            Ok(Self((usd * 1_000_000.0).ceil() as u64))
        } else {
            Err("price must be greater than 0 and at most 100000 USD per million tokens")
        }
    }
}

impl From<UsdPerMillion> for f64 {
    fn from(price: UsdPerMillion) -> Self {
        price.0 as f64 / 1_000_000.0
    }
}

/// `[leases.prices."<model>"]` in `hyperion.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelPriceConfig {
    pub input_usd_per_million: UsdPerMillion,
    pub output_usd_per_million: UsdPerMillion,
}

impl From<ModelPriceConfig> for ModelPrice {
    fn from(config: ModelPriceConfig) -> Self {
        Self::micros(
            config.input_usd_per_million.0,
            config.output_usd_per_million.0,
        )
    }
}

/// Built-in prices plus operator overrides, which win.
#[derive(Debug, Clone, Default)]
pub struct PriceTable {
    overrides: BTreeMap<String, ModelPriceConfig>,
}

impl PriceTable {
    pub fn new(overrides: BTreeMap<String, ModelPriceConfig>) -> Self {
        Self { overrides }
    }

    /// `None` when the model has no known price.
    pub(crate) fn lookup(&self, provider: Provider, model: Option<&str>) -> Option<ModelPrice> {
        let model = model?;
        match self.overrides.get(model) {
            Some(config) => Some((*config).into()),
            None => builtin(provider, model),
        }
    }
}

// Standard text rates. Prefer the higher bracket for models with context tiers.
// Match specific IDs and dated snapshots, so variants such as -pro or -audio
// with different prices stay unknown until they have an explicit entry.
fn builtin(provider: Provider, model: &str) -> Option<ModelPrice> {
    let is = |name: &str| model == name || model.strip_prefix(name).is_some_and(is_snapshot_suffix);
    let any = |names: &[&str]| names.iter().any(|name| is(name));
    let price = match provider {
        Provider::Anthropic if any(&["claude-fable-5-2", "claude-mythos-5-2"]) => {
            ModelPrice::dollars(8, 40)
        }
        Provider::Anthropic
            if any(&[
                "claude-fable-5",
                "claude-fable-5-1",
                "claude-mythos-5",
                "claude-mythos-5-1",
            ]) =>
        {
            ModelPrice::dollars(10, 50)
        }
        Provider::Anthropic if is("claude-opus-5-5") => ModelPrice::dollars(4, 20),
        Provider::Anthropic
            if any(&[
                "claude-opus-5",
                "claude-opus-4-5",
                "claude-opus-4-6",
                "claude-opus-4-7",
                "claude-opus-4-8",
            ]) =>
        {
            ModelPrice::dollars(5, 25)
        }
        Provider::Anthropic if any(&["claude-opus-4", "claude-opus-4-1", "claude-3-opus"]) => {
            ModelPrice::dollars(15, 75)
        }
        Provider::Anthropic if any(&["claude-sonnet-5", "claude-sonnet-5-5"]) => {
            ModelPrice::dollars(2, 10)
        }
        Provider::Anthropic if any(&["claude-sonnet-4", "claude-sonnet-4-5"]) => {
            ModelPrice::micros(6_000_000, 22_500_000)
        }
        Provider::Anthropic
            if any(&[
                "claude-sonnet-4-6",
                "claude-3-7-sonnet",
                "claude-3-5-sonnet",
            ]) =>
        {
            ModelPrice::dollars(3, 15)
        }
        Provider::Anthropic if is("claude-haiku-5-5") => ModelPrice::micros(500_000, 2_500_000),
        Provider::Anthropic if is("claude-haiku-4-5") => ModelPrice::dollars(1, 5),
        Provider::Anthropic if is("claude-3-5-haiku") => ModelPrice::micros(800_000, 4_000_000),
        // Embeddings have no output.
        Provider::OpenAi if is("text-embedding-3-small") => ModelPrice::micros(20_000, 0),
        Provider::OpenAi if is("text-embedding-3-large") => ModelPrice::micros(130_000, 0),
        Provider::OpenAi if is("text-embedding-ada-002") => ModelPrice::micros(100_000, 0),
        Provider::OpenAi if is("gpt-5.2") => ModelPrice::micros(1_750_000, 14_000_000),
        Provider::OpenAi if any(&["gpt-5", "gpt-5.1"]) => ModelPrice::micros(1_250_000, 10_000_000),
        Provider::OpenAi if is("gpt-5-mini") => ModelPrice::micros(250_000, 2_000_000),
        Provider::OpenAi if is("gpt-5-nano") => ModelPrice::micros(50_000, 400_000),
        Provider::OpenAi if is("gpt-4.1") => ModelPrice::dollars(2, 8),
        Provider::OpenAi if is("gpt-4o") => ModelPrice::micros(2_500_000, 10_000_000),
        Provider::OpenAi if is("gpt-5.5") => ModelPrice::micros(2_500_000, 15_000_000),
        Provider::OpenAi if is("gpt-6.2-astra") => ModelPrice::dollars(4, 20),
        Provider::OpenAi if is("gpt-6.2-sol") => ModelPrice::dollars(1, 5),
        Provider::OpenAi if is("gpt-4.1-mini") => ModelPrice::micros(400_000, 1_600_000),
        Provider::OpenAi if is("gpt-4o-mini") => ModelPrice::micros(150_000, 600_000),
        Provider::Gemini if is("gemini-2.5-pro") => ModelPrice::dollars(3, 15),
        Provider::Gemini if is("gemini-2.5-flash") => ModelPrice::micros(1_000_000, 2_500_000),
        Provider::Gemini if is("gemini-2.5-flash-lite") => ModelPrice::micros(300_000, 400_000),
        _ => return None,
    };
    Some(price)
}

fn is_snapshot_suffix(suffix: &str) -> bool {
    let bytes = suffix.as_bytes();
    match bytes {
        b"-latest" => true,
        [b'-', date @ ..] if date.len() == 8 => date.iter().all(u8::is_ascii_digit),
        [b'-', year @ .., b'-', m1, m2, b'-', d1, d2] if year.len() == 4 => {
            year.iter().chain([m1, m2, d1, d2]).all(u8::is_ascii_digit)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_matches_snapshots_only_and_lets_overrides_win() {
        let table = PriceTable::default();
        let price = |provider, model| table.lookup(provider, Some(model));
        for (model, expected) in [
            ("claude-opus-5-5", ModelPrice::dollars(4, 20)),
            ("claude-opus-5", ModelPrice::dollars(5, 25)),
            ("claude-sonnet-5-5-20261101", ModelPrice::dollars(2, 10)),
            ("claude-3-5-sonnet-latest", ModelPrice::dollars(3, 15)),
        ] {
            assert_eq!(price(Provider::Anthropic, model), Some(expected), "{model}");
        }
        for model in ["claude-opus-9", "gpt-5-nano-audio", "", "gpt-5-nano-2025"] {
            assert_eq!(price(Provider::OpenAi, model), None, "{model}");
        }
        assert_eq!(table.lookup(Provider::OpenAi, None), None);

        let overridden: ModelPriceConfig =
            toml::from_str("input_usd_per_million = 0.5\noutput_usd_per_million = 2")
                .expect("price");
        let table = PriceTable::new(BTreeMap::from([("gpt-4o".to_owned(), overridden)]));
        assert_eq!(
            table.lookup(Provider::OpenAi, Some("gpt-4o")),
            Some(ModelPrice::micros(500_000, 2_000_000))
        );
    }

    #[test]
    fn prices_must_be_positive_finite_and_bounded() {
        for bad in ["0", "-1", "nan", "inf", "100001"] {
            let toml = format!("input_usd_per_million = {bad}\noutput_usd_per_million = 1");
            assert!(toml::from_str::<ModelPriceConfig>(&toml).is_err(), "{bad}");
        }
    }
}
