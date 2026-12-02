use std::collections::{BTreeMap, HashSet};

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::ghost::{GHOST_PLACEHOLDER_PREFIX, is_valid_placeholder};
use crate::lease::{CustomLeaseScope, LeasesConfig, validate_policy_scope_name};
use crate::presets::PolicyPreset;
use crate::protocol::{
    DEFAULT_ESCALATION_TIMEOUT_SECS, MAX_ESCALATION_TIMEOUT_SECS, MAX_REQUEST_BODY_BYTES,
    MAX_RESPONSE_BODY_BYTES, PolicyAction,
};

pub const SUPPORTED_POLICY_VERSION: u32 = 1;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("failed to parse policy TOML: {0}")]
    TomlParse(#[from] toml::de::Error),

    #[error("unsupported policy version {found}; expected {expected}")]
    UnsupportedVersion { found: u32, expected: u32 },

    #[error("invalid default escalation_timeout_secs {value}; must be in 1..={max}")]
    InvalidDefaultTimeout { value: u64, max: u64 },

    #[error("invalid default max_request_body_bytes {value}; must be in 1..={max}")]
    InvalidMaxRequestBodyBytes { value: usize, max: usize },

    #[error("invalid default max_response_body_bytes {value}; must be in 1..={max}")]
    InvalidMaxResponseBodyBytes { value: usize, max: usize },

    #[error("rule at index {index} has an empty id")]
    EmptyRuleId { index: usize },

    #[error("duplicate rule id '{id}'")]
    DuplicateRuleId { id: String },

    #[error("rule '{id}' must specify at least one host glob")]
    EmptyHosts { id: String },

    #[error("rule '{id}' has an invalid host glob '{glob}': {source}")]
    InvalidHostGlob {
        id: String,
        glob: String,
        #[source]
        source: globset::Error,
    },

    #[error("rule '{id}' has an empty host glob entry")]
    EmptyHostGlob { id: String },

    #[error("rule '{id}' has an invalid path glob '{glob}': {source}")]
    InvalidPathGlob {
        id: String,
        glob: String,
        #[source]
        source: globset::Error,
    },

    #[error("rule '{id}' has an empty paths list or empty path glob entry")]
    EmptyPathGlob { id: String },

    #[error("rule '{id}' has an empty methods list or empty method entry")]
    InvalidMethods { id: String },

    #[error("rule '{id}' has an invalid header_present entry '{header}'")]
    InvalidHeaderPresent { id: String, header: String },

    #[error("rule '{id}' has an empty body_contains entry")]
    InvalidBodyContains { id: String },

    #[error("rule '{id}' has invalid timeout_secs {value}; must be in 1..={max}")]
    InvalidRuleTimeout { id: String, value: u64, max: u64 },

    #[error("failed to compile glob matcher for rule '{id}': {source}")]
    GlobSetBuild {
        id: String,
        #[source]
        source: globset::Error,
    },

    #[error(
        "unknown policy preset '{name}'; expected one of: default, stripe, github, cloud, messaging, demo"
    )]
    UnknownPreset { name: String },

    #[error(
        "invalid secret scope name '{name}'; must normalize to a valid HYP_GHOST_* placeholder"
    )]
    InvalidSecretName { name: String },

    #[error("duplicate secret scope entry for '{placeholder}'")]
    DuplicateSecretScope { placeholder: String },

    #[error("secret scope '{placeholder}' has an empty host pattern")]
    EmptySecretHostPattern { placeholder: String },

    #[error("invalid custom lease scope '{name}': {reason}")]
    InvalidLeaseScope { name: String, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretScopeConfig {
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub allow_body: Option<bool>,
}

/// Normalizes a `[secrets.<NAME>]` key (e.g. `STRIPE_SECRET_KEY` or `HYP_GHOST_STRIPE_SECRET_KEY`)
/// into its canonical `HYP_GHOST_*` placeholder form.
pub fn normalize_secret_scope_key(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_uppercase();
    if trimmed.starts_with(GHOST_PLACEHOLDER_PREFIX) {
        trimmed
    } else {
        format!("{GHOST_PLACEHOLDER_PREFIX}{trimmed}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HyperionConfig {
    pub version: u32,
    #[serde(default)]
    pub defaults: DefaultsConfig,
    #[serde(default)]
    pub rules: Vec<PolicyRule>,
    #[serde(default)]
    pub secrets: BTreeMap<String, SecretScopeConfig>,
    #[serde(default)]
    pub leases: LeasesConfig,
}

impl HyperionConfig {
    /// Returns a cloned config with preset rules appended after user-defined rules.
    ///
    /// Any preset rule whose trimmed `id` already exists in the config (or in an earlier
    /// preset) is skipped so merging never fails on duplicate IDs and user rules keep
    /// first-match precedence.
    pub fn with_presets(&self, presets: &[PolicyPreset]) -> HyperionConfig {
        let mut merged = self.clone();
        let mut seen_ids: HashSet<String> = merged
            .rules
            .iter()
            .map(|r| r.id.trim().to_owned())
            .collect();

        for preset in presets {
            for rule in preset.rules() {
                let id = rule.id.trim().to_owned();
                if seen_ids.insert(id) {
                    merged.rules.push(rule);
                }
            }
        }

        merged
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultsConfig {
    #[serde(default = "default_unmatched_action")]
    pub unmatched_action: PolicyAction,
    #[serde(default = "default_escalation_timeout_secs")]
    pub escalation_timeout_secs: u64,
    #[serde(default = "default_max_request_body_bytes")]
    pub max_request_body_bytes: usize,
    #[serde(default = "default_max_response_body_bytes")]
    pub max_response_body_bytes: usize,
    #[serde(default = "default_tofu_pin_unscoped_secrets")]
    pub tofu_pin_unscoped_secrets: bool,
}

impl Default for DefaultsConfig {
    fn default() -> Self {
        Self {
            unmatched_action: default_unmatched_action(),
            escalation_timeout_secs: default_escalation_timeout_secs(),
            max_request_body_bytes: default_max_request_body_bytes(),
            max_response_body_bytes: default_max_response_body_bytes(),
            tofu_pin_unscoped_secrets: default_tofu_pin_unscoped_secrets(),
        }
    }
}

const fn default_unmatched_action() -> PolicyAction {
    PolicyAction::Allow
}

const fn default_escalation_timeout_secs() -> u64 {
    DEFAULT_ESCALATION_TIMEOUT_SECS
}

const fn default_max_request_body_bytes() -> usize {
    MAX_REQUEST_BODY_BYTES
}

const fn default_max_response_body_bytes() -> usize {
    MAX_RESPONSE_BODY_BYTES
}

const fn default_tofu_pin_unscoped_secrets() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    pub id: String,
    #[serde(default)]
    pub description: Option<String>,
    pub action: PolicyAction,
    pub hosts: Vec<String>,
    #[serde(default)]
    pub methods: Option<Vec<String>>,
    #[serde(default)]
    pub paths: Option<Vec<String>>,
    #[serde(default)]
    pub header_present: Option<Vec<String>>,
    #[serde(default)]
    pub body_contains: Option<Vec<String>>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestMeta {
    pub method: String,
    pub host: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body_text: Option<String>,
    pub scheme: Option<String>,
    pub port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyMatch {
    pub action: PolicyAction,
    pub rule_id: Option<String>,
    pub rule_description: Option<String>,
    pub timeout_secs: u64,
}

#[derive(Debug)]
struct CompiledRule {
    id: String,
    description: Option<String>,
    action: PolicyAction,
    host_matcher: GlobSet,
    methods: Option<Vec<String>>,
    path_matcher: Option<GlobSet>,
    header_present: Option<Vec<String>>,
    body_contains: Option<Vec<String>>,
    timeout_secs: Option<u64>,
}

#[derive(Debug)]
pub struct PolicyEngine {
    defaults: DefaultsConfig,
    rules: Vec<CompiledRule>,
    secrets: BTreeMap<String, SecretScopeConfig>,
    lease_scopes: BTreeMap<String, CustomLeaseScope>,
}

impl PolicyEngine {
    pub fn from_toml(input: &str) -> Result<Self, PolicyError> {
        let config: HyperionConfig = toml::from_str(input)?;
        Self::from_config(config)
    }

    pub fn from_config_with_presets(
        config: HyperionConfig,
        presets: &[PolicyPreset],
    ) -> Result<Self, PolicyError> {
        let merged = config.with_presets(presets);
        Self::from_config(merged)
    }

    pub fn from_presets(presets: &[PolicyPreset]) -> Result<Self, PolicyError> {
        let config = HyperionConfig {
            version: SUPPORTED_POLICY_VERSION,
            defaults: DefaultsConfig::default(),
            rules: Vec::new(),
            secrets: BTreeMap::new(),
            leases: LeasesConfig::default(),
        };
        Self::from_config_with_presets(config, presets)
    }

    pub fn from_config(config: HyperionConfig) -> Result<Self, PolicyError> {
        if config.version != SUPPORTED_POLICY_VERSION {
            return Err(PolicyError::UnsupportedVersion {
                found: config.version,
                expected: SUPPORTED_POLICY_VERSION,
            });
        }

        if config.defaults.escalation_timeout_secs == 0
            || config.defaults.escalation_timeout_secs > MAX_ESCALATION_TIMEOUT_SECS
        {
            return Err(PolicyError::InvalidDefaultTimeout {
                value: config.defaults.escalation_timeout_secs,
                max: MAX_ESCALATION_TIMEOUT_SECS,
            });
        }

        if config.defaults.max_request_body_bytes == 0
            || config.defaults.max_request_body_bytes > MAX_REQUEST_BODY_BYTES
        {
            return Err(PolicyError::InvalidMaxRequestBodyBytes {
                value: config.defaults.max_request_body_bytes,
                max: MAX_REQUEST_BODY_BYTES,
            });
        }

        if config.defaults.max_response_body_bytes == 0
            || config.defaults.max_response_body_bytes > MAX_RESPONSE_BODY_BYTES
        {
            return Err(PolicyError::InvalidMaxResponseBodyBytes {
                value: config.defaults.max_response_body_bytes,
                max: MAX_RESPONSE_BODY_BYTES,
            });
        }

        let mut seen_ids = HashSet::with_capacity(config.rules.len());
        let mut compiled_rules = Vec::with_capacity(config.rules.len());

        for (index, rule) in config.rules.into_iter().enumerate() {
            let id = rule.id.trim().to_owned();
            if id.is_empty() {
                return Err(PolicyError::EmptyRuleId { index });
            }
            if !seen_ids.insert(id.clone()) {
                return Err(PolicyError::DuplicateRuleId { id });
            }

            if rule.hosts.is_empty() {
                return Err(PolicyError::EmptyHosts { id });
            }

            let mut host_builder = GlobSetBuilder::new();
            for host in &rule.hosts {
                let normalized = host.trim().to_ascii_lowercase();
                if normalized.is_empty() {
                    return Err(PolicyError::EmptyHostGlob { id });
                }
                let glob = GlobBuilder::new(&normalized)
                    .literal_separator(false)
                    .build()
                    .map_err(|source| PolicyError::InvalidHostGlob {
                        id: id.clone(),
                        glob: host.clone(),
                        source,
                    })?;
                host_builder.add(glob);
            }
            let host_matcher =
                host_builder
                    .build()
                    .map_err(|source| PolicyError::GlobSetBuild {
                        id: id.clone(),
                        source,
                    })?;

            let methods = match rule.methods {
                Some(list) => {
                    if list.is_empty() {
                        return Err(PolicyError::InvalidMethods { id });
                    }
                    let mut normalized = Vec::with_capacity(list.len());
                    for method in list {
                        let m = method.trim().to_ascii_uppercase();
                        if m.is_empty() {
                            return Err(PolicyError::InvalidMethods { id });
                        }
                        normalized.push(m);
                    }
                    Some(normalized)
                }
                None => None,
            };

            let path_matcher = match rule.paths {
                Some(list) => {
                    if list.is_empty() {
                        return Err(PolicyError::EmptyPathGlob { id });
                    }
                    let mut path_builder = GlobSetBuilder::new();
                    for path in &list {
                        let trimmed = path.trim();
                        if trimmed.is_empty() {
                            return Err(PolicyError::EmptyPathGlob { id });
                        }
                        let glob = GlobBuilder::new(trimmed)
                            .literal_separator(false)
                            .build()
                            .map_err(|source| PolicyError::InvalidPathGlob {
                                id: id.clone(),
                                glob: path.clone(),
                                source,
                            })?;
                        path_builder.add(glob);
                    }
                    let set = path_builder
                        .build()
                        .map_err(|source| PolicyError::GlobSetBuild {
                            id: id.clone(),
                            source,
                        })?;
                    Some(set)
                }
                None => None,
            };

            let header_present = match rule.header_present {
                Some(list) => {
                    let mut normalized = Vec::with_capacity(list.len());
                    for header in list {
                        let trimmed = header.trim();
                        if trimmed.is_empty() || trimmed != trimmed.to_ascii_lowercase() {
                            return Err(PolicyError::InvalidHeaderPresent { id, header });
                        }
                        normalized.push(trimmed.to_owned());
                    }
                    Some(normalized)
                }
                None => None,
            };

            let body_contains = match rule.body_contains {
                Some(list) => {
                    for needle in &list {
                        if needle.is_empty() {
                            return Err(PolicyError::InvalidBodyContains { id });
                        }
                    }
                    Some(list)
                }
                None => None,
            };

            if let Some(timeout) = rule.timeout_secs
                && (timeout == 0 || timeout > MAX_ESCALATION_TIMEOUT_SECS)
            {
                return Err(PolicyError::InvalidRuleTimeout {
                    id,
                    value: timeout,
                    max: MAX_ESCALATION_TIMEOUT_SECS,
                });
            }

            compiled_rules.push(CompiledRule {
                id,
                description: rule.description,
                action: rule.action,
                host_matcher,
                methods,
                path_matcher,
                header_present,
                body_contains,
                timeout_secs: rule.timeout_secs,
            });
        }

        let mut compiled_secrets = BTreeMap::new();
        for (raw_name, scope) in config.secrets {
            let placeholder = normalize_secret_scope_key(&raw_name);
            if !is_valid_placeholder(&placeholder) {
                return Err(PolicyError::InvalidSecretName { name: raw_name });
            }
            if compiled_secrets.contains_key(&placeholder) {
                return Err(PolicyError::DuplicateSecretScope { placeholder });
            }
            let mut normalized_hosts = Vec::with_capacity(scope.hosts.len());
            for host in scope.hosts {
                let trimmed = host.trim().to_ascii_lowercase();
                let trimmed = trimmed.trim_end_matches('.');
                if trimmed.is_empty() {
                    return Err(PolicyError::EmptySecretHostPattern { placeholder });
                }
                normalized_hosts.push(trimmed.to_owned());
            }
            compiled_secrets.insert(
                placeholder,
                SecretScopeConfig {
                    hosts: normalized_hosts,
                    allow_body: scope.allow_body,
                },
            );
        }

        let mut compiled_lease_scopes = BTreeMap::new();
        for (raw_name, raw_scope) in config.leases.scopes {
            validate_policy_scope_name(&raw_name).map_err(|reason| {
                PolicyError::InvalidLeaseScope {
                    name: raw_name.clone(),
                    reason,
                }
            })?;
            let validated_scope = raw_scope.validate_and_normalize().map_err(|reason| {
                PolicyError::InvalidLeaseScope {
                    name: raw_name.clone(),
                    reason,
                }
            })?;
            compiled_lease_scopes.insert(raw_name, validated_scope);
        }

        Ok(Self {
            defaults: config.defaults,
            rules: compiled_rules,
            secrets: compiled_secrets,
            lease_scopes: compiled_lease_scopes,
        })
    }

    pub fn defaults(&self) -> &DefaultsConfig {
        &self.defaults
    }

    /// Configured per-secret host scoping overrides keyed by canonical `HYP_GHOST_*` placeholder.
    pub fn secret_scopes(&self) -> &BTreeMap<String, SecretScopeConfig> {
        &self.secrets
    }

    /// Configured declarative custom lease scopes from `[leases.scopes.<name>]`.
    pub fn lease_scopes(&self) -> &BTreeMap<String, CustomLeaseScope> {
        &self.lease_scopes
    }

    /// Number of configured rules.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn evaluate(&self, req: &RequestMeta) -> PolicyMatch {
        let host = normalize_host(&req.host);
        let method = req.method.trim().to_ascii_uppercase();

        // Fail closed on malformed request metadata.
        if host.is_empty() || method.is_empty() {
            return PolicyMatch {
                action: PolicyAction::Deny,
                rule_id: None,
                rule_description: Some("malformed request metadata".to_owned()),
                timeout_secs: self.defaults.escalation_timeout_secs,
            };
        }

        let path = strip_query_and_fragment(&req.path);
        let lower_headers: HashSet<String> = req
            .headers
            .keys()
            .map(|k| k.trim().to_ascii_lowercase())
            .collect();

        for rule in &self.rules {
            if !rule.host_matcher.is_match(&host) {
                continue;
            }

            if let Some(methods) = &rule.methods
                && !methods.iter().any(|m| m == &method)
            {
                continue;
            }

            if let Some(path_matcher) = &rule.path_matcher
                && !path_matcher.is_match(path)
                && !path_matcher.is_match(&req.path)
            {
                continue;
            }

            if let Some(required_headers) = &rule.header_present
                && !required_headers.iter().all(|h| lower_headers.contains(h))
            {
                continue;
            }

            if let Some(needles) = &rule.body_contains {
                let Some(body) = req.body_text.as_deref() else {
                    continue;
                };
                if !needles.iter().all(|needle| body.contains(needle.as_str())) {
                    continue;
                }
            }

            return PolicyMatch {
                action: rule.action,
                rule_id: Some(rule.id.clone()),
                rule_description: rule.description.clone(),
                timeout_secs: rule
                    .timeout_secs
                    .unwrap_or(self.defaults.escalation_timeout_secs),
            };
        }

        PolicyMatch {
            action: self.defaults.unmatched_action,
            rule_id: None,
            rule_description: None,
            timeout_secs: self.defaults.escalation_timeout_secs,
        }
    }
}

pub fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.starts_with('[') {
        // IPv6 literal with optional port: `[::1]:8080` -> `[::1]`
        if let Some(end) = trimmed.find(']') {
            return trimmed[..=end].to_owned();
        }
        return trimmed;
    }
    let without_port = match trimmed.split_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => trimmed.as_str(),
    };
    without_port.trim_end_matches('.').to_owned()
}

fn strip_query_and_fragment(path: &str) -> &str {
    let without_fragment = path.split('#').next().unwrap_or(path);
    without_fragment
        .split('?')
        .next()
        .unwrap_or(without_fragment)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(method: &str, host: &str, path: &str) -> RequestMeta {
        RequestMeta {
            method: method.to_owned(),
            host: host.to_owned(),
            path: path.to_owned(),
            headers: BTreeMap::new(),
            body_text: None,
            scheme: None,
            port: None,
        }
    }

    #[test]
    fn parses_valid_toml_and_applies_first_match_precedence() {
        let toml = r#"
            version = 1

            [defaults]
            unmatched_action = "deny"
            escalation_timeout_secs = 120

            [[rules]]
            id = "freeze-stripe-charges"
            description = "Require approval for Stripe charges"
            action = "freeze"
            hosts = ["api.stripe.com"]
            methods = ["post"]
            paths = ["/v1/charges*"]
            timeout_secs = 60

            [[rules]]
            id = "allow-stripe-all"
            action = "allow"
            hosts = ["*.stripe.com"]
        "#;

        let engine = PolicyEngine::from_toml(toml).expect("valid policy");
        let matched = engine.evaluate(&req("POST", "API.STRIPE.COM:443", "/v1/charges?expand=1"));
        assert_eq!(matched.action, PolicyAction::Freeze);
        assert_eq!(matched.rule_id.as_deref(), Some("freeze-stripe-charges"));
        assert_eq!(
            matched.rule_description.as_deref(),
            Some("Require approval for Stripe charges")
        );
        assert_eq!(matched.timeout_secs, 60);

        let second = engine.evaluate(&req("GET", "api.stripe.com", "/v1/customers"));
        assert_eq!(second.action, PolicyAction::Allow);
        assert_eq!(second.rule_id.as_deref(), Some("allow-stripe-all"));
        assert_eq!(second.timeout_secs, 120);

        let unmatched = engine.evaluate(&req("GET", "example.com", "/"));
        assert_eq!(unmatched.action, PolicyAction::Deny);
        assert_eq!(unmatched.rule_id, None);
    }

    #[test]
    fn matches_header_present_and_body_contains() {
        let toml = r#"
            version = 1

            [[rules]]
            id = "freeze-prod-delete"
            action = "freeze"
            hosts = ["api.example.com"]
            header_present = ["x-env", "authorization"]
            body_contains = ["\"force\":true", "production"]
        "#;

        let engine = PolicyEngine::from_toml(toml).expect("valid policy");

        let mut r = req("POST", "api.example.com", "/deploy");
        r.headers.insert("X-Env".to_owned(), "prod".to_owned());
        r.headers
            .insert("Authorization".to_owned(), "Bearer tok".to_owned());
        r.body_text = Some(r#"{"env":"production","force":true}"#.to_owned());

        let m = engine.evaluate(&r);
        assert_eq!(m.action, PolicyAction::Freeze);
        assert_eq!(m.rule_id.as_deref(), Some("freeze-prod-delete"));

        // Missing one required substring falls through to default allow
        r.body_text = Some(r#"{"env":"staging","force":true}"#.to_owned());
        let miss = engine.evaluate(&r);
        assert_eq!(miss.action, PolicyAction::Allow);
        assert_eq!(miss.rule_id, None);

        // Missing one required header falls through
        r.body_text = Some(r#"{"env":"production","force":true}"#.to_owned());
        r.headers.remove("X-Env");
        let miss_hdr = engine.evaluate(&r);
        assert_eq!(miss_hdr.action, PolicyAction::Allow);
    }

    #[test]
    fn rejects_invalid_policies() {
        assert!(matches!(
            PolicyEngine::from_toml("not = [valid"),
            Err(PolicyError::TomlParse(_))
        ));

        assert!(matches!(
            PolicyEngine::from_toml("version = 2"),
            Err(PolicyError::UnsupportedVersion {
                found: 2,
                expected: 1
            })
        ));

        let dup = r#"
            version = 1
            [[rules]]
            id = "r1"
            action = "allow"
            hosts = ["a.com"]
            [[rules]]
            id = "r1"
            action = "deny"
            hosts = ["b.com"]
        "#;
        assert!(matches!(
            PolicyEngine::from_toml(dup),
            Err(PolicyError::DuplicateRuleId { .. })
        ));

        let empty_id = r#"
            version = 1
            [[rules]]
            id = "   "
            action = "allow"
            hosts = ["a.com"]
        "#;
        assert!(matches!(
            PolicyEngine::from_toml(empty_id),
            Err(PolicyError::EmptyRuleId { index: 0 })
        ));

        let bad_glob = r#"
            version = 1
            [[rules]]
            id = "bad-glob"
            action = "deny"
            hosts = ["[unclosed"]
        "#;
        assert!(matches!(
            PolicyEngine::from_toml(bad_glob),
            Err(PolicyError::InvalidHostGlob { .. })
        ));

        let bad_timeout = r#"
            version = 1
            [[rules]]
            id = "bad-timeout"
            action = "freeze"
            hosts = ["a.com"]
            timeout_secs = 3601
        "#;
        assert!(matches!(
            PolicyEngine::from_toml(bad_timeout),
            Err(PolicyError::InvalidRuleTimeout { .. })
        ));

        let bad_zero_timeout = r#"
            version = 1
            [[rules]]
            id = "zero-timeout"
            action = "freeze"
            hosts = ["a.com"]
            timeout_secs = 0
        "#;
        assert!(matches!(
            PolicyEngine::from_toml(bad_zero_timeout),
            Err(PolicyError::InvalidRuleTimeout { .. })
        ));

        let bad_header_case = r#"
            version = 1
            [[rules]]
            id = "upper-hdr"
            action = "deny"
            hosts = ["a.com"]
            header_present = ["X-Upper"]
        "#;
        assert!(matches!(
            PolicyEngine::from_toml(bad_header_case),
            Err(PolicyError::InvalidHeaderPresent { .. })
        ));
    }

    #[test]
    fn fails_closed_on_malformed_request_meta() {
        let engine = PolicyEngine::from_toml("version = 1").expect("valid");
        let empty_host = engine.evaluate(&req("GET", "", "/"));
        assert_eq!(empty_host.action, PolicyAction::Deny);

        let empty_method = engine.evaluate(&req("  ", "example.com", "/"));
        assert_eq!(empty_method.action, PolicyAction::Deny);
    }

    #[test]
    fn tofu_pin_unscoped_secrets_defaults_true_and_can_be_disabled() {
        let default_engine = PolicyEngine::from_toml("version = 1").expect("valid");
        assert!(default_engine.defaults().tofu_pin_unscoped_secrets);

        let disabled_engine = PolicyEngine::from_toml(
            r#"
                version = 1
                [defaults]
                tofu_pin_unscoped_secrets = false
            "#,
        )
        .expect("valid");
        assert!(!disabled_engine.defaults().tofu_pin_unscoped_secrets);
    }

    #[test]
    fn parses_and_validates_custom_lease_scopes_in_toml() {
        let toml = r#"
            version = 1

            [leases.scopes.linear_read]
            hosts = ["API.Linear.App", "api.linear.app."]
            methods = ["get", "HEAD", "GET"]
            paths = ["/graphql"]

            [leases.scopes.internal-dev_1]
            hosts = ["*.internal.example"]
            methods = ["GET", "POST"]
            paths = ["/v1", "/v2"]
            schemes = ["HTTP", "https"]
            ports = [8080, 443]
        "#;

        let engine = PolicyEngine::from_toml(toml).expect("valid custom lease scopes");
        let scopes = engine.lease_scopes();
        assert_eq!(scopes.len(), 2);

        let linear = scopes.get("linear_read").expect("linear_read scope");
        assert_eq!(linear.hosts, vec!["api.linear.app"]);
        assert_eq!(linear.methods, vec!["GET", "HEAD"]);
        assert_eq!(linear.paths, vec!["/graphql"]);
        assert_eq!(linear.schemes, vec!["https"]);
        assert_eq!(linear.ports, vec![443]);

        let internal = scopes.get("internal-dev_1").expect("internal-dev_1 scope");
        assert_eq!(internal.hosts, vec!["*.internal.example"]);
        assert_eq!(internal.methods, vec!["GET", "POST"]);
        assert_eq!(internal.paths, vec!["/v1", "/v2"]);
        assert_eq!(internal.schemes, vec!["http", "https"]);
        assert_eq!(internal.ports, vec![8080, 443]);
    }

    #[test]
    fn rejects_invalid_custom_lease_scopes_in_toml() {
        let invalid_cases = [
            // Collision with built-in scope name
            r#"
                version = 1
                [leases.scopes."github:read"]
                hosts = ["api.github.com"]
                methods = ["GET"]
                paths = ["/"]
            "#,
            // Uppercase scope name
            r#"
                version = 1
                [leases.scopes.LinearRead]
                hosts = ["api.linear.app"]
                methods = ["GET"]
                paths = ["/graphql"]
            "#,
            // Leading dash in scope name
            r#"
                version = 1
                [leases.scopes.-bad]
                hosts = ["api.linear.app"]
                methods = ["GET"]
                paths = ["/graphql"]
            "#,
            // Empty hosts
            r#"
                version = 1
                [leases.scopes.empty_hosts]
                hosts = []
                methods = ["GET"]
                paths = ["/graphql"]
            "#,
            // Invalid wildcard host
            r#"
                version = 1
                [leases.scopes.bad_host]
                hosts = ["*"]
                methods = ["GET"]
                paths = ["/graphql"]
            "#,
            // Empty methods
            r#"
                version = 1
                [leases.scopes.empty_methods]
                hosts = ["api.linear.app"]
                methods = []
                paths = ["/graphql"]
            "#,
            // Invalid HTTP method
            r#"
                version = 1
                [leases.scopes.bad_method]
                hosts = ["api.linear.app"]
                methods = ["GET123"]
                paths = ["/graphql"]
            "#,
            // Empty paths
            r#"
                version = 1
                [leases.scopes.empty_paths]
                hosts = ["api.linear.app"]
                methods = ["GET"]
                paths = []
            "#,
            // Relative path (does not start with '/')
            r#"
                version = 1
                [leases.scopes.bad_path]
                hosts = ["api.linear.app"]
                methods = ["GET"]
                paths = ["graphql"]
            "#,
            // Path traversal
            r#"
                version = 1
                [leases.scopes.traversal_path]
                hosts = ["api.linear.app"]
                methods = ["GET"]
                paths = ["/v1/../admin"]
            "#,
            // Invalid scheme
            r#"
                version = 1
                [leases.scopes.bad_scheme]
                hosts = ["api.linear.app"]
                methods = ["GET"]
                paths = ["/graphql"]
                schemes = ["ftp"]
            "#,
            // Empty schemes
            r#"
                version = 1
                [leases.scopes.empty_schemes]
                hosts = ["api.linear.app"]
                methods = ["GET"]
                paths = ["/graphql"]
                schemes = []
            "#,
            // Port 0
            r#"
                version = 1
                [leases.scopes.zero_port]
                hosts = ["api.linear.app"]
                methods = ["GET"]
                paths = ["/graphql"]
                ports = [0]
            "#,
            // Empty ports
            r#"
                version = 1
                [leases.scopes.empty_ports]
                hosts = ["api.linear.app"]
                methods = ["GET"]
                paths = ["/graphql"]
                ports = []
            "#,
        ];

        for (idx, toml) in invalid_cases.iter().enumerate() {
            assert!(
                matches!(
                    PolicyEngine::from_toml(toml),
                    Err(PolicyError::InvalidLeaseScope { .. })
                ),
                "case {idx} must fail with InvalidLeaseScope:\n{toml}"
            );
        }
    }
}
