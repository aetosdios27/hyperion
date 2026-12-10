use std::collections::{BTreeMap, HashSet};

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::ghost::{GHOST_PLACEHOLDER_PREFIX, is_valid_placeholder};
use crate::git_push::{GitGuardConfig, validate_git_guard_config};
use crate::lease::{CustomLeaseScope, LeasesConfig, validate_policy_scope_name};
use crate::presets::PolicyPreset;
use crate::pricing::ModelPriceConfig;
use crate::protocol::{
    DEFAULT_ESCALATION_TIMEOUT_SECS, MAX_ESCALATION_TIMEOUT_SECS, MAX_REQUEST_BODY_BYTES,
    MAX_RESPONSE_BODY_BYTES, PolicyAction,
};
use crate::ssh_agent_policy::{SshAgentConfig, validate_ssh_agent_config};

pub const SUPPORTED_POLICY_VERSION: u32 = 1;

/// Default outbound notification HTTP timeout in seconds.
pub const DEFAULT_NOTIFICATION_TIMEOUT_SECS: u64 = 5;

/// Maximum allowed outbound notification HTTP timeout in seconds.
pub const MAX_NOTIFICATION_TIMEOUT_SECS: u64 = 30;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("failed to parse policy TOML: {0}")]
    TomlParse(String),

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

    #[error("invalid notifications.{field}: {reason}")]
    InvalidNotificationUrl {
        field: &'static str,
        reason: &'static str,
    },

    #[error("invalid notifications.timeout_secs {value}; must be in 1..={max}")]
    InvalidNotificationTimeout { value: u64, max: u64 },

    #[error("invalid [ssh_agent]: {0}")]
    InvalidSshAgent(String),

    #[error("invalid [git_guard]: {0}")]
    InvalidGitGuard(String),
    #[error("invalid [aws] table: {0}")]
    InvalidAws(String),
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationsConfig {
    #[serde(default)]
    pub webhook_url: Option<String>,
    #[serde(default)]
    pub slack_webhook_url: Option<String>,
    #[serde(default)]
    pub discord_webhook_url: Option<String>,
    #[serde(default)]
    pub ntfy_url: Option<String>,
    #[serde(default)]
    pub desktop: bool,
    #[serde(default = "default_notification_timeout_secs")]
    pub timeout_secs: u64,
}

impl std::fmt::Debug for NotificationsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NotificationsConfig")
            .field(
                "webhook_url",
                &self.webhook_url.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "slack_webhook_url",
                &self.slack_webhook_url.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "discord_webhook_url",
                &self.discord_webhook_url.as_ref().map(|_| "<redacted>"),
            )
            .field("ntfy_url", &self.ntfy_url.as_ref().map(|_| "<redacted>"))
            .field("desktop", &self.desktop)
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

impl Default for NotificationsConfig {
    fn default() -> Self {
        Self {
            webhook_url: None,
            slack_webhook_url: None,
            discord_webhook_url: None,
            ntfy_url: None,
            desktop: false,
            timeout_secs: default_notification_timeout_secs(),
        }
    }
}

impl NotificationsConfig {
    /// Returns `true` if at least one notification sink is enabled.
    pub fn has_any_sink(&self) -> bool {
        self.webhook_url.is_some()
            || self.slack_webhook_url.is_some()
            || self.discord_webhook_url.is_some()
            || self.ntfy_url.is_some()
            || self.desktop
    }
}

const fn default_notification_timeout_secs() -> u64 {
    DEFAULT_NOTIFICATION_TIMEOUT_SECS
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
    #[serde(default)]
    pub notifications: Option<NotificationsConfig>,
    /// v0.4: per-run ssh-agent proxy (opt-in).
    #[serde(default)]
    pub ssh_agent: SshAgentConfig,
    /// v0.4: force-push guard for git smart-HTTP pushes (opt-in).
    #[serde(default)]
    pub git_guard: GitGuardConfig,
    /// v0.4 AWS credential broker (`[aws]`).
    #[serde(default)]
    pub aws: crate::aws::AwsConfig,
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
    /// Opt-in: pass TLS for hosts no rule or Ghost secret touches through uninspected (for
    /// cert-pinned tools). Off by default, because a spliced tunnel cannot enforce host rules
    /// on the HTTP requests inside it (e.g. domain fronting).
    #[serde(default)]
    pub splice_unmatched_tls: bool,
    /// Opt-in: Ghost Postgres also holds routine writes (`INSERT`, keyed `UPDATE`/`DELETE`,
    /// `CREATE TABLE`/`INDEX`/`VIEW`, locking `SELECT`) for approval.
    #[serde(default)]
    pub pg_freeze_writes: bool,
}

impl Default for DefaultsConfig {
    fn default() -> Self {
        Self {
            unmatched_action: default_unmatched_action(),
            escalation_timeout_secs: default_escalation_timeout_secs(),
            max_request_body_bytes: default_max_request_body_bytes(),
            max_response_body_bytes: default_max_response_body_bytes(),
            tofu_pin_unscoped_secrets: default_tofu_pin_unscoped_secrets(),
            splice_unmatched_tls: false,
            pg_freeze_writes: false,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub destructive: bool,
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
    pub rule_label: Option<String>,
    pub destructive: bool,
    pub timeout_secs: u64,
}

#[derive(Debug)]
struct CompiledRule {
    id: String,
    description: Option<String>,
    label: Option<String>,
    destructive: bool,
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
    lease_prices: BTreeMap<String, ModelPriceConfig>,
    notifications: Option<NotificationsConfig>,
    ssh_agent: SshAgentConfig,
    git_guard: GitGuardConfig,
    aws: crate::aws::AwsConfig,
}

/// Parses a `hyperion.toml` string into [`HyperionConfig`] without echoing raw TOML source
/// lines or Serde type-mismatch input values in parse errors (preventing accidental secret
/// disclosure such as Slack incoming webhook bearer URLs).
pub fn parse_config_toml(input: &str) -> Result<HyperionConfig, PolicyError> {
    toml::from_str(input).map_err(|err| {
        let msg = match err.span() {
            Some(span) => {
                let prefix = input.get(..span.start).unwrap_or("");
                let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
                let col = prefix
                    .rsplit_once('\n')
                    .map(|(_, tail)| tail.chars().count() + 1)
                    .unwrap_or_else(|| prefix.chars().count() + 1);
                format!("syntax or schema error at line {line}, column {col}")
            }
            None => "syntax or schema error".to_owned(),
        };
        PolicyError::TomlParse(msg)
    })
}

impl PolicyEngine {
    pub fn from_toml(input: &str) -> Result<Self, PolicyError> {
        let config = parse_config_toml(input)?;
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
            notifications: None,
            ssh_agent: SshAgentConfig::default(),
            git_guard: GitGuardConfig::default(),
            aws: crate::aws::AwsConfig::default(),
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
                        let normalized_glob = trimmed.to_ascii_lowercase();
                        let glob = GlobBuilder::new(&normalized_glob)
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
                label: rule.label,
                destructive: rule.destructive,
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

        let notifications = match config.notifications {
            Some(cfg) => {
                validate_notifications_config(&cfg)?;
                Some(cfg)
            }
            None => None,
        };

        validate_ssh_agent_config(&config.ssh_agent).map_err(PolicyError::InvalidSshAgent)?;
        validate_git_guard_config(&config.git_guard).map_err(PolicyError::InvalidGitGuard)?;
        config.aws.validate().map_err(PolicyError::InvalidAws)?;

        Ok(Self {
            defaults: config.defaults,
            rules: compiled_rules,
            secrets: compiled_secrets,
            lease_scopes: compiled_lease_scopes,
            lease_prices: config.leases.prices,
            notifications,
            ssh_agent: config.ssh_agent,
            git_guard: config.git_guard,
            aws: config.aws,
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

    /// Model price overrides from `[leases.prices."<model>"]`.
    pub fn lease_prices(&self) -> &BTreeMap<String, ModelPriceConfig> {
        &self.lease_prices
    }

    /// Optional outbound escalation notification sinks (`[notifications]` in `hyperion.toml`).
    pub fn notifications(&self) -> Option<&NotificationsConfig> {
        self.notifications.as_ref()
    }

    /// `[ssh_agent]` settings (v0.4).
    pub fn ssh_agent(&self) -> &SshAgentConfig {
        &self.ssh_agent
    }

    /// `[git_guard]` settings (v0.4).
    pub fn git_guard(&self) -> &GitGuardConfig {
        &self.git_guard
    }

    /// `[aws]` credential broker settings (v0.4).
    pub fn aws(&self) -> &crate::aws::AwsConfig {
        &self.aws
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
                rule_label: None,
                destructive: false,
                timeout_secs: self.defaults.escalation_timeout_secs,
            };
        }

        let normalized_path = match normalize_policy_path(&req.path) {
            Ok(p) => p,
            Err(reason) => {
                let action = match self.defaults.unmatched_action {
                    PolicyAction::Deny => PolicyAction::Deny,
                    PolicyAction::Allow | PolicyAction::Freeze => PolicyAction::Freeze,
                };
                return PolicyMatch {
                    action,
                    rule_id: Some("path-normalization-ambiguous".to_owned()),
                    rule_description: Some(reason.to_owned()),
                    rule_label: None,
                    destructive: false,
                    timeout_secs: self.defaults.escalation_timeout_secs,
                };
            }
        };
        let lower_headers: HashSet<String> = req
            .headers
            .keys()
            .map(|k| k.trim().to_ascii_lowercase())
            .collect();
        let mut parsed_json: Option<Option<serde_json::Value>> = None;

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
                && !path_matcher.is_match(&normalized_path)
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
                let json_val = parsed_json
                    .get_or_insert_with(|| serde_json::from_str::<serde_json::Value>(body).ok())
                    .as_ref();
                if !needles.iter().all(|needle| {
                    body.contains(needle.as_str())
                        || json_val.is_some_and(|v| {
                            json_contains_case_insensitive(v, &needle.to_lowercase())
                        })
                }) {
                    continue;
                }
            }

            return PolicyMatch {
                action: rule.action,
                rule_id: Some(rule.id.clone()),
                rule_description: rule.description.clone(),
                rule_label: rule.label.clone(),
                destructive: rule.destructive,
                timeout_secs: rule
                    .timeout_secs
                    .unwrap_or(self.defaults.escalation_timeout_secs),
            };
        }

        PolicyMatch {
            action: self.defaults.unmatched_action,
            rule_id: None,
            rule_description: None,
            rule_label: None,
            destructive: false,
            timeout_secs: self.defaults.escalation_timeout_secs,
        }
    }

    /// Returns `true` if `host` matches any compiled policy rule's host pattern
    /// (including rules with no host filter, which apply to all hosts).
    pub fn matches_any_rule_host(&self, host: &str) -> bool {
        let normalized = normalize_host(host);
        if normalized.is_empty() {
            return false;
        }
        self.rules
            .iter()
            .any(|rule| rule.host_matcher.is_match(&normalized))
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

/// Normalizes a request URL path for deterministic, bypass-resistant policy matching.
///
/// Performs:
/// 1. Strips query string (`?...`) and fragment (`#...`).
/// 2. Percent-decodes `%XX` sequences; fails closed (`Err("ambiguous path encoding")`) on
///    `%00` (NUL), `%2f`/`%2F` (encoded slash), `%5c`/`%5C` (encoded backslash), literal
///    NUL/backslash, invalid/truncated `%` escapes, or invalid UTF-8.
/// 3. Strips matrix/path-segment parameters (`;...`) inside each `/`-separated segment.
/// 4. Collapses consecutive slashes (`//` -> `/`).
/// 5. Resolves `.` and `..` dot-segments (RFC 3986).
/// 6. Lowercases ASCII characters for case-insensitive matching against lowercased rule globs.
pub fn normalize_policy_path(raw: &str) -> Result<String, &'static str> {
    let path = strip_query_and_fragment(raw);
    let bytes = path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b == 0 || b == b'\\' {
            return Err("ambiguous path encoding");
        }
        if b == b'%' {
            if i + 2 >= bytes.len() {
                return Err("ambiguous path encoding");
            }
            let hi = decode_hex_nibble(bytes[i + 1]).ok_or("ambiguous path encoding")?;
            let lo = decode_hex_nibble(bytes[i + 2]).ok_or("ambiguous path encoding")?;
            let val = (hi << 4) | lo;
            if val == b'%' {
                return Err("ambiguous nested percent encoding");
            }
            if val == 0 || val == b'/' || val == b'\\' {
                return Err("ambiguous path encoding");
            }
            decoded.push(val);
            i += 3;
        } else {
            decoded.push(b);
            i += 1;
        }
    }

    let decoded_str = String::from_utf8(decoded).map_err(|_| "ambiguous path encoding")?;

    let mut segments: Vec<&str> = Vec::new();
    for raw_seg in decoded_str.split('/') {
        let seg = raw_seg.split(';').next().unwrap_or(raw_seg);
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            segments.pop();
        } else {
            segments.push(seg);
        }
    }

    let mut out = String::with_capacity(decoded_str.len().max(1));
    if segments.is_empty() {
        out.push('/');
    } else {
        for seg in &segments {
            out.push('/');
            out.push_str(seg);
        }
        if decoded_str.ends_with('/') {
            out.push('/');
        }
    }
    out.make_ascii_lowercase();
    Ok(out)
}

fn json_contains_case_insensitive(value: &serde_json::Value, needle_lower: &str) -> bool {
    match value {
        serde_json::Value::String(s) => s.to_lowercase().contains(needle_lower),
        serde_json::Value::Array(arr) => arr
            .iter()
            .any(|v| json_contains_case_insensitive(v, needle_lower)),
        serde_json::Value::Object(map) => map
            .values()
            .any(|v| json_contains_case_insensitive(v, needle_lower)),
        _ => false,
    }
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn strip_query_and_fragment(path: &str) -> &str {
    let without_fragment = path.split('#').next().unwrap_or(path);
    without_fragment
        .split('?')
        .next()
        .unwrap_or(without_fragment)
}

/// Validates a `[notifications]` configuration block.
///
/// Enforces:
/// - `timeout_secs` in `1..=MAX_NOTIFICATION_TIMEOUT_SECS`
/// - `webhook_url` and `slack_webhook_url` (when present) are valid `https://` URLs
///   (or `http://127.0.0.1` / `http://localhost` / `http://[::1]` for local testing),
/// - `discord_webhook_url` and `ntfy_url` (when present) require `https://`
/// - All sink URLs contain no userinfo (`@`) and have a non-empty host
pub fn validate_notifications_config(cfg: &NotificationsConfig) -> Result<(), PolicyError> {
    if cfg.timeout_secs == 0 || cfg.timeout_secs > MAX_NOTIFICATION_TIMEOUT_SECS {
        return Err(PolicyError::InvalidNotificationTimeout {
            value: cfg.timeout_secs,
            max: MAX_NOTIFICATION_TIMEOUT_SECS,
        });
    }

    for (field, url, allow_loopback_http) in [
        ("webhook_url", &cfg.webhook_url, true),
        ("slack_webhook_url", &cfg.slack_webhook_url, true),
        ("discord_webhook_url", &cfg.discord_webhook_url, false),
        ("ntfy_url", &cfg.ntfy_url, false),
    ] {
        if let Some(url) = url {
            validate_notification_url(field, url, allow_loopback_http)?;
        }
    }
    Ok(())
}

fn validate_notification_url(
    field: &'static str,
    raw: &str,
    allow_loopback_http: bool,
) -> Result<(), PolicyError> {
    if raw.is_empty()
        || raw.bytes().any(|b| {
            b <= 0x20
                || b >= 0x7f
                || matches!(
                    b,
                    b'<' | b'>' | b'"' | b'{' | b'}' | b'|' | b'\\' | b'^' | b'`'
                )
        })
    {
        return Err(PolicyError::InvalidNotificationUrl {
            field,
            reason: "URL must be non-empty ASCII and contain no whitespace, control, or disallowed URI characters",
        });
    }

    let invalid_scheme = || PolicyError::InvalidNotificationUrl {
        field,
        reason: if allow_loopback_http {
            "URL scheme must be https (or http for localhost/127.0.0.1/[::1])"
        } else {
            "URL scheme must be https"
        },
    };
    let (scheme_raw, rest) = raw.split_once("://").ok_or_else(invalid_scheme)?;

    let is_http = scheme_raw.eq_ignore_ascii_case("http");
    if !(scheme_raw.eq_ignore_ascii_case("https") || (allow_loopback_http && is_http)) {
        return Err(invalid_scheme());
    }

    if rest.contains('#') {
        return Err(PolicyError::InvalidNotificationUrl {
            field,
            reason: "URL must not contain a fragment (#)",
        });
    }

    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err(PolicyError::InvalidNotificationUrl {
            field,
            reason: "URL must have a non-empty host",
        });
    }

    if authority.contains('@') {
        return Err(PolicyError::InvalidNotificationUrl {
            field,
            reason: "URL must not contain userinfo (@)",
        });
    }

    let is_loopback = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_host, after_close)) = after_open.split_once(']') else {
            return Err(PolicyError::InvalidNotificationUrl {
                field,
                reason: "malformed IPv6 host literal",
            });
        };
        let ipv6_addr: std::net::Ipv6Addr =
            ipv6_host
                .parse()
                .map_err(|_| PolicyError::InvalidNotificationUrl {
                    field,
                    reason: "invalid IPv6 host literal",
                })?;
        if !after_close.is_empty() {
            let Some(port_str) = after_close.strip_prefix(':') else {
                return Err(PolicyError::InvalidNotificationUrl {
                    field,
                    reason: "unexpected characters after IPv6 host literal",
                });
            };
            validate_port(field, port_str)?;
        }
        ipv6_addr.is_loopback()
    } else {
        let (host_part, port_opt) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if host_part.is_empty()
            || host_part.starts_with('.')
            || host_part.ends_with('.')
            || host_part.contains("..")
            || !host_part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return Err(PolicyError::InvalidNotificationUrl {
                field,
                reason: "URL host is empty or invalid",
            });
        }
        if let Some(port_str) = port_opt {
            validate_port(field, port_str)?;
        }
        let host_lower = host_part.to_ascii_lowercase();
        matches!(host_lower.as_str(), "127.0.0.1" | "localhost")
    };

    if is_http && !is_loopback {
        return Err(PolicyError::InvalidNotificationUrl {
            field,
            reason: "plain http:// is only allowed for localhost, 127.0.0.1, or [::1]",
        });
    }

    Ok(())
}

fn validate_port(field: &'static str, port_str: &str) -> Result<(), PolicyError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PolicyError::InvalidNotificationUrl {
            field,
            reason: "URL port must be numeric",
        });
    }
    match port_str.parse::<u16>() {
        Ok(port) if port > 0 => Ok(()),
        _ => Err(PolicyError::InvalidNotificationUrl {
            field,
            reason: "URL port must be in 1..=65535",
        }),
    }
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

    #[test]
    fn notifications_config_accepts_valid_https_and_loopback_http() {
        let https_toml = r#"
            version = 1

            [notifications]
            webhook_url = "https://hooks.example.com/hyperion"
            slack_webhook_url = "https://hooks.slack.com/services/T000/B000/XXXX"
        "#;
        let engine = PolicyEngine::from_toml(https_toml).expect("valid https notifications");
        let notif = engine.notifications().expect("notifications present");
        assert_eq!(
            notif.webhook_url.as_deref(),
            Some("https://hooks.example.com/hyperion")
        );
        assert_eq!(
            notif.slack_webhook_url.as_deref(),
            Some("https://hooks.slack.com/services/T000/B000/XXXX")
        );
        assert_eq!(notif.timeout_secs, DEFAULT_NOTIFICATION_TIMEOUT_SECS);
        assert!(!notif.desktop);
        assert_eq!(notif.discord_webhook_url, None);
        assert_eq!(notif.ntfy_url, None);
        assert!(notif.has_any_sink());

        let local_toml = r#"
            version = 1

            [notifications]
            webhook_url = "http://127.0.0.1:9999/webhook"
            slack_webhook_url = "http://localhost:9999/slack"
            timeout_secs = 30
        "#;
        let local_engine = PolicyEngine::from_toml(local_toml).expect("valid localhost http");
        let local_notif = local_engine.notifications().expect("notifications present");
        assert_eq!(local_notif.timeout_secs, 30);

        let ipv6_local_toml = r#"
            version = 1

            [notifications]
            webhook_url = "http://[::1]:8080/hook"
            timeout_secs = 1
        "#;
        PolicyEngine::from_toml(ipv6_local_toml).expect("valid ipv6 loopback http");
    }

    #[test]
    fn notifications_config_loads_new_sinks_and_defaults_to_disabled() {
        let engine = PolicyEngine::from_toml("version = 1").expect("legacy policy");
        assert!(engine.notifications().is_none());

        let engine =
            PolicyEngine::from_toml("version = 1\n[notifications]\n").expect("empty table");
        let config = engine.notifications().expect("notifications present");
        assert_eq!(*config, NotificationsConfig::default());
        assert!(!config.has_any_sink());

        for (field, value) in [
            ("desktop", "true"),
            (
                "discord_webhook_url",
                "\"https://discord.com/api/webhooks/123/token\"",
            ),
            ("ntfy_url", "\"https://ntfy.sh/private-topic\""),
            ("ntfy_url", "\"https://ntfy.example.com/private-topic\""),
        ] {
            let toml = format!("version = 1\n[notifications]\n{field} = {value}\n");
            let engine = PolicyEngine::from_toml(&toml).expect("valid notifications config");
            assert!(
                engine
                    .notifications()
                    .expect("notifications present")
                    .has_any_sink()
            );
        }
    }

    #[test]
    fn discord_and_ntfy_urls_require_https_and_validation_errors_redact_urls() {
        for field in ["discord_webhook_url", "ntfy_url"] {
            for bad in [
                "",
                "http://hooks.example.com/PRIVATE_CANARY",
                "http://127.0.0.1:1234/PRIVATE_CANARY",
                "https://user:PRIVATE_CANARY@hooks.example.com",
                "https:///PRIVATE_CANARY",
                "https://hooks.example.com:0/PRIVATE_CANARY",
                "https://hooks.example.com/hook#PRIVATE_CANARY",
                "https://hooks.example.com/PRIVATE_CANARY with whitespace",
            ] {
                let toml = format!("version = 1\n[notifications]\n{field} = {bad:?}\n");
                let err = PolicyEngine::from_toml(&toml).expect_err("invalid notification URL");
                assert!(
                    matches!(err, PolicyError::InvalidNotificationUrl { field: invalid, .. } if invalid == field)
                );
                assert!(!format!("{err:?} {err}").contains("PRIVATE_CANARY"));
            }

            let toml = format!("version = 1\n[notifications]\n{field} = \"PRIVATE_CANARY\n");
            let err = PolicyEngine::from_toml(&toml).expect_err("invalid TOML string");
            assert!(!format!("{err:?} {err}").contains("PRIVATE_CANARY"));
        }
    }

    #[test]
    fn notifications_config_rejects_invalid_urls_and_timeouts() {
        let bad_urls = [
            "http://hooks.example.com/hyperion",
            "http://localhost.evil.com/hook",
            "http://127.0.0.2/hook",
            "https://user:pass@hooks.example.com/hook",
            "https://user@hooks.example.com/hook",
            "https:///missing-host",
            "https://",
            "https://:443/path",
            "ftp://hooks.example.com/hook",
            "hooks.example.com/no-scheme",
            "https://hooks.example.com:0/bad-port",
            "https://hooks.example.com:99999/bad-port",
            "https://hooks.example.com/space here",
        ];

        for bad in bad_urls {
            let toml = format!("version = 1\n[notifications]\nwebhook_url = {bad:?}\n");
            assert!(
                matches!(
                    PolicyEngine::from_toml(&toml),
                    Err(PolicyError::InvalidNotificationUrl {
                        field: "webhook_url",
                        ..
                    })
                ),
                "expected InvalidNotificationUrl for {bad}"
            );
        }

        // Also validate slack_webhook_url
        let bad_slack = r#"
            version = 1
            [notifications]
            slack_webhook_url = "http://hooks.slack.com/services/T0/B0/XX"
        "#;
        assert!(matches!(
            PolicyEngine::from_toml(bad_slack),
            Err(PolicyError::InvalidNotificationUrl {
                field: "slack_webhook_url",
                ..
            })
        ));

        // Reject timeout_secs = 0 and > 30
        for bad_timeout in [0u64, 31, 100] {
            let toml = format!(
                "version = 1\n[notifications]\nwebhook_url = \"https://hooks.example.com/h\"\ntimeout_secs = {bad_timeout}\n"
            );
            assert!(
                matches!(
                    PolicyEngine::from_toml(&toml),
                    Err(PolicyError::InvalidNotificationTimeout { value, max: 30 }) if value == bad_timeout
                ),
                "expected InvalidNotificationTimeout for {bad_timeout}"
            );
        }

        // Reject fragments, invalid URI characters, and invalid IPv6 literals
        for bad_url in [
            "https://hooks.example.com/hook#frag",
            "https://hooks.example.com/hook<bad",
            "https://hooks.example.com/hook\"bad",
            "https://[::1::2]/hook",
            "http://[::1::2]/hook",
        ] {
            let toml = format!("version = 1\n[notifications]\nwebhook_url = {bad_url:?}\n");
            assert!(
                matches!(
                    PolicyEngine::from_toml(&toml),
                    Err(PolicyError::InvalidNotificationUrl {
                        field: "webhook_url",
                        ..
                    })
                ),
                "expected InvalidNotificationUrl for {bad_url}"
            );
        }

        // Ensure TOML parse errors do not echo secret webhook URLs from the source line
        let bad_toml = "version = 1\n[notifications]\nslack_webhook_url = \"https://hooks.slack.com/services/T1/B2/SUPER_SECRET_BEARER\"\nunknown_key = true\n";
        let parse_err = PolicyEngine::from_toml(bad_toml).expect_err("unknown_key must fail");
        assert!(matches!(parse_err, PolicyError::TomlParse(_)));
        assert!(
            !parse_err.to_string().contains("SUPER_SECRET_BEARER"),
            "TOML parse error must not echo raw source lines containing secrets"
        );

        // Ensure NotificationsConfig Debug redacts webhook URLs
        let cfg = NotificationsConfig {
            webhook_url: Some("https://hooks.example.com/TOP_SECRET_PATH".to_owned()),
            slack_webhook_url: Some(
                "https://hooks.slack.com/services/T1/B2/SLACK_SECRET_TOKEN".to_owned(),
            ),
            discord_webhook_url: Some(
                "https://discord.com/api/webhooks/123/DISCORD_TOKEN".to_owned(),
            ),
            ntfy_url: Some("https://ntfy.sh/PRIVATE_TOPIC".to_owned()),
            ..NotificationsConfig::default()
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("TOP_SECRET_PATH"));
        assert!(!dbg.contains("SLACK_SECRET_TOKEN"));
        assert!(!dbg.contains("DISCORD_TOKEN"));
        assert!(!dbg.contains("PRIVATE_TOPIC"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn path_normalization_blocks_url_reshaping_bypasses() {
        let toml = r#"
            version = 1

            [[rules]]
            id = "freeze-stripe-charges"
            action = "freeze"
            hosts = ["api.stripe.com"]
            methods = ["POST"]
            paths = ["/v1/charges*"]
        "#;
        let engine = PolicyEngine::from_toml(toml).expect("valid policy");

        let bypass_paths = [
            "//v1/charges",
            "/V1/charges",
            "/v1/%63harges",
            "/./v1/charges",
            "/x/../v1/charges",
            "/v1;x/charges",
        ];

        for path in bypass_paths {
            assert_eq!(
                normalize_policy_path(path).expect("normalizes cleanly"),
                "/v1/charges",
                "unexpected normalization for {path}"
            );
            let matched = engine.evaluate(&req("POST", "api.stripe.com", path));
            assert_eq!(
                matched.action,
                PolicyAction::Freeze,
                "bypass path {path} must freeze"
            );
            assert_eq!(matched.rule_id.as_deref(), Some("freeze-stripe-charges"));
        }

        // Ambiguous encodings fail closed (Freeze when unmatched_action = allow, Deny when deny)
        let ambiguous_paths = [
            "/v1%2fcharges",
            "/v1%2Fcharges",
            "/v1%5ccharges",
            "/v1%5Ccharges",
            "/v1%00charges",
            "/v1/%ZZharges",
            "/v1/%6",
            "/v1/%ff",
        ];
        for path in ambiguous_paths {
            assert!(
                normalize_policy_path(path).is_err(),
                "ambiguous path {path} must return Err"
            );
            let res = engine.evaluate(&req("POST", "api.stripe.com", path));
            assert_eq!(
                res.action,
                PolicyAction::Freeze,
                "must fail closed on {path}"
            );
            assert_eq!(res.rule_id.as_deref(), Some("path-normalization-ambiguous"));
        }

        let deny_engine = PolicyEngine::from_toml(
            r#"
                version = 1
                [defaults]
                unmatched_action = "deny"
            "#,
        )
        .expect("deny policy");
        let denied = deny_engine.evaluate(&req("GET", "example.com", "/v1%2fcharges"));
        assert_eq!(denied.action, PolicyAction::Deny);
        assert_eq!(
            denied.rule_id.as_deref(),
            Some("path-normalization-ambiguous")
        );
    }

    #[test]
    fn early_allow_rule_cannot_be_abused_via_raw_dotdot_traversal() {
        let toml = r#"
            version = 1

            [[rules]]
            id = "allow-public"
            action = "allow"
            hosts = ["api.stripe.com"]
            paths = ["/public/*"]

            [[rules]]
            id = "freeze-stripe-charges"
            action = "freeze"
            hosts = ["api.stripe.com"]
            methods = ["POST"]
            paths = ["/v1/charges*"]
        "#;
        let engine = PolicyEngine::from_toml(toml).expect("valid policy");

        let traversal = engine.evaluate(&req("POST", "api.stripe.com", "/public/../v1/charges"));
        assert_eq!(traversal.action, PolicyAction::Freeze);
        assert_eq!(traversal.rule_id.as_deref(), Some("freeze-stripe-charges"));

        // Legitimate /public/* request still allows.
        let legit = engine.evaluate(&req("GET", "api.stripe.com", "/public/status"));
        assert_eq!(legit.action, PolicyAction::Allow);
        assert_eq!(legit.rule_id.as_deref(), Some("allow-public"));
    }

    #[test]
    fn nested_percent_encoding_fails_closed() {
        assert_eq!(
            normalize_policy_path("/v1/%2563harges"),
            Err("ambiguous nested percent encoding")
        );
        let engine = PolicyEngine::from_toml("version = 1").expect("valid policy");
        let res = engine.evaluate(&req("POST", "api.stripe.com", "/v1/%2563harges"));
        assert_eq!(res.action, PolicyAction::Freeze);
        assert_eq!(res.rule_id.as_deref(), Some("path-normalization-ambiguous"));
    }

    #[test]
    fn body_contains_matches_json_unicode_escaped_strings() {
        let toml = r#"
            version = 1

            [[rules]]
            id = "freeze-graphql-mutations"
            action = "freeze"
            hosts = ["api.github.com"]
            methods = ["POST"]
            paths = ["/graphql*"]
            body_contains = ["mutation"]
        "#;
        let engine = PolicyEngine::from_toml(toml).expect("valid policy");

        let mut escaped = req("POST", "api.github.com", "/graphql");
        escaped.body_text = Some(
            r#"{"query":"\u006dutation { updateRef(input: {}) { clientMutationId } }"}"#.to_owned(),
        );
        let m = engine.evaluate(&escaped);
        assert_eq!(m.action, PolicyAction::Freeze);
        assert_eq!(m.rule_id.as_deref(), Some("freeze-graphql-mutations"));

        let mut read_query = req("POST", "api.github.com", "/graphql");
        read_query.body_text = Some(r#"{"query":"query { viewer { login } }"}"#.to_owned());
        let q = engine.evaluate(&read_query);
        assert_eq!(q.action, PolicyAction::Allow);
    }
}
