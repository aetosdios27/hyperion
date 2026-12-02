#![forbid(unsafe_code)]

pub mod envfile;
pub mod ghost;
#[cfg(kani)]
mod kani_proofs;
pub mod lease;
pub mod ledger;
pub mod policy;
pub mod presets;
pub mod protocol;
pub mod token;
pub mod untrusted;
pub mod vault;

pub use envfile::{CompositeVault, EnvFileError, env_key_to_ghost_placeholder, parse_dotenv};
pub use ghost::{
    GHOST_PLACEHOLDER_PREFIX, GhostEngine, GhostError, InjectedSecret, KNOWN_LLM_API_HOSTS,
    RedactedResponse, SecretValue, StreamScrubber, SubstitutedRequest,
    default_allowed_hosts_for_placeholder, host_matches_pattern, is_hop_by_hop_header,
    is_llm_api_host, is_placeholder_allowed_for_host, is_unscoped_custom_placeholder,
    is_valid_placeholder, validate_response_encoding,
};
pub use lease::{
    CapabilityScope, CustomLeaseScope, LEASE_ID_PREFIX, LEASE_TOKEN_PREFIX, Lease, LeaseDecision,
    LeaseDenyReason, LeaseError, LeaseMintResult, LeaseStatus, LeasesConfig,
    MAX_POLICY_SCOPE_NAME_LEN, MAX_SCOPES_PER_LEASE, MAX_SUBJECT_LEN, hash_lease_token,
    is_well_formed_lease_token, mint_lease, validate_policy_scope_name, verify_lease_token,
};
pub use ledger::{AuditLedger, LedgerCounts, LedgerError};
pub use policy::{
    DEFAULT_NOTIFICATION_TIMEOUT_SECS, DefaultsConfig, HyperionConfig,
    MAX_NOTIFICATION_TIMEOUT_SECS, NotificationsConfig, PolicyEngine, PolicyError, PolicyMatch,
    PolicyRule, RequestMeta, SecretScopeConfig, normalize_host, normalize_secret_scope_key,
    parse_config_toml, validate_notifications_config,
};
pub use presets::PolicyPreset;
pub use protocol::{
    AuditEvent, AuditFeedResponse, CA_BUNDLE_ENV_VARS, DEFAULT_CONTROL_ADDR,
    DEFAULT_ESCALATION_TIMEOUT_SECS, DEFAULT_PROXY_ADDR, DecisionAction, DecisionRequest,
    DecisionResponse, EVENT_BROADCAST_CAPACITY, EscalationDetail, EscalationStatus,
    EscalationSummary, HealthResponse, MAX_BODY_PREVIEW_BYTES, MAX_ESCALATION_TIMEOUT_SECS,
    MAX_PENDING_ESCALATIONS, MAX_REQUEST_BODY_BYTES, MAX_RESPONSE_BODY_BYTES, PROXY_ENV_VARS,
    PolicyAction, WsServerEvent, is_relay_allowed_path,
};
pub use token::{CapabilityTokenService, TokenError, VerifiedToken};
pub use untrusted::{
    MAX_AGENT_CONTEXT_CHARS, UNTRUSTED_AGENT_CONTEXT_LABEL, escape_for_display,
    label_untrusted_agent_text, sanitize_untrusted_line, strip_terminal_escapes,
};
pub use vault::{
    EncryptedFileVault, FallbackVault, InMemoryVault, KeyringVault, NOTIFY_SIGNING_SECRET_KEY,
    SecretVault, VaultError,
};
