#![forbid(unsafe_code)]

pub mod ghost;
pub mod ledger;
pub mod policy;
pub mod protocol;
pub mod token;
pub mod vault;

pub use ghost::{
    GHOST_PLACEHOLDER_PREFIX, GhostEngine, GhostError, InjectedSecret, RedactedResponse,
    SecretValue, SubstitutedRequest, is_hop_by_hop_header, is_valid_placeholder,
};
pub use ledger::{AuditLedger, LedgerError};
pub use policy::{
    DefaultsConfig, HyperionConfig, PolicyEngine, PolicyError, PolicyMatch, PolicyRule, RequestMeta,
};
pub use protocol::{
    AuditEvent, AuditFeedResponse, DEFAULT_CONTROL_ADDR, DEFAULT_ESCALATION_TIMEOUT_SECS,
    DEFAULT_PROXY_ADDR, DecisionAction, DecisionRequest, DecisionResponse,
    EVENT_BROADCAST_CAPACITY, EscalationDetail, EscalationStatus, EscalationSummary,
    HealthResponse, MAX_BODY_PREVIEW_BYTES, MAX_ESCALATION_TIMEOUT_SECS, MAX_PENDING_ESCALATIONS,
    MAX_REQUEST_BODY_BYTES, MAX_RESPONSE_BODY_BYTES, PolicyAction, WsServerEvent,
};
pub use token::{CapabilityTokenService, TokenError, VerifiedToken};
pub use vault::{
    EncryptedFileVault, FallbackVault, InMemoryVault, KeyringVault, SecretVault, VaultError,
};
