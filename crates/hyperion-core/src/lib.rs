#![forbid(unsafe_code)]

// Only the `differential-pg` integration test uses the libpg_query oracle.
#[cfg(feature = "differential-pg")]
use pg_query as _;

pub mod aws;
pub mod aws_sigv4;
pub mod bundle;
pub mod envfile;
pub mod ghost;
pub mod git_push;
pub mod hold;
#[cfg(kani)]
mod kani_proofs;
pub mod lease;
pub mod ledger;
pub mod pg_sql;
pub mod policy;
pub mod policy_trust;
pub mod presets;
pub mod pricing;
pub mod protocol;
pub mod redis_resp;
pub mod sni;
pub mod spend;
pub mod ssh_agent_policy;
pub mod ssh_agent_wire;
pub mod token;
pub mod untrusted;
pub mod vault;

pub use aws::{
    AwsConfig, AwsCredentials, AwsOperation, AwsVerdict, CREDENTIAL_RETURNING_ACTIONS,
    DEFAULT_AWS_PLACEHOLDER, classify_aws_request, generate_ghost_secret_access_key,
    ghost_access_key_id_for, is_aws_host, is_aws_service_endpoint, parse_aws_credentials,
};
pub use aws_sigv4::AwsSigError;
pub use bundle::{
    BundleError, LEASE_BUNDLE_VERSION, LEASE_SCOPES_FILENAME, LeaseBundlePayload, LeaseScopeStore,
    LeasedSecretEntry, MAX_LEASE_BUNDLE_BYTES, MAX_SIGNED_LEASE_BUNDLE_BYTES, SecretExpiryStore,
    SshEd25519Signer, VerifiedLeaseBundle, decrypt_lease_bundle,
    decrypt_lease_bundle_from_key_path, encrypt_lease_bundle, is_secret_expired,
    open_signed_lease_bundle, parse_ssh_recipient, read_ssh_identity_file,
    seal_signed_lease_bundle, ssh_ed25519_fingerprint,
};
pub use envfile::{
    CompositeVault, DotenvEntry, EnvFileError, env_key_to_ghost_placeholder, parse_dotenv,
    parse_dotenv_entries,
};
pub use ghost::{
    GHOST_PLACEHOLDER_PREFIX, GhostEngine, GhostError, InjectedSecret, KNOWN_LLM_API_HOSTS,
    RedactedResponse, SecretValue, StreamScrubber, SubstitutedRequest,
    default_allowed_hosts_for_placeholder, host_matches_pattern, is_hop_by_hop_header,
    is_llm_api_host, is_placeholder_allowed_for_host, is_unscoped_custom_placeholder,
    is_valid_placeholder, validate_response_encoding,
};
pub use git_push::{
    GIT_FORCE_PUSH_RULE_ID, GitGuardConfig, GitPushError, PushEndpoint, RefUpdate,
    classify_push_endpoint, is_receive_pack_request, parse_commit_parents,
    parse_receive_pack_commands,
};
pub use hold::{
    Amount, BudgetState, Generation, HOLD_TTL_MS, HoldDenial, MAX_ACTIVE_HOLDS_PER_LEASE,
    RequestClass, Settlement, classify_request, settlement,
};
pub use lease::{
    CapabilityScope, CustomLeaseScope, LEASE_ID_PREFIX, LEASE_TOKEN_PREFIX, Lease, LeaseDecision,
    LeaseDenyReason, LeaseError, LeaseMintResult, LeaseStatus, LeasesConfig,
    MAX_POLICY_SCOPE_NAME_LEN, MAX_SCOPES_PER_LEASE, MAX_SUBJECT_LEN, hash_lease_token,
    is_well_formed_lease_token, mint_lease, validate_policy_scope_name, verify_lease_token,
};
pub use ledger::{AuditEntry, AuditLedger, HoldRefusal, LeaseHold, LedgerCounts, LedgerError};
pub use pg_sql::{
    DEFAULT_PG_PROXY_PORT, GHOST_PG_USER, MAX_PG_FRAME_BYTES, MAX_PG_STARTUP_BYTES,
    PG_CANCEL_REQUEST_CODE, PG_PROTOCOL_V3, PG_SSL_REQUEST_CODE, PgDsn, PgFrontendFrame,
    PgStartupPacket, PgWireError, SqlFocus, SqlIndeterminate, SqlMutationKind, SqlRisk, assess_sql,
    build_error_response, build_ghost_postgres_dsn, build_ghost_postgres_session_dsn,
    build_ready_for_query, build_startup_message, classify_destructive_sql,
    extract_ghost_pg_placeholder, ghost_pg_user_for, is_ghost_postgres_dsn, parse_frontend_frame,
    parse_postgres_dsn, parse_startup_packet, pg_client_options, redact_sql_preview,
    rewrite_ghost_pg_dsns, sql_focus, sql_may_start_copy, strip_sql_comments,
    unsupported_pg_option,
};
pub use policy::{
    DEFAULT_NOTIFICATION_TIMEOUT_SECS, DefaultsConfig, HyperionConfig,
    MAX_NOTIFICATION_TIMEOUT_SECS, NotificationsConfig, PolicyEngine, PolicyError, PolicyMatch,
    PolicyRule, RequestMeta, SecretScopeConfig, normalize_host, normalize_secret_scope_key,
    parse_config_toml, validate_notifications_config,
};
pub use policy_trust::{
    LockState, MAX_POLICY_TRUST_FILE_BYTES, POLICY_LOCK_FILENAME, PolicyTrust,
    TRUSTED_POLICIES_FILENAME, TrustedPolicies, digest_hex, is_policy_trusted, parse_policy_lock,
    policy_digest, render_policy_lock, verify_policy_trust,
};
pub use presets::PolicyPreset;
pub use pricing::{ModelPrice, ModelPriceConfig, PriceTable, UsdPerMillion};
pub use protocol::{
    ApprovalMetadata, AuditEvent, AuditFeedResponse, CA_BUNDLE_ENV_VARS, DEFAULT_CONTROL_ADDR,
    DEFAULT_ESCALATION_TIMEOUT_SECS, DEFAULT_PROXY_ADDR, DecisionAction, DecisionRequest,
    DecisionResponse, EVENT_BROADCAST_CAPACITY, EscalationDetail, EscalationStatus,
    EscalationSummary, HealthResponse, MAX_BODY_PREVIEW_BYTES, MAX_ESCALATION_TIMEOUT_SECS,
    MAX_PENDING_ESCALATIONS, MAX_REQUEST_BODY_BYTES, MAX_RESPONSE_BODY_BYTES, PROXY_ENV_VARS,
    PolicyAction, WsServerEvent, is_destructive_rule, is_relay_allowed_path,
};
pub use redis_resp::{
    DEFAULT_REDIS_PORT, GHOST_REDIS_USER_PREFIX, REDIS_BULK_DELETE_THRESHOLD, RedisDsn,
    RedisRiskKind, build_ghost_redis_session_dsn, ghost_redis_user_for, parse_redis_dsn,
    rewrite_hello_identity,
};
pub use sni::{
    MAX_TLS_CLIENT_HELLO_BYTES, MAX_TLS_RECORDS_PER_HELLO, SniDecision, SniParseStatus,
    decide_sni_action, parse_client_hello_sni,
};
pub use spend::{
    BudgetDecision, LeaseBudget, LlmUsage, LlmUsageInspector, SpendLimitConfig, SpendTracker,
    SpendTrackerError, extract_llm_usage, is_metered_llm_host,
};
pub use ssh_agent_policy::{KnownHosts, SignDecision, SignVerdict, SshAgentConfig, SshAgentPolicy};
pub use token::{CapabilityTokenService, TokenError, VerifiedToken};
pub use untrusted::{
    MAX_AGENT_CONTEXT_CHARS, UNTRUSTED_AGENT_CONTEXT_LABEL, escape_for_display,
    label_untrusted_agent_text, sanitize_untrusted_line, strip_terminal_escapes,
};
pub use vault::{
    EncryptedFileVault, ExpiryCheckingVault, FallbackVault, InMemoryVault, KeyringVault,
    NOTIFY_SIGNING_SECRET_KEY, SecretVault, VaultError,
};
