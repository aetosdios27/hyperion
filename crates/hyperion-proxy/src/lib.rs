#![forbid(unsafe_code)]

// Only the `differential-sigv4` integration test uses these oracle crates.
#[cfg(feature = "differential-sigv4")]
use {aws_credential_types as _, aws_sigv4 as _, aws_smithy_runtime_api as _};

pub mod aws_broker;
pub mod ca;
pub mod cidr;
pub mod control;
pub mod error;
pub mod escalate;
pub mod gateway;
pub mod git_guard;
pub mod lease;
pub mod notify;
pub mod pg_proxy;
pub mod proxy;
pub mod redis_proxy;
mod self_target;
mod session;
mod spend;
pub mod ssh_agent;

pub use aws_broker::{
    AWS_BROKER_RULE_ID, AWS_SIGNATURE_MISMATCH_RULE_ID, AWS_STREAMING_RULE_ID, AwsBroker,
    AwsBrokerError, AwsGhostCredentials, AwsInspection,
};
pub use ca::{
    CA_BUNDLE_FILENAME, CA_CERT_FILENAME, CA_KEY_FILENAME, CA_LOCK_FILENAME, CA_LOCK_TIMEOUT,
    CaInspection, CaLock, DEFAULT_CA_CACHE_SIZE, LocalCa,
};
pub use cidr::{CidrNet, ParseCidrError};
pub use control::{
    ControlState, OPERATOR_TOKEN_HEADER, WS_PROTOCOL, WS_TICKET_TTL_MS, generate_operator_token,
    local_router, relay_router,
};
pub use error::ProxyError;
pub use escalate::{
    ABANDONED_REASON, AbandonHook, EscalationCoordinator, FreezeDecision, FreezeOutcome,
    FreezeRequest, FreezeResolution,
};
pub use gateway::{
    FORBIDDEN_TARGET_ERROR, GATEWAY_AUDIT_RULE_ID, NOT_A_PROXY_REQUEST_ERROR, PROXY_AUTH_REALM,
    PROXY_AUTH_REQUIRED_ERROR, PROXY_AUTH_USERNAME, ProxyCredentials, is_forbidden_gateway_target,
};
pub use hyperion_core as core;
pub use lease::{
    LEASE_AUDIT_RULE_ID, LEASE_DENIED_ERROR, LEASE_HEADER, LeaseGate, LeaseGrant,
    LeaseRejectReason, LeaseRejection, PresentedLease,
};
pub use notify::{
    EVENT_ESCALATION_CREATED, EscalationNotifier, EscalationWebhookPayload,
    MAX_CONCURRENT_NOTIFICATIONS, NOTIFIER_USER_AGENT, SIGNATURE_HEADER, TIMESTAMP_HEADER,
    build_discord_payload, build_slack_payload, build_webhook_payload, compute_webhook_signature,
    redact_url_for_log,
};
pub use pg_proxy::{PgProxyConfig, PgProxyHandle, start_pg_proxy};
pub use proxy::{
    DaemonConfig, HyperionDaemon, HyperionProxyHandler, OUTPUT_CLAMPED_HEADER, ProxyShared,
    StreamingRedactorBody, build_client_tls_config_for_ca, start_doctor_echo_server, start_proxy,
    start_proxy_with_connector, start_proxy_with_tls_config,
};
pub use redis_proxy::{RedisProxyConfig, RedisProxyHandle, start_redis_proxy};
pub use session::SessionStats;
pub use ssh_agent::{
    SSH_AGENT_DENIED_RULE_ID, SSH_AGENT_SIGN_RULE_ID, SSH_SIGN_METHOD, SshAgentProxyConfig,
    SshAgentProxyHandle, start_ssh_agent_proxy,
};
