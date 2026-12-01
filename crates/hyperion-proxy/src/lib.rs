#![forbid(unsafe_code)]

pub mod ca;
pub mod control;
pub mod error;
pub mod escalate;
pub mod lease;
pub mod proxy;

pub use ca::{CA_CERT_FILENAME, CA_KEY_FILENAME, DEFAULT_CA_CACHE_SIZE, LocalCa};
pub use control::{ControlState, local_router, relay_router};
pub use error::ProxyError;
pub use escalate::{
    ABANDONED_REASON, AbandonHook, EscalationCoordinator, FreezeDecision, FreezeOutcome,
    FreezeRequest, FreezeResolution,
};
pub use hyperion_core as core;
pub use lease::{
    LEASE_AUDIT_RULE_ID, LEASE_DENIED_ERROR, LEASE_HEADER, LeaseGate, LeaseGrant,
    LeaseRejectReason, LeaseRejection, PresentedLease,
};
pub use proxy::{
    DaemonConfig, HyperionDaemon, HyperionProxyHandler, ProxyShared, StreamingRedactorBody,
    start_proxy, start_proxy_with_tls_config,
};
