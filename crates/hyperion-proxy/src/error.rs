use hyperion_core::{EscalationStatus, GhostError, LedgerError, PolicyError, TokenError};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("CA I/O error: {0}")]
    CaIo(#[source] std::io::Error),

    #[error("failed to generate local CA certificate: {0}")]
    CaGeneration(#[source] rcgen::Error),

    #[error("failed to parse local CA certificate or key: {0}")]
    CaParse(#[source] rcgen::Error),

    #[error("escalation queue is full (max {max} pending escalations)")]
    EscalationQueueFull { max: usize },

    #[error("escalation '{0}' not found")]
    EscalationNotFound(String),

    #[error("escalation '{id}' is already resolved with status '{status}'")]
    EscalationAlreadyResolved {
        id: String,
        status: EscalationStatus,
    },

    #[error("invalid escalation decision: {0}")]
    InvalidDecision(String),

    #[error("capability token error: {0}")]
    Token(#[from] TokenError),

    #[error("audit ledger error: {0}")]
    Ledger(#[from] LedgerError),

    #[error("ghost credential error: {0}")]
    Ghost(#[from] GhostError),

    #[error("policy error: {0}")]
    Policy(#[from] PolicyError),

    #[error("internal lock poisoned")]
    LockPoisoned,

    #[error("failed to start proxy server: {0}")]
    ProxyServer(String),

    #[error("failed to start control server: {0}")]
    ControlServer(#[source] std::io::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
