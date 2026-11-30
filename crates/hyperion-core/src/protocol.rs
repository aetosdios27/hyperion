use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Maximum buffered outbound request body size (1 MiB).
pub const MAX_REQUEST_BODY_BYTES: usize = 1_048_576;

/// Maximum buffered response body size when scrubbing injected secrets (4 MiB).
pub const MAX_RESPONSE_BODY_BYTES: usize = 4_194_304;

/// Default Freeze-and-Escalate wait timeout in seconds.
pub const DEFAULT_ESCALATION_TIMEOUT_SECS: u64 = 300;

/// Maximum allowed Freeze-and-Escalate wait timeout in seconds (1 hour).
pub const MAX_ESCALATION_TIMEOUT_SECS: u64 = 3_600;

/// Maximum concurrent pending escalations held in memory.
pub const MAX_PENDING_ESCALATIONS: usize = 256;

/// Broadcast channel capacity for live control-plane events.
pub const EVENT_BROADCAST_CAPACITY: usize = 512;

/// Maximum bytes included in an escalation's `body_preview` (64 KiB).
pub const MAX_BODY_PREVIEW_BYTES: usize = 65_536;

/// Default local bind address for the MITM proxy listener.
pub const DEFAULT_PROXY_ADDR: &str = "127.0.0.1:8787";

/// Default local bind address for the HTTP/WS control-plane server.
pub const DEFAULT_CONTROL_ADDR: &str = "127.0.0.1:8788";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction {
    Allow,
    Deny,
    Freeze,
}

impl PolicyAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Freeze => "freeze",
        }
    }
}

impl fmt::Display for PolicyAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PolicyAction {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "allow" => Ok(Self::Allow),
            "deny" => Ok(Self::Deny),
            "freeze" => Ok(Self::Freeze),
            other => Err(format!("unknown policy action: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalationStatus {
    Pending,
    Approved,
    EditedAndApproved,
    Denied,
    TimedOut,
    Cancelled,
}

impl EscalationStatus {
    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::Pending)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::EditedAndApproved => "edited_and_approved",
            Self::Denied => "denied",
            Self::TimedOut => "timed_out",
            Self::Cancelled => "cancelled",
        }
    }
}

impl fmt::Display for EscalationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EscalationStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending" => Ok(Self::Pending),
            "approved" => Ok(Self::Approved),
            "edited_and_approved" => Ok(Self::EditedAndApproved),
            "denied" => Ok(Self::Denied),
            "timed_out" => Ok(Self::TimedOut),
            "cancelled" => Ok(Self::Cancelled),
            other => Err(format!("unknown escalation status: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionAction {
    Approve,
    Deny,
    Edit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
    pub pending_escalations: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: String,
    pub ts_ms: u64,
    pub method: String,
    pub host: String,
    pub path: String,
    pub action: PolicyAction,
    pub rule_id: Option<String>,
    pub ghost_placeholders: Vec<String>,
    pub status_code: Option<u16>,
    pub escalation_id: Option<String>,
    pub escalation_status: Option<EscalationStatus>,
    pub latency_ms: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalationSummary {
    pub id: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub method: String,
    pub host: String,
    pub path: String,
    pub rule_id: Option<String>,
    pub rule_description: Option<String>,
    pub ghost_placeholders: Vec<String>,
    pub status: EscalationStatus,
    pub capability_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalationDetail {
    pub id: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub status: EscalationStatus,
    pub method: String,
    pub host: String,
    pub path: String,
    pub rule_id: Option<String>,
    pub rule_description: Option<String>,
    pub ghost_placeholders: Vec<String>,
    pub headers: BTreeMap<String, String>,
    pub body_preview: Option<String>,
    pub body_truncated: bool,
    pub decided_at_ms: Option<u64>,
    pub decision_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFeedResponse {
    pub events: Vec<AuditEvent>,
    pub pending_escalations: Vec<EscalationSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionRequest {
    pub action: DecisionAction,
    #[serde(default)]
    pub edited_headers: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub edited_body: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionResponse {
    pub id: String,
    pub status: EscalationStatus,
    pub decided_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsServerEvent {
    AuditEvent {
        event: AuditEvent,
    },
    EscalationCreated {
        escalation: EscalationSummary,
    },
    EscalationResolved {
        id: String,
        status: EscalationStatus,
        decided_at_ms: u64,
        reason: Option<String>,
    },
    Lagged {
        skipped: u64,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escalation_status_wire_serialization() {
        let cases = [
            (EscalationStatus::Pending, "\"pending\""),
            (EscalationStatus::Approved, "\"approved\""),
            (
                EscalationStatus::EditedAndApproved,
                "\"edited_and_approved\"",
            ),
            (EscalationStatus::Denied, "\"denied\""),
            (EscalationStatus::TimedOut, "\"timed_out\""),
            (EscalationStatus::Cancelled, "\"cancelled\""),
        ];

        for (status, expected) in cases {
            let serialized = serde_json::to_string(&status).expect("serialize status");
            assert_eq!(serialized, expected);
            let deserialized: EscalationStatus =
                serde_json::from_str(&serialized).expect("deserialize status");
            assert_eq!(deserialized, status);
            assert_eq!(status.is_terminal(), status != EscalationStatus::Pending);
        }
    }

    #[test]
    fn ws_server_event_tag_format() {
        let resolved = WsServerEvent::EscalationResolved {
            id: "esc_1".to_owned(),
            status: EscalationStatus::EditedAndApproved,
            decided_at_ms: 1_700_000_000_000,
            reason: Some("looks good".to_owned()),
        };
        let value = serde_json::to_value(&resolved).expect("to value");
        assert_eq!(value["type"], "escalation_resolved");
        assert_eq!(value["status"], "edited_and_approved");
        assert_eq!(value["id"], "esc_1");

        let lagged = WsServerEvent::Lagged { skipped: 5 };
        let lagged_val = serde_json::to_value(&lagged).expect("to value");
        assert_eq!(lagged_val["type"], "lagged");
        assert_eq!(lagged_val["skipped"], 5);
    }
}
