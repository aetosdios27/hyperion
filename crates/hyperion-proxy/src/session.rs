//! Running totals for the end-of-session summary.
//!
//! Counted where audit events are published, not by a subscriber of the broadcast channel, so a
//! lagging subscriber cannot make the summary undercount. Fixed size: counters only.

use hyperion_core::{AuditEvent, EscalationStatus, PolicyAction};

use crate::lease::LEASE_AUDIT_RULE_ID;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SessionStats {
    pub requests: u64,
    pub passed: u64,
    pub denied: u64,
    pub held_approved: u64,
    pub held_denied: u64,
    pub timed_out: u64,
    pub held_cancelled: u64,
    pub held_pending: u64,
    pub failed: u64,
    pub ghost_swaps: u64,
    pub tunnels_refused: u64,
}

impl SessionStats {
    /// Adds one audit event to the totals.
    pub fn record(&mut self, ev: &AuditEvent) {
        if ev.method == "CONNECT" {
            // Tunnels are plumbing; only a refused one counts.
            if ev.action == PolicyAction::Deny {
                self.tunnels_refused += 1;
            }
            return;
        }
        self.requests += 1;
        let swaps = ev.ghost_placeholders.len() as u64;

        // Before the escalation status: a lease revoked mid-freeze denies an approved request.
        if ev.action == PolicyAction::Deny && ev.rule_id.as_deref() == Some(LEASE_AUDIT_RULE_ID) {
            if ev.escalation_id.is_some() || ev.escalation_status.is_some() {
                self.held_denied += 1;
            } else {
                self.denied += 1;
            }
            return;
        }

        if let Some(status) = ev.escalation_status {
            match status {
                EscalationStatus::Approved | EscalationStatus::EditedAndApproved => {
                    self.held_approved += 1;
                    self.ghost_swaps += swaps;
                }
                EscalationStatus::Denied => self.held_denied += 1,
                EscalationStatus::TimedOut => self.timed_out += 1,
                EscalationStatus::Cancelled => self.held_cancelled += 1,
                EscalationStatus::Pending => self.held_pending += 1,
            }
            return;
        }

        match ev.action {
            // A freeze here failed before an escalation existed (e.g. queue full).
            PolicyAction::Deny | PolicyAction::Freeze => self.denied += 1,
            PolicyAction::Allow => {
                // An upstream failure can follow a successful substitution, including on a
                // WebSocket upgrade. Count the injected ghosts from the in-flight event.
                if ev.error.is_none() || matches!(ev.status_code, Some(502 | 504)) {
                    self.ghost_swaps += swaps;
                }
                if ev.error.is_some() {
                    self.failed += 1;
                } else {
                    self.passed += 1;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn audit(action: PolicyAction, method: &str, status: Option<u16>) -> AuditEvent {
        AuditEvent {
            id: "evt".to_owned(),
            ts_ms: 1,
            method: method.to_owned(),
            host: "api.example.com".to_owned(),
            path: "/v1/things".to_owned(),
            action,
            rule_id: None,
            ghost_placeholders: vec!["HYP_GHOST_DEMO".to_owned()],
            status_code: status,
            escalation_id: None,
            escalation_status: None,
            latency_ms: None,
            error: None,
            lease_id: None,
        }
    }

    #[test]
    fn each_outcome_is_counted() {
        let mut s = SessionStats::default();
        s.record(&audit(PolicyAction::Allow, "GET", Some(200)));
        s.record(&audit(PolicyAction::Deny, "POST", Some(403)));
        s.record(&audit(PolicyAction::Freeze, "POST", None));
        for status in [
            EscalationStatus::Approved,
            EscalationStatus::EditedAndApproved,
            EscalationStatus::Denied,
            EscalationStatus::TimedOut,
            EscalationStatus::Cancelled,
            EscalationStatus::Pending,
        ] {
            let mut ev = audit(PolicyAction::Freeze, "POST", None);
            ev.escalation_status = Some(status);
            s.record(&ev);
        }
        s.record(&audit(PolicyAction::Allow, "CONNECT", None));
        s.record(&audit(PolicyAction::Deny, "CONNECT", None));

        assert_eq!(
            s,
            SessionStats {
                requests: 9,
                passed: 1,
                denied: 2,
                held_approved: 2,
                held_denied: 1,
                timed_out: 1,
                held_cancelled: 1,
                held_pending: 1,
                failed: 0,
                ghost_swaps: 3,
                tunnels_refused: 1,
            }
        );
    }

    #[test]
    fn failed_handshakes_count_swaps_only_when_substitution_happened() {
        let mut s = SessionStats::default();
        let mut failed = audit(PolicyAction::Allow, "GET", Some(502));
        failed.error = Some("WebSocket handshake failed".to_owned());
        s.record(&failed);
        assert_eq!((s.failed, s.ghost_swaps), (1, 1));

        let mut refused = audit(PolicyAction::Allow, "GET", Some(403));
        refused.error = Some("ghost substitution failed closed".to_owned());
        s.record(&refused);
        assert_eq!((s.failed, s.ghost_swaps), (2, 1));
    }

    #[test]
    fn a_lease_denial_after_an_approved_freeze_counts_as_held_denied() {
        let mut s = SessionStats::default();
        let mut ev = audit(PolicyAction::Deny, "POST", Some(403));
        ev.rule_id = Some(LEASE_AUDIT_RULE_ID.to_owned());
        s.record(&ev);
        ev.escalation_status = Some(EscalationStatus::Approved);
        s.record(&ev);
        assert_eq!((s.denied, s.held_denied, s.held_approved), (1, 1, 0));
    }
}
