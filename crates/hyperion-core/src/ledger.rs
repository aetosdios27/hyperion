use std::collections::BTreeMap;
use std::path::Path;
use std::str::FromStr;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};
use thiserror::Error;

use crate::protocol::{
    AuditEvent, EscalationDetail, EscalationStatus, EscalationSummary, PolicyAction,
};

const MAX_LIST_LIMIT: usize = 10_000;

#[derive(Debug, Error)]
pub enum LedgerError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("escalation '{0}' not found")]
    EscalationNotFound(String),

    #[error(
        "invalid escalation transition for '{id}': cannot move from '{current}' to '{requested}'"
    )]
    InvalidTransition {
        id: String,
        current: EscalationStatus,
        requested: EscalationStatus,
    },

    #[error("corrupted ledger data: {0}")]
    CorruptedData(String),

    #[error("ledger lock poisoned")]
    LockPoisoned,
}

#[derive(Debug)]
pub struct AuditLedger {
    conn: Mutex<Connection>,
}

impl AuditLedger {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;
            ",
        )?;
        let ledger = Self {
            conn: Mutex::new(conn),
        };
        ledger.migrate()?;
        Ok(ledger)
    }

    pub fn open_in_memory() -> Result<Self, LedgerError> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        let ledger = Self {
            conn: Mutex::new(conn),
        };
        ledger.migrate()?;
        Ok(ledger)
    }

    fn migrate(&self) -> Result<(), LedgerError> {
        let conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS audit_events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                id TEXT NOT NULL UNIQUE,
                ts_ms INTEGER NOT NULL,
                method TEXT NOT NULL,
                host TEXT NOT NULL,
                path TEXT NOT NULL,
                action TEXT NOT NULL,
                rule_id TEXT,
                ghost_placeholders_json TEXT NOT NULL,
                status_code INTEGER,
                escalation_id TEXT,
                escalation_status TEXT,
                latency_ms INTEGER,
                error TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_audit_events_ts_ms
                ON audit_events (ts_ms DESC, seq DESC);

            CREATE TABLE IF NOT EXISTS escalations (
                id TEXT PRIMARY KEY,
                created_at_ms INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL,
                status TEXT NOT NULL,
                method TEXT NOT NULL,
                host TEXT NOT NULL,
                path TEXT NOT NULL,
                rule_id TEXT,
                rule_description TEXT,
                ghost_placeholders_json TEXT NOT NULL,
                headers_json TEXT NOT NULL,
                body_preview TEXT,
                body_truncated INTEGER NOT NULL,
                decided_at_ms INTEGER,
                decision_reason TEXT,
                capability_path TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_escalations_status_created
                ON escalations (status, created_at_ms DESC);
            ",
        )?;
        Ok(())
    }

    pub fn record_audit_event(&self, event: &AuditEvent) -> Result<(), LedgerError> {
        let conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let ts_ms = to_sqlite_i64(event.ts_ms, "ts_ms")?;
        let latency_ms = event
            .latency_ms
            .map(|v| to_sqlite_i64(v, "latency_ms"))
            .transpose()?;
        let status_code = event.status_code.map(i64::from);
        let placeholders_json = serde_json::to_string(&event.ghost_placeholders)?;
        let escalation_status = event.escalation_status.map(EscalationStatus::as_str);

        conn.execute(
            "
            INSERT INTO audit_events (
                id, ts_ms, method, host, path, action, rule_id,
                ghost_placeholders_json, status_code, escalation_id,
                escalation_status, latency_ms, error
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
            ",
            params![
                event.id,
                ts_ms,
                event.method,
                event.host,
                event.path,
                event.action.as_str(),
                event.rule_id,
                placeholders_json,
                status_code,
                event.escalation_id,
                escalation_status,
                latency_ms,
                event.error,
            ],
        )?;
        Ok(())
    }

    pub fn list_audit_events(&self, limit: usize) -> Result<Vec<AuditEvent>, LedgerError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let capped = i64::try_from(limit.min(MAX_LIST_LIMIT)).unwrap_or(MAX_LIST_LIMIT as i64);
        let conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "
            SELECT
                id, ts_ms, method, host, path, action, rule_id,
                ghost_placeholders_json, status_code, escalation_id,
                escalation_status, latency_ms, error
            FROM audit_events
            ORDER BY ts_ms DESC, seq DESC
            LIMIT ?1
            ",
        )?;

        let rows = stmt.query_map(params![capped], |row| {
            let id: String = row.get(0)?;
            let ts_ms: i64 = row.get(1)?;
            let method: String = row.get(2)?;
            let host: String = row.get(3)?;
            let path: String = row.get(4)?;
            let action_str: String = row.get(5)?;
            let rule_id: Option<String> = row.get(6)?;
            let placeholders_json: String = row.get(7)?;
            let status_code: Option<i64> = row.get(8)?;
            let escalation_id: Option<String> = row.get(9)?;
            let escalation_status_str: Option<String> = row.get(10)?;
            let latency_ms: Option<i64> = row.get(11)?;
            let error: Option<String> = row.get(12)?;

            Ok((
                id,
                ts_ms,
                method,
                host,
                path,
                action_str,
                rule_id,
                placeholders_json,
                status_code,
                escalation_id,
                escalation_status_str,
                latency_ms,
                error,
            ))
        })?;

        let mut events = Vec::new();
        for row_res in rows {
            let (
                id,
                ts_ms,
                method,
                host,
                path,
                action_str,
                rule_id,
                placeholders_json,
                status_code,
                escalation_id,
                escalation_status_str,
                latency_ms,
                error,
            ) = row_res?;

            let action = PolicyAction::from_str(&action_str).map_err(LedgerError::CorruptedData)?;
            let ghost_placeholders: Vec<String> = serde_json::from_str(&placeholders_json)?;
            let status_code = status_code
                .map(|v| {
                    u16::try_from(v).map_err(|_| LedgerError::CorruptedData("status_code".into()))
                })
                .transpose()?;
            let escalation_status = escalation_status_str
                .as_deref()
                .map(EscalationStatus::from_str)
                .transpose()
                .map_err(LedgerError::CorruptedData)?;
            let latency_ms = latency_ms
                .map(|v| from_sqlite_i64(v, "latency_ms"))
                .transpose()?;

            events.push(AuditEvent {
                id,
                ts_ms: from_sqlite_i64(ts_ms, "ts_ms")?,
                method,
                host,
                path,
                action,
                rule_id,
                ghost_placeholders,
                status_code,
                escalation_id,
                escalation_status,
                latency_ms,
                error,
            });
        }

        Ok(events)
    }

    pub fn upsert_escalation(
        &self,
        detail: &EscalationDetail,
        capability_path: Option<&str>,
    ) -> Result<(), LedgerError> {
        let conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let created_at_ms = to_sqlite_i64(detail.created_at_ms, "created_at_ms")?;
        let expires_at_ms = to_sqlite_i64(detail.expires_at_ms, "expires_at_ms")?;
        let decided_at_ms = detail
            .decided_at_ms
            .map(|v| to_sqlite_i64(v, "decided_at_ms"))
            .transpose()?;
        let placeholders_json = serde_json::to_string(&detail.ghost_placeholders)?;
        let headers_json = serde_json::to_string(&detail.headers)?;
        let body_truncated = i64::from(detail.body_truncated);

        conn.execute(
            "
            INSERT INTO escalations (
                id, created_at_ms, expires_at_ms, status, method, host, path,
                rule_id, rule_description, ghost_placeholders_json, headers_json,
                body_preview, body_truncated, decided_at_ms, decision_reason, capability_path
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                ?8, ?9, ?10, ?11,
                ?12, ?13, ?14, ?15, ?16
            )
            ON CONFLICT(id) DO UPDATE SET
                created_at_ms = excluded.created_at_ms,
                expires_at_ms = excluded.expires_at_ms,
                status = excluded.status,
                method = excluded.method,
                host = excluded.host,
                path = excluded.path,
                rule_id = excluded.rule_id,
                rule_description = excluded.rule_description,
                ghost_placeholders_json = excluded.ghost_placeholders_json,
                headers_json = excluded.headers_json,
                body_preview = excluded.body_preview,
                body_truncated = excluded.body_truncated,
                decided_at_ms = excluded.decided_at_ms,
                decision_reason = excluded.decision_reason,
                capability_path = excluded.capability_path
            ",
            params![
                detail.id,
                created_at_ms,
                expires_at_ms,
                detail.status.as_str(),
                detail.method,
                detail.host,
                detail.path,
                detail.rule_id,
                detail.rule_description,
                placeholders_json,
                headers_json,
                detail.body_preview,
                body_truncated,
                decided_at_ms,
                detail.decision_reason,
                capability_path,
            ],
        )?;
        Ok(())
    }

    /// Atomically transitions an escalation from `pending` to a terminal status.
    pub fn update_escalation_status(
        &self,
        id: &str,
        new_status: EscalationStatus,
        decided_at_ms: u64,
        reason: Option<&str>,
    ) -> Result<(), LedgerError> {
        if !new_status.is_terminal() {
            return Err(LedgerError::InvalidTransition {
                id: id.to_owned(),
                current: EscalationStatus::Pending,
                requested: new_status,
            });
        }

        let decided_i64 = to_sqlite_i64(decided_at_ms, "decided_at_ms")?;
        let conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;

        let updated = conn.execute(
            "
            UPDATE escalations
            SET status = ?1, decided_at_ms = ?2, decision_reason = ?3
            WHERE id = ?4 AND status = 'pending'
            ",
            params![new_status.as_str(), decided_i64, reason, id],
        )?;

        if updated == 1 {
            return Ok(());
        }

        let current_str: Option<String> = conn
            .query_row(
                "SELECT status FROM escalations WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()?;

        match current_str {
            None => Err(LedgerError::EscalationNotFound(id.to_owned())),
            Some(status_str) => {
                let current =
                    EscalationStatus::from_str(&status_str).map_err(LedgerError::CorruptedData)?;
                Err(LedgerError::InvalidTransition {
                    id: id.to_owned(),
                    current,
                    requested: new_status,
                })
            }
        }
    }

    pub fn list_pending_escalations(&self) -> Result<Vec<EscalationSummary>, LedgerError> {
        let conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "
            SELECT
                id, created_at_ms, expires_at_ms, method, host, path,
                rule_id, rule_description, ghost_placeholders_json, status, capability_path
            FROM escalations
            WHERE status = 'pending'
            ORDER BY created_at_ms DESC
            ",
        )?;

        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, Option<String>>(6)?,
                row.get::<_, Option<String>>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, String>(9)?,
                row.get::<_, Option<String>>(10)?,
            ))
        })?;

        let mut list = Vec::new();
        for row_res in rows {
            let (
                id,
                created_at_ms,
                expires_at_ms,
                method,
                host,
                path,
                rule_id,
                rule_description,
                placeholders_json,
                status_str,
                capability_path,
            ) = row_res?;

            let ghost_placeholders: Vec<String> = serde_json::from_str(&placeholders_json)?;
            let status =
                EscalationStatus::from_str(&status_str).map_err(LedgerError::CorruptedData)?;

            list.push(EscalationSummary {
                id,
                created_at_ms: from_sqlite_i64(created_at_ms, "created_at_ms")?,
                expires_at_ms: from_sqlite_i64(expires_at_ms, "expires_at_ms")?,
                method,
                host,
                path,
                rule_id,
                rule_description,
                ghost_placeholders,
                status,
                capability_path,
            });
        }

        Ok(list)
    }

    pub fn get_escalation(&self, id: &str) -> Result<Option<EscalationDetail>, LedgerError> {
        let conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let row = conn
            .query_row(
                "
                SELECT
                    id, created_at_ms, expires_at_ms, status, method, host, path,
                    rule_id, rule_description, ghost_placeholders_json, headers_json,
                    body_preview, body_truncated, decided_at_ms, decision_reason
                FROM escalations
                WHERE id = ?1
                ",
                params![id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, Option<String>>(7)?,
                        row.get::<_, Option<String>>(8)?,
                        row.get::<_, String>(9)?,
                        row.get::<_, String>(10)?,
                        row.get::<_, Option<String>>(11)?,
                        row.get::<_, i64>(12)?,
                        row.get::<_, Option<i64>>(13)?,
                        row.get::<_, Option<String>>(14)?,
                    ))
                },
            )
            .optional()?;

        let Some((
            id,
            created_at_ms,
            expires_at_ms,
            status_str,
            method,
            host,
            path,
            rule_id,
            rule_description,
            placeholders_json,
            headers_json,
            body_preview,
            body_truncated,
            decided_at_ms,
            decision_reason,
        )) = row
        else {
            return Ok(None);
        };

        let status = EscalationStatus::from_str(&status_str).map_err(LedgerError::CorruptedData)?;
        let ghost_placeholders: Vec<String> = serde_json::from_str(&placeholders_json)?;
        let headers: BTreeMap<String, String> = serde_json::from_str(&headers_json)?;
        let decided_at_ms = decided_at_ms
            .map(|v| from_sqlite_i64(v, "decided_at_ms"))
            .transpose()?;

        Ok(Some(EscalationDetail {
            id,
            created_at_ms: from_sqlite_i64(created_at_ms, "created_at_ms")?,
            expires_at_ms: from_sqlite_i64(expires_at_ms, "expires_at_ms")?,
            status,
            method,
            host,
            path,
            rule_id,
            rule_description,
            ghost_placeholders,
            headers,
            body_preview,
            body_truncated: body_truncated != 0,
            decided_at_ms,
            decision_reason,
        }))
    }
}

fn to_sqlite_i64(val: u64, field: &str) -> Result<i64, LedgerError> {
    i64::try_from(val).map_err(|_| LedgerError::CorruptedData(format!("{field} overflows i64")))
}

fn from_sqlite_i64(val: i64, field: &str) -> Result<u64, LedgerError> {
    u64::try_from(val).map_err(|_| LedgerError::CorruptedData(format!("negative {field}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_event(id: &str, ts_ms: u64) -> AuditEvent {
        AuditEvent {
            id: id.to_owned(),
            ts_ms,
            method: "POST".to_owned(),
            host: "api.openai.com".to_owned(),
            path: "/v1/responses".to_owned(),
            action: PolicyAction::Allow,
            rule_id: Some("allow-openai".to_owned()),
            ghost_placeholders: vec!["HYP_GHOST_OPENAI".to_owned()],
            status_code: Some(200),
            escalation_id: None,
            escalation_status: None,
            latency_ms: Some(42),
            error: None,
        }
    }

    fn sample_escalation(id: &str) -> EscalationDetail {
        let mut headers = BTreeMap::new();
        headers.insert(
            "authorization".to_owned(),
            "Bearer HYP_GHOST_STRIPE".to_owned(),
        );
        EscalationDetail {
            id: id.to_owned(),
            created_at_ms: 1_700_000_000_000,
            expires_at_ms: 1_700_000_300_000,
            status: EscalationStatus::Pending,
            method: "POST".to_owned(),
            host: "api.stripe.com".to_owned(),
            path: "/v1/charges".to_owned(),
            rule_id: Some("freeze-stripe".to_owned()),
            rule_description: Some("Approve charge".to_owned()),
            ghost_placeholders: vec!["HYP_GHOST_STRIPE".to_owned()],
            headers,
            body_preview: Some(r#"{"amount":5000}"#.to_owned()),
            body_truncated: false,
            decided_at_ms: None,
            decision_reason: None,
        }
    }

    #[test]
    fn in_memory_audit_and_atomic_escalation_transitions() {
        let ledger = AuditLedger::open_in_memory().expect("open in memory");

        ledger
            .record_audit_event(&sample_event("evt_1", 1000))
            .expect("record 1");
        ledger
            .record_audit_event(&sample_event("evt_2", 2000))
            .expect("record 2");

        let listed = ledger.list_audit_events(10).expect("list");
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].id, "evt_2");
        assert_eq!(listed[1].id, "evt_1");
        assert_eq!(listed[0].ghost_placeholders, vec!["HYP_GHOST_OPENAI"]);

        let esc = sample_escalation("esc_1");
        ledger
            .upsert_escalation(&esc, Some("/escalations/esc_1?token=abc"))
            .expect("upsert");

        let pending = ledger.list_pending_escalations().expect("pending");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, "esc_1");
        assert_eq!(
            pending[0].capability_path.as_deref(),
            Some("/escalations/esc_1?token=abc")
        );

        // Transition pending -> approved succeeds once
        ledger
            .update_escalation_status(
                "esc_1",
                EscalationStatus::Approved,
                1_700_000_010_000,
                Some("ok"),
            )
            .expect("approve");

        // Second transition out of terminal state is rejected
        let err = ledger
            .update_escalation_status("esc_1", EscalationStatus::Denied, 1_700_000_020_000, None)
            .expect_err("must reject terminal transition");
        assert!(matches!(
            err,
            LedgerError::InvalidTransition {
                current: EscalationStatus::Approved,
                requested: EscalationStatus::Denied,
                ..
            }
        ));

        assert!(
            ledger
                .list_pending_escalations()
                .expect("pending")
                .is_empty()
        );

        let loaded = ledger
            .get_escalation("esc_1")
            .expect("get")
            .expect("present");
        assert_eq!(loaded.status, EscalationStatus::Approved);
        assert_eq!(loaded.decided_at_ms, Some(1_700_000_010_000));
        assert_eq!(loaded.decision_reason.as_deref(), Some("ok"));
    }

    #[test]
    fn wal_mode_persistence_across_reopen_and_no_secret_values() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("hyperion.db");

        {
            let ledger = AuditLedger::open(&db_path).expect("open wal");
            let mode: String = ledger
                .conn
                .lock()
                .expect("lock")
                .query_row("PRAGMA journal_mode", [], |r| r.get(0))
                .expect("pragma");
            assert_eq!(mode.to_ascii_lowercase(), "wal");

            ledger
                .record_audit_event(&sample_event("evt_persist", 5_000))
                .expect("record");
            ledger
                .upsert_escalation(&sample_escalation("esc_persist"), None)
                .expect("upsert");
        }

        // Reopen and verify persistence
        let reopened = AuditLedger::open(&db_path).expect("reopen");
        let events = reopened.list_audit_events(5).expect("list");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].id, "evt_persist");

        let esc = reopened
            .get_escalation("esc_persist")
            .expect("get")
            .expect("exists");
        assert_eq!(esc.ghost_placeholders, vec!["HYP_GHOST_STRIPE"]);

        // Ensure placeholder names are stored, never real secret values
        let raw_db = std::fs::read(&db_path).expect("read db");
        assert!(!String::from_utf8_lossy(&raw_db).contains("sk_live_"));
    }
}
