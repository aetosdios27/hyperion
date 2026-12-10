use std::collections::BTreeMap;
use std::path::Path;
use std::str::FromStr;
use std::sync::Mutex;

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use thiserror::Error;

mod holds;

pub use holds::{HoldRefusal, LeaseHold};

use crate::hold::Amount;
use crate::lease::{CapabilityScope, Lease, hash_lease_token, verify_lease_token};
use crate::protocol::{
    AuditEvent, EscalationDetail, EscalationStatus, EscalationSummary, PolicyAction,
};
use crate::spend::{LeaseBudget, LlmUsage, SpendLimitConfig};

/// Preserve query keys for audit and approval displays without retaining their values.
pub fn sanitize_audit_path(path_and_query: &str) -> String {
    redact_query(path_and_query, |_, _| true)
}

/// Query keys whose values are credentials (signed-URL signatures, tokens, keys, codes).
const CREDENTIAL_QUERY_KEY_PARTS: &[&str] = &[
    "sig", "token", "key", "secret", "pass", "pwd", "auth", "cred", "session", "code", "jwt",
    "access", "x-amz-", "x-goog-",
];
/// Values at least this long are treated as opaque tokens whatever their key is.
const OPAQUE_QUERY_VALUE_LEN: usize = 32;

/// Approval-card variant: a human decides from what is on the wire, so ordinary values such as
/// `amount=500` stay visible, while credential-looking keys, long opaque values and bare
/// components are redacted (cards can reach Slack, ntfy and webhooks).
pub fn sanitize_card_path(path_and_query: &str) -> String {
    redact_query(path_and_query, |key, value| {
        let key = key.to_ascii_lowercase();
        CREDENTIAL_QUERY_KEY_PARTS
            .iter()
            .any(|part| key.contains(part))
            || value.len() >= OPAQUE_QUERY_VALUE_LEN
    })
}

fn redact_query(path_and_query: &str, redact_value: impl Fn(&str, &str) -> bool) -> String {
    let Some((path, query)) = path_and_query.split_once('?') else {
        return path_and_query.to_owned();
    };
    let mut sanitized = path.to_owned();
    sanitized.push('?');
    for (index, field) in query.split('&').enumerate() {
        if index > 0 {
            sanitized.push('&');
        }
        if let Some((key, value)) = field.split_once('=') {
            sanitized.push_str(key);
            sanitized.push('=');
            if redact_value(key, value) {
                sanitized.push_str("[REDACTED]");
            } else {
                sanitized.push_str(value);
            }
        } else if !field.is_empty() {
            // A bare query component can itself be an opaque access token.
            sanitized.push_str("[REDACTED]");
        }
    }
    sanitized
}

/// Audit history with timing derived from the matching escalation, when one exists.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct AuditEntry {
    #[serde(flatten)]
    pub event: AuditEvent,
    pub held_ms: Option<u64>,
    /// Request latency minus the hold, including proxy overhead. Absent if the
    /// request was rejected locally or its timing was not recorded.
    pub upstream_latency_ms: Option<u64>,
}

const MAX_LIST_LIMIT: usize = 10_000;
const MAX_LEDGER_SNAPSHOT_BYTES: u64 = 128 * 1024 * 1024; // 128 MiB per file cap

fn copy_bounded_and_hash(
    src: &Path,
    dst: &Path,
    max_bytes: u64,
) -> Result<Option<[u8; 32]>, LedgerError> {
    use sha2::{Digest, Sha256};
    use std::io::{Read as _, Write as _};

    let mut file = match std::fs::File::open(src) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(LedgerError::CorruptedData(format!(
                "failed to open ledger file: {}",
                err.kind()
            )));
        }
    };
    let mut dst_file = std::fs::File::create(dst).map_err(|e| {
        LedgerError::CorruptedData(format!("failed to create snapshot file: {}", e.kind()))
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;

    loop {
        let n = file.read(&mut buf).map_err(|e| {
            LedgerError::CorruptedData(format!("failed to read ledger snapshot: {}", e.kind()))
        })?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if total > max_bytes {
            return Err(LedgerError::CorruptedData(
                "ledger file exceeds maximum inspection snapshot size".to_owned(),
            ));
        }
        hasher.update(&buf[..n]);
        dst_file.write_all(&buf[..n]).map_err(|e| {
            LedgerError::CorruptedData(format!("failed to write ledger snapshot: {}", e.kind()))
        })?;
    }

    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(Some(out))
}

fn hash_bounded_file(src: &Path, max_bytes: u64) -> Result<Option<[u8; 32]>, LedgerError> {
    use sha2::{Digest, Sha256};
    use std::io::Read as _;

    let mut file = match std::fs::File::open(src) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(LedgerError::CorruptedData(format!(
                "failed to verify ledger file: {}",
                err.kind()
            )));
        }
    };
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;

    loop {
        let n = file.read(&mut buf).map_err(|e| {
            LedgerError::CorruptedData(format!("failed to verify ledger file: {}", e.kind()))
        })?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if total > max_bytes {
            return Err(LedgerError::CorruptedData(
                "ledger file exceeds maximum inspection snapshot size".to_owned(),
            ));
        }
        hasher.update(&buf[..n]);
    }

    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(Some(out))
}

fn query_ledger_counts(conn: &Connection, now_ms: u64) -> Result<LedgerCounts, LedgerError> {
    conn.execute_batch(
        "
        PRAGMA query_only = ON;
        PRAGMA busy_timeout = 2000;
        ",
    )?;

    let table_exists = |name: &str| -> Result<bool, LedgerError> {
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1 LIMIT 1",
                params![name],
                |row| row.get(0),
            )
            .optional()?;
        Ok(exists.is_some())
    };

    let audit_events = if table_exists("audit_events")? {
        let count: i64 =
            conn.query_row("SELECT COUNT(*) FROM audit_events", [], |row| row.get(0))?;
        u64::try_from(count).unwrap_or(0)
    } else {
        0
    };

    let (total_leases, active_leases) = if table_exists("leases")? {
        let total: i64 = conn.query_row("SELECT COUNT(*) FROM leases", [], |row| row.get(0))?;
        let now_i64 = i64::try_from(now_ms).unwrap_or(i64::MAX);
        let active: i64 = conn.query_row(
            "SELECT COUNT(*) FROM leases WHERE revoked_at_ms IS NULL AND expires_at_ms > ?1",
            params![now_i64],
            |row| row.get(0),
        )?;
        (
            u64::try_from(total).unwrap_or(0),
            u64::try_from(active).unwrap_or(0),
        )
    } else {
        (0, 0)
    };

    Ok(LedgerCounts {
        audit_events,
        active_leases,
        total_leases,
    })
}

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

    #[error("cannot lock the lease hold owner file: {0}")]
    HoldOwner(std::io::ErrorKind),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LedgerCounts {
    pub audit_events: u64,
    pub active_leases: u64,
    pub total_leases: u64,
}

#[derive(Debug)]
pub struct AuditLedger {
    conn: Mutex<Connection>,
    holds: holds::HoldOwner,
}

impl AuditLedger {
    /// Inspects an existing ledger without ever writing to or creating sidecar files
    /// (`-wal` / `-shm`) in the source directory, even if another writer starts or exits
    /// concurrently, while preserving visibility into committed WAL frames and supporting
    /// relative and non-ASCII paths.
    pub fn inspect_counts_readonly(
        path: impl AsRef<Path>,
        now_ms: u64,
    ) -> Result<LedgerCounts, LedgerError> {
        const MAX_SNAPSHOT_ATTEMPTS: usize = 3;

        let path = path.as_ref();
        let mut wal_os = path.as_os_str().to_os_string();
        wal_os.push("-wal");
        let wal_path = std::path::PathBuf::from(wal_os);

        // Stage a bounded read-only snapshot into a private 0700 TempDir (auto-cleaned on drop).
        // Verify exact SHA-256 content hashes of both `audit.db` and `audit.db-wal` before and
        // after copying so same-size writes or concurrent checkpoints cannot yield stale counts.
        let scratch = tempfile::Builder::new()
            .prefix("hyperion-ledger-inspect-")
            .tempdir()
            .map_err(|e| {
                LedgerError::CorruptedData(format!(
                    "failed to create private snapshot dir: {}",
                    e.kind()
                ))
            })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                std::fs::set_permissions(scratch.path(), std::fs::Permissions::from_mode(0o700));
        }

        let staged_db = scratch.path().join("audit.db");
        let staged_wal = scratch.path().join("audit.db-wal");

        let mut consistent = false;
        for _ in 0..MAX_SNAPSHOT_ATTEMPTS {
            let _ = std::fs::remove_file(&staged_db);
            let _ = std::fs::remove_file(&staged_wal);

            let db_copied_hash =
                copy_bounded_and_hash(path, &staged_db, MAX_LEDGER_SNAPSHOT_BYTES)?;
            let wal_copied_hash =
                copy_bounded_and_hash(&wal_path, &staged_wal, MAX_LEDGER_SNAPSHOT_BYTES)?;

            let db_verify_hash = hash_bounded_file(path, MAX_LEDGER_SNAPSHOT_BYTES)?;
            let wal_verify_hash = hash_bounded_file(&wal_path, MAX_LEDGER_SNAPSHOT_BYTES)?;

            if db_copied_hash.is_some()
                && db_copied_hash == db_verify_hash
                && wal_copied_hash == wal_verify_hash
            {
                consistent = true;
                break;
            }
        }

        if !consistent {
            return Err(LedgerError::CorruptedData(
                "audit ledger is being actively modified; retry status".to_owned(),
            ));
        }

        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(&staged_db, flags)?;
        query_ledger_counts(&conn, now_ms)
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        let path = path.as_ref();
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;
            ",
        )?;
        // Canonical, so every process derives the same hold owner file names.
        let holds = holds::HoldOwner::new(std::fs::canonicalize(path).ok());
        let ledger = Self {
            conn: Mutex::new(conn),
            holds,
        };
        ledger.migrate()?;
        Ok(ledger)
    }

    pub fn open_in_memory() -> Result<Self, LedgerError> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        let ledger = Self {
            conn: Mutex::new(conn),
            holds: holds::HoldOwner::new(None),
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
                error TEXT,
                lease_id TEXT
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
                capability_path TEXT,
                approval_json TEXT NOT NULL DEFAULT '{}'
            );

            CREATE INDEX IF NOT EXISTS idx_escalations_status_created
                ON escalations (status, created_at_ms DESC);

            CREATE TABLE IF NOT EXISTS leases (
                id TEXT PRIMARY KEY,
                subject TEXT NOT NULL,
                scopes_json TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL,
                revoked_at_ms INTEGER,
                token_hash TEXT NOT NULL UNIQUE,
                max_spend_usd_micros TEXT,
                max_total_tokens TEXT,
                spent_usd_micros TEXT NOT NULL DEFAULT '0',
                spent_tokens TEXT NOT NULL DEFAULT '0'
            );

            CREATE INDEX IF NOT EXISTS idx_leases_created_at
                ON leases (created_at_ms DESC, id ASC);

            CREATE TABLE IF NOT EXISTS lease_holds (
                hold_id TEXT NOT NULL,
                lease_id TEXT NOT NULL,
                owner TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL,
                usd_micros TEXT NOT NULL,
                tokens TEXT NOT NULL,
                PRIMARY KEY (hold_id, lease_id)
            );
            ",
        )?;

        // Serialize additive migrations inside a write transaction so concurrent
        // first-opens on an older database cannot race and fail with a duplicate-column error.
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let migration_result = (|| -> Result<(), LedgerError> {
            if !table_has_column(&conn, "audit_events", "lease_id")? {
                conn.execute_batch("ALTER TABLE audit_events ADD COLUMN lease_id TEXT;")?;
            }
            if !table_has_column(&conn, "escalations", "approval_json")? {
                conn.execute_batch(
                    "ALTER TABLE escalations ADD COLUMN approval_json TEXT NOT NULL DEFAULT '{}';",
                )?;
            }
            for (column, definition) in [
                ("max_spend_usd_micros", "TEXT"),
                ("max_total_tokens", "TEXT"),
                ("spent_usd_micros", "TEXT NOT NULL DEFAULT '0'"),
                ("spent_tokens", "TEXT NOT NULL DEFAULT '0'"),
            ] {
                if !table_has_column(&conn, "leases", column)? {
                    conn.execute_batch(&format!(
                        "ALTER TABLE leases ADD COLUMN {column} {definition};"
                    ))?;
                }
            }
            Ok(())
        })();
        match migration_result {
            Ok(()) => conn.execute_batch("COMMIT;")?,
            Err(err) => {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(err);
            }
        }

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
                escalation_status, latency_ms, error, lease_id
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
            ",
            params![
                event.id,
                ts_ms,
                event.method,
                event.host,
                sanitize_audit_path(&event.path),
                event.action.as_str(),
                event.rule_id,
                placeholders_json,
                status_code,
                event.escalation_id,
                escalation_status,
                latency_ms,
                event.error,
                event.lease_id,
            ],
        )?;
        Ok(())
    }

    pub fn list_audit_events(&self, limit: usize) -> Result<Vec<AuditEvent>, LedgerError> {
        Ok(self
            .list_audit_entries(limit, true)?
            .into_iter()
            .map(|entry| entry.event)
            .collect())
    }

    pub fn list_audit_entries(
        &self,
        limit: usize,
        include_tunnels: bool,
    ) -> Result<Vec<AuditEntry>, LedgerError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let capped = i64::try_from(limit.min(MAX_LIST_LIMIT)).unwrap_or(MAX_LIST_LIMIT as i64);
        let conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "
            SELECT
                a.id, a.ts_ms, a.method, a.host, a.path, a.action, a.rule_id,
                a.ghost_placeholders_json, a.status_code, a.escalation_id,
                a.escalation_status, a.latency_ms, a.error, a.lease_id,
                e.created_at_ms, e.decided_at_ms
            FROM audit_events AS a
            LEFT JOIN escalations AS e ON a.escalation_id = e.id
            WHERE ?2 OR a.method != 'CONNECT'
            ORDER BY a.ts_ms DESC, a.seq DESC
            LIMIT ?1
            ",
        )?;

        let rows = stmt.query_map(params![capped, include_tunnels], |row| {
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
            let lease_id: Option<String> = row.get(13)?;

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
                lease_id,
                row.get::<_, Option<i64>>(14)?,
                row.get::<_, Option<i64>>(15)?,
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
                lease_id,
                created_at_ms,
                decided_at_ms,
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

            let held_ms = created_at_ms
                .zip(decided_at_ms)
                .map(|(created, decided)| {
                    let created = from_sqlite_i64(created, "created_at_ms")?;
                    let decided = from_sqlite_i64(decided, "decided_at_ms")?;
                    Ok::<_, LedgerError>(decided.saturating_sub(created))
                })
                .transpose()?;
            let upstream_latency_ms = if method != "CONNECT"
                && action != PolicyAction::Deny
                && (action == PolicyAction::Allow
                    || matches!(
                        escalation_status,
                        Some(EscalationStatus::Approved | EscalationStatus::EditedAndApproved)
                    ))
                && status_code.is_some()
                && error.is_none()
            {
                match (latency_ms, held_ms, escalation_id.is_some()) {
                    (Some(total), Some(hold), _) => Some(total.saturating_sub(hold)),
                    (total, None, false) => total,
                    _ => None,
                }
            } else {
                None
            };
            let event = AuditEvent {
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
                lease_id,
            };
            events.push(AuditEntry {
                event,
                held_ms,
                upstream_latency_ms,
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
        let approval_json = serde_json::to_string(&detail.approval)?;
        let body_truncated = i64::from(detail.body_truncated);

        conn.execute(
            "
            INSERT INTO escalations (
                id, created_at_ms, expires_at_ms, status, method, host, path,
                rule_id, rule_description, ghost_placeholders_json, headers_json,
                body_preview, body_truncated, decided_at_ms, decision_reason, capability_path,
                approval_json
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7,
                ?8, ?9, ?10, ?11,
                ?12, ?13, ?14, ?15, ?16, ?17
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
                capability_path = excluded.capability_path,
                approval_json = excluded.approval_json
            ",
            params![
                detail.id,
                created_at_ms,
                expires_at_ms,
                detail.status.as_str(),
                detail.method,
                detail.host,
                sanitize_audit_path(&detail.path),
                detail.rule_id,
                detail.rule_description,
                placeholders_json,
                headers_json,
                detail.body_preview,
                body_truncated,
                decided_at_ms,
                detail.decision_reason,
                capability_path,
                approval_json,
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
                    body_preview, body_truncated, decided_at_ms, decision_reason, approval_json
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
                        row.get::<_, String>(15)?,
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
            approval_json,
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
            approval: serde_json::from_str(&approval_json)?,
            ghost_placeholders,
            headers,
            body_preview,
            body_truncated: body_truncated != 0,
            decided_at_ms,
            decision_reason,
        }))
    }

    pub fn insert_lease(&self, lease: &Lease) -> Result<(), LedgerError> {
        if !is_valid_sha256_hex(&lease.token_hash) {
            return Err(LedgerError::CorruptedData(
                "lease token_hash must be a 64-character lowercase hex SHA-256 digest".to_owned(),
            ));
        }
        let conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let scopes_json = serde_json::to_string(&lease.scopes)?;
        let created_at_ms = to_sqlite_i64(lease.created_at_ms, "created_at_ms")?;
        let expires_at_ms = to_sqlite_i64(lease.expires_at_ms, "expires_at_ms")?;
        let revoked_at_ms = lease
            .revoked_at_ms
            .map(|v| to_sqlite_i64(v, "revoked_at_ms"))
            .transpose()?;

        conn.execute(
            "
            INSERT INTO leases (
                id, subject, scopes_json, created_at_ms, expires_at_ms, revoked_at_ms, token_hash,
                    max_spend_usd_micros, max_total_tokens, spent_usd_micros, spent_tokens
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            ",
            params![
                lease.id,
                lease.subject,
                scopes_json,
                created_at_ms,
                expires_at_ms,
                revoked_at_ms,
                lease.token_hash,
                lease
                    .budget
                    .limits
                    .max_spend_usd_micros
                    .map(|v| v.to_string()),
                lease.budget.limits.max_total_tokens.map(|v| v.to_string()),
                lease.budget.spent_usd_micros.to_string(),
                lease.budget.spent_tokens.to_string(),
            ],
        )?;
        Ok(())
    }

    pub fn get_lease(&self, id: &str) -> Result<Option<Lease>, LedgerError> {
        let conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let row = conn
            .query_row(
                "
                SELECT
                    id, subject, scopes_json, created_at_ms, expires_at_ms, revoked_at_ms, token_hash,
                    max_spend_usd_micros, max_total_tokens, spent_usd_micros, spent_tokens
                FROM leases
                WHERE id = ?1
                ",
                params![id],
                read_lease_row,
            )
            .optional()?;

        row.map(decode_lease_row).transpose()
    }

    /// Looks up a lease by presenting its opaque raw token.
    ///
    /// Hashes `presented_token` with SHA-256 for index lookup, then performs a
    /// constant-time verification against the stored `token_hash`.
    pub fn find_lease_by_token(&self, presented_token: &str) -> Result<Option<Lease>, LedgerError> {
        if presented_token.is_empty() {
            return Ok(None);
        }
        let lookup_hash = hash_lease_token(presented_token);
        let conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let row = conn
            .query_row(
                "
                SELECT
                    id, subject, scopes_json, created_at_ms, expires_at_ms, revoked_at_ms, token_hash,
                    max_spend_usd_micros, max_total_tokens, spent_usd_micros, spent_tokens
                FROM leases
                WHERE token_hash = ?1
                ",
                params![lookup_hash],
                read_lease_row,
            )
            .optional()?;

        let Some(raw) = row else {
            return Ok(None);
        };
        let lease = decode_lease_row(raw)?;
        if verify_lease_token(presented_token, &lease.token_hash) {
            Ok(Some(lease))
        } else {
            Ok(None)
        }
    }

    pub fn list_leases(&self, limit: usize) -> Result<Vec<Lease>, LedgerError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let capped = i64::try_from(limit.min(MAX_LIST_LIMIT)).unwrap_or(MAX_LIST_LIMIT as i64);
        let conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "
            SELECT
                id, subject, scopes_json, created_at_ms, expires_at_ms, revoked_at_ms, token_hash,
                    max_spend_usd_micros, max_total_tokens, spent_usd_micros, spent_tokens
            FROM leases
            ORDER BY created_at_ms DESC, id ASC
            LIMIT ?1
            ",
        )?;

        let rows = stmt.query_map(params![capped], read_lease_row)?;
        let mut leases = Vec::new();
        for row_res in rows {
            leases.push(decode_lease_row(row_res?)?);
        }
        Ok(leases)
    }

    /// Lists only currently active leases (`revoked_at_ms IS NULL` and `expires_at_ms > now_ms`),
    /// filtering in SQL before applying `LIMIT` so inactive history cannot hide active leases.
    pub fn list_active_leases(&self, now_ms: u64, limit: usize) -> Result<Vec<Lease>, LedgerError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let now_i64 = to_sqlite_i64(now_ms, "now_ms")?;
        let capped = i64::try_from(limit.min(MAX_LIST_LIMIT)).unwrap_or(MAX_LIST_LIMIT as i64);
        let conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "
            SELECT
                id, subject, scopes_json, created_at_ms, expires_at_ms, revoked_at_ms, token_hash,
                    max_spend_usd_micros, max_total_tokens, spent_usd_micros, spent_tokens
            FROM leases
            WHERE revoked_at_ms IS NULL AND expires_at_ms > ?1
            ORDER BY created_at_ms DESC, id ASC
            LIMIT ?2
            ",
        )?;

        let rows = stmt.query_map(params![now_i64, capped], read_lease_row)?;
        let mut leases = Vec::new();
        for row_res in rows {
            leases.push(decode_lease_row(row_res?)?);
        }
        Ok(leases)
    }

    /// Charge every distinct lease that authorized a response in one transaction.
    /// The immediate write lock prevents lost increments across ledger connections.
    pub fn record_lease_usage(
        &self,
        lease_ids: &[String],
        usage: &LlmUsage,
    ) -> Result<(), LedgerError> {
        self.charge_leases(lease_ids, usage.amount())
    }

    /// Like [`Self::record_lease_usage`] for an already priced amount.
    pub fn charge_leases(&self, lease_ids: &[String], amount: Amount) -> Result<(), LedgerError> {
        let mut conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        for (index, id) in lease_ids.iter().enumerate() {
            if !lease_ids[..index].contains(id) {
                holds::charge(&tx, id, amount)?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Atomically revokes an active lease and fsyncs the WAL commit (`synchronous = FULL`)
    /// before returning so an acknowledged revocation cannot be lost on power failure.
    ///
    /// Returns `true` if the lease was transitioned to revoked, or `false` if it was already
    /// revoked or did not exist.
    pub fn revoke_lease(&self, id: &str, revoked_at_ms: u64) -> Result<bool, LedgerError> {
        let revoked_i64 = to_sqlite_i64(revoked_at_ms, "revoked_at_ms")?;
        let conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        let res = conn.execute(
            "
            UPDATE leases
            SET revoked_at_ms = ?1
            WHERE id = ?2 AND revoked_at_ms IS NULL
            ",
            params![revoked_i64, id],
        );
        let _ = conn.pragma_update(None, "synchronous", "NORMAL");
        let updated = res?;
        Ok(updated == 1)
    }
}

fn table_has_column(conn: &Connection, table: &str, column: &str) -> Result<bool, LedgerError> {
    let pragma = format!("PRAGMA table_info({table})");
    let mut stmt = conn.prepare(&pragma)?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
    for row in rows {
        if row? == column {
            return Ok(true);
        }
    }
    Ok(false)
}

fn is_valid_sha256_hex(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

// Decimal TEXT preserves the full u64 range without SQLite's signed INTEGER
// limit or coercion to an imprecise REAL when counters overflow.
type RawLeaseBudget = (Option<String>, Option<String>, String, String);
type RawLeaseRow = (
    String,
    String,
    String,
    i64,
    i64,
    Option<i64>,
    String,
    RawLeaseBudget,
);

fn read_lease_budget_row(
    row: &rusqlite::Row<'_>,
    offset: usize,
) -> rusqlite::Result<RawLeaseBudget> {
    Ok((
        row.get(offset)?,
        row.get(offset + 1)?,
        row.get(offset + 2)?,
        row.get(offset + 3)?,
    ))
}

fn decode_lease_budget_row(raw: RawLeaseBudget) -> Result<LeaseBudget, LedgerError> {
    fn parse(value: &str, field: &str) -> Result<u64, LedgerError> {
        value
            .parse()
            .map_err(|_| LedgerError::CorruptedData(format!("invalid {field}")))
    }
    let (max_spend, max_tokens, spent, tokens) = raw;
    Ok(LeaseBudget {
        limits: SpendLimitConfig {
            max_spend_usd_micros: max_spend
                .map(|v| parse(&v, "max_spend_usd_micros"))
                .transpose()?,
            max_total_tokens: max_tokens
                .map(|v| parse(&v, "max_total_tokens"))
                .transpose()?,
        },
        spent_usd_micros: parse(&spent, "spent_usd_micros")?,
        spent_tokens: parse(&tokens, "spent_tokens")?,
    })
}

fn read_lease_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawLeaseRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        read_lease_budget_row(row, 7)?,
    ))
}

fn decode_lease_row(raw: RawLeaseRow) -> Result<Lease, LedgerError> {
    let (id, subject, scopes_json, created_at_ms, expires_at_ms, revoked_at_ms, token_hash, budget) =
        raw;
    let scopes: Vec<CapabilityScope> = serde_json::from_str(&scopes_json)?;
    let revoked_at_ms = revoked_at_ms
        .map(|v| from_sqlite_i64(v, "revoked_at_ms"))
        .transpose()?;

    Ok(Lease {
        id,
        subject,
        scopes,
        created_at_ms: from_sqlite_i64(created_at_ms, "created_at_ms")?,
        expires_at_ms: from_sqlite_i64(expires_at_ms, "expires_at_ms")?,
        revoked_at_ms,
        token_hash,
        budget: decode_lease_budget_row(budget)?,
    })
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
            lease_id: None,
        }
    }

    fn sample_escalation(id: &str) -> EscalationDetail {
        let mut headers = BTreeMap::new();
        headers.insert(
            "authorization".to_owned(),
            "Bearer HYP_GHOST_STRIPE".to_owned(),
        );
        EscalationDetail {
            approval: Default::default(),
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
    fn card_path_keeps_decision_values_and_hides_credentials() {
        let path = "/v1/refunds?amount=50000&force=true&X-Amz-Signature=abc&access_token=t&opaque";
        assert_eq!(
            sanitize_card_path(path),
            "/v1/refunds?amount=50000&force=true&X-Amz-Signature=[REDACTED]&access_token=[REDACTED]&[REDACTED]"
        );
        let long = format!("/q?state={}", "a".repeat(OPAQUE_QUERY_VALUE_LEN));
        assert_eq!(sanitize_card_path(&long), "/q?state=[REDACTED]");
        assert_eq!(sanitize_card_path("/plain"), "/plain");
    }

    #[test]
    fn query_redaction_preserves_encoded_keys_and_handles_opaque_components() {
        let path = "/files?x%26y=a=b&opaque-token&x%26y=&";
        let expected = "/files?x%26y=[REDACTED]&[REDACTED]&x%26y=[REDACTED]&";
        assert_eq!(sanitize_audit_path(path), expected);
        assert_eq!(sanitize_audit_path(expected), expected);
        assert_eq!(sanitize_audit_path("/files"), "/files");
    }

    #[test]
    fn audit_db_persists_only_redacted_request_paths() {
        let dir = tempdir().unwrap();
        let db = dir.path().join("audit.db");
        let mut event = sample_event("evt_query", 1);
        event.path = "/files?X-Amz-Signature=secret123&key=val".into();
        let mut escalation = sample_escalation("esc_query");
        escalation.path.clone_from(&event.path);
        {
            let ledger = AuditLedger::open(&db).unwrap();
            ledger.record_audit_event(&event).unwrap();
            ledger.upsert_escalation(&escalation, None).unwrap();
        }
        let conn = Connection::open(&db).unwrap();
        let expected = "/files?X-Amz-Signature=[REDACTED]&key=[REDACTED]";
        for query in [
            "SELECT path FROM audit_events",
            "SELECT path FROM escalations",
        ] {
            let stored: String = conn.query_row(query, [], |row| row.get(0)).unwrap();
            assert_eq!(stored, expected);
        }
    }

    #[test]
    fn audit_timing_separates_hold_and_keeps_legacy_json_fields() {
        let ledger = AuditLedger::open_in_memory().expect("open");
        let mut held = sample_escalation("esc_timing");
        held.approval.rule_label = Some("Stripe writes".to_owned());
        held.approval.destructive = true;
        ledger.upsert_escalation(&held, None).expect("insert hold");
        assert_eq!(
            ledger.get_escalation(&held.id).expect("read hold"),
            Some(held.clone())
        );
        ledger
            .update_escalation_status(
                &held.id,
                EscalationStatus::Approved,
                held.created_at_ms + 2_600,
                None,
            )
            .expect("approve");

        let mut event = sample_event("evt_held", 1_000);
        event.action = PolicyAction::Freeze;
        event.escalation_status = Some(EscalationStatus::Approved);
        event.escalation_id = Some(held.id);
        event.latency_ms = Some(2_800);
        ledger
            .record_audit_event(&event)
            .expect("insert held audit");
        let mut tunnel = sample_event("evt_tunnel", 2_000);
        tunnel.method = "CONNECT".to_owned();
        ledger.record_audit_event(&tunnel).expect("insert tunnel");

        let entries = ledger
            .list_audit_entries(1, false)
            .expect("list without tunnels");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].event, event);
        let json = serde_json::to_value(&entries[0]).expect("serialize");
        assert_eq!(json["method"], "POST");
        assert_eq!(json["latency_ms"], 2_800);
        assert_eq!(json["held_ms"], 2_600);
        assert_eq!(json["upstream_latency_ms"], 200);
        assert_eq!(
            ledger.list_audit_entries(1, true).expect("show tunnels")[0].event,
            tunnel
        );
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

        let mut leased = sample_event("evt_3", 3000);
        leased.lease_id = Some("lease_0123".to_owned());
        ledger.record_audit_event(&leased).expect("record 3");

        let listed = ledger.list_audit_events(10).expect("list");
        assert_eq!(listed.len(), 3);
        assert_eq!(listed[0].id, "evt_3");
        assert_eq!(listed[0].lease_id.as_deref(), Some("lease_0123"));
        assert_eq!(listed[1].id, "evt_2");
        assert_eq!(listed[1].lease_id, None);
        assert_eq!(listed[2].id, "evt_1");
        assert_eq!(listed[1].ghost_placeholders, vec!["HYP_GHOST_OPENAI"]);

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

    #[test]
    fn lease_wal_roundtrip_token_lookup_revocation_and_no_raw_tokens_on_disk() {
        use crate::lease::{LeaseDecision, LeaseDenyReason, LeaseStatus, mint_lease};
        use crate::policy::RequestMeta;

        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("leases.db");
        let now = 1_700_000_000_000;

        let minted_a = mint_lease(
            "vps-7",
            vec![
                CapabilityScope::GithubRead,
                CapabilityScope::parse("custom:api.internal.test:GET:/v1").expect("custom"),
            ],
            300_000,
            now,
        )
        .expect("mint a");
        let minted_b = mint_lease(
            "claude-worktree-2",
            vec![CapabilityScope::StripeRead],
            600_000,
            now + 1_000,
        )
        .expect("mint b");

        {
            let ledger = AuditLedger::open(&db_path).expect("open wal");
            ledger.insert_lease(&minted_a.lease).expect("insert a");
            ledger.insert_lease(&minted_b.lease).expect("insert b");

            let fetched = ledger
                .get_lease(&minted_a.lease.id)
                .expect("get a")
                .expect("present");
            assert_eq!(fetched, minted_a.lease);

            let listed = ledger.list_leases(10).expect("list");
            assert_eq!(listed.len(), 2);
            // Ordered newest first
            assert_eq!(listed[0].id, minted_b.lease.id);
            assert_eq!(listed[1].id, minted_a.lease.id);

            // Real token finds the lease
            let found = ledger
                .find_lease_by_token(minted_a.token.expose())
                .expect("find by token")
                .expect("lease found");
            assert_eq!(found.id, minted_a.lease.id);

            // Tampered token fails closed
            let mut tampered = minted_a.token.expose().to_owned();
            let last = tampered.pop().expect("non-empty");
            tampered.push(if last == '0' { '1' } else { '0' });
            assert_eq!(
                ledger
                    .find_lease_by_token(&tampered)
                    .expect("find tampered"),
                None
            );
            assert_eq!(ledger.find_lease_by_token("").expect("find empty"), None);

            // First revoke succeeds; second revoke is idempotent (false); unknown id is false
            assert!(
                ledger
                    .revoke_lease(&minted_a.lease.id, now + 5_000)
                    .expect("revoke 1")
            );
            assert!(
                !ledger
                    .revoke_lease(&minted_a.lease.id, now + 6_000)
                    .expect("revoke 2")
            );
            assert!(
                !ledger
                    .revoke_lease("lease_nonexistent", now + 6_000)
                    .expect("revoke unknown")
            );
        }

        // Reopen WAL DB and verify revocation persisted and evaluate() denies
        let reopened = AuditLedger::open(&db_path).expect("reopen");
        let revoked_lease = reopened
            .find_lease_by_token(minted_a.token.expose())
            .expect("find reopened")
            .expect("present");
        assert_eq!(revoked_lease.revoked_at_ms, Some(now + 5_000));
        assert_eq!(revoked_lease.status_at(now + 10_000), LeaseStatus::Revoked);

        let gh_req = RequestMeta {
            method: "GET".to_owned(),
            host: "api.github.com".to_owned(),
            path: "/repos/org/repo".to_owned(),
            headers: BTreeMap::new(),
            body_text: None,
            scheme: Some("https".to_owned()),
            port: Some(443),
        };
        assert_eq!(
            revoked_lease.evaluate(&gh_req, now + 10_000),
            LeaseDecision::Deny {
                reason: LeaseDenyReason::Revoked
            }
        );

        // Raw lease tokens must NEVER appear anywhere on disk (main DB or WAL file)
        for suffix in ["", "-wal", "-shm"] {
            let p = format!("{}{suffix}", db_path.display());
            if let Ok(bytes) = std::fs::read(&p) {
                let text = String::from_utf8_lossy(&bytes);
                assert!(
                    !text.contains(minted_a.token.expose()),
                    "raw lease token A leaked into {p}"
                );
                assert!(
                    !text.contains(minted_b.token.expose()),
                    "raw lease token B leaked into {p}"
                );
            }
        }
    }

    #[test]
    fn migrates_pre_budget_lease_rows_and_preserves_live_tokens() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("legacy_lease.db");
        let minted = crate::mint_lease("legacy", vec![CapabilityScope::GithubRead], 60_000, 2_000)
            .expect("mint");
        {
            let conn = Connection::open(&db_path).expect("open legacy db");
            conn.execute_batch(
                "CREATE TABLE leases (
                    id TEXT PRIMARY KEY, subject TEXT NOT NULL, scopes_json TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL,
                    revoked_at_ms INTEGER, token_hash TEXT NOT NULL UNIQUE
                );",
            )
            .expect("legacy schema");
            conn.execute(
                "INSERT INTO leases VALUES (?1, 'legacy', ?2, 2000, 62000, NULL, ?3)",
                params![
                    minted.lease.id,
                    serde_json::to_string(&minted.lease.scopes).expect("scopes"),
                    minted.lease.token_hash
                ],
            )
            .expect("legacy row");
        }

        let ledger = AuditLedger::open(&db_path).expect("migrate");
        let lease = ledger
            .find_lease_by_token(minted.token.expose())
            .expect("lookup")
            .expect("lease");
        assert_eq!(lease, minted.lease);
        assert_eq!(lease.budget, LeaseBudget::default());
    }

    #[test]
    fn concurrent_usage_updates_survive_reopening_and_preserve_full_range_limits() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("budget.db");
        let mut minted =
            crate::mint_lease("test", vec![CapabilityScope::GithubRead], 60_000, 2_000)
                .expect("mint");
        minted.lease.budget.limits = SpendLimitConfig {
            max_spend_usd_micros: Some(u64::MAX),
            max_total_tokens: Some(u64::MAX),
        };
        let id = minted.lease.id.clone();
        let usage = crate::extract_llm_usage(
            "api.openai.com",
            "application/json",
            br#"{"model":"gpt-4o","usage":{"input_tokens":4,"output_tokens":1}}"#,
        )
        .expect("usage");
        {
            let first = AuditLedger::open(&db_path).expect("ledger");
            first.insert_lease(&minted.lease).expect("insert");
            let second = AuditLedger::open(&db_path).expect("second connection");
            std::thread::scope(|scope| {
                for conn in [first, second] {
                    let usage = &usage;
                    let ids = [id.clone(), id.clone()];
                    scope.spawn(move || {
                        for _ in 0..25 {
                            conn.record_lease_usage(&ids, usage).expect("record usage");
                        }
                    });
                }
            });
        }
        let ledger = AuditLedger::open(db_path).expect("reopen");
        let lease = ledger.get_lease(&id).expect("lookup").expect("lease");
        assert_eq!(lease.budget.limits, minted.lease.budget.limits);
        assert_eq!(lease.budget.spent_tokens, 250);
        assert_eq!(lease.budget.spent_usd_micros, 1_000);
        assert_eq!(
            ledger.list_active_leases(2_000, 1).expect("list")[0].budget,
            lease.budget,
        );
        assert!(
            ledger
                .record_lease_usage(&[id.clone(), "lease_missing".to_owned()], &usage)
                .is_err()
        );
        assert_eq!(
            ledger
                .get_lease(&id)
                .expect("lookup")
                .expect("lease")
                .budget,
            lease.budget
        );
    }

    #[test]
    fn additive_leases_migration_preserves_existing_audit_db() {
        use crate::lease::mint_lease;

        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("legacy_audit.db");

        // Create a pre-existing DB with only audit_events and escalations tables
        {
            let conn = Connection::open(&db_path).expect("open legacy");
            conn.execute_batch(
                "
                CREATE TABLE audit_events (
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
                INSERT INTO audit_events (
                    id, ts_ms, method, host, path, action, ghost_placeholders_json
                ) VALUES ('evt_legacy', 1000, 'GET', 'api.github.com', '/user', 'allow', '[]');
                ",
            )
            .expect("seed legacy");
        }

        // Opening with AuditLedger runs additive migration without losing existing data
        let ledger = AuditLedger::open(&db_path).expect("open migrated");
        let events = ledger.list_audit_events(10).expect("list legacy events");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].id, "evt_legacy");
        assert_eq!(events[0].lease_id, None);

        // The additive `lease_id` column accepts new rows alongside legacy ones,
        // and re-running the migration on an already-migrated DB is a no-op.
        let mut leased = sample_event("evt_leased", 3_000);
        leased.lease_id = Some("lease_abc".to_owned());
        ledger
            .record_audit_event(&leased)
            .expect("record leased event");
        drop(ledger);
        let ledger = AuditLedger::open(&db_path).expect("reopen migrated");
        let events = ledger.list_audit_events(10).expect("list after reopen");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].lease_id.as_deref(), Some("lease_abc"));
        assert_eq!(events[1].lease_id, None);

        let minted =
            mint_lease("vps-1", vec![CapabilityScope::GithubRead], 60_000, 2_000).expect("mint");
        ledger.insert_lease(&minted.lease).expect("insert lease");
        assert_eq!(ledger.list_leases(10).expect("list leases").len(), 1);
    }
}
