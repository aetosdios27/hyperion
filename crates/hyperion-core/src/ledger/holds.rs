//! Lease authorization holds: pending charges that count against a cap until settled.
//!
//! Admission reads the budget and inserts the hold in one `BEGIN IMMEDIATE` transaction,
//! so it is atomic across threads and across processes sharing the database. A hold that
//! outlives [`HOLD_TTL_MS`] or its owning process is captured in full, never released.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsString;
use std::fs::{File, TryLockError};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use rand::RngCore;
use rand::rngs::OsRng;
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

use super::{
    AuditLedger, LedgerError, decode_lease_budget_row, read_lease_budget_row, to_sqlite_i64,
};
use crate::hold::{Amount, BudgetState, HOLD_TTL_MS, HoldDenial, Quote, admit};
use crate::spend::{LeaseBudget, SpendLimitConfig};

const LOCK_SUFFIX: &str = ".lock";
/// Unreferenced owner files younger than this are left alone.
const ORPHAN_AGE: Duration = Duration::from_secs(60 * 60);

/// A pending charge placed on every lease that authorized one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseHold {
    pub id: String,
    pub lease_ids: Vec<String>,
    pub amount: Amount,
    /// Output limit per choice that the outgoing body must carry.
    pub output_limit: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldRefusal {
    pub lease_id: String,
    pub denial: HoldDenial,
}

/// Identifies one ledger connection's holds. Other processes know it is alive from the
/// exclusive lock on its owner file, which the OS drops when the process dies.
#[derive(Debug)]
pub(super) struct HoldOwner {
    id: String,
    /// `None` for an in-memory database, which no other process can share.
    db_path: Option<PathBuf>,
    lock: Mutex<Option<File>>,
}

fn random_hex() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn owner_file_prefix(db: &Path) -> OsString {
    let mut name = db.file_name().unwrap_or_default().to_os_string();
    name.push(".holder-");
    name
}

fn owner_file(db: &Path, owner: &str) -> PathBuf {
    let mut name = owner_file_prefix(db);
    name.push(owner);
    name.push(LOCK_SUFFIX);
    db.with_file_name(name)
}

/// True only while another open handle holds the exclusive lock.
fn is_locked(path: &Path) -> bool {
    File::open(path)
        .is_ok_and(|file| matches!(file.try_lock_shared(), Err(TryLockError::WouldBlock)))
}

impl HoldOwner {
    pub(super) fn new(db_path: Option<PathBuf>) -> Self {
        Self {
            id: format!("{}-{}", std::process::id(), random_hex()),
            db_path,
            lock: Mutex::new(None),
        }
    }

    /// Creates and locks the owner file before the first hold is written.
    fn announce(&self) -> Result<(), LedgerError> {
        let Some(db) = &self.db_path else {
            return Ok(());
        };
        let mut lock = self.lock.lock().map_err(|_| LedgerError::LockPoisoned)?;
        if lock.is_none() {
            let file = File::create(owner_file(db, &self.id))
                .and_then(|file| {
                    file.try_lock()?;
                    Ok(file)
                })
                .map_err(|error| LedgerError::HoldOwner(error.kind()))?;
            *lock = Some(file);
        }
        Ok(())
    }

    fn is_alive(&self, owner: &str) -> bool {
        if owner == self.id {
            return true;
        }
        // The name comes from the database: never let it steer the path elsewhere.
        owner.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
            && self
                .db_path
                .as_ref()
                .is_some_and(|db| is_locked(&owner_file(db, owner)))
    }

    /// Removes owner files left behind by processes that were killed.
    fn remove_orphans(&self) {
        let Some(db) = &self.db_path else {
            return;
        };
        let Some(entries) = db.parent().and_then(|dir| std::fs::read_dir(dir).ok()) else {
            return;
        };
        let prefix = owner_file_prefix(db);
        for entry in entries.flatten() {
            let name = entry.file_name();
            let old = entry
                .metadata()
                .and_then(|meta| meta.modified())
                .ok()
                .and_then(|modified| SystemTime::now().duration_since(modified).ok())
                .is_some_and(|age| age > ORPHAN_AGE);
            if old
                && name
                    .as_encoded_bytes()
                    .starts_with(prefix.as_encoded_bytes())
                && name.as_encoded_bytes().ends_with(LOCK_SUFFIX.as_bytes())
                && !is_locked(&entry.path())
            {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

impl Drop for HoldOwner {
    fn drop(&mut self) {
        let locked = self.lock.get_mut().ok().and_then(Option::take);
        if let (Some(file), Some(db)) = (locked, &self.db_path) {
            drop(file);
            let _ = std::fs::remove_file(owner_file(db, &self.id));
        }
    }
}

fn budget_of(tx: &Transaction<'_>, id: &str) -> Result<Option<LeaseBudget>, LedgerError> {
    tx.query_row(
        "SELECT max_spend_usd_micros, max_total_tokens, spent_usd_micros, spent_tokens
         FROM leases WHERE id = ?1",
        [id],
        |row| read_lease_budget_row(row, 0),
    )
    .optional()?
    .map(decode_lease_budget_row)
    .transpose()
}

/// Adds `amount` to a lease's recorded spend.
pub(super) fn charge(tx: &Transaction<'_>, id: &str, amount: Amount) -> Result<(), LedgerError> {
    let mut budget = budget_of(tx, id)?.ok_or_else(|| {
        LedgerError::CorruptedData("lease missing while recording usage".to_owned())
    })?;
    budget.charge(amount);
    tx.execute(
        "UPDATE leases SET spent_usd_micros = ?1, spent_tokens = ?2 WHERE id = ?3",
        params![
            budget.spent_usd_micros.to_string(),
            budget.spent_tokens.to_string(),
            id
        ],
    )?;
    Ok(())
}

fn parse_amount(usd_micros: &str, tokens: &str) -> Result<Amount, LedgerError> {
    match (usd_micros.parse(), tokens.parse()) {
        (Ok(usd_micros), Ok(tokens)) => Ok(Amount { usd_micros, tokens }),
        _ => Err(LedgerError::CorruptedData("invalid lease hold".to_owned())),
    }
}

struct HoldRow {
    hold_id: String,
    lease_id: String,
    owner: String,
    created_at_ms: i64,
    amount: Amount,
}

fn hold_rows(tx: &Transaction<'_>) -> Result<Vec<HoldRow>, LedgerError> {
    let mut statement = tx.prepare(
        "SELECT hold_id, lease_id, owner, created_at_ms, usd_micros, tokens FROM lease_holds",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, String>(5)?,
        ))
    })?;
    rows.map(|row| {
        let (hold_id, lease_id, owner, created_at_ms, usd_micros, tokens) = row?;
        Ok(HoldRow {
            hold_id,
            lease_id,
            owner,
            created_at_ms,
            amount: parse_amount(&usd_micros, &tokens)?,
        })
    })
    .collect()
}

fn delete_row(tx: &Transaction<'_>, hold_id: &str, lease_id: &str) -> Result<bool, LedgerError> {
    let deleted = tx.execute(
        "DELETE FROM lease_holds WHERE hold_id = ?1 AND lease_id = ?2",
        params![hold_id, lease_id],
    )?;
    Ok(deleted > 0)
}

impl AuditLedger {
    /// Captures, in full, every hold that expired or whose owner is gone.
    fn capture_abandoned(&self, tx: &Transaction<'_>, now_ms: u64) -> Result<usize, LedgerError> {
        let mut alive = HashMap::new();
        let mut captured = 0;
        for row in hold_rows(tx)? {
            let age = now_ms.saturating_sub(u64::try_from(row.created_at_ms).unwrap_or(0));
            if age < HOLD_TTL_MS
                && *alive
                    .entry(row.owner.clone())
                    .or_insert_with(|| self.holds.is_alive(&row.owner))
            {
                continue;
            }
            if budget_of(tx, &row.lease_id)?.is_some() {
                charge(tx, &row.lease_id, row.amount)?;
            }
            delete_row(tx, &row.hold_id, &row.lease_id)?;
            captured += 1;
        }
        Ok(captured)
    }

    /// Crash recovery, run when the proxy starts. Returns the number of holds captured.
    pub fn recover_lease_holds(&self, now_ms: u64) -> Result<usize, LedgerError> {
        let mut conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let captured = self.capture_abandoned(&tx, now_ms)?;
        tx.commit()?;
        self.holds.remove_orphans();
        Ok(captured)
    }

    /// Admits a request against every capped lease in `lease_ids` and, if it fits, places
    /// one hold on all of them. Check and insert share one write transaction.
    pub fn place_lease_hold(
        &self,
        lease_ids: &[String],
        quote: &Quote,
        now_ms: u64,
    ) -> Result<Result<LeaseHold, HoldRefusal>, LedgerError> {
        let created_at_ms = to_sqlite_i64(now_ms, "now_ms")?;
        self.holds.announce()?;
        let mut conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.capture_abandoned(&tx, now_ms)?;

        let lease_ids: Vec<String> = lease_ids
            .iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .cloned()
            .collect();
        let rows = hold_rows(&tx)?;
        let mut capped = Vec::new();
        let mut budgets = Vec::new();
        for id in &lease_ids {
            let budget = budget_of(&tx, id)?.ok_or_else(|| {
                LedgerError::CorruptedData("lease missing while placing a hold".to_owned())
            })?;
            if budget.limits == SpendLimitConfig::default() {
                continue;
            }
            let mut state = BudgetState {
                limits: budget.limits,
                spent: Amount {
                    usd_micros: budget.spent_usd_micros,
                    tokens: budget.spent_tokens,
                },
                ..BudgetState::default()
            };
            for row in rows.iter().filter(|row| &row.lease_id == id) {
                state.held = state.held.saturating_add(row.amount);
                state.active_holds += 1;
            }
            capped.push(id);
            budgets.push(state);
        }

        let approval = match admit(&budgets, quote) {
            Ok(approval) => approval,
            Err((index, denial)) => {
                let lease_id = capped
                    .get(index)
                    .map_or_else(String::new, |id| (*id).clone());
                // Keep any captures made above.
                tx.commit()?;
                return Ok(Err(HoldRefusal { lease_id, denial }));
            }
        };
        let hold = LeaseHold {
            id: random_hex(),
            lease_ids,
            amount: approval.hold,
            output_limit: approval.rewrite,
        };
        for id in &hold.lease_ids {
            tx.execute(
                "INSERT INTO lease_holds
                 (hold_id, lease_id, owner, created_at_ms, usd_micros, tokens)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    hold.id,
                    id,
                    self.holds.id,
                    created_at_ms,
                    hold.amount.usd_micros.to_string(),
                    hold.amount.tokens.to_string()
                ],
            )?;
        }
        tx.commit()?;
        Ok(Ok(hold))
    }

    /// Replaces a hold with the real `amount`. If the hold was already captured as
    /// abandoned, only the excess over it is added: captured budget is never refunded.
    pub fn settle_lease_hold(&self, hold: &LeaseHold, amount: Amount) -> Result<(), LedgerError> {
        let mut conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for id in &hold.lease_ids {
            let due = if delete_row(&tx, &hold.id, id)? {
                amount
            } else {
                amount.saturating_sub(hold.amount)
            };
            charge(&tx, id, due)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Drops a hold for a request that generated nothing.
    pub fn release_lease_hold(&self, hold: &LeaseHold) -> Result<(), LedgerError> {
        let conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        conn.execute("DELETE FROM lease_holds WHERE hold_id = ?1", [&hold.id])?;
        Ok(())
    }

    /// Pending (held but unsettled) amounts, keyed by lease id.
    pub fn held_lease_amounts(&self) -> Result<BTreeMap<String, Amount>, LedgerError> {
        let mut conn = self.conn.lock().map_err(|_| LedgerError::LockPoisoned)?;
        let tx = conn.transaction()?;
        let mut held = BTreeMap::<String, Amount>::new();
        for row in hold_rows(&tx)? {
            let total = held.entry(row.lease_id).or_default();
            *total = total.saturating_add(row.amount);
        }
        Ok(held)
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;
    use crate::hold::{MAX_ACTIVE_HOLDS_PER_LEASE, MIN_OUTPUT_ALLOWANCE};
    use crate::pricing::ModelPrice;
    use crate::{CapabilityScope, mint_lease};

    /// A hold of exactly `tokens` tokens and `tokens` micro-dollars.
    fn quote(tokens: u64) -> Quote {
        Quote {
            input_tokens: 0,
            requested: Some(tokens),
            choices: 1,
            min_output: MIN_OUTPUT_ALLOWANCE,
            clampable: false,
            force_rewrite: false,
            price: ModelPrice {
                input: 1_000_000,
                output: 1_000_000,
            },
            priced: true,
        }
    }

    fn capped_lease(ledger: &AuditLedger, tokens: u64) -> Vec<String> {
        let mut minted =
            mint_lease("test", vec![CapabilityScope::GithubRead], 60_000, 1_000).expect("mint");
        minted.lease.budget.limits.max_total_tokens = Some(tokens);
        ledger.insert_lease(&minted.lease).expect("insert");
        vec![minted.lease.id]
    }

    fn totals(ledger: &AuditLedger, ids: &[String]) -> (u64, u64) {
        let lease = ledger.get_lease(&ids[0]).expect("lookup").expect("lease");
        let held = ledger.held_lease_amounts().expect("held");
        let held = held.get(&ids[0]).copied().unwrap_or_default();
        (lease.budget.spent_tokens, held.tokens)
    }

    fn place(ledger: &AuditLedger, ids: &[String], tokens: u64, now_ms: u64) -> LeaseHold {
        ledger
            .place_lease_hold(ids, &quote(tokens), now_ms)
            .expect("ledger")
            .expect("admitted")
    }

    fn owner_files(dir: &Path) -> usize {
        std::fs::read_dir(dir)
            .expect("dir")
            .filter(|entry| {
                entry
                    .as_ref()
                    .is_ok_and(|e| e.file_name().to_string_lossy().ends_with(LOCK_SUFFIX))
            })
            .count()
    }

    #[test]
    fn two_connections_cannot_both_take_the_last_of_a_budget() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("audit.db");
        let first = AuditLedger::open(&path).expect("ledger");
        let ids = capped_lease(&first, 300);
        let second = AuditLedger::open(&path).expect("second");

        let admitted = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..24)
                .map(|worker| {
                    let ledger = if worker % 2 == 0 { &first } else { &second };
                    let ids = &ids;
                    scope.spawn(move || {
                        ledger
                            .place_lease_hold(ids, &quote(100), 2_000)
                            .expect("ledger")
                            .is_ok()
                    })
                })
                .collect();
            workers
                .into_iter()
                .filter_map(|worker| worker.join().ok())
                .filter(|admitted| *admitted)
                .count()
        });
        assert_eq!(admitted, 3);
        // Both owners are alive, so nothing is captured.
        assert_eq!(first.recover_lease_holds(2_000).expect("recover"), 0);
        assert_eq!(totals(&second, &ids), (0, 300));
    }

    #[test]
    fn settle_release_and_over_capture() {
        let ledger = AuditLedger::open_in_memory().expect("ledger");
        let ids = capped_lease(&ledger, 1_000);
        let amount = |tokens| Amount {
            usd_micros: tokens,
            tokens,
        };

        let under = place(&ledger, &ids, 100, 2_000);
        let over = place(&ledger, &ids, 100, 2_000);
        let free = place(&ledger, &ids, 100, 2_000);
        assert_eq!(totals(&ledger, &ids), (0, 300));
        ledger
            .settle_lease_hold(&under, amount(40))
            .expect("settle");
        ledger
            .settle_lease_hold(&over, amount(150))
            .expect("settle");
        ledger.release_lease_hold(&free).expect("release");
        assert_eq!(totals(&ledger, &ids), (190, 0));
    }

    #[test]
    fn an_expired_hold_is_captured_and_never_refunded() {
        let ledger = AuditLedger::open_in_memory().expect("ledger");
        let ids = capped_lease(&ledger, 1_000);
        let hold = place(&ledger, &ids, 100, 2_000);
        assert_eq!(
            ledger
                .recover_lease_holds(2_000 + HOLD_TTL_MS - 1)
                .expect("recover"),
            0
        );
        // Admission itself captures it.
        place(&ledger, &ids, 10, 2_000 + HOLD_TTL_MS);
        assert_eq!(totals(&ledger, &ids), (100, 10));
        // A late, smaller report refunds nothing; a larger one adds only the excess.
        let late = |tokens| Amount {
            usd_micros: tokens,
            tokens,
        };
        ledger.settle_lease_hold(&hold, late(40)).expect("settle");
        assert_eq!(totals(&ledger, &ids).0, 100);
        ledger.settle_lease_hold(&hold, late(130)).expect("settle");
        assert_eq!(totals(&ledger, &ids).0, 130);
    }

    #[test]
    fn a_dead_owners_hold_is_captured_by_the_next_process() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("audit.db");
        let first = AuditLedger::open(&path).expect("ledger");
        let ids = capped_lease(&first, 1_000);
        place(&first, &ids, 100, 2_000);
        assert_eq!(owner_files(dir.path()), 1);

        let second = AuditLedger::open(&path).expect("second");
        assert_eq!(second.recover_lease_holds(2_000).expect("recover"), 0);
        drop(first);
        assert_eq!(owner_files(dir.path()), 0);
        assert_eq!(second.recover_lease_holds(2_000).expect("recover"), 1);
        assert_eq!(totals(&second, &ids), (100, 0));
    }

    #[test]
    fn an_unlocked_owner_file_means_dead() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("audit.db");
        let ledger = AuditLedger::open(&path).expect("ledger");
        let ids = capped_lease(&ledger, 1_000);
        place(&ledger, &ids, 100, 2_000);
        // What a killed process leaves behind: its row and an unlocked file.
        File::create(dir.path().join("audit.db.holder-1-ab.lock")).expect("file");
        ledger
            .conn
            .lock()
            .expect("conn")
            .execute("UPDATE lease_holds SET owner = '1-ab'", [])
            .expect("update");
        assert_eq!(ledger.recover_lease_holds(2_000).expect("recover"), 1);
        assert_eq!(totals(&ledger, &ids), (100, 0));
    }

    #[test]
    fn active_holds_per_lease_are_bounded() {
        let ledger = AuditLedger::open_in_memory().expect("ledger");
        let ids = capped_lease(&ledger, u64::MAX);
        for _ in 0..MAX_ACTIVE_HOLDS_PER_LEASE {
            place(&ledger, &ids, 1, 2_000);
        }
        let refusal = ledger
            .place_lease_hold(&ids, &quote(1), 2_000)
            .expect("ledger")
            .expect_err("refused");
        assert_eq!(refusal.denial, HoldDenial::TooManyInFlight);
        assert_eq!(refusal.lease_id, ids[0]);
    }
}
