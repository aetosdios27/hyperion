//! Exclusive holds on capped lease budgets.
//!
//! A provider reports what a request cost only in its response, so there is no amount to
//! deduct up front. Instead one request at a time owns a capped budget, from the check
//! before forwarding until its usage is committed. File-backed ledgers use OS file locks,
//! which cover every process sharing the ledger and are released if a holder dies.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{File, OpenOptions, TryLockError};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use crate::ledger::LedgerError;

const MAX_HELD_LEASE_ID_BYTES: usize = 128;

#[derive(Debug)]
pub(crate) enum HoldStore {
    /// Lock files are named `<ledger path>.<lease id>.lock`.
    Files(PathBuf),
    Memory(Arc<Mutex<HashSet<String>>>),
}

/// Exclusive claim on the budgets of one or more leases, released on drop.
#[derive(Debug)]
pub struct LeaseBudgetHold(#[allow(dead_code)] Vec<Claim>);

#[derive(Debug)]
enum Claim {
    File(File),
    Memory {
        held: Arc<Mutex<HashSet<String>>>,
        id: String,
    },
}

impl Drop for Claim {
    fn drop(&mut self) {
        match self {
            // Closing the file also unlocks it; unlocking first covers a descriptor
            // briefly duplicated into a child that has not reached `exec` yet.
            Self::File(file) => drop(file.unlock()),
            Self::Memory { held, id } => {
                held.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(id);
            }
        }
    }
}

impl HoldStore {
    /// Claims every ID or none. `Ok(None)` means another holder has at least one of them.
    pub(crate) fn try_hold(
        &self,
        lease_ids: &[String],
    ) -> Result<Option<LeaseBudgetHold>, LedgerError> {
        let mut claims = Vec::with_capacity(lease_ids.len());
        for (index, id) in lease_ids.iter().enumerate() {
            if lease_ids[..index].contains(id) {
                continue;
            }
            // The ID becomes part of a file name.
            if id.is_empty()
                || id.len() > MAX_HELD_LEASE_ID_BYTES
                || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                return Err(LedgerError::CorruptedData("invalid lease ID".to_owned()));
            }
            let claim = match self {
                Self::Files(ledger_path) => {
                    let mut path = OsString::from(ledger_path);
                    path.push(format!(".{id}.lock"));
                    let mut options = OpenOptions::new();
                    options.read(true).write(true).create(true).truncate(false);
                    #[cfg(unix)]
                    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
                    let file = options.open(path).map_err(LedgerError::BudgetHold)?;
                    match file.try_lock() {
                        Ok(()) => Claim::File(file),
                        Err(TryLockError::WouldBlock) => return Ok(None),
                        Err(TryLockError::Error(err)) => {
                            return Err(LedgerError::BudgetHold(err));
                        }
                    }
                }
                Self::Memory(held) => {
                    let inserted = held
                        .lock()
                        .map_err(|_| LedgerError::LockPoisoned)?
                        .insert(id.clone());
                    if !inserted {
                        return Ok(None);
                    }
                    Claim::Memory {
                        held: Arc::clone(held),
                        id: id.clone(),
                    }
                }
            };
            claims.push(claim);
        }
        Ok(Some(LeaseBudgetHold(claims)))
    }
}

#[cfg(test)]
mod tests {
    use crate::ledger::AuditLedger;

    fn ids(ids: &[&str]) -> Vec<String> {
        ids.iter().map(|id| (*id).to_owned()).collect()
    }

    fn assert_exclusive(first: &AuditLedger, second: &AuditLedger) {
        let held = first
            .try_hold_lease_budgets(&ids(&["lease_b", "lease_b"]))
            .expect("hold")
            .expect("free");
        // One busy ID claims nothing, so `lease_a` stays available.
        assert!(
            second
                .try_hold_lease_budgets(&ids(&["lease_a", "lease_b"]))
                .expect("hold")
                .is_none()
        );
        assert!(
            second
                .try_hold_lease_budgets(&ids(&["lease_a"]))
                .expect("hold")
                .is_some()
        );
        drop(held);
        assert!(
            second
                .try_hold_lease_budgets(&ids(&["lease_a", "lease_b"]))
                .expect("hold")
                .is_some()
        );
    }

    #[test]
    fn holds_are_exclusive_within_and_across_ledger_connections() {
        let memory = AuditLedger::open_in_memory().expect("ledger");
        assert_exclusive(&memory, &memory);

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.db");
        let first = AuditLedger::open(&path).expect("ledger");
        let second = AuditLedger::open(&path).expect("ledger");
        assert_exclusive(&first, &second);
    }

    #[test]
    fn unusable_lock_file_or_lease_id_is_an_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.db");
        let ledger = AuditLedger::open(&path).expect("ledger");
        std::fs::create_dir(dir.path().join("audit.db.lease_a.lock")).expect("block lock file");
        for bad in ["lease_a", "../escape", ""] {
            assert!(
                ledger.try_hold_lease_budgets(&ids(&[bad])).is_err(),
                "{bad:?}"
            );
        }
    }
}
