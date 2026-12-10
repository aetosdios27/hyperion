//! `hyp lease mint|list|inspect|revoke` and the ephemeral session lease behind
//! `hyp run --lease-scope`.
//!
//! Raw lease tokens are printed exactly once (by `mint`) and never stored, logged, or
//! traced; the ledger keeps only their SHA-256 hash.

use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result};
use hyperion_core::{
    Amount, AuditLedger, CapabilityScope, Lease, LeaseBudget, LeaseStatus, MAX_SUBJECT_LEN,
    SpendLimitConfig, mint_lease,
};
use serde::Serialize;

use crate::cli::{
    LeaseArgs, LeaseCommand, LeaseInspectArgs, LeaseListArgs, LeaseMintArgs, LeaseRevokeArgs,
};
use crate::storage::{AUDIT_DB_FILENAME, ensure_data_dir};
use crate::term::{self, BOLD, DIM, ERR, GHOST, Hint, OK, WARN, paint};

/// Lease lifetime used when `hyp lease mint --ttl` is not given.
pub const DEFAULT_LEASE_TTL: Duration = Duration::from_secs(30 * 60);

/// Session lease lifetime used when `hyp run --lease-ttl` is not given. A session lease is
/// revoked as soon as the child exits, so this TTL only bounds the case where `hyp` itself is
/// killed outright; it is long enough that a normal agent session never hits it mid-work.
pub const DEFAULT_SESSION_LEASE_TTL: Duration = Duration::from_secs(8 * 60 * 60);

/// Longest lease lifetime `hyperion` will mint.
pub const MAX_LEASE_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);

const SCOPE_HELP: &str = "built-in scopes: github:read, github:pr, stripe:read, stripe:write, \
     vercel:preview, vercel:prod, cloudflare:read, resend:send; \
     custom:<host>:<METHODS>[:<path_prefix>]; or policy:<name>";

const LIST_LIMIT: usize = 10_000;

/// Parses a human lease lifetime such as `30s`, `15m`, `1h`, `24h`, `7d`, or `1h30m`.
///
/// Every number needs a unit (`s`, `m`, `h`, `d`). Zero and anything above
/// [`MAX_LEASE_TTL`] are rejected.
pub fn parse_lease_ttl(raw: &str) -> Result<Duration, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err("duration cannot be empty (try 30m, 1h, or 24h)".to_owned());
    }

    let mut total_secs: u64 = 0;
    let mut number: Option<u64> = None;
    for ch in text.chars() {
        if let Some(digit) = ch.to_digit(10) {
            number = Some(
                number
                    .unwrap_or(0)
                    .checked_mul(10)
                    .and_then(|n| n.checked_add(u64::from(digit)))
                    .ok_or_else(|| format!("duration '{raw}' is too large"))?,
            );
            continue;
        }
        let unit_secs = match ch.to_ascii_lowercase() {
            's' => 1,
            'm' => 60,
            'h' => 60 * 60,
            'd' => 24 * 60 * 60,
            _ => {
                return Err(format!(
                    "invalid duration '{raw}': unknown unit '{ch}' (use s, m, h, or d, e.g. 30m)"
                ));
            }
        };
        let value = number
            .take()
            .ok_or_else(|| format!("invalid duration '{raw}': unit '{ch}' needs a number"))?;
        total_secs = value
            .checked_mul(unit_secs)
            .and_then(|secs| total_secs.checked_add(secs))
            .ok_or_else(|| format!("duration '{raw}' is too large"))?;
    }
    match number {
        Some(0) if total_secs == 0 => {
            return Err("lease lifetime must be greater than zero".to_owned());
        }
        Some(_) => {
            return Err(format!(
                "invalid duration '{raw}': missing unit (use s, m, h, or d, e.g. 30m)"
            ));
        }
        None => {}
    }

    let ttl = Duration::from_secs(total_secs);
    if ttl.is_zero() {
        return Err("lease lifetime must be greater than zero".to_owned());
    }
    if ttl > MAX_LEASE_TTL {
        return Err(format!(
            "lease lifetime '{raw}' exceeds the maximum of {}",
            compact_duration(MAX_LEASE_TTL.as_secs())
        ));
    }
    Ok(ttl)
}

/// Parses a plain nonnegative decimal amount into integer micro-dollars.
pub fn parse_spend_usd(raw: &str) -> Result<u64, String> {
    const MICROS_PER_DOLLAR: u64 = 1_000_000;
    fn digits(text: &str) -> bool {
        !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
    }
    let invalid = || "expected a nonnegative USD amount with up to six decimal places".to_owned();
    let overflow = || "USD amount is too large".to_owned();
    let (dollars, fraction) = match raw.split_once('.') {
        Some((dollars, fraction)) if digits(fraction) && fraction.len() <= 6 => (dollars, fraction),
        Some(_) => return Err(invalid()),
        None => (raw, ""),
    };
    if !digits(dollars) {
        return Err(invalid());
    }
    let dollars = dollars.parse::<u64>().map_err(|_| overflow())?;
    let fraction_micros = if fraction.is_empty() {
        0
    } else {
        fraction.parse::<u64>().map_err(|_| invalid())? * 10_u64.pow(6 - fraction.len() as u32)
    };
    dollars
        .checked_mul(MICROS_PER_DOLLAR)
        .and_then(|micros| micros.checked_add(fraction_micros))
        .ok_or_else(overflow)
}

/// Parses one `--scope` / `--lease-scope` value.
pub fn parse_scope_arg(raw: &str) -> Result<CapabilityScope, String> {
    CapabilityScope::parse(raw).map_err(|err| format!("{err} ({SCOPE_HELP})"))
}

/// Dispatches `hyp lease <subcommand>`.
pub async fn cmd_lease(data_dir: &Path, args: LeaseArgs) -> Result<ExitCode> {
    match args.command {
        LeaseCommand::Mint(mint) => cmd_lease_mint(data_dir, mint).map(|()| ExitCode::SUCCESS),
        LeaseCommand::List(list) => cmd_lease_list(data_dir, list).map(|()| ExitCode::SUCCESS),
        LeaseCommand::Inspect(inspect) => {
            cmd_lease_inspect(data_dir, inspect).map(|()| ExitCode::SUCCESS)
        }
        LeaseCommand::Revoke(revoke) => cmd_lease_revoke(data_dir, revoke),
        LeaseCommand::Share(share) => crate::hydrate_cmd::run_lease_share(data_dir, share)
            .await
            .map(|()| ExitCode::SUCCESS),
    }
}

fn open_ledger(data_dir: &Path) -> Result<AuditLedger> {
    ensure_data_dir(data_dir)?;
    let db_path = data_dir.join(AUDIT_DB_FILENAME);
    AuditLedger::open(&db_path)
        .with_context(|| format!("failed to open lease ledger at {}", db_path.display()))
}

/// Machine-readable view of a lease. Never includes the token hash; includes the raw
/// token only in the single `mint --json` response.
#[derive(Serialize)]
struct LeaseView<'a> {
    id: &'a str,
    subject: &'a str,
    scopes: Vec<String>,
    status: LeaseStatus,
    created_at_ms: u64,
    expires_at_ms: u64,
    revoked_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    budget: Option<BudgetView>,
}

#[derive(Serialize)]
struct BudgetView {
    #[serde(skip_serializing_if = "Option::is_none")]
    max_spend_usd_micros: Option<u64>,
    spent_usd_micros: u64,
    /// Reserved by requests still in flight; it counts against the limit.
    held_usd_micros: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    remaining_usd_micros: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_total_tokens: Option<u64>,
    spent_tokens: u64,
    held_tokens: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    remaining_tokens: Option<u64>,
}

impl BudgetView {
    fn new(budget: LeaseBudget, held: Amount) -> Option<Self> {
        if budget == LeaseBudget::default() && held == Amount::default() {
            return None;
        }
        let max_spend = budget.limits.max_spend_usd_micros;
        let max_tokens = budget.limits.max_total_tokens;
        Some(Self {
            max_spend_usd_micros: max_spend,
            spent_usd_micros: budget.spent_usd_micros,
            held_usd_micros: held.usd_micros,
            remaining_usd_micros: max_spend.map(|limit| {
                limit
                    .saturating_sub(budget.spent_usd_micros)
                    .saturating_sub(held.usd_micros)
            }),
            max_total_tokens: max_tokens,
            spent_tokens: budget.spent_tokens,
            held_tokens: held.tokens,
            remaining_tokens: max_tokens.map(|limit| {
                limit
                    .saturating_sub(budget.spent_tokens)
                    .saturating_sub(held.tokens)
            }),
        })
    }

    fn summary(&self) -> String {
        let usd = |micros: u64| format!("${}.{:06}", micros / 1_000_000, micros % 1_000_000);
        let mut spend = format!("{} spent", usd(self.spent_usd_micros));
        if self.held_usd_micros > 0 {
            spend.push_str(&format!(", {} held", usd(self.held_usd_micros)));
        }
        if let Some(remaining) = self.remaining_usd_micros {
            spend.push_str(&format!(", {} left", usd(remaining)));
        }
        let mut tokens = format!("{} tokens used", self.spent_tokens);
        if self.held_tokens > 0 {
            tokens.push_str(&format!(", {} held", self.held_tokens));
        }
        if let Some(remaining) = self.remaining_tokens {
            tokens.push_str(&format!(", {remaining} left"));
        }
        format!("{spend} · {tokens}")
    }
}

impl<'a> LeaseView<'a> {
    fn new(lease: &'a Lease, held: Amount, now_ms: u64) -> Self {
        Self {
            id: &lease.id,
            subject: &lease.subject,
            scopes: scope_strings(&lease.scopes),
            status: lease.status_at(now_ms),
            created_at_ms: lease.created_at_ms,
            expires_at_ms: lease.expires_at_ms,
            revoked_at_ms: lease.revoked_at_ms,
            token: None,
            budget: BudgetView::new(lease.budget, held),
        }
    }
}

fn scope_strings(scopes: &[CapabilityScope]) -> Vec<String> {
    scopes.iter().map(ToString::to_string).collect()
}

fn dedupe_scopes(scopes: Vec<CapabilityScope>) -> Vec<CapabilityScope> {
    let mut out: Vec<CapabilityScope> = Vec::with_capacity(scopes.len());
    for scope in scopes {
        if !out.contains(&scope) {
            out.push(scope);
        }
    }
    out
}

fn ttl_ms(ttl: Duration) -> u64 {
    u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX)
}

fn cmd_lease_mint(data_dir: &Path, args: LeaseMintArgs) -> Result<()> {
    let ledger = open_ledger(data_dir)?;
    let now = term::now_ms();
    let mut minted = mint_lease(
        args.subject,
        dedupe_scopes(args.scopes),
        ttl_ms(args.ttl),
        now,
    )
    .context("failed to mint lease")?;
    minted.lease.budget.limits = SpendLimitConfig {
        max_spend_usd_micros: args.max_spend_usd_micros,
        max_total_tokens: args.max_total_tokens,
    };
    ledger
        .insert_lease(&minted.lease)
        .context("failed to store lease")?;

    let lease = &minted.lease;
    let token = minted.token.expose();

    if args.json {
        let view = LeaseView {
            token: Some(token),
            ..LeaseView::new(lease, Amount::default(), now)
        };
        let json = serde_json::to_string_pretty(&view).context("failed to serialize lease")?;
        println!("{json}");
        return Ok(());
    }

    let sep = paint(DIM, "·");
    anstream::eprintln!(
        "{}",
        term::success(format!(
            "minted {} for {}",
            paint(BOLD, &lease.id),
            paint(BOLD, &lease.subject)
        ))
    );
    anstream::eprintln!(
        "{}",
        term::kv(
            "scopes",
            paint(GHOST, scope_strings(&lease.scopes).join(", "))
        )
    );
    anstream::eprintln!(
        "{}",
        term::kv(
            "expires",
            format!(
                "in {} {sep} {}",
                compact_duration(lease.expires_at_ms.saturating_sub(now) / 1_000),
                term::clock(lease.expires_at_ms)
            )
        )
    );
    if let Some(budget) = BudgetView::new(lease.budget, Amount::default()) {
        anstream::eprintln!("{}", term::kv("budget", budget.summary()));
    }
    anstream::eprintln!(
        "    {}",
        paint(
            DIM,
            "token below is shown once; hyperion keeps only its hash. send it as X-Hyperion-Lease"
        )
    );
    // The token alone on stdout, so `TOKEN=$(hyp lease mint ...)` captures exactly it.
    println!("{token}");
    Ok(())
}

fn cmd_lease_list(data_dir: &Path, args: LeaseListArgs) -> Result<()> {
    let ledger = open_ledger(data_dir)?;
    let now = term::now_ms();
    let leases: Vec<Lease> = if args.all {
        ledger
            .list_leases(LIST_LIMIT)
            .context("failed to query leases")?
    } else {
        ledger
            .list_active_leases(now, LIST_LIMIT)
            .context("failed to query active leases")?
    };

    let held = ledger
        .held_lease_amounts()
        .context("failed to query lease holds")?;
    let held_by = |id: &str| held.get(id).copied().unwrap_or_default();

    if args.json {
        let views: Vec<LeaseView<'_>> = leases
            .iter()
            .map(|l| LeaseView::new(l, held_by(&l.id), now))
            .collect();
        let json = serde_json::to_string_pretty(&views).context("failed to serialize leases")?;
        println!("{json}");
        return Ok(());
    }

    if leases.is_empty() {
        let what = if args.all {
            "no leases"
        } else {
            "no active leases"
        };
        anstream::println!(
            "  {}  {}",
            paint(DIM, what),
            paint(DIM, "→ hyp lease mint --subject <name> --scope github:read")
        );
        return Ok(());
    }

    let id_width = leases
        .iter()
        .map(|l| l.id.chars().count())
        .max()
        .unwrap_or(2)
        .max(2);
    anstream::println!(
        "  {}",
        paint(
            DIM,
            format!(
                "{:<id_width$}  {:<18}  {:<30}  {:<7}  {}",
                "ID", "SUBJECT", "SCOPES", "STATUS", "EXPIRES"
            )
        )
    );
    for lease in &leases {
        let status = lease.status_at(now);
        let status_style = match status {
            LeaseStatus::Active => OK,
            LeaseStatus::Revoked => ERR,
            LeaseStatus::Expired => WARN,
        };
        let row_style = if status == LeaseStatus::Active {
            BOLD
        } else {
            DIM
        };
        anstream::println!(
            "  {}  {}  {}  {}  {}",
            paint(row_style, format!("{:<id_width$}", lease.id)),
            format!("{:<18}", truncate(&lease.subject, 18)),
            paint(
                GHOST,
                format!(
                    "{:<30}",
                    truncate(&scope_strings(&lease.scopes).join(","), 30)
                )
            ),
            paint(status_style, format!("{:<7}", status.as_str())),
            paint(DIM, relative_to(lease.expires_at_ms, now))
        );
        if let Some(budget) = BudgetView::new(lease.budget, held_by(&lease.id)) {
            anstream::println!("    {}", paint(DIM, budget.summary()));
        }
    }
    let noun = if leases.len() == 1 { "lease" } else { "leases" };
    let scope_note = if args.all {
        "all statuses"
    } else {
        "active only · --all for revoked/expired"
    };
    anstream::println!(
        "  {}",
        paint(
            DIM,
            format!("{} {noun} · {scope_note} · --json for detail", leases.len())
        )
    );
    Ok(())
}

fn is_valid_lease_id(id: &str) -> bool {
    let Some(suffix) = id.strip_prefix(hyperion_core::LEASE_ID_PREFIX) else {
        return false;
    };
    !suffix.is_empty()
        && suffix.len() <= 64
        && suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn checked_lease_id(raw: &str) -> Result<&str> {
    let id = raw.trim();
    if !is_valid_lease_id(id) {
        // Operators can accidentally paste a bearer token. Keep it out of errors.
        return Err(Hint::new(
            "invalid lease id (expected format: lease_<id>, not a bearer token)",
            "find the lease id with: hyp lease list --all",
        )
        .into());
    }
    Ok(id)
}

fn cmd_lease_inspect(data_dir: &Path, args: LeaseInspectArgs) -> Result<()> {
    let id = checked_lease_id(&args.lease_id)?;
    let ledger = open_ledger(data_dir)?;
    let lease = ledger
        .get_lease(id)
        .context("failed to look up lease")?
        .ok_or_else(|| {
            Hint::new(
                "no matching lease found",
                "list every lease with: hyp lease list --all",
            )
        })?;
    let held = ledger
        .held_lease_amounts()
        .context("failed to query lease holds")?
        .remove(&lease.id)
        .unwrap_or_default();
    let view = LeaseView::new(&lease, held, term::now_ms());
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&view).context("failed to serialize lease")?
        );
    } else {
        anstream::println!("{}", term::kv("id", view.id));
        anstream::println!("{}", term::kv("subject", view.subject));
        anstream::println!("{}", term::kv("scopes", view.scopes.join(", ")));
        anstream::println!("{}", term::kv("status", view.status.as_str()));
        anstream::println!("{}", term::kv("expires", term::clock(view.expires_at_ms)));
        if let Some(budget) = view.budget {
            anstream::println!("{}", term::kv("budget", budget.summary()));
        }
    }
    Ok(())
}

fn cmd_lease_revoke(data_dir: &Path, args: LeaseRevokeArgs) -> Result<ExitCode> {
    let id = checked_lease_id(&args.lease_id)?;
    let ledger = open_ledger(data_dir)?;
    let now = term::now_ms();

    if ledger
        .revoke_lease(id, now)
        .context("failed to revoke lease")?
    {
        let confirmed_id = ledger
            .get_lease(id)
            .context("lease revoked, but failed to read back confirmed lease id")?
            .map(|l| l.id)
            .unwrap_or_else(|| "lease".to_owned());
        anstream::println!(
            "{}",
            term::success(format!(
                "revoked {} {}",
                paint(BOLD, &confirmed_id),
                paint(DIM, "· denied from the next request on")
            ))
        );
        return Ok(ExitCode::SUCCESS);
    }

    match ledger.get_lease(id).context("failed to look up lease")? {
        Some(lease) => {
            let when = lease
                .revoked_at_ms
                .map(|at| relative_to(at, now))
                .unwrap_or_else(|| "earlier".to_owned());
            anstream::println!(
                "  {} {} {}",
                paint(DIM, "·"),
                paint(BOLD, &lease.id),
                paint(DIM, format!("was already revoked ({when})"))
            );
            Ok(ExitCode::SUCCESS)
        }
        None => Err(Hint::new(
            "no matching lease found",
            "list every lease with: hyp lease list --all",
        )
        .into()),
    }
}

/// An ephemeral lease bound to one `hyp run` session.
///
/// Its token is discarded at mint time: the proxy enforces the lease by ID, so nothing the
/// child can read would let it reuse the lease elsewhere. The lease is revoked by
/// [`SessionLease::revoke`] when the child exits, and by `Drop` on every other way out
/// (errors, panics), with the TTL as the backstop if the process is killed outright.
pub struct SessionLease {
    ledger: AuditLedger,
    lease: Lease,
    revoked: bool,
}

impl SessionLease {
    /// Mints and stores a lease for `program` with `scopes`, valid for `ttl`.
    pub fn mint(
        data_dir: &Path,
        program: &str,
        scopes: Vec<CapabilityScope>,
        ttl: Duration,
    ) -> Result<Self> {
        let (lease, _token) =
            Self::mint_with_token(data_dir, session_subject(program), scopes, ttl)?;
        // `_token` (zeroizing) is dropped here and never shown to anyone.
        Ok(lease)
    }

    /// Mints and stores a lease for `subject` with `scopes`, valid for `ttl`, returning both
    /// the RAII guard (which revokes on drop) and the zeroizing raw bearer token.
    pub fn mint_with_token(
        data_dir: &Path,
        subject: String,
        scopes: Vec<CapabilityScope>,
        ttl: Duration,
    ) -> Result<(Self, hyperion_core::SecretValue)> {
        let ledger = open_ledger(data_dir)?;
        let minted = mint_lease(subject, dedupe_scopes(scopes), ttl_ms(ttl), term::now_ms())
            .context("failed to mint session lease")?;
        ledger
            .insert_lease(&minted.lease)
            .context("failed to store session lease")?;
        Ok((
            Self {
                ledger,
                lease: minted.lease,
                revoked: false,
            },
            minted.token,
        ))
    }

    pub fn id(&self) -> &str {
        &self.lease.id
    }

    pub fn lease(&self) -> &Lease {
        &self.lease
    }

    /// One-line banner description: `<id> · <scopes> · expires in <dur>`.
    pub fn banner(&self) -> String {
        let sep = paint(DIM, "·");
        format!(
            "{} {sep} {} {sep} {}",
            self.lease.id,
            paint(GHOST, scope_strings(&self.lease.scopes).join(", ")),
            paint(
                DIM,
                format!(
                    "expires in {}",
                    compact_duration(
                        self.lease
                            .expires_at_ms
                            .saturating_sub(self.lease.created_at_ms)
                            / 1_000
                    )
                )
            )
        )
    }

    /// Revokes the lease now. On failure, `Drop` retries once.
    pub fn revoke(mut self) -> Result<()> {
        let result = self
            .ledger
            .revoke_lease(&self.lease.id, term::now_ms())
            .with_context(|| format!("failed to revoke session lease {}", self.lease.id));
        self.revoked = result.is_ok();
        result.map(|_| ())
    }
}

impl Drop for SessionLease {
    fn drop(&mut self) {
        if !self.revoked {
            let _ = self.ledger.revoke_lease(&self.lease.id, term::now_ms());
            self.revoked = true;
        }
    }
}

fn session_subject(program: &str) -> String {
    let name = Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(program);
    let clean: String = name.chars().filter(|c| !c.is_control()).collect();
    let clean = clean.trim();
    let subject = if clean.is_empty() {
        "run".to_owned()
    } else {
        format!("run:{clean}")
    };
    subject.chars().take(MAX_SUBJECT_LEN).collect()
}

fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_owned();
    }
    let keep: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{keep}…")
}

/// `in 29m` for a future instant, `3h 5m ago` for a past one.
fn relative_to(at_ms: u64, now_ms: u64) -> String {
    if at_ms > now_ms {
        format!("in {}", compact_duration((at_ms - now_ms) / 1_000))
    } else {
        format!("{} ago", compact_duration((now_ms - at_ms) / 1_000))
    }
}

/// `45s`, `29m`, `5h 12m`, `3d 4h`.
fn compact_duration(secs: u64) -> String {
    const MIN: u64 = 60;
    const HOUR: u64 = 60 * MIN;
    const DAY: u64 = 24 * HOUR;
    match secs {
        s if s < MIN => format!("{s}s"),
        s if s < HOUR => format!("{}m", s / MIN),
        s if s < DAY && s % HOUR < MIN => format!("{}h", s / HOUR),
        s if s < DAY => format!("{}h {}m", s / HOUR, (s % HOUR) / MIN),
        s if s % DAY < HOUR => format!("{}d", s / DAY),
        s => format!("{}d {}h", s / DAY, (s % DAY) / HOUR),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_micro_dollars_without_rounding_or_signs() {
        assert_eq!(parse_spend_usd("5.00"), Ok(5_000_000));
        assert_eq!(parse_spend_usd("0.000001"), Ok(1));
        assert_eq!(parse_spend_usd("0"), Ok(0));
        assert_eq!(parse_spend_usd("18446744073709.551615"), Ok(u64::MAX));
        for bad in [
            "",
            "NaN",
            "inf",
            "-0",
            "-1",
            "+1",
            "1e3",
            "1,000",
            "1.0000001",
            "1.",
            ".50",
            "1.2.3",
            " 5",
            "18446744073709.551616",
            "18446744073710",
            "18446744073709551616",
        ] {
            assert!(parse_spend_usd(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn parses_human_lease_ttls() {
        assert_eq!(parse_lease_ttl("30s"), Ok(Duration::from_secs(30)));
        assert_eq!(parse_lease_ttl("15m"), Ok(Duration::from_secs(900)));
        assert_eq!(parse_lease_ttl("1h"), Ok(Duration::from_secs(3_600)));
        assert_eq!(parse_lease_ttl(" 24H "), Ok(Duration::from_secs(86_400)));
        assert_eq!(parse_lease_ttl("1h30m"), Ok(Duration::from_secs(5_400)));
        assert_eq!(parse_lease_ttl("7d"), Ok(MAX_LEASE_TTL));

        for bad in [
            "", "0", "0s", "0m0s", "30", "m", "1x", "-5m", "1.5h", "8d", "169h",
        ] {
            assert!(parse_lease_ttl(bad).is_err(), "{bad:?} must be rejected");
        }
        assert!(parse_lease_ttl("99999999999999999999d").is_err());
        assert!(parse_lease_ttl("8d").unwrap_err().contains("maximum of 7d"));
        assert!(
            parse_lease_ttl("0")
                .unwrap_err()
                .contains("greater than zero")
        );
        assert!(parse_lease_ttl("30").unwrap_err().contains("missing unit"));
    }

    #[test]
    fn scope_args_parse_and_explain_failures() {
        assert_eq!(
            parse_scope_arg("github:read"),
            Ok(CapabilityScope::GithubRead)
        );
        assert!(parse_scope_arg("custom:api.example.com:GET,POST:/v1").is_ok());
        let err = parse_scope_arg("github:admin").unwrap_err();
        assert!(err.contains("unknown capability scope") && err.contains("github:read"));
    }

    #[test]
    fn session_subject_is_short_and_printable() {
        assert_eq!(session_subject("/usr/local/bin/claude"), "run:claude");
        assert_eq!(session_subject("sh"), "run:sh");
        assert_eq!(session_subject(""), "run");
        assert_eq!(session_subject("a\u{7}b"), "run:ab");
        assert!(session_subject(&"x".repeat(500)).chars().count() <= MAX_SUBJECT_LEN);
    }

    #[test]
    fn durations_render_compactly() {
        assert_eq!(compact_duration(45), "45s");
        assert_eq!(compact_duration(29 * 60 + 59), "29m");
        assert_eq!(compact_duration(3_600), "1h");
        assert_eq!(compact_duration(5 * 3_600 + 12 * 60), "5h 12m");
        assert_eq!(compact_duration(7 * 86_400), "7d");
        assert_eq!(compact_duration(3 * 86_400 + 4 * 3_600), "3d 4h");
        assert_eq!(relative_to(2_000, 1_000), "in 1s");
        assert_eq!(relative_to(1_000, 61_000), "1m ago");
    }

    #[test]
    fn duplicate_scopes_are_collapsed_in_order() {
        assert_eq!(
            dedupe_scopes(vec![
                CapabilityScope::StripeRead,
                CapabilityScope::GithubRead,
                CapabilityScope::StripeRead,
            ]),
            vec![CapabilityScope::StripeRead, CapabilityScope::GithubRead]
        );
    }

    #[test]
    fn revoke_rejects_bearer_token_without_echoing_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fake_bearer = format!("hyp_lease_{}", "a".repeat(64));
        assert!(!is_valid_lease_id(&fake_bearer));
        assert!(is_valid_lease_id("lease_0123456789abcdef"));

        let err = cmd_lease_revoke(
            dir.path(),
            LeaseRevokeArgs {
                lease_id: fake_bearer.clone(),
            },
        )
        .expect_err("bearer token must be rejected as lease id");
        let msg = format!("{err:#}");
        assert!(
            !msg.contains(&fake_bearer),
            "error message leaked bearer token: {msg}"
        );
    }
}
