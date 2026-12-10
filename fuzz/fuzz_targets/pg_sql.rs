//! Postgres SQL risk classifier.
//!
//! Invariants: never panics; `assess_sql` always needs approval when the destructive
//! classifier fires; a `Safe` verdict never comes with a COPY-in decision of `false` for SQL that names
//! `COPY`.
#![no_main]

use hyperion_core::pg_sql::{
    SqlRisk, assess_sql, classify_destructive_sql, redact_sql_preview, sql_focus,
    sql_may_start_copy, strip_sql_comments,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(sql) = std::str::from_utf8(data) else {
        return;
    };
    let risk = assess_sql(sql);
    let destructive = classify_destructive_sql(sql);
    if let Some(kind) = destructive {
        assert!(risk.needs_approval(), "destructive {kind:?} would be forwarded");
    }
    let names_copy = sql
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|w| w.eq_ignore_ascii_case("COPY"));
    assert_eq!(
        sql_may_start_copy(risk, sql),
        names_copy || matches!(risk, SqlRisk::Indeterminate(_))
    );
    let _ = strip_sql_comments(sql);
    let _ = redact_sql_preview(sql);
    let _ = sql_focus(risk, sql);
});
