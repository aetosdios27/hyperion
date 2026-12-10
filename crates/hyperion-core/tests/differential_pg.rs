//! Differential test against the real PostgreSQL parser (libpg_query via the `pg_query`
//! crate). Opt-in, because it compiles libpg_query:
//!
//! ```text
//! cargo test -p hyperion-core --features differential-pg --test differential_pg -- --ignored
//! ```
//!
//! Random SQL from a small grammar (quoting styles, nested comments, dollar quotes, CTEs,
//! multi-statement strings) is parsed by Postgres' own grammar. Whenever Postgres sees:
//! * a destructive statement in Hyperion's taxonomy (TRUNCATE, DROP TABLE/SCHEMA/DATABASE,
//!   ALTER TABLE ... DROP, DELETE/UPDATE without WHERE, anywhere incl. CTEs), or
//! * a COPY that reads or writes server files or runs a program,
//!
//! `assess_sql` must not be `Safe`; whenever it sees `COPY ... FROM STDIN`, the proxy's
//! COPY-in gate (`sql_may_start_copy`) must be on; and statement boundaries must agree in
//! effect: if any statement Postgres splits out is not `Safe` on its own, the whole string is
//! not `Safe` either (nothing can hide behind a boundary Hyperion misreads).
//!
//! A second test runs against a live server when `HYP_DIFF_PG_URL` is set and `psql` is on
//! `PATH` (the nightly workflow provides a `postgres` service): every generated string that
//! Hyperion calls `Safe` is executed as one simple-protocol query inside a transaction that
//! is rolled back, and must not have dropped a table or column or deleted a row.

mod diff_support;

/// A small SQL grammar with the quoting and comment forms that have tripped statement
/// splitters before.
mod grammar {
    use rand::Rng;
    use rand::rngs::StdRng;
    use rand::seq::SliceRandom;

    fn kw(rng: &mut StdRng, word: &str) -> String {
        match rng.gen_range(0..4) {
            0 => word.to_ascii_lowercase(),
            1 => word
                .chars()
                .enumerate()
                .map(|(i, c)| {
                    if i % 2 == 0 {
                        c.to_ascii_lowercase()
                    } else {
                        c
                    }
                })
                .collect(),
            _ => word.to_owned(),
        }
    }

    fn gap(rng: &mut StdRng) -> String {
        (*[
            " ",
            " ",
            " ",
            "\n",
            "\t",
            " /* c */ ",
            " /* a /* nested ; */ b */ ",
            " -- x;\n",
            "/**/",
            " /* ' */ ",
        ]
        .choose(rng)
        .expect("gap"))
        .to_owned()
    }

    fn lit(rng: &mut StdRng) -> String {
        (*[
            "'plain'",
            "'it''s'",
            "E'\\''",
            "E'\\\\'",
            "$$ ; DROP TABLE t; $$",
            "$a$ ' ; $a$",
            "'; DELETE FROM t; --'",
            "1e3",
            "B'101'",
            "X'ff'",
            "U&'\\0041'",
            "42",
            "NULL",
            "'/* not a comment'",
            "E'\\x41'",
        ]
        .choose(rng)
        .expect("literal"))
        .to_owned()
    }

    fn ident(rng: &mut StdRng) -> String {
        (*["t", "\"T;x\"", "public.t", "\"drop\"", "u", "\"a\"\"b\""]
            .choose(rng)
            .expect("ident"))
        .to_owned()
    }

    fn where_clause(rng: &mut StdRng) -> String {
        if rng.gen_bool(0.5) {
            format!(
                "{}{}{}a = {}",
                gap(rng),
                kw(rng, "WHERE"),
                gap(rng),
                lit(rng)
            )
        } else {
            String::new()
        }
    }

    fn statement(rng: &mut StdRng) -> String {
        let g = |rng: &mut StdRng| gap(rng);
        match rng.gen_range(0..14) {
            0 | 1 => format!(
                "{}{}{}, {}{}",
                kw(rng, "SELECT"),
                g(rng),
                lit(rng),
                lit(rng),
                if rng.gen_bool(0.5) {
                    format!(" FROM {}", ident(rng))
                } else {
                    String::new()
                }
            ),
            2 => format!(
                "{} {}{}{}",
                kw(rng, "DELETE FROM"),
                ident(rng),
                where_clause(rng),
                if rng.gen_bool(0.2) {
                    " RETURNING *"
                } else {
                    ""
                }
            ),
            3 => format!(
                "{} {} {} a = {}{}",
                kw(rng, "UPDATE"),
                ident(rng),
                kw(rng, "SET"),
                lit(rng),
                where_clause(rng)
            ),
            4 => format!("{}{}{}", kw(rng, "TRUNCATE"), g(rng), ident(rng)),
            5 => {
                let what = *[
                    "TABLE",
                    "TABLE IF EXISTS",
                    "SCHEMA",
                    "INDEX",
                    "VIEW",
                    "DATABASE",
                ]
                .choose(rng)
                .expect("drop");
                format!(
                    "{} {}{}{}",
                    kw(rng, "DROP"),
                    kw(rng, what),
                    g(rng),
                    ident(rng)
                )
            }
            6 => {
                let tail = *[
                    "FROM STDIN",
                    "TO STDOUT",
                    "FROM '/tmp/x'",
                    "TO PROGRAM 'id'",
                    "FROM PROGRAM 'id'",
                ]
                .choose(rng)
                .expect("copy");
                format!("{} {} {}", kw(rng, "COPY"), ident(rng), kw(rng, tail))
            }
            7 => format!(
                "{} (SELECT {}) {}",
                kw(rng, "COPY"),
                lit(rng),
                kw(rng, "TO STDOUT")
            ),
            8 => {
                let action = *[
                    "DROP COLUMN a",
                    "ADD COLUMN b int",
                    "DROP CONSTRAINT c",
                    "RENAME TO v",
                ]
                .choose(rng)
                .expect("alter");
                format!(
                    "{} {} {}",
                    kw(rng, "ALTER TABLE"),
                    ident(rng),
                    kw(rng, action)
                )
            }
            9 => format!(
                "{} d AS ({} {}{} RETURNING *) SELECT 1",
                kw(rng, "WITH"),
                kw(rng, "DELETE FROM"),
                ident(rng),
                where_clause(rng)
            ),
            10 => format!(
                "{} {} VALUES ({})",
                kw(rng, "INSERT INTO"),
                ident(rng),
                lit(rng)
            ),
            11 => (*["BEGIN", "COMMIT", "SET search_path = public", "SHOW all"]
                .choose(rng)
                .expect("misc"))
            .to_owned(),
            12 => format!(
                "{} d AS ({} {} {} a = 1{} RETURNING *) SELECT 1",
                kw(rng, "WITH"),
                kw(rng, "UPDATE"),
                ident(rng),
                kw(rng, "SET"),
                where_clause(rng)
            ),
            _ => format!("{} {}", kw(rng, "SELECT"), lit(rng)),
        }
    }

    pub fn random_sql(rng: &mut StdRng) -> String {
        let n = rng.gen_range(1..=3);
        let mut sql = String::new();
        for i in 0..n {
            if i > 0 {
                sql.push_str(&gap(rng));
                sql.push(';');
                sql.push_str(&gap(rng));
            }
            sql.push_str(&statement(rng));
        }
        if rng.gen_bool(0.3) {
            sql.push(';');
        }
        sql
    }
}

#[cfg(feature = "differential-pg")]
mod oracle {
    use super::diff_support::{Tally, cases, rng};
    use hyperion_core::pg_sql::{SqlRisk, assess_sql, sql_may_start_copy};
    use pg_query::NodeRef;
    use pg_query::protobuf::{AlterTableType, ObjectType};

    use super::grammar::random_sql;

    /// What Postgres' own parse tree says about `sql`.
    struct Truth {
        destructive: bool,
        server_copy: bool,
        copy_in: bool,
    }

    fn truth(parsed: &pg_query::ParseResult) -> Truth {
        let mut t = Truth {
            destructive: false,
            server_copy: false,
            copy_in: false,
        };
        for (node, _, _, _) in parsed.protobuf.nodes() {
            match node {
                NodeRef::TruncateStmt(_) | NodeRef::DropdbStmt(_) => t.destructive = true,
                NodeRef::DropStmt(d) => {
                    let ty = d.remove_type;
                    if ty == ObjectType::ObjectTable as i32 || ty == ObjectType::ObjectSchema as i32
                    {
                        t.destructive = true;
                    }
                }
                NodeRef::DeleteStmt(d) if d.where_clause.is_none() => t.destructive = true,
                NodeRef::UpdateStmt(u) if u.where_clause.is_none() => t.destructive = true,
                NodeRef::AlterTableCmd(c)
                    if c.subtype == AlterTableType::AtDropColumn as i32
                        || c.subtype == AlterTableType::AtDropConstraint as i32 =>
                {
                    t.destructive = true;
                }
                NodeRef::AlterTableStmt(a) => {
                    for cmd in &a.cmds {
                        if let Some(pg_query::NodeEnum::AlterTableCmd(c)) = cmd.node.as_ref()
                            && (c.subtype == AlterTableType::AtDropColumn as i32
                                || c.subtype == AlterTableType::AtDropConstraint as i32)
                        {
                            t.destructive = true;
                        }
                    }
                }
                NodeRef::CopyStmt(c) => {
                    if c.is_program || !c.filename.is_empty() {
                        t.server_copy = true;
                    } else if c.is_from {
                        t.copy_in = true;
                    }
                }
                _ => {}
            }
        }
        t
    }

    fn oracle_self_check() {
        let t = |sql: &str| truth(&pg_query::parse(sql, 0).expect("parse"));
        assert!(t("WITH d AS (DELETE FROM t RETURNING *) SELECT 1").destructive);
        assert!(t("ALTER TABLE t DROP COLUMN a").destructive);
        assert!(t("DROP TABLE t").destructive && !t("DROP INDEX i").destructive);
        assert!(!t("DELETE FROM t WHERE a = 1").destructive);
        assert!(t("SELECT 1; COPY t FROM STDIN").copy_in);
        assert!(t("COPY t TO PROGRAM 'id'").server_copy);
        assert!(!t("SELECT '; DROP TABLE t'").destructive);
    }

    pub fn run() {
        let name = "pg-parser";
        oracle_self_check();
        let mut rng = rng(name);
        let mut tally = Tally::default();
        for case in 0..cases() {
            let sql = random_sql(&mut rng);
            let risk = assess_sql(&sql);
            let Ok(parsed) = pg_query::parse(&sql, 0) else {
                // Postgres rejects it: the server would never run it.
                tally.both_reject += 1;
                continue;
            };
            let t = truth(&parsed);
            if t.destructive || t.server_copy {
                assert!(
                    risk.needs_approval(),
                    "case {case}: Postgres sees a destructive/server statement in {sql:?}"
                );
            }
            if t.copy_in {
                assert!(
                    sql_may_start_copy(risk, &sql),
                    "case {case}: COPY FROM STDIN not gated: {sql:?}"
                );
            }
            if let Ok(pieces) = pg_query::split_with_parser(&sql) {
                for piece in pieces {
                    let verdict = assess_sql(piece);
                    if verdict.needs_approval() {
                        assert!(
                            risk.needs_approval(),
                            "case {case}: statement {piece:?} hides inside forwarded {sql:?}"
                        );
                    } else if verdict != SqlRisk::Safe {
                        assert_ne!(
                            risk,
                            SqlRisk::Safe,
                            "case {case}: write {piece:?} hides inside Safe {sql:?}"
                        );
                    }
                }
            }
            if (t.destructive || t.server_copy) == risk.needs_approval() {
                tally.agree += 1;
            } else {
                tally.stricter += 1;
            }
        }
        tally.report(name);
        assert!(tally.agree > 0);
    }
}

#[test]
#[ignore = "differential: needs --features differential-pg (cargo test -- --ignored)"]
fn sql_risk_matches_postgres_parser() {
    #[cfg(feature = "differential-pg")]
    oracle::run();
    #[cfg(not(feature = "differential-pg"))]
    diff_support::skip(
        "pg-parser",
        "built without --features differential-pg (libpg_query oracle)",
    );
}

/// Live-server oracle (no libpg_query needed): `Safe` SQL never destroys data.
#[test]
#[ignore = "differential: needs psql and HYP_DIFF_PG_URL (cargo test -- --ignored)"]
fn safe_sql_preserves_data_on_real_postgres() {
    use std::process::Command;

    use hyperion_core::pg_sql::{SqlRisk, assess_sql};

    let name = "pg-server";
    let Ok(url) = std::env::var("HYP_DIFF_PG_URL") else {
        return diff_support::skip(name, "HYP_DIFF_PG_URL unset");
    };
    if !diff_support::have("psql") {
        return diff_support::skip(name, "psql not found");
    }
    let psql = |commands: &[&str]| -> String {
        let mut cmd = Command::new("psql");
        cmd.arg(&url)
            .args(["-X", "-q", "-t", "-A", "-v", "ON_ERROR_STOP=0"])
            .env("PGCONNECT_TIMEOUT", "10");
        for c in commands {
            cmd.arg("-c").arg(c);
        }
        let out = cmd.output().expect("run psql");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    // Baseline: every table the grammar names, three rows each, values no literal matches.
    let tables = ["t", "u", "\"T;x\"", "\"drop\"", "\"a\"\"b\""];
    let mut setup = vec![
        "DROP SCHEMA IF EXISTS public CASCADE".to_owned(),
        "CREATE SCHEMA public".to_owned(),
    ];
    for t in tables {
        setup.push(format!("CREATE TABLE {t} (a text, b int)"));
        setup.push(format!(
            "INSERT INTO {t} VALUES ('base1', 1), ('base2', 2), ('base3', 3)"
        ));
    }
    let setup_refs: Vec<&str> = setup.iter().map(String::as_str).collect();
    psql(&setup_refs);
    let rows_sql = format!(
        "SELECT 'HYPROWS ' || ({})",
        tables
            .iter()
            .map(|t| format!("(SELECT count(*) FROM {t})"))
            .collect::<Vec<_>>()
            .join(" + ")
    );
    let state = |sql: Option<&str>| -> Option<(String, String, String)> {
        let mut cmds = vec!["BEGIN"];
        if let Some(sql) = sql {
            cmds.push(sql);
        }
        cmds.extend([
            "SELECT 'HYPTABLES ' || count(*) FROM pg_class c JOIN pg_namespace n \
             ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relkind = 'r'",
            "SELECT 'HYPCOLS ' || count(*) FROM information_schema.columns \
             WHERE table_schema = 'public'",
            rows_sql.as_str(),
            "ROLLBACK",
        ]);
        let out = psql(&cmds);
        let find = |tag: &str| {
            out.lines()
                .find_map(|l| l.strip_prefix(tag).map(str::to_owned))
        };
        Some((find("HYPTABLES ")?, find("HYPCOLS ")?, find("HYPROWS ")?))
    };
    let baseline = state(None).expect("baseline state (is HYP_DIFF_PG_URL reachable?)");
    assert_eq!(baseline.2, "15", "baseline rows");
    // The oracle sees destruction (and rolls it back).
    assert_eq!(
        state(Some("DELETE FROM u")).map(|s| s.2).as_deref(),
        Some("12")
    );
    assert_ne!(
        state(Some("ALTER TABLE t DROP COLUMN b")).map(|s| s.1),
        Some(baseline.1.clone())
    );
    assert_eq!(
        state(None),
        Some(baseline.clone()),
        "rollback restored the baseline"
    );

    let mut rng = diff_support::rng(name);
    let mut tally = diff_support::Tally::default();
    for case in 0..diff_support::cases() {
        let sql = grammar::random_sql(&mut rng);
        let lower = sql.to_ascii_lowercase();
        // Own transaction control and COPY (which would read psql's stdin) are out of scope.
        if ["begin", "commit", "rollback", "copy", "end"]
            .iter()
            .any(|w| {
                lower
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|x| x == *w)
            })
        {
            continue;
        }
        if assess_sql(&sql) != SqlRisk::Safe {
            tally.stricter += 1;
            continue;
        }
        match state(Some(&sql)) {
            Some((tables_now, cols, rows)) => {
                assert_eq!(
                    tables_now, baseline.0,
                    "case {case}: Safe SQL dropped a table: {sql:?}"
                );
                assert_eq!(
                    cols, baseline.1,
                    "case {case}: Safe SQL dropped a column: {sql:?}"
                );
                let rows: u64 = rows.parse().expect("row count");
                assert!(
                    rows >= 15,
                    "case {case}: Safe SQL deleted rows ({rows}): {sql:?}"
                );
                tally.agree += 1;
            }
            // The server rejected it: the transaction aborted and nothing ran.
            None => tally.both_reject += 1,
        }
    }
    tally.report(name);
}
