//! Shared helpers for the `#[ignore]`d differential tests (`cargo test -- --ignored`).
//!
//! Each differential test compares a Hyperion parser with the real implementation. When the
//! real tool is not installed the test prints why and returns, so `--ignored` runs stay green
//! on machines without it. `HYP_DIFF_CASES` (default 300) sets the number of random cases and
//! `HYP_DIFF_SEED` (default: random, printed) makes a run reproducible.
#![allow(dead_code)]

use std::process::Command;

use rand::SeedableRng;
use rand::rngs::StdRng;

pub fn cases() -> usize {
    std::env::var("HYP_DIFF_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300)
}

pub fn rng(name: &str) -> StdRng {
    let seed = std::env::var("HYP_DIFF_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(rand::random::<u64>);
    eprintln!("[{name}] HYP_DIFF_SEED={seed}");
    StdRng::seed_from_u64(seed)
}

/// `true` when `tool --version` (or `tool -V`) runs.
pub fn have(tool: &str) -> bool {
    ["--version", "-V"].iter().any(|flag| {
        Command::new(tool)
            .arg(flag)
            .output()
            .is_ok_and(|o| o.status.success())
    })
}

pub fn skip(name: &str, why: &str) {
    eprintln!("[{name}] SKIPPED: {why}");
}

/// Agreement tally printed at the end of a run.
#[derive(Debug, Default)]
pub struct Tally {
    pub agree: usize,
    /// Hyperion refused (fail-closed) input the real implementation accepted.
    pub stricter: usize,
    /// Both rejected.
    pub both_reject: usize,
}

impl Tally {
    pub fn report(&self, name: &str) {
        eprintln!(
            "[{name}] agree={} hyperion-stricter={} both-reject={}",
            self.agree, self.stricter, self.both_reject
        );
    }
}
