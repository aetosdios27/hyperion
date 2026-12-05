//! git smart-HTTP push parsing: pkt-line framing, ref-update commands, signed push
//! certificates, commit parent extraction and endpoint classification.
//!
//! Invariants: never panics; every returned update has same-width lowercase-hex object ids
//! and a ref name that passes `is_valid_refname`; parsing is deterministic; and commit parents
//! are lowercase hex of the requested width.
#![no_main]

use arbitrary::Arbitrary;
use hyperion_core::git_push::{
    classify_push_endpoint, is_valid_refname, parse_commit_parents, parse_receive_pack_commands,
};
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Arbitrary)]
enum Input<'a> {
    ReceivePack(&'a [u8]),
    Commit { sha256: bool, body: &'a [u8] },
    Endpoint { method: &'a str, path: &'a str },
    Refname(&'a str),
}

fn is_hex(s: &str, width: usize) -> bool {
    s.len() == width
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fuzz_target!(|input: Input<'_>| match input {
    Input::ReceivePack(body) => {
        let parsed = parse_receive_pack_commands(body);
        if let Ok(updates) = &parsed {
            for u in updates {
                let w = u.old.len();
                assert!(w == 40 || w == 64, "{u:?}");
                assert!(is_hex(&u.old, w) && is_hex(&u.new, w), "{u:?}");
                assert!(is_valid_refname(&u.refname), "{u:?}");
            }
        }
        assert_eq!(parse_receive_pack_commands(body), parsed);
    }
    Input::Commit { sha256, body } => {
        let width = if sha256 { 64 } else { 40 };
        if let Some(parents) = parse_commit_parents(body, width) {
            assert!(body.starts_with(b"tree "));
            for p in &parents {
                assert!(is_hex(p, width), "{p:?}");
            }
        }
    }
    Input::Endpoint { method, path } => {
        let _ = classify_push_endpoint(method, path);
    }
    Input::Refname(r) => {
        if is_valid_refname(r) {
            assert!(r.starts_with("refs/"), "{r:?}");
            assert!(
                !r.contains("..") && !r.contains("@{") && !r.ends_with('/'),
                "{r:?}"
            );
        }
    }
});
