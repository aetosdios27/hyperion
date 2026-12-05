//! RespSecretScrubber: rewrites the real Redis credential in upstream replies.
//!
//! Invariant: if the real password occurs in the upstream bytes, it never occurs in the bytes
//! delivered to the client. The proxy writes a chunk's output only when `feed` succeeds and
//! closes the connection on the first error, so the delivered bytes are the concatenated
//! output of every successful `feed` before the first error.
#![no_main]

use arbitrary::Arbitrary;
use hyperion_core::redis_resp::RespSecretScrubber;
use libfuzzer_sys::fuzz_target;
use zeroize::Zeroizing;

/// Shaped like the per-run token and ghost user the proxy really uses.
const GHOST_TOKEN: &[u8] = b"hyp_tok_4f2a9c1e7b3d5a60";
const GHOST_USER: &[u8] = b"hyp_ghost_redis_HYP_REDIS";

#[derive(Debug, Arbitrary)]
struct Input {
    password: Vec<u8>,
    user: Vec<u8>,
    cuts: Vec<u16>,
    stream: Vec<u8>,
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

fuzz_target!(|input: Input| {
    let pw = &input.password;
    // A password that is part of Hyperion's own ghost values cannot be told apart from them.
    if pw.is_empty() || contains(GHOST_TOKEN, pw) || contains(GHOST_USER, pw) {
        return;
    }
    // A "password" made only of RESP framing material (CR/LF, digits, type bytes) matches
    // line ends and lengths, which reveal nothing about it. Real credentials have at least
    // one letter or non-ASCII byte.
    if pw.len() < 3
        || pw.iter().any(|b| *b == b'\r' || *b == b'\n')
        || !pw.iter().any(|b| b.is_ascii_alphabetic() || *b >= 0x80)
    {
        return;
    }
    // Only a password the upstream actually sent can leak; a coincidental match formed by a
    // ghost value next to ordinary bytes reveals nothing real.
    if !contains(&input.stream, pw) {
        return;
    }
    let mut scrubber = RespSecretScrubber::new(
        vec![(Zeroizing::new(pw.clone()), GHOST_TOKEN.to_vec())],
        vec![(Zeroizing::new(input.user.clone()), GHOST_USER.to_vec())],
    );
    let stream = &input.stream;
    let mut cuts: Vec<usize> = input
        .cuts
        .iter()
        .map(|c| usize::from(*c) % (stream.len() + 1))
        .collect();
    cuts.sort_unstable();
    cuts.dedup();
    let mut delivered = Vec::new();
    let mut start = 0;
    for end in cuts.into_iter().chain(std::iter::once(stream.len())) {
        if end < start {
            continue;
        }
        let mut out = Vec::new();
        if scrubber.feed(&stream[start..end], &mut out).is_err() {
            break;
        }
        delivered.extend_from_slice(&out);
        start = end;
    }
    assert!(
        !contains(&delivered, pw),
        "real password reached the client: pw={pw:?} delivered={:?}",
        String::from_utf8_lossy(&delivered)
    );
});
