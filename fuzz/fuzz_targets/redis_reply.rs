//! Incremental RESP2/RESP3 reply framer.
//!
//! Invariant: feeding the stream in arbitrary chunks yields exactly the same top-level reply
//! boundaries (and the same success/failure) as feeding it in one piece; events are ordered,
//! alternate Start/End, and lie inside the stream.
#![no_main]

use arbitrary::Arbitrary;
use hyperion_core::redis_resp::{ReplyEvent, RespReplyFramer};
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Arbitrary)]
struct Input {
    cuts: Vec<u16>,
    stream: Vec<u8>,
}

fn absolute(events: &[ReplyEvent], base: usize, out: &mut Vec<(bool, usize, u8)>) {
    for ev in events {
        out.push(match *ev {
            ReplyEvent::Start { at, kind } => (true, base + at, kind),
            ReplyEvent::End { at } => (false, base + at, 0),
        });
    }
}

fuzz_target!(|input: Input| {
    let stream = &input.stream;
    let mut whole_events = Vec::new();
    let whole_ok = RespReplyFramer::new()
        .feed(stream, &mut whole_events)
        .is_ok();
    let mut whole = Vec::new();
    absolute(&whole_events, 0, &mut whole);

    let mut cuts: Vec<usize> = input
        .cuts
        .iter()
        .map(|c| usize::from(*c) % (stream.len() + 1))
        .collect();
    cuts.sort_unstable();
    cuts.dedup();
    let mut framer = RespReplyFramer::new();
    let mut chunked = Vec::new();
    let mut chunked_ok = true;
    let mut start = 0;
    for end in cuts.into_iter().chain(std::iter::once(stream.len())) {
        if end < start {
            continue;
        }
        let mut evs = Vec::new();
        let res = framer.feed(&stream[start..end], &mut evs);
        absolute(&evs, start, &mut chunked);
        if res.is_err() {
            chunked_ok = false;
            break;
        }
        start = end;
    }
    assert_eq!(whole_ok, chunked_ok, "chunking changed the verdict");
    if whole_ok {
        assert_eq!(whole, chunked, "chunking changed reply boundaries");
    }
    let mut open = false;
    let mut last = 0;
    for (is_start, at, _) in &whole {
        assert!(*at <= stream.len() && *at >= last);
        assert_ne!(open, *is_start, "events do not alternate");
        open = *is_start;
        last = *at;
    }
});
