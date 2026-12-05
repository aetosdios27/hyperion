//! Redis client command framer (RESP arrays and inline commands) and classifier.
//!
//! Invariants: never panics; a parsed command consumes between 1 byte and the buffer length;
//! framing is prefix-consistent (every strict prefix of a complete command is `Ok(None)`, so a
//! command split across TCP reads is never misframed); a parsed command re-encodes to bytes
//! that parse back to the same argument vector (what Hyperion forwards is what it classified);
//! and classification is case-insensitive in the command name.
#![no_main]

use hyperion_core::redis_resp::{
    ParsedCommand, classify_redis_command, parse_command, redact_redis_preview,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    for _ in 0..256 {
        let Ok(Some((parsed, used))) = parse_command(rest) else {
            break;
        };
        assert!(
            used >= 1 && used <= rest.len(),
            "used {used} of {}",
            rest.len()
        );
        let step = (used / 8).max(1);
        for cut in (0..used).step_by(step) {
            assert_eq!(parse_command(&rest[..cut]), Ok(None), "cut {cut} of {used}");
        }
        if let ParsedCommand::Command(cmd) = parsed {
            let encoded = cmd.encode();
            match parse_command(&encoded) {
                Ok(Some((ParsedCommand::Command(again), n))) => {
                    assert_eq!(n, encoded.len());
                    assert_eq!(again.args, cmd.args);
                }
                other => panic!("re-encoded command did not round-trip: {other:?}"),
            }
            let verdict = classify_redis_command(&cmd.args);
            let mut flipped = cmd.args.clone();
            if let Some(name) = flipped.first_mut() {
                name.iter_mut().for_each(|b| {
                    if b.is_ascii_alphabetic() {
                        *b ^= 0x20;
                    }
                });
            }
            assert_eq!(classify_redis_command(&flipped), verdict);
            let _ = redact_redis_preview(&cmd.args);
        }
        rest = &rest[used..];
    }
});
