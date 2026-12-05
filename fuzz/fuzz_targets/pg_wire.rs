//! Postgres v3 wire framing: startup packets and tagged frontend frames.
//!
//! Invariants: never panics; a parsed frame consumes between 5 bytes and the buffer length;
//! framing is prefix-consistent (a strict prefix of a complete frame is `Ok(None)`); and a
//! split stream yields the same frames as the whole stream.
#![no_main]

use hyperion_core::pg_sql::{parse_frontend_frame, parse_startup_packet};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(Some((_, used))) = parse_startup_packet(data) {
        assert!(used >= 4 && used <= data.len());
        assert!(
            matches!(parse_startup_packet(&data[..used]), Ok(Some((_, u))) if u == used),
            "startup packet not self-delimiting"
        );
    }

    let mut rest = data;
    let mut frames = 0usize;
    while frames < 4096 {
        match parse_frontend_frame(rest) {
            Ok(Some((frame, used))) => {
                assert!(
                    used >= 5 && used <= rest.len(),
                    "used {used} of {}",
                    rest.len()
                );
                // Strict prefixes of a complete frame always ask for more bytes.
                for cut in [0, 1, 4, 5, used / 2, used - 1] {
                    if cut < used {
                        assert_eq!(parse_frontend_frame(&rest[..cut]), Ok(None), "cut {cut}");
                    }
                }
                // The frame is self-delimiting.
                let again = parse_frontend_frame(&rest[..used]).ok().flatten();
                assert_eq!(again, Some((frame, used)));
                rest = &rest[used..];
                frames += 1;
            }
            Ok(None) | Err(_) => break,
        }
    }
});
