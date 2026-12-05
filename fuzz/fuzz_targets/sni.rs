//! TLS ClientHello SNI peek parser.
//!
//! Invariants: never panics; a found host name is lowercase printable ASCII of at most 253
//! bytes; and the parser is prefix-consistent: any strict prefix of a buffer that parses to a
//! final verdict (`Found`/`NoSni`) is `NeedMoreData` or that same verdict, never
//! `Malformed`/`NotTls` (otherwise a slow client would be rejected or mis-routed).
#![no_main]

use hyperion_core::sni::{SniParseStatus, parse_client_hello_sni};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let full = parse_client_hello_sni(data);
    if let SniParseStatus::Found(host) = &full {
        assert!(!host.is_empty() && host.len() <= 253, "{host:?}");
        assert!(
            host.bytes()
                .all(|b| b.is_ascii_graphic() && !b.is_ascii_uppercase()),
            "{host:?}"
        );
    }
    if matches!(full, SniParseStatus::Found(_) | SniParseStatus::NoSni) {
        // Check a handful of cut points rather than all of them (keeps exec/s high).
        let step = (data.len() / 16).max(1);
        for cut in (0..data.len()).step_by(step) {
            let part = parse_client_hello_sni(&data[..cut]);
            assert!(
                part == SniParseStatus::NeedMoreData || part == full,
                "prefix {cut}/{} gave {part:?}, full gave {full:?}",
                data.len()
            );
        }
    }
});
