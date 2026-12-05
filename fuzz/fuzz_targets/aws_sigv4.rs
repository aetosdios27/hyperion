//! SigV4 parsing and canonicalisation: Authorization header, credential scope, canonical URI
//! and query, strict percent-decoding and the x-amz-date parser.
//!
//! Invariants: never panics; a parsed Authorization rebuilds to a header that parses back to
//! the same value; `format_amz_date(parse_amz_date(d)) == d`; canonical query output is
//! deterministic and sorted; strict percent-decoding inverts `aws_uri_encode`.
#![no_main]

use arbitrary::Arbitrary;
use hyperion_core::aws_sigv4::{
    UriEncodingMode, aws_uri_encode, build_authorization, canonical_query, canonical_uri,
    format_amz_date, parse_amz_date, parse_sigv4_authorization, percent_decode_strict,
};
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Arbitrary)]
enum Input<'a> {
    Authorization(&'a str),
    Uri { path: &'a str, s3: bool },
    Query(&'a str),
    Encode(&'a [u8]),
    Date(&'a str),
}

fuzz_target!(|input: Input<'_>| match input {
    Input::Authorization(value) => {
        if let Ok(parsed) = parse_sigv4_authorization(value) {
            let rebuilt =
                build_authorization(&parsed.scope, &parsed.signed_headers, &parsed.signature);
            let again = parse_sigv4_authorization(&rebuilt).expect("rebuilt header parses");
            assert_eq!(again.scope, parsed.scope);
            assert_eq!(again.signed_headers, parsed.signed_headers);
            assert_eq!(again.signature, parsed.signature);
        }
    }
    Input::Uri { path, s3 } => {
        let mode = if s3 {
            UriEncodingMode::S3
        } else {
            UriEncodingMode::Standard
        };
        if let Ok(c) = canonical_uri(path, mode) {
            assert!(!c.is_empty());
            if !s3 {
                // Standard mode re-encodes every byte outside the unreserved set.
                assert!(c.bytes().all(|b| b.is_ascii_graphic()), "{c:?}");
            }
        }
    }
    Input::Query(q) => {
        if let Ok(c) = canonical_query(Some(q)) {
            assert_eq!(canonical_query(Some(q)).ok(), Some(c.clone()));
            // SigV4 sorts by (encoded key, encoded value), not by the joined `k=v` string.
            let pairs: Vec<(&str, &str)> = c
                .split('&')
                .filter(|p| !p.is_empty())
                .map(|p| p.split_once('=').expect("canonical pair has '='"))
                .collect();
            let mut sorted = pairs.clone();
            sorted.sort_unstable();
            assert_eq!(pairs, sorted, "canonical query not sorted: {c:?}");
        }
    }
    Input::Encode(bytes) => {
        for keep_slash in [false, true] {
            let enc = aws_uri_encode(bytes, keep_slash);
            assert_eq!(percent_decode_strict(&enc, "fuzz").expect("decode"), bytes);
        }
    }
    Input::Date(d) => {
        if let Ok(secs) = parse_amz_date(d) {
            assert_eq!(format_amz_date(secs), d);
        }
    }
});
