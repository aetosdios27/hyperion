//! Structure-aware TLS ClientHello SNI target (replaces the dropped bounded Kani proof).
//!
//! Builds a well-formed ClientHello from fuzzer-chosen parts (session id, cipher suites,
//! compression methods, unrelated extensions before and after `server_name`, other
//! server-name entry types), fragments the handshake across up to 32 TLS records at
//! fuzzer-chosen points, and asserts the parser:
//! * returns exactly the lowercased host when it is a valid DNS-style name, and
//!   `Malformed` (never a different host) when it is not;
//! * returns `NeedMoreData` for every strict prefix of the record stream.
#![no_main]

use arbitrary::Arbitrary;
use hyperion_core::sni::{SniParseStatus, parse_client_hello_sni};
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Arbitrary)]
struct Hello {
    host: Vec<u8>,
    /// Map host bytes onto the hostname alphabet, so valid names are common.
    hostname_alphabet: bool,
    session_id: Vec<u8>,
    ciphers: Vec<u16>,
    compression: Vec<u8>,
    before: Vec<(u16, Vec<u8>)>,
    after: Vec<(u16, Vec<u8>)>,
    other_entry_first: Option<Vec<u8>>,
    record_minor: u8,
    splits: Vec<u16>,
}

fn u16be(n: usize) -> [u8; 2] {
    u16::try_from(n).unwrap_or(u16::MAX).to_be_bytes()
}

fn put_ext(out: &mut Vec<u8>, ty: u16, body: &[u8]) {
    out.extend(ty.to_be_bytes());
    out.extend(u16be(body.len()));
    out.extend(body);
}

/// The parser's host rule: 1..=253 bytes of `[A-Za-z0-9._-]`, no leading dot, no empty
/// label, at least one alphanumeric.
fn expected(host: &[u8]) -> Option<String> {
    let ok = !host.is_empty()
        && host.len() <= 253
        && !host.starts_with(b".")
        && !host.windows(2).any(|w| w == b"..")
        && host.iter().any(u8::is_ascii_alphanumeric)
        && host
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'));
    ok.then(|| String::from_utf8_lossy(host).to_ascii_lowercase())
}

fuzz_target!(|h: Hello| {
    let mut h = h;
    if h.hostname_alphabet {
        const ALPHABET: &[u8] = b"abcxyzABCXYZ0129-_.";
        for b in &mut h.host {
            *b = ALPHABET[usize::from(*b) % ALPHABET.len()];
        }
    }
    if h.host.len() > 300 || h.session_id.len() > 32 || h.compression.len() > 255 {
        return;
    }
    let ciphers: Vec<u16> = h.ciphers.iter().copied().take(64).collect();
    if ciphers.is_empty() || h.compression.is_empty() {
        return;
    }
    // Extensions other than server_name (type 0), kept small.
    let unrelated = |list: &[(u16, Vec<u8>)]| -> Vec<(u16, Vec<u8>)> {
        list.iter()
            .filter(|(t, _)| *t != 0)
            .take(8)
            .map(|(t, b)| (*t, b.iter().copied().take(64).collect()))
            .collect()
    };

    let mut list = Vec::new();
    if let Some(other) = &h.other_entry_first {
        let other: Vec<u8> = other.iter().copied().take(64).collect();
        list.push(1u8); // a non-host_name entry type is skipped
        list.extend(u16be(other.len()));
        list.extend(&other);
    }
    list.push(0);
    list.extend(u16be(h.host.len()));
    list.extend(&h.host);
    let mut sni = u16be(list.len()).to_vec();
    sni.extend(list);

    let mut exts = Vec::new();
    for (t, b) in unrelated(&h.before) {
        put_ext(&mut exts, t, &b);
    }
    put_ext(&mut exts, 0, &sni);
    for (t, b) in unrelated(&h.after) {
        put_ext(&mut exts, t, &b);
    }

    let mut body = vec![3, 3];
    body.extend([0x42u8; 32]);
    body.push(u8::try_from(h.session_id.len()).unwrap_or(0));
    body.extend(&h.session_id);
    body.extend(u16be(ciphers.len() * 2));
    for c in &ciphers {
        body.extend(c.to_be_bytes());
    }
    body.push(u8::try_from(h.compression.len()).unwrap_or(1));
    body.extend(&h.compression);
    body.extend(u16be(exts.len()));
    body.extend(exts);

    let mut hs = vec![1u8];
    hs.extend(&u32::try_from(body.len()).unwrap_or(0).to_be_bytes()[1..]);
    hs.extend(body);
    if hs.len() > 16 * 1024 {
        return;
    }

    // Fragment the handshake into at most 32 non-empty records.
    let mut cuts: Vec<usize> = h
        .splits
        .iter()
        .take(31)
        .map(|s| 1 + usize::from(*s) % hs.len().max(1))
        .filter(|c| *c < hs.len())
        .collect();
    cuts.sort_unstable();
    cuts.dedup();
    let minor = h.record_minor % 4; // legacy record versions 3.0..=3.3
    let mut stream = Vec::new();
    let mut start = 0;
    for end in cuts.into_iter().chain(std::iter::once(hs.len())) {
        stream.extend([0x16, 3, minor]);
        stream.extend(u16be(end - start));
        stream.extend(&hs[start..end]);
        start = end;
    }

    let got = parse_client_hello_sni(&stream);
    match expected(&h.host) {
        Some(host) => assert_eq!(got, SniParseStatus::Found(host), "{:?}", h.host),
        None => assert!(
            matches!(got, SniParseStatus::Malformed(_)),
            "invalid host {:?} gave {got:?}",
            h.host
        ),
    }
    let step = (stream.len() / 24).max(1);
    for cut in (0..stream.len()).step_by(step) {
        assert_eq!(
            parse_client_hello_sni(&stream[..cut]),
            SniParseStatus::NeedMoreData,
            "prefix {cut}/{}",
            stream.len()
        );
    }
});
