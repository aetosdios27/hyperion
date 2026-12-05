//! ssh-agent wire protocol: frame splitting, request classification, identity answers and
//! userauth sign-data parsing.
//!
//! Invariants: never panics; frame splitting is prefix-consistent and consumes exactly
//! `4 + len`; an identities answer round-trips through encode/parse; and a userauth blob is
//! only recognised when its embedded key is the signing key.
#![no_main]

use arbitrary::Arbitrary;
use hyperion_core::ssh_agent_wire::{
    SSH_AGENT_IDENTITIES_ANSWER, encode_identities_answer, parse_agent_request,
    parse_identities_answer, parse_userauth_sign_data, split_agent_frame, ssh_key_fingerprint,
    ssh_key_type,
};
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Arbitrary)]
enum Input<'a> {
    Stream(&'a [u8]),
    Identities(&'a [u8]),
    Userauth { data: &'a [u8], key: &'a [u8] },
    KeyBlob(&'a [u8]),
}

fuzz_target!(|input: Input<'_>| match input {
    Input::Stream(mut rest) => {
        for _ in 0..64 {
            let Ok(Some((msg_type, payload, used))) = split_agent_frame(rest) else {
                break;
            };
            assert_eq!(used, 4 + 1 + payload.len());
            assert!(used <= rest.len());
            for cut in [0, 1, 3, 4, used / 2, used - 1] {
                if cut < used {
                    assert!(
                        matches!(split_agent_frame(&rest[..cut]), Ok(None)),
                        "cut {cut}"
                    );
                }
            }
            let _ = parse_agent_request(msg_type, payload);
            rest = &rest[used..];
        }
    }
    Input::Identities(payload) => {
        if let Ok(ids) = parse_identities_answer(payload) {
            // `encode_identities_answer` produces a whole frame; parse its payload back.
            if let Ok(frame) = encode_identities_answer(&ids) {
                let (msg_type, body, used) = split_agent_frame(&frame)
                    .expect("own frame splits")
                    .expect("own frame is complete");
                assert_eq!((msg_type, used), (SSH_AGENT_IDENTITIES_ANSWER, frame.len()));
                assert_eq!(parse_identities_answer(body).expect("round trip"), ids);
            }
        }
    }
    Input::Userauth { data, key } => {
        if let Some(parsed) = parse_userauth_sign_data(data, key) {
            assert_eq!(parsed.pk_blob, key);
            assert!(!parsed.session_id.is_empty());
        }
    }
    Input::KeyBlob(blob) => {
        let _ = ssh_key_type(blob);
        assert!(ssh_key_fingerprint(blob).starts_with("SHA256:"));
    }
});
