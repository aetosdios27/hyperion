//! Adversarial property-based tests for `hyperion-core` security invariants.
//!
//! Complements the bounded Kani formal proofs in `crates/hyperion-core/src/kani_proofs.rs`
//! by fuzzing unbounded string/byte inputs across streaming redaction, `.env` parsing,
//! host wildcard matching, relay path isolation, compressed-response rejection,
//! read-only capability scope write rejection, fragmented TLS ClientHello SNI parsing,
//! and Postgres wire framing / SQL comment obfuscation.

use std::collections::BTreeMap;

use hyperion_core::{
    CapabilityScope, EnvFileError, GhostEngine, GhostError, InMemoryVault, InjectedSecret,
    PgFrontendFrame, RequestMeta, SecretValue, SecretVault, SniParseStatus, SqlMutationKind,
    StreamScrubber, classify_destructive_sql, host_matches_pattern, is_relay_allowed_path,
    parse_client_hello_sni, parse_dotenv, parse_frontend_frame, parse_startup_packet,
    validate_response_encoding,
};
use proptest::prelude::*;

fn build_test_client_hello_handshake(hostname: &str) -> Vec<u8> {
    let host_bytes = hostname.as_bytes();
    let mut entry = Vec::with_capacity(3 + host_bytes.len());
    entry.push(0x00); // host_name
    entry.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    entry.extend_from_slice(host_bytes);

    let mut ext_data = Vec::with_capacity(2 + entry.len());
    ext_data.extend_from_slice(&(entry.len() as u16).to_be_bytes());
    ext_data.extend_from_slice(&entry);

    let mut extensions = Vec::with_capacity(4 + ext_data.len());
    extensions.extend_from_slice(&0x0000u16.to_be_bytes()); // server_name extension
    extensions.extend_from_slice(&(ext_data.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&ext_data);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    body.extend_from_slice(&[0x42; 32]); // random
    body.push(0x00); // session_id len
    body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
    body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.push(0x01); // compression_methods len
    body.push(0x00); // null compression
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let len = body.len();
    let mut hs = Vec::with_capacity(4 + len);
    hs.push(0x01); // ClientHello
    hs.push(((len >> 16) & 0xFF) as u8);
    hs.push(((len >> 8) & 0xFF) as u8);
    hs.push((len & 0xFF) as u8);
    hs.extend_from_slice(&body);
    hs
}

fn wrap_handshake_in_records(handshake: &[u8], raw_splits: &[usize]) -> Vec<u8> {
    let mut cuts: Vec<usize> = raw_splits
        .iter()
        .map(|&s| 1 + (s % (handshake.len() - 1)))
        .collect();
    cuts.sort_unstable();
    cuts.dedup();
    if cuts.is_empty() {
        cuts.push(handshake.len() / 2);
    }

    let mut out = Vec::new();
    let mut start = 0;
    for end in cuts.into_iter().chain(std::iter::once(handshake.len())) {
        if end > start {
            let chunk = &handshake[start..end];
            out.push(0x16); // Handshake
            out.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 legacy record version
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(chunk);
            start = end;
        }
    }
    out
}

fn build_pg_simple_query_frame(sql: &str) -> Vec<u8> {
    let len = (4 + sql.len() + 1) as u32;
    let mut out = Vec::with_capacity(1 + len as usize);
    out.push(b'Q');
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(sql.as_bytes());
    out.push(0);
    out
}

fn build_pg_parse_frame(statement: &str, query: &str) -> Vec<u8> {
    // 'P' + len + statement\0 + query\0 + param_count(0u16)
    let len = (4 + statement.len() + 1 + query.len() + 1 + 2) as u32;
    let mut out = Vec::with_capacity(1 + len as usize);
    out.push(b'P');
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(statement.as_bytes());
    out.push(0);
    out.extend_from_slice(query.as_bytes());
    out.push(0);
    out.extend_from_slice(&0u16.to_be_bytes());
    out
}

fn sql_comment_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        "[a-zA-Z0-9 _:-]{0,20}".prop_map(|body| format!("/* {body} */")),
        (
            "[a-zA-Z0-9 _:-]{0,12}",
            "[a-zA-Z0-9 _:-]{0,12}",
            "[a-zA-Z0-9 _:-]{0,12}",
        )
            .prop_map(|(a, b, c)| format!("/* {a} /* {b} */ {c} */")),
        "[a-zA-Z0-9 _:-]{0,20}".prop_map(|body| format!("-- {body}\n")),
    ]
}

proptest! {
    /// For arbitrary secrets and arbitrary chunk-split boundaries, `StreamScrubber` must
    /// match exact literal replacement with zero leaked secret bytes and zero corrupted
    /// surrounding bytes.
    #[test]
    fn stream_scrubber_never_leaks_secret_across_arbitrary_chunk_splits(
        secret in "sk_live_[A-Za-z0-9]{8,16}",
        prefix in "[a-z0-9 :,.\\n]{0,40}",
        middle in "[a-z0-9 :,.\\n]{0,40}",
        suffix in "[a-z0-9 :,.\\n]{0,40}",
        chunk_sizes in prop::collection::vec(1usize..12, 1..64),
    ) {
        let injected = vec![InjectedSecret {
            placeholder: "HYP_GHOST_FUZZ_KEY".to_owned(),
            secret: SecretValue::new(secret.clone()),
        }];
        let mut scrubber = StreamScrubber::new(&injected);

        let full_payload = format!("{prefix}{secret}{middle}{secret}{suffix}");
        let expected = full_payload.replace(&secret, "[REDACTED:HYP_GHOST_FUZZ_KEY]");
        let bytes = full_payload.as_bytes();
        let mut out = Vec::new();
        let mut offset = 0;
        let mut size_idx = 0;
        while offset < bytes.len() {
            let step = chunk_sizes[size_idx % chunk_sizes.len()];
            let end = (offset + step).min(bytes.len());
            out.extend_from_slice(&scrubber.push_chunk(&bytes[offset..end]));
            offset = end;
            size_idx += 1;
        }
        out.extend_from_slice(&scrubber.finish());

        let scrubbed = String::from_utf8(out).expect("ASCII input yields valid UTF-8");
        prop_assert!(
            !scrubbed.contains(&secret),
            "secret leaked through StreamScrubber"
        );
        prop_assert_eq!(scrubbed, expected);
    }

    /// `parse_dotenv` must deterministically reject unterminated secret-bearing quotes on the
    /// expected line without echoing the secret in `EnvFileError::Display`, and must never panic
    /// on arbitrary malformed input.
    #[test]
    fn parse_dotenv_never_panics_or_leaks_secret_in_errors(
        valid_val in "[a-zA-Z0-9_.-]{1,16}",
        secret in "sk_live_[A-Za-z0-9]{12,24}",
        noise in "[A-Za-z0-9_=#\"' \\t\\n]{0,48}",
    ) {
        let input = format!("PREFIX_KEY={valid_val}\nBROKEN_KEY=\"{secret}\n");
        let err = parse_dotenv(&input).expect_err("unterminated quote must fail");
        let is_expected = matches!(
            err,
            EnvFileError::UnterminatedQuote {
                line: 2,
                quote: '"',
                ref key,
            } if key == "BROKEN_KEY"
        );
        prop_assert!(is_expected, "unexpected error variant: {err:?}");
        let msg = err.to_string();
        prop_assert!(!msg.contains(&secret), "secret leaked in EnvFileError: {msg}");

        // Arbitrary malformed input must also never panic.
        let _ = parse_dotenv(&noise);
    }

    /// Suffix-spoofed hostnames must never match `*.example.com` or exact `api.stripe.com`.
    #[test]
    fn host_matcher_rejects_suffix_and_prefix_spoofing(
        label in "[a-z0-9]{1,12}",
    ) {
        let spoof_prefix = format!("{label}-stripe.com");
        let spoof_suffix = format!("api.stripe.com.{label}.evil");
        prop_assert!(!host_matches_pattern(&spoof_prefix, "*.stripe.com"));
        prop_assert!(!host_matches_pattern(&spoof_suffix, "api.stripe.com"));
        prop_assert!(!host_matches_pattern(&spoof_suffix, "*.stripe.com"));
    }

    /// Relay path allowlist must admit clean escalation/asset routes while rejecting
    /// traversal, encoded-separator variants of those exact routes, and dashboard endpoints.
    #[test]
    fn relay_path_allowlist_blocks_traversal_and_dashboard_routes(
        seg in "[a-zA-Z0-9_-]{1,12}",
    ) {
        // Clean allowed routes must pass so the negative assertions below actually exercise
        // the traversal and encoded-separator guards.
        let clean_esc = format!("/api/escalations/{seg}");
        let clean_page = format!("/escalate/{seg}");
        let clean_asset = format!("/assets/{seg}.js");
        prop_assert!(is_relay_allowed_path(&clean_esc));
        prop_assert!(is_relay_allowed_path(&clean_page));
        prop_assert!(is_relay_allowed_path(&clean_asset));

        // Single-segment traversal & encoded-separator variants that would otherwise satisfy
        // the prefix/segment rules if the traversal filter were removed.
        let t_dotdot = format!("/api/escalations/{seg}..");
        let t_enc_dot = format!("/api/escalations/%2e%2e{seg}");
        let t_enc_slash = format!("/api/escalations/{seg}%2faudit");
        let t_enc_bslash = format!("/escalate/{seg}%5caudit");
        let t_asset_trav = format!("/assets/{seg}/../audit");
        let dashboard_audit = format!("/api/audit/{seg}");
        let dashboard_events = format!("/api/events/{seg}");

        prop_assert!(!is_relay_allowed_path(&t_dotdot));
        prop_assert!(!is_relay_allowed_path(&t_enc_dot));
        prop_assert!(!is_relay_allowed_path(&t_enc_slash));
        prop_assert!(!is_relay_allowed_path(&t_enc_bslash));
        prop_assert!(!is_relay_allowed_path(&t_asset_trav));
        prop_assert!(!is_relay_allowed_path(&dashboard_audit));
        prop_assert!(!is_relay_allowed_path(&dashboard_events));
    }

    /// `[REDACTED:HYP_GHOST_*]` markers must never be re-substituted into outbound requests.
    #[test]
    fn redacted_markers_are_never_resubstituted_in_any_context(
        prefix in "[a-z0-9 ]{0,20}",
        suffix in "[a-z0-9 ]{0,20}",
    ) {
        let vault = InMemoryVault::new();
        vault
            .set("HYP_GHOST_DEMO_KEY", SecretValue::new("sk_live_real_secret_999"))
            .expect("vault set");
        let engine = GhostEngine::new();
        let body = format!("{prefix}[REDACTED:HYP_GHOST_DEMO_KEY]{suffix}");
        let res = engine
            .substitute_request_for_host(
                "httpbin.org",
                true,
                &[],
                body.as_bytes(),
                64 * 1024,
                &vault,
                &BTreeMap::new(),
            )
            .expect("substitute");
        let out = String::from_utf8(res.body).expect("utf8");
        prop_assert!(!out.contains("sk_live_real_secret_999"));
        prop_assert_eq!(out, body);
        prop_assert!(res.injected.is_empty());
    }

    /// Compressed upstream responses must ALWAYS fail closed when secrets were injected,
    /// regardless of header casing or comma-separated encoding lists.
    #[test]
    fn compressed_response_always_fails_closed_when_secrets_injected(
        enc in prop_oneof!["gzip", "GZIP", "br", "Br", "deflate", "zstd", "gzip, br", "identity, gzip"],
        header_name in prop_oneof!["content-encoding", "Content-Encoding", "CONTENT-ENCODING"],
    ) {
        let headers = vec![(header_name.to_owned(), enc.to_owned())];
        let rejected = validate_response_encoding(&headers, true);
        let is_rejected = matches!(rejected, Err(GhostError::CompressedResponseRejected { .. }));
        prop_assert!(is_rejected);
        prop_assert!(validate_response_encoding(&headers, false).is_ok());
    }

    /// Read-only capability scopes (`github:read`, `stripe:read`, `vercel:preview`,
    /// `cloudflare:read`) must allow `GET` on their valid route family and ALWAYS reject
    /// write HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`) on that exact same host and path.
    #[test]
    fn readonly_capability_scopes_reject_all_write_methods_and_paths(
        method in prop_oneof!["POST", "PUT", "PATCH", "DELETE"],
        seg1 in "[a-z0-9_-]{1,12}",
        seg2 in "[a-z0-9_-]{1,12}",
    ) {
        let cases = [
            (
                CapabilityScope::GithubRead,
                "api.github.com",
                format!("/repos/{seg1}/{seg2}"),
            ),
            (
                CapabilityScope::StripeRead,
                "api.stripe.com",
                format!("/v1/charges/{seg1}"),
            ),
            (
                CapabilityScope::VercelPreview,
                "api.vercel.com",
                format!("/v13/deployments/{seg1}"),
            ),
            (
                CapabilityScope::CloudflareRead,
                "api.cloudflare.com",
                format!("/client/v4/zones/{seg1}"),
            ),
        ];
        for (scope, host, path) in cases {
            let get_req = RequestMeta {
                method: "GET".to_owned(),
                host: host.to_owned(),
                path: path.clone(),
                headers: BTreeMap::new(),
                body_text: None,
                scheme: Some("https".to_owned()),
                port: Some(443),
            };
            prop_assert!(
                scope.matches(&get_req),
                "GET should match valid route {host}{path} for {scope:?}"
            );

            let write_req = RequestMeta {
                method: method.to_owned(),
                host: host.to_owned(),
                path,
                headers: BTreeMap::new(),
                body_text: None,
                scheme: Some("https".to_owned()),
                port: Some(443),
            };
            prop_assert!(!scope.matches(&write_req));
        }
    }

    /// Fragmented TLS `ClientHello` records split across 2..=6 records must always
    /// reassemble cleanly and extract the exact lowercased SNI hostname.
    #[test]
    fn fragmented_tls_client_hello_sni_reassembles_across_arbitrary_splits(
        hostname in "[a-z0-9]([a-z0-9-]{0,12}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,12}[a-z0-9])?){1,3}",
        raw_splits in prop::collection::vec(1usize..1024, 1..=5),
    ) {
        let hs = build_test_client_hello_handshake(&hostname);
        let wire = wrap_handshake_in_records(&hs, &raw_splits);
        prop_assert_eq!(
            parse_client_hello_sni(&wire),
            SniParseStatus::Found(hostname.to_ascii_lowercase())
        );
    }

    /// Arbitrary random byte vectors (0..=256 bytes) passed to `parse_client_hello_sni`
    /// must never panic.
    #[test]
    fn tls_client_hello_sni_parser_never_panics_on_arbitrary_bytes(
        bytes in prop::collection::vec(any::<u8>(), 0..=256),
    ) {
        let _ = parse_client_hello_sni(&bytes);
    }

    /// Arbitrary SQL strings wrapped in Postgres `'Q'` and `'P'` frontend frames must
    /// roundtrip cleanly through `parse_frontend_frame`, and arbitrary random byte slices
    /// must never panic in either `parse_frontend_frame` or `parse_startup_packet`.
    #[test]
    fn postgres_frontend_framing_roundtrips_and_never_panics(
        sql in "[^\\x00]{0,128}",
        stmt in "[a-zA-Z0-9_]{0,24}",
        noise in prop::collection::vec(any::<u8>(), 0..=256),
    ) {
        let q_frame = build_pg_simple_query_frame(&sql);
        let parsed_q = parse_frontend_frame(&q_frame).expect("valid Q frame must parse");
        prop_assert_eq!(
            parsed_q,
            Some((PgFrontendFrame::SimpleQuery(sql.as_str()), q_frame.len()))
        );

        let p_frame = build_pg_parse_frame(&stmt, &sql);
        let parsed_p = parse_frontend_frame(&p_frame).expect("valid P frame must parse");
        prop_assert_eq!(
            parsed_p,
            Some((
                PgFrontendFrame::Parse {
                    statement: stmt.as_str(),
                    query: sql.as_str(),
                },
                p_frame.len(),
            ))
        );

        let _ = parse_frontend_frame(&noise);
        let _ = parse_startup_packet(&noise);
    }

    /// Arbitrary SQL comments (`/* ... */`, nested `/* a /* b */ c */`, `-- ...\n`)
    /// injected between keywords of destructive SQL statements must never cause
    /// `classify_destructive_sql` to miss a destructive mutation (zero false negatives).
    #[test]
    fn postgres_destructive_sql_classifier_resists_arbitrary_comment_obfuscation(
        c1 in sql_comment_strategy(),
        c2 in sql_comment_strategy(),
        c3 in sql_comment_strategy(),
    ) {
        let drop_sql = format!("DROP{c1}TABLE{c2}users;");
        prop_assert_eq!(
            classify_destructive_sql(&drop_sql),
            Some(SqlMutationKind::DropTable),
            "missed obfuscated DROP TABLE: {:?}",
            drop_sql
        );

        let truncate_sql = format!("TRUNCATE{c1}users;");
        prop_assert_eq!(
            classify_destructive_sql(&truncate_sql),
            Some(SqlMutationKind::Truncate),
            "missed obfuscated TRUNCATE: {:?}",
            truncate_sql
        );

        let delete_sql = format!("DELETE{c1}FROM{c2}users;");
        prop_assert_eq!(
            classify_destructive_sql(&delete_sql),
            Some(SqlMutationKind::DeleteWithoutWhere),
            "missed obfuscated DELETE: {:?}",
            delete_sql
        );

        let update_sql = format!("UPDATE{c1}users{c2}SET{c3}a = 1;");
        prop_assert_eq!(
            classify_destructive_sql(&update_sql),
            Some(SqlMutationKind::UpdateWithoutWhere),
            "missed obfuscated UPDATE: {:?}",
            update_sql
        );

        prop_assert_eq!(
            classify_destructive_sql("DROP /* bypass */ TABLE users;"),
            Some(SqlMutationKind::DropTable)
        );
    }
}
