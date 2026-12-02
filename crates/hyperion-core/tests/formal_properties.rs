//! Adversarial property-based tests for `hyperion-core` security invariants.
//!
//! Complements the bounded Kani formal proofs in `crates/hyperion-core/src/kani_proofs.rs`
//! by fuzzing unbounded string/byte inputs across streaming redaction, `.env` parsing,
//! host wildcard matching, relay path isolation, compressed-response rejection, and
//! read-only capability scope write rejection.

use std::collections::BTreeMap;

use hyperion_core::{
    CapabilityScope, EnvFileError, GhostEngine, GhostError, InMemoryVault, InjectedSecret,
    RequestMeta, SecretValue, SecretVault, StreamScrubber, host_matches_pattern,
    is_relay_allowed_path, parse_dotenv, validate_response_encoding,
};
use proptest::prelude::*;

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
                quote: '"'
            }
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
}
