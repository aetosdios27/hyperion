//! Force-push guard through the full MITM request path.

use std::sync::Arc;

use http::{Method, Request, StatusCode};
use hudsucker::{Body, RequestOrResponse};
use hyperion_core::{
    AuditLedger, CapabilityTokenService, GIT_FORCE_PUSH_RULE_ID, InMemoryVault, PolicyAction,
    PolicyEngine,
};
use hyperion_proxy::{EscalationCoordinator, HyperionProxyHandler, ProxyShared};

fn shared(policy_toml: &str) -> Arc<ProxyShared> {
    let policy = Arc::new(PolicyEngine::from_toml(policy_toml).expect("valid policy"));
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
    let coordinator = Arc::new(EscalationCoordinator::new(
        Arc::clone(&ledger),
        Arc::new(CapabilityTokenService::generate()),
    ));
    Arc::new(ProxyShared::new(
        policy,
        Arc::new(InMemoryVault::new()),
        coordinator,
        ledger,
    ))
}

const GUARDED: &str = r#"
version = 1
[defaults]
escalation_timeout_secs = 1
[git_guard]
enabled = true
"#;

fn push(refname: &str, old: &str, new: &str) -> Request<Body> {
    let line = format!("{old} {new} {refname}\0report-status side-band-64k\n");
    let mut body = format!("{:04x}", line.len() + 4).into_bytes();
    body.extend(line.into_bytes());
    body.extend_from_slice(b"0000PACK\0\0\0\x02");
    Request::builder()
        .method(Method::POST)
        .uri("https://git.example.com/org/repo.git/git-receive-pack")
        .header("content-type", "application/x-git-receive-pack-request")
        .body(Body::from(body))
        .expect("request")
}

#[tokio::test]
async fn deleting_main_is_frozen_and_denied_on_timeout() {
    let s = shared(GUARDED);
    let mut handler = HyperionProxyHandler::new(Arc::clone(&s));
    let out = handler
        .process_request(push("refs/heads/main", &"1".repeat(40), &"0".repeat(40)))
        .await;
    let RequestOrResponse::Response(res) = out else {
        panic!("force-push must not be forwarded");
    };
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let row = s
        .ledger
        .list_audit_events(5)
        .expect("audit")
        .into_iter()
        .next()
        .expect("row");
    assert_eq!(row.action, PolicyAction::Freeze);
    assert_eq!(row.rule_id.as_deref(), Some(GIT_FORCE_PUSH_RULE_ID));
    assert!(row.escalation_id.is_some());
}

#[tokio::test]
async fn unprovable_update_to_main_is_frozen() {
    // Objects that exist in no local repository can never be proven a fast-forward.
    let s = shared(GUARDED);
    let mut handler = HyperionProxyHandler::new(Arc::clone(&s));
    let out = handler
        .process_request(push("refs/heads/main", &"a".repeat(40), &"b".repeat(40)))
        .await;
    assert!(matches!(out, RequestOrResponse::Response(_)));
}

#[tokio::test]
async fn unprotected_refs_and_disabled_guard_pass_through() {
    let s = shared(GUARDED);
    let mut handler = HyperionProxyHandler::new(Arc::clone(&s));
    let out = handler
        .process_request(push("refs/heads/feature", &"1".repeat(40), &"0".repeat(40)))
        .await;
    assert!(matches!(out, RequestOrResponse::Request(_)));

    let off = shared(
        "version = 1\n[defaults]\nescalation_timeout_secs = 1\n[git_guard]\nenabled = false\n",
    );
    let mut handler = HyperionProxyHandler::new(off);
    let out = handler
        .process_request(push("refs/heads/main", &"1".repeat(40), &"0".repeat(40)))
        .await;
    assert!(matches!(out, RequestOrResponse::Request(_)));
}

#[tokio::test]
async fn guard_is_on_by_default_without_a_git_guard_section() {
    let s = shared("version = 1\n[defaults]\nescalation_timeout_secs = 1\n");
    let mut handler = HyperionProxyHandler::new(Arc::clone(&s));
    let out = handler
        .process_request(push("refs/heads/MAIN", &"1".repeat(40), &"0".repeat(40)))
        .await;
    assert!(
        matches!(out, RequestOrResponse::Response(_)),
        "deleting a case-variant of main is frozen by default"
    );
}

#[tokio::test]
async fn evasive_endpoint_paths_are_still_guarded() {
    let s = shared(GUARDED);
    for uri in [
        "https://git.example.com/org/repo.git/GIT-RECEIVE-PACK",
        "https://git.example.com/org/repo.git/x/../git-receive-pack",
        "https://git.example.com/org/repo.git/git-%72eceive-pack",
    ] {
        let mut handler = HyperionProxyHandler::new(Arc::clone(&s));
        let mut req = push("refs/heads/main", &"1".repeat(40), &"0".repeat(40));
        *req.uri_mut() = uri.parse().expect("uri");
        let out = handler.process_request(req).await;
        assert!(matches!(out, RequestOrResponse::Response(_)), "{uri}");
    }
}

#[test]
fn v04_policy_sections_parse_and_validate() {
    let engine = PolicyEngine::from_toml(
        r#"
version = 1
[ssh_agent]
enabled = true
auto_sign_hosts = ["github.com", "*.corp.example"]
[git_guard]
enabled = true
protected_refs = ["refs/heads/main", "refs/heads/release/*"]
"#,
    )
    .expect("valid");
    assert!(engine.ssh_agent().enabled);
    assert!(engine.git_guard().is_protected("refs/heads/release/2"));
    assert!(
        PolicyEngine::from_toml("version = 1\n[git_guard]\nprotected_refs = [\"main\"]\n").is_err()
    );
    assert!(
        PolicyEngine::from_toml("version = 1\n[ssh_agent]\nallowed_keys = [\"nope\"]\n").is_err()
    );
    assert!(PolicyEngine::from_toml("version = 1\n[ssh_agent]\nbogus = 1\n").is_err());
    // Defaults: ssh-agent proxy off, force-push guard on (but not explicitly).
    let d = PolicyEngine::from_toml("version = 1").expect("valid");
    assert!(!d.ssh_agent().enabled && d.git_guard().is_enabled());
    assert!(!d.git_guard().is_explicitly_enabled());
}
