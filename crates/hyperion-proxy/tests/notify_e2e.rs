#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use hyperion_core::{
    AuditLedger, CapabilityTokenService, DecisionAction, DecisionRequest, EscalationStatus,
    NotificationsConfig, SecretValue,
};
use hyperion_proxy::{
    EscalationCoordinator, EscalationNotifier, EscalationWebhookPayload, FreezeRequest,
    FreezeResolution, NOTIFIER_USER_AGENT, SIGNATURE_HEADER, TIMESTAMP_HEADER,
    compute_webhook_signature,
};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc};

#[derive(Debug, Clone)]
struct CapturedRequest {
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

#[derive(Clone)]
struct MockWebhookState {
    webhook_tx: mpsc::UnboundedSender<CapturedRequest>,
    slack_tx: mpsc::UnboundedSender<CapturedRequest>,
    hang_hit_tx: mpsc::UnboundedSender<()>,
    first_hung: Arc<AtomicBool>,
}

fn capture_headers(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in headers {
        if let Ok(val) = v.to_str() {
            out.insert(k.as_str().to_ascii_lowercase(), val.to_owned());
        }
    }
    out
}

async fn handle_webhook(
    State(state): State<MockWebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let _ = state.webhook_tx.send(CapturedRequest {
        headers: capture_headers(&headers),
        body: body.to_vec(),
    });
    StatusCode::OK
}

async fn handle_slack(
    State(state): State<MockWebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let _ = state.slack_tx.send(CapturedRequest {
        headers: capture_headers(&headers),
        body: body.to_vec(),
    });
    StatusCode::OK
}

/// A receiver slower than the burst: holds each delivery's permit for a while.
async fn handle_slow(
    State(state): State<MockWebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    tokio::time::sleep(Duration::from_millis(200)).await;
    handle_webhook(State(state), headers, body).await
}

async fn handle_hang(State(state): State<MockWebhookState>) -> StatusCode {
    let _ = state.hang_hit_tx.send(());
    tokio::time::sleep(Duration::from_secs(10)).await;
    StatusCode::OK
}

/// Hangs on the first request (holding its delivery permit), then captures later ones.
async fn handle_hang_first(
    State(state): State<MockWebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    if !state.first_hung.swap(true, Ordering::SeqCst) {
        return handle_hang(State(state)).await;
    }
    handle_webhook(State(state), headers, body).await
}

async fn handle_fail() -> StatusCode {
    StatusCode::INTERNAL_SERVER_ERROR
}

async fn start_mock_server() -> (
    String,
    mpsc::UnboundedReceiver<CapturedRequest>,
    mpsc::UnboundedReceiver<CapturedRequest>,
    mpsc::UnboundedReceiver<()>,
    broadcast::Sender<()>,
) {
    let (webhook_tx, webhook_rx) = mpsc::unbounded_channel();
    let (slack_tx, slack_rx) = mpsc::unbounded_channel();
    let (hang_hit_tx, hang_hit_rx) = mpsc::unbounded_channel();
    let state = MockWebhookState {
        webhook_tx,
        slack_tx,
        hang_hit_tx,
        first_hung: Arc::new(AtomicBool::new(false)),
    };

    let app = Router::new()
        .route("/webhook", post(handle_webhook))
        .route("/slack", post(handle_slack))
        .route("/slow", post(handle_slow))
        .route("/hang", post(handle_hang))
        .route("/hang-first", post(handle_hang_first))
        .route("/fail", post(handle_fail))
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock webhook server");
    let addr = listener.local_addr().expect("mock server local_addr");
    let (shutdown_tx, mut shutdown_rx) = broadcast::channel::<()>(1);

    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.recv().await;
            })
            .await;
    });

    (
        format!("http://{addr}"),
        webhook_rx,
        slack_rx,
        hang_hit_rx,
        shutdown_tx,
    )
}

fn new_coordinator() -> Arc<EscalationCoordinator> {
    let ledger = Arc::new(AuditLedger::open_in_memory().expect("in-memory ledger"));
    let token_service = Arc::new(CapabilityTokenService::new([0x42u8; 32]));
    Arc::new(EscalationCoordinator::new(ledger, token_service))
}

fn test_secret() -> Option<SecretValue> {
    Some(SecretValue::new("whsec_e2e_default"))
}

struct RunningNotifier {
    shutdown_tx: broadcast::Sender<()>,
    handle: tokio::task::JoinHandle<()>,
}

impl RunningNotifier {
    async fn stop(self) {
        let _ = self.shutdown_tx.send(());
        tokio::time::timeout(Duration::from_secs(2), self.handle)
            .await
            .expect("notifier shutdown timeout")
            .expect("notifier join");
    }
}

fn spawn_notifier(
    notifier: EscalationNotifier,
    coordinator: &Arc<EscalationCoordinator>,
) -> RunningNotifier {
    let (shutdown_tx, shutdown_rx) = broadcast::channel::<()>(1);
    let handle = tokio::spawn(notifier.run(
        Arc::clone(coordinator),
        coordinator.subscribe(),
        shutdown_rx,
    ));
    RunningNotifier {
        shutdown_tx,
        handle,
    }
}

fn freeze_request(path: &str, timeout_secs: u64) -> FreezeRequest {
    FreezeRequest {
        approval: Default::default(),
        method: "POST".to_owned(),
        host: "api.stripe.com".to_owned(),
        path: path.to_owned(),
        rule_id: Some("freeze-stripe-charges".to_owned()),
        rule_description: None,
        ghost_placeholders: vec![],
        headers: BTreeMap::new(),
        body: Vec::new(),
        timeout_secs,
    }
}

fn spawn_freeze(
    coordinator: &Arc<EscalationCoordinator>,
    path: &str,
    timeout_secs: u64,
) -> tokio::task::JoinHandle<()> {
    let coordinator = Arc::clone(coordinator);
    let req = freeze_request(path, timeout_secs);
    tokio::spawn(async move {
        let _ = coordinator.freeze(req).await;
    })
}

async fn recv_path(rx: &mut mpsc::UnboundedReceiver<CapturedRequest>, within: Duration) -> String {
    let captured = tokio::time::timeout(within, rx.recv())
        .await
        .expect("notification not delivered in time")
        .expect("capture channel closed");
    if let Ok(payload) = serde_json::from_slice::<EscalationWebhookPayload>(&captured.body) {
        payload.path
    } else {
        let slack: serde_json::Value =
            serde_json::from_slice(&captured.body).expect("slack JSON body");
        slack["text"]
            .as_str()
            .expect("slack fallback text")
            .to_owned()
    }
}

#[tokio::test]
async fn escalation_notifier_delivers_signed_webhook_and_slack_block_kit() {
    let (base_mock_url, mut webhook_rx, mut slack_rx, _hang_rx, mock_shutdown) =
        start_mock_server().await;
    let coordinator = new_coordinator();
    let signing_secret = "whsec_e2e_test_secret_value";
    let canary_real_secret = "sk_live_NEVER_LEAK_THIS_REAL_SECRET";

    let config = NotificationsConfig {
        webhook_url: Some(format!("{base_mock_url}/webhook")),
        slack_webhook_url: Some(format!("{base_mock_url}/slack")),
        ..NotificationsConfig::default()
    };

    let notifier = EscalationNotifier::from_config(
        config,
        Some("https://relay.example.com".to_owned()),
        Some(SecretValue::new(signing_secret)),
    )
    .expect("create notifier");

    let notifier_handle = spawn_notifier(notifier, &coordinator);

    let coord_for_freeze = Arc::clone(&coordinator);
    let freeze_handle = tokio::spawn(async move {
        let mut headers = BTreeMap::new();
        headers.insert(
            "authorization".to_owned(),
            "Bearer HYP_GHOST_STRIPE_SECRET_KEY".to_owned(),
        );
        coord_for_freeze
            .freeze(FreezeRequest {
                approval: Default::default(),
                method: "POST".to_owned(),
                host: "api.stripe.com".to_owned(),
                path: "/v1/charges".to_owned(),
                rule_id: Some("freeze-stripe-charges".to_owned()),
                rule_description: Some("Approve Stripe charges".to_owned()),
                ghost_placeholders: vec!["HYP_GHOST_STRIPE_SECRET_KEY".to_owned()],
                headers,
                body: br#"{"amount":5000}"#.to_vec(),
                timeout_secs: 30,
            })
            .await
    });

    // 1. Assert generic signed webhook delivery
    let captured_webhook = tokio::time::timeout(Duration::from_secs(5), webhook_rx.recv())
        .await
        .expect("timed out waiting for generic webhook")
        .expect("webhook channel closed");

    assert_eq!(
        captured_webhook
            .headers
            .get("content-type")
            .map(String::as_str),
        Some("application/json")
    );
    assert_eq!(
        captured_webhook
            .headers
            .get("user-agent")
            .map(String::as_str),
        Some(NOTIFIER_USER_AGENT)
    );

    let ts_header = captured_webhook
        .headers
        .get(&TIMESTAMP_HEADER.to_ascii_lowercase())
        .expect("X-Hyperion-Timestamp header present");
    let ts: u64 = ts_header.parse().expect("numeric timestamp");

    let sig_header = captured_webhook
        .headers
        .get(&SIGNATURE_HEADER.to_ascii_lowercase())
        .expect("X-Hyperion-Signature-256 header present");
    let expected_sig =
        compute_webhook_signature(signing_secret.as_bytes(), ts, &captured_webhook.body);
    assert_eq!(sig_header, &expected_sig);

    let raw_webhook_str = std::str::from_utf8(&captured_webhook.body).expect("webhook body UTF-8");
    assert!(!raw_webhook_str.contains(canary_real_secret));
    assert!(!raw_webhook_str.contains(signing_secret));

    let payload: EscalationWebhookPayload =
        serde_json::from_slice(&captured_webhook.body).expect("deserialize webhook payload");
    assert_eq!(payload.event, "escalation.created");
    assert_eq!(payload.method, "POST");
    assert_eq!(payload.host, "api.stripe.com");
    assert_eq!(payload.path, "/v1/charges");
    assert_eq!(payload.rule_id.as_deref(), Some("freeze-stripe-charges"));
    assert_eq!(
        payload.rule_description.as_deref(),
        Some("Approve Stripe charges")
    );
    assert_eq!(
        payload.ghost_placeholders,
        vec!["HYP_GHOST_STRIPE_SECRET_KEY"]
    );
    let approval_url = payload
        .approval_url
        .as_deref()
        .expect("approval_url present");
    assert!(
        approval_url.starts_with(&format!(
            "https://relay.example.com/escalate/{}?token=",
            payload.escalation_id
        )),
        "unexpected approval_url: {approval_url}"
    );

    // 2. Assert Slack Block Kit webhook delivery
    let captured_slack = tokio::time::timeout(Duration::from_secs(5), slack_rx.recv())
        .await
        .expect("timed out waiting for Slack webhook")
        .expect("slack channel closed");

    let raw_slack_str = std::str::from_utf8(&captured_slack.body).expect("slack body UTF-8");
    assert!(!raw_slack_str.contains(canary_real_secret));
    assert!(!raw_slack_str.contains(signing_secret));

    let slack_json: serde_json::Value =
        serde_json::from_slice(&captured_slack.body).expect("deserialize Slack JSON");
    assert!(
        slack_json["text"]
            .as_str()
            .expect("slack text")
            .contains("POST api.stripe.com/v1/charges")
    );
    let blocks = slack_json["blocks"].as_array().expect("slack blocks array");
    assert_eq!(blocks.len(), 4);
    assert_eq!(blocks[0]["type"], "header");
    assert_eq!(blocks[1]["type"], "section");
    let fields_text = serde_json::to_string(&blocks[1]["fields"]).expect("serialize fields");
    assert!(fields_text.contains("POST"));
    assert!(fields_text.contains("api.stripe.com"));
    assert!(fields_text.contains("/v1/charges"));
    assert!(fields_text.contains("HYP_GHOST_STRIPE_SECRET_KEY"));
    assert_eq!(blocks[2]["type"], "context");
    assert_eq!(blocks[3]["type"], "actions");
    assert_eq!(blocks[3]["elements"][0]["url"].as_str(), Some(approval_url));

    // 3. Prove the approval_url token actually resolves the parked escalation
    let token = approval_url
        .split("?token=")
        .nth(1)
        .expect("token query param");
    let now_ms = payload.expires_at_ms.saturating_sub(1_000);
    let decision = coordinator
        .decide(
            &payload.escalation_id,
            token,
            DecisionRequest {
                action: DecisionAction::Approve,
                edited_headers: None,
                edited_body: None,
                reason: Some("approved from webhook".to_owned()),
                remember_session: false,
            },
            now_ms,
        )
        .await
        .expect("decide escalation");
    assert_eq!(decision.status, EscalationStatus::Approved);

    let outcome = freeze_handle
        .await
        .expect("freeze task join")
        .expect("freeze outcome");
    assert_eq!(outcome.resolution, FreezeResolution::Approve);

    // Clean shutdown
    notifier_handle.stop().await;
    let _ = mock_shutdown.send(());
}

#[tokio::test]
async fn hanging_and_failing_webhooks_timeout_cleanly_without_blocking_coordinator() {
    let (base_mock_url, _webhook_rx, _slack_rx, mut hang_rx, mock_shutdown) =
        start_mock_server().await;
    let coordinator = new_coordinator();

    let config = NotificationsConfig {
        webhook_url: Some(format!("{base_mock_url}/hang")),
        slack_webhook_url: Some(format!("{base_mock_url}/fail")),
        timeout_secs: 1,
        ..NotificationsConfig::default()
    };

    let notifier =
        EscalationNotifier::from_config(config, None, test_secret()).expect("create notifier");
    let notifier_handle = spawn_notifier(notifier, &coordinator);

    let started = Instant::now();
    let coord_for_freeze = Arc::clone(&coordinator);
    let freeze_handle = tokio::spawn(async move {
        coord_for_freeze
            .freeze(FreezeRequest {
                approval: Default::default(),
                method: "DELETE".to_owned(),
                host: "api.github.com".to_owned(),
                path: "/repos/acme/app".to_owned(),
                rule_id: Some("freeze-github-delete".to_owned()),
                rule_description: None,
                ghost_placeholders: vec![],
                headers: BTreeMap::new(),
                body: Vec::new(),
                timeout_secs: 10,
            })
            .await
    });

    // Wait until the hanging webhook endpoint is actually hit
    tokio::time::timeout(Duration::from_secs(3), hang_rx.recv())
        .await
        .expect("timed out waiting for hanging webhook hit")
        .expect("hang_rx closed");

    // Immediately cancel/resolve the escalation while the webhook is still hanging:
    // coordinator must NOT be blocked by the hanging webhook!
    assert_eq!(coordinator.pending_count(), 1);
    coordinator.cancel_all_pending();
    let outcome = tokio::time::timeout(Duration::from_secs(2), freeze_handle)
        .await
        .expect("coordinator was blocked by hanging webhook")
        .expect("freeze join")
        .expect("freeze result");
    assert_eq!(outcome.resolution, FreezeResolution::Cancelled);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "coordinator resolution should not wait on webhook timeout"
    );

    // Notifier shuts down cleanly even while a request may still be timing out in background
    notifier_handle.stop().await;
    let _ = mock_shutdown.send(());
}

#[tokio::test]
async fn burst_beyond_concurrency_limit_queues_and_delivers_every_escalation() {
    let (base_mock_url, mut webhook_rx, _slack_rx, _hang_rx, mock_shutdown) =
        start_mock_server().await;
    let coordinator = new_coordinator();

    let config = NotificationsConfig {
        webhook_url: Some(format!("{base_mock_url}/slow")),
        ..NotificationsConfig::default()
    };
    let notifier = EscalationNotifier::from_config(config, None, test_secret())
        .expect("create notifier")
        .with_max_concurrent(1);
    let notifier_handle = spawn_notifier(notifier, &coordinator);

    // Five escalations at once against a single delivery slot and a slow receiver.
    const BURST: usize = 5;
    let mut freezes = Vec::new();
    for i in 0..BURST {
        let coord = Arc::clone(&coordinator);
        freezes.push(tokio::spawn(async move {
            coord
                .freeze(FreezeRequest {
                    approval: Default::default(),
                    method: "POST".to_owned(),
                    host: "api.stripe.com".to_owned(),
                    path: format!("/v1/charges/{i}"),
                    rule_id: Some("freeze-stripe-charges".to_owned()),
                    rule_description: None,
                    ghost_placeholders: vec![],
                    headers: BTreeMap::new(),
                    body: Vec::new(),
                    timeout_secs: 30,
                })
                .await
        }));
    }

    let mut delivered = BTreeSet::new();
    while delivered.len() < BURST {
        let captured = tokio::time::timeout(Duration::from_secs(5), webhook_rx.recv())
            .await
            .expect("every escalation in the burst must be delivered")
            .expect("webhook channel closed");
        let payload: EscalationWebhookPayload =
            serde_json::from_slice(&captured.body).expect("deserialize webhook payload");
        delivered.insert(payload.escalation_id);
    }
    assert_eq!(coordinator.pending_count(), BURST);

    coordinator.cancel_all_pending();
    for freeze in freezes {
        let outcome = freeze.await.expect("freeze join").expect("freeze result");
        assert_eq!(outcome.resolution, FreezeResolution::Cancelled);
    }
    notifier_handle.stop().await;
    let _ = mock_shutdown.send(());
}

/// One sink's receiver hangs while holding its only delivery permit; the other sink must still
/// deliver every escalation immediately (S11), in both directions.
#[tokio::test]
async fn stuck_sink_never_delays_the_other_sink() {
    for stuck in ["webhook", "slack"] {
        let (base, mut webhook_rx, mut slack_rx, mut hang_rx, mock_shutdown) =
            start_mock_server().await;
        let coordinator = new_coordinator();
        let (webhook_path, slack_path) = if stuck == "webhook" {
            ("/hang", "/slack")
        } else {
            ("/webhook", "/hang")
        };
        let config = NotificationsConfig {
            webhook_url: Some(format!("{base}{webhook_path}")),
            slack_webhook_url: Some(format!("{base}{slack_path}")),
            timeout_secs: 10,
            ..NotificationsConfig::default()
        };
        let notifier = EscalationNotifier::from_config(config, None, test_secret())
            .expect("create notifier")
            .with_max_concurrent(1);
        let notifier_handle = spawn_notifier(notifier, &coordinator);
        let healthy_rx = if stuck == "webhook" {
            &mut slack_rx
        } else {
            &mut webhook_rx
        };

        let first = spawn_freeze(&coordinator, "/v1/charges/first", 30);
        tokio::time::timeout(Duration::from_secs(3), hang_rx.recv())
            .await
            .expect("stuck receiver was never hit")
            .expect("hang channel closed");
        assert!(
            recv_path(healthy_rx, Duration::from_secs(1))
                .await
                .contains("/v1/charges/first"),
            "{stuck} stuck: the other sink must deliver the first escalation"
        );

        // The stuck sink still holds its only permit for up to 10s; the other sink must not wait.
        let second = spawn_freeze(&coordinator, "/v1/charges/second", 30);
        let started = Instant::now();
        assert!(
            recv_path(healthy_rx, Duration::from_secs(1))
                .await
                .contains("/v1/charges/second")
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{stuck} stuck: the other sink was delayed"
        );

        coordinator.cancel_all_pending();
        let _ = tokio::join!(first, second);
        notifier_handle.stop().await;
        let _ = mock_shutdown.send(());
    }
}

/// A notification queued behind a stuck delivery is dropped once its escalation expires.
#[tokio::test]
async fn expired_escalation_is_not_sent() {
    let (base, mut webhook_rx, _slack_rx, mut hang_rx, mock_shutdown) = start_mock_server().await;
    let coordinator = new_coordinator();
    let config = NotificationsConfig {
        webhook_url: Some(format!("{base}/hang-first")),
        timeout_secs: 3,
        ..NotificationsConfig::default()
    };
    let notifier = EscalationNotifier::from_config(config, None, test_secret())
        .expect("create notifier")
        .with_max_concurrent(1);
    let notifier_handle = spawn_notifier(notifier, &coordinator);

    // The first delivery hangs for the 3s notifier timeout, holding the only permit.
    let blocker = spawn_freeze(&coordinator, "/v1/charges/blocker", 30);
    tokio::time::timeout(Duration::from_secs(3), hang_rx.recv())
        .await
        .expect("hang receiver was never hit")
        .expect("hang channel closed");

    // This escalation expires after 1s, while its notification still waits for the permit.
    let expiring = spawn_freeze(&coordinator, "/v1/charges/expiring", 1);
    expiring.await.expect("expiring freeze join");
    assert_eq!(
        coordinator.pending_count(),
        1,
        "only the blocker is pending"
    );

    // After the blocker's delivery times out the permit frees up; a fresh escalation is
    // delivered, and the expired one never is.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let fresh = spawn_freeze(&coordinator, "/v1/charges/fresh", 30);
    assert_eq!(
        recv_path(&mut webhook_rx, Duration::from_secs(3)).await,
        "/v1/charges/fresh",
        "the expired escalation must not be sent"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(300), webhook_rx.recv())
            .await
            .is_err(),
        "nothing else may be delivered"
    );

    coordinator.cancel_all_pending();
    let _ = tokio::join!(blocker, fresh);
    notifier_handle.stop().await;
    let _ = mock_shutdown.send(());
}
