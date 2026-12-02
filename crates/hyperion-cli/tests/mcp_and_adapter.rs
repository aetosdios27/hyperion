#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;
use std::time::Duration;

use hyperion_cli::adapter::{
    ConfigFormat, HarnessKind, detect_harnesses_with, install_adapter_to_path,
    render_adapter_config,
};
use hyperion_cli::mcp::{minimal_approval_schema, parse_elicitation_decision, run_mcp_server};
use hyperion_cli::storage::write_control_token;
use hyperion_core::{AuditLedger, CapabilityTokenService, DecisionAction, DecisionRequest};
use hyperion_proxy::{
    ControlState, EscalationCoordinator, FreezeRequest, FreezeResolution, generate_operator_token,
    local_router,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

async fn spawn_test_control_plane() -> (TempDir, Arc<EscalationCoordinator>, String) {
    let dir = TempDir::new().expect("tempdir");
    let ledger = Arc::new(AuditLedger::open(dir.path().join("audit.db")).expect("ledger"));
    let tokens = Arc::new(CapabilityTokenService::new([0x42u8; 32]));
    let coordinator = Arc::new(EscalationCoordinator::new(ledger, tokens));
    // Mirror `hyp up`: the operator token lives in `<data_dir>/control.token`, where the MCP
    // server (spawned by the harness, not by Hyperion) reads it.
    let operator_token = generate_operator_token();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    write_control_token(dir.path(), addr.port(), operator_token.as_str())
        .expect("write control token");
    let app = local_router(
        ControlState::new(Arc::clone(&coordinator)).with_operator_token(operator_token),
        None,
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    (dir, coordinator, format!("http://{addr}"))
}

fn sample_freeze_request() -> FreezeRequest {
    FreezeRequest {
        method: "POST".to_owned(),
        host: "api.stripe.com".to_owned(),
        path: "/v1/transfers".to_owned(),
        rule_id: Some("freeze-stripe-writes".to_owned()),
        rule_description: Some("Freeze Stripe transfer writes".to_owned()),
        ghost_placeholders: vec!["HYP_GHOST_STRIPE_API_KEY".to_owned()],
        headers: BTreeMap::new(),
        body: b"{\"amount\":5000}".to_vec(),
        timeout_secs: 30,
    }
}

async fn send_line(writer: &mut tokio::io::DuplexStream, value: &Value) {
    let mut bytes = serde_json::to_vec(value).expect("serialize");
    bytes.push(b'\n');
    writer.write_all(&bytes).await.expect("write");
    writer.flush().await.expect("flush");
}

async fn read_line(reader: &mut BufReader<tokio::io::DuplexStream>) -> Value {
    let mut line = String::new();
    let n = reader.read_line(&mut line).await.expect("read_line");
    assert!(n > 0, "unexpected EOF from MCP server");
    serde_json::from_str(line.trim()).expect("valid JSON-RPC line")
}

#[tokio::test]
async fn mcp_initialize_and_tools_list_exposes_three_tools() {
    let (dir, _coord, control_url) = spawn_test_control_plane().await;
    let (mut client_tx, server_rx) = tokio::io::duplex(64 * 1024);
    let (server_tx, client_rx) = tokio::io::duplex(64 * 1024);
    let mut client_reader = BufReader::new(client_rx);

    let data_dir = dir.path().to_path_buf();
    let server_task = tokio::spawn(async move {
        run_mcp_server(BufReader::new(server_rx), server_tx, control_url, data_dir).await
    });

    send_line(
        &mut client_tx,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": { "elicitation": { "form": {} } },
                "clientInfo": { "name": "t3-code", "version": "1.0.0" }
            }
        }),
    )
    .await;

    let init_resp = read_line(&mut client_reader).await;
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "hyperion");

    // Notification must not produce a response.
    send_line(
        &mut client_tx,
        &json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
    )
    .await;

    send_line(
        &mut client_tx,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "ping"
        }),
    )
    .await;
    let ping_resp = read_line(&mut client_reader).await;
    assert_eq!(ping_resp["id"], 2);
    assert_eq!(ping_resp["result"], json!({}));

    send_line(
        &mut client_tx,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/list"
        }),
    )
    .await;
    let list_resp = read_line(&mut client_reader).await;
    assert_eq!(list_resp["id"], 3);
    let tools = list_resp["result"]["tools"]
        .as_array()
        .expect("tools array");
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert_eq!(
        names,
        vec!["hyperion_list_pending", "hyperion_request_approval"],
        "agents must never get an MCP tool that can approve their own escalations"
    );

    drop(client_tx);
    server_task.await.expect("join").expect("server ok");
}

#[tokio::test]
async fn mcp_t3_elicitation_accept_approves_pending_escalation() {
    let (dir, coordinator, control_url) = spawn_test_control_plane().await;
    let freeze_coord = Arc::clone(&coordinator);
    let freeze_task =
        tokio::spawn(async move { freeze_coord.freeze(sample_freeze_request()).await });

    // Wait briefly for the escalation to be registered in the ledger.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let (mut client_tx, server_rx) = tokio::io::duplex(64 * 1024);
    let (server_tx, client_rx) = tokio::io::duplex(64 * 1024);
    let mut client_reader = BufReader::new(client_rx);

    let data_dir = dir.path().to_path_buf();
    let server_task = tokio::spawn(async move {
        run_mcp_server(BufReader::new(server_rx), server_tx, control_url, data_dir).await
    });

    send_line(
        &mut client_tx,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": { "elicitation": {} },
                "clientInfo": { "name": "t3-code", "version": "1.0.0" }
            }
        }),
    )
    .await;
    let _ = read_line(&mut client_reader).await;

    // Call hyperion_request_approval without an explicit ID (picks newest pending).
    send_line(
        &mut client_tx,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "hyperion_request_approval",
                "arguments": {}
            }
        }),
    )
    .await;

    // Server must send an `elicitation/create` request with minimal boolean schema.
    let elicit_req = read_line(&mut client_reader).await;
    assert_eq!(elicit_req["method"], "elicitation/create");
    assert_eq!(
        elicit_req["params"]["requestedSchema"],
        minimal_approval_schema(true)
    );
    let msg = elicit_req["params"]["message"].as_str().expect("message");
    assert!(msg.contains("api.stripe.com"));
    assert!(msg.contains("/v1/transfers"));

    // Client accepts with approve: true.
    send_line(
        &mut client_tx,
        &json!({
            "jsonrpc": "2.0",
            "id": elicit_req["id"],
            "result": {
                "action": "accept",
                "content": { "approve": true }
            }
        }),
    )
    .await;

    let tool_resp = read_line(&mut client_reader).await;
    assert_eq!(tool_resp["id"], 2);
    assert_eq!(tool_resp["result"]["isError"], false);
    let payload: Value = serde_json::from_str(
        tool_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("tool text"),
    )
    .expect("tool json");
    assert_eq!(payload["decision"], "approve");
    assert_eq!(payload["approved"], true);
    assert_eq!(payload["resolved_in_control_plane"], true);

    let outcome = freeze_task.await.expect("join freeze").expect("freeze ok");
    assert!(matches!(outcome.resolution, FreezeResolution::Approve));

    drop(client_tx);
    server_task.await.expect("join").expect("server ok");
}

#[tokio::test]
async fn mcp_elicitation_fail_closed_on_decline_cancel_and_false() {
    for (case_name, client_result) in [
        ("decline", json!({ "action": "decline" })),
        ("cancel", json!({ "action": "cancel" })),
        (
            "approve_false",
            json!({ "action": "accept", "content": { "approve": false } }),
        ),
    ] {
        let (dir, coordinator, control_url) = spawn_test_control_plane().await;
        let freeze_coord = Arc::clone(&coordinator);
        let freeze_task =
            tokio::spawn(async move { freeze_coord.freeze(sample_freeze_request()).await });
        tokio::time::sleep(Duration::from_millis(50)).await;

        let (mut client_tx, server_rx) = tokio::io::duplex(64 * 1024);
        let (server_tx, client_rx) = tokio::io::duplex(64 * 1024);
        let mut client_reader = BufReader::new(client_rx);

        let data_dir = dir.path().to_path_buf();
        let server_task = tokio::spawn(async move {
            run_mcp_server(BufReader::new(server_rx), server_tx, control_url, data_dir).await
        });

        send_line(
            &mut client_tx,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": { "elicitation": { "form": {} } },
                    "clientInfo": { "name": "cursor" }
                }
            }),
        )
        .await;
        let _ = read_line(&mut client_reader).await;

        send_line(
            &mut client_tx,
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "hyperion_request_approval",
                    "arguments": {}
                }
            }),
        )
        .await;

        let elicit_req = read_line(&mut client_reader).await;
        assert_eq!(
            elicit_req["method"], "elicitation/create",
            "case={case_name}"
        );

        send_line(
            &mut client_tx,
            &json!({
                "jsonrpc": "2.0",
                "id": elicit_req["id"],
                "result": client_result
            }),
        )
        .await;

        let tool_resp = read_line(&mut client_reader).await;
        let payload: Value = serde_json::from_str(
            tool_resp["result"]["content"][0]["text"]
                .as_str()
                .expect("tool text"),
        )
        .expect("tool json");
        assert_eq!(payload["decision"], "deny", "case={case_name}");
        assert_eq!(payload["approved"], false, "case={case_name}");
        assert_eq!(
            payload["resolved_in_control_plane"], true,
            "case={case_name}"
        );

        let outcome = freeze_task.await.expect("join freeze").expect("freeze ok");
        assert!(
            matches!(outcome.resolution, FreezeResolution::Deny { .. }),
            "case={case_name} should fail closed to Deny"
        );

        drop(client_tx);
        server_task.await.expect("join").expect("server ok");
    }
}

#[tokio::test]
async fn mcp_without_elicitation_returns_fallback_and_list_redacts_tokens() {
    let (dir, coordinator, control_url) = spawn_test_control_plane().await;
    let freeze_coord = Arc::clone(&coordinator);
    let freeze_task =
        tokio::spawn(async move { freeze_coord.freeze(sample_freeze_request()).await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let (mut client_tx, server_rx) = tokio::io::duplex(64 * 1024);
    let (server_tx, client_rx) = tokio::io::duplex(64 * 1024);
    let mut client_reader = BufReader::new(client_rx);

    let url_clone = control_url.clone();
    let data_dir = dir.path().to_path_buf();
    let server_task = tokio::spawn(async move {
        run_mcp_server(BufReader::new(server_rx), server_tx, url_clone, data_dir).await
    });

    send_line(
        &mut client_tx,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "minimal-client" }
            }
        }),
    )
    .await;
    let _ = read_line(&mut client_reader).await;

    // 1. hyperion_list_pending should NOT expose capability_path / tokens.
    send_line(
        &mut client_tx,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "hyperion_list_pending", "arguments": {} }
        }),
    )
    .await;
    let list_resp = read_line(&mut client_reader).await;
    let list_text = list_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert!(
        !list_text.contains("token="),
        "must never leak capability tokens"
    );
    let list_json: Value = serde_json::from_str(list_text).expect("json");
    assert_eq!(list_json["pending_count"], 1);
    let esc_id = list_json["pending_escalations"][0]["id"]
        .as_str()
        .expect("esc id")
        .to_owned();

    // 2. hyperion_request_approval returns structured fallback when elicitation is unsupported.
    send_line(
        &mut client_tx,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "hyperion_request_approval",
                "arguments": { "escalation_id": esc_id }
            }
        }),
    )
    .await;
    let req_resp = read_line(&mut client_reader).await;
    let req_json: Value = serde_json::from_str(
        req_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text"),
    )
    .expect("json");
    assert_eq!(req_json["status"], "elicitation_unsupported");
    assert_eq!(req_json["escalation_id"], esc_id);
    assert_eq!(req_json["control_url"], control_url);

    assert!(
        req_json["instructions"]
            .as_str()
            .is_some_and(|t| t.contains("out-of-band") && t.contains("cannot approve")),
        "{req_json}"
    );

    // 3. The removed self-approval tool is rejected and the escalation stays pending.
    send_line(
        &mut client_tx,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "hyperion_resolve_escalation",
                "arguments": { "escalation_id": esc_id, "decision": "approve" }
            }
        }),
    )
    .await;
    let resolve_resp = read_line(&mut client_reader).await;
    assert_eq!(resolve_resp["result"]["isError"], true, "{resolve_resp}");
    assert!(!freeze_task.is_finished(), "escalation must remain pending");

    // 4. Only an out-of-band operator decision resolves it.
    coordinator
        .decide_as_operator(
            &esc_id,
            DecisionRequest {
                action: DecisionAction::Approve,
                edited_headers: None,
                edited_body: None,
                reason: Some("approved out-of-band".to_owned()),
                remember_session: false,
            },
            u64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("clock")
                    .as_millis(),
            )
            .expect("ms"),
        )
        .expect("operator decide");

    let outcome = freeze_task.await.expect("join freeze").expect("freeze ok");
    assert!(matches!(outcome.resolution, FreezeResolution::Approve));

    drop(client_tx);
    server_task.await.expect("join").expect("server ok");
}

#[test]
fn parse_elicitation_decision_is_fail_closed() {
    assert_eq!(
        parse_elicitation_decision(&json!({
            "result": { "action": "accept", "content": { "approve": true } }
        })),
        (true, "accept".to_owned())
    );
    assert_eq!(
        parse_elicitation_decision(&json!({
            "result": { "action": "accept", "content": { "approve": false } }
        })),
        (false, "accept_denied".to_owned())
    );
    assert_eq!(
        parse_elicitation_decision(&json!({
            "result": { "action": "accept", "content": {} }
        })),
        (false, "accept_denied".to_owned())
    );
    assert_eq!(
        parse_elicitation_decision(&json!({ "result": { "action": "decline" } })),
        (false, "decline".to_owned())
    );
    assert_eq!(
        parse_elicitation_decision(&json!({ "error": { "code": -32000, "message": "boom" } })),
        (false, "error".to_owned())
    );
}

#[test]
fn detect_harnesses_uses_env_vars_and_config_dirs() {
    let home = TempDir::new().expect("home");
    let cwd = TempDir::new().expect("cwd");
    fs::create_dir_all(home.path().join(".claude")).expect("mkdir .claude");
    fs::create_dir_all(home.path().join(".t3")).expect("mkdir .t3");

    let mut env = BTreeMap::new();
    env.insert("CODEX_HOME".to_owned(), "/tmp/codex".to_owned());
    env.insert("TERM_PROGRAM".to_owned(), "vscode".to_owned());
    env.insert("TMUX".to_owned(), "/tmp/tmux-1000/default,123,0".to_owned());
    env.insert(
        "HYPRLAND_INSTANCE_SIGNATURE".to_owned(),
        "abc123".to_owned(),
    );

    let detections = detect_harnesses_with(Some(home.path()), cwd.path(), &env);
    assert_eq!(detections.len(), 6);

    let by_kind = |k: HarnessKind| {
        detections
            .iter()
            .find(|d| d.kind == k)
            .expect("kind present")
    };

    assert!(by_kind(HarnessKind::Claude).detected);
    assert!(by_kind(HarnessKind::Codex).detected);
    assert!(!by_kind(HarnessKind::OpenCode).detected);
    assert!(!by_kind(HarnessKind::Cursor).detected);
    assert!(by_kind(HarnessKind::VsCode).detected);
    assert!(by_kind(HarnessKind::T3).detected);
    assert!(by_kind(HarnessKind::T3).notes.contains("tmux"));
    assert!(by_kind(HarnessKind::T3).notes.contains("Hyprland"));
}

#[test]
fn render_adapter_config_covers_all_six_harnesses() {
    let bin = "/usr/local/bin/hyperion";
    let url = "http://127.0.0.1:8788";

    for kind in HarnessKind::ALL {
        let rendered = render_adapter_config(kind, bin, url);
        assert_eq!(rendered.kind, kind);
        assert!(rendered.snippet.contains(bin));
        assert!(rendered.snippet.contains(url));

        match rendered.format {
            ConfigFormat::Json => {
                let parsed: Value = serde_json::from_str(&rendered.snippet)
                    .unwrap_or_else(|e| panic!("invalid JSON for {kind}: {e}"));
                assert!(parsed.is_object());
            }
            ConfigFormat::Toml => {
                let parsed: toml::Table = toml::from_str(&rendered.snippet)
                    .unwrap_or_else(|e| panic!("invalid TOML for {kind}: {e}"));
                assert!(parsed.contains_key("mcp_servers"));
            }
        }
    }

    let claude = render_adapter_config(HarnessKind::Claude, bin, url);
    assert!(claude.extra_config.is_some());
    let codex = render_adapter_config(HarnessKind::Codex, bin, url);
    assert!(codex.extra_config.is_some());
    let t3 = render_adapter_config(HarnessKind::T3, bin, url);
    assert!(t3.notes.contains("boolean"));
}

#[test]
fn install_adapter_preserves_existing_json_keys_and_respects_dry_run() {
    let dir = TempDir::new().expect("tempdir");
    let config_path = dir.path().join(".cursor").join("mcp.json");
    fs::create_dir_all(config_path.parent().expect("parent")).expect("mkdir");
    let initial = json!({
        "theme": "graphite",
        "mcpServers": {
            "other-server": {
                "command": "node",
                "args": ["server.js"]
            }
        }
    });
    fs::write(
        &config_path,
        serde_json::to_string_pretty(&initial).expect("ser"),
    )
    .expect("write initial");

    // Dry-run must NOT mutate the file or create a backup.
    let dry = install_adapter_to_path(
        HarnessKind::Cursor,
        &config_path,
        "/usr/local/bin/hyperion",
        "http://127.0.0.1:8788",
        false,
    )
    .expect("dry run");
    assert!(!dry.applied);
    assert!(dry.backup_path.is_none());
    let still_initial: Value =
        serde_json::from_str(&fs::read_to_string(&config_path).expect("read")).expect("parse");
    assert!(still_initial["mcpServers"].get("hyperion").is_none());

    // Apply merges cleanly, preserves existing keys & sibling servers, and creates .bak.
    let applied = install_adapter_to_path(
        HarnessKind::Cursor,
        &config_path,
        "/usr/local/bin/hyperion",
        "http://127.0.0.1:8788",
        true,
    )
    .expect("apply");
    assert!(applied.applied);
    let backup = applied.backup_path.expect("backup created");
    assert!(backup.exists());

    let merged: Value =
        serde_json::from_str(&fs::read_to_string(&config_path).expect("read merged"))
            .expect("parse merged");
    assert_eq!(merged["theme"], "graphite");
    assert_eq!(merged["mcpServers"]["other-server"]["command"], "node");
    assert_eq!(
        merged["mcpServers"]["hyperion"]["command"],
        "/usr/local/bin/hyperion"
    );
}

#[test]
fn install_adapter_preserves_existing_codex_toml_keys() {
    let dir = TempDir::new().expect("tempdir");
    let config_path = dir.path().join(".codex").join("config.toml");
    fs::create_dir_all(config_path.parent().expect("parent")).expect("mkdir");
    fs::write(
        &config_path,
        "model = \"gpt-5\"\n\n[mcp_servers.existing]\ncommand = \"npx\"\n",
    )
    .expect("write initial");

    let applied = install_adapter_to_path(
        HarnessKind::Codex,
        &config_path,
        "/usr/local/bin/hyperion",
        "http://127.0.0.1:8788",
        true,
    )
    .expect("apply codex");
    assert!(applied.applied);

    let merged: toml::Table =
        toml::from_str(&fs::read_to_string(&config_path).expect("read")).expect("parse toml");
    assert_eq!(merged["model"].as_str(), Some("gpt-5"));
    assert_eq!(
        merged["mcp_servers"]["existing"]["command"].as_str(),
        Some("npx")
    );
    assert_eq!(
        merged["mcp_servers"]["hyperion"]["command"].as_str(),
        Some("/usr/local/bin/hyperion")
    );
}
