//! Lightweight stdio MCP (Model Context Protocol) server for Hyperion (`hyperion mcp`).
//!
//! Speaks newline-delimited JSON-RPC 2.0 over stdin/stdout (or any `AsyncBufRead` + `AsyncWrite`
//! pair for in-process testing) and bridges Hyperion's Freeze-and-Escalate control plane to any
//! MCP-capable AI harness (T3 Code, Claude Code, Cursor, VS Code, Codex CLI, OpenCode) using
//! native `elicitation/create` prompts.

use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use hyperion_core::{
    AuditFeedResponse, DEFAULT_CONTROL_ADDR, DecisionAction, DecisionRequest, DecisionResponse,
    EscalationSummary,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// Default MCP protocol version advertised by Hyperion.
pub const MCP_PROTOCOL_VERSION: &str = "2025-06-18";

const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
const CONTROL_HTTP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONTROL_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_JSONRPC_LINE_BYTES: usize = 1024 * 1024;

/// Default Hyperion localhost control-plane URL (`http://127.0.0.1:8788`).
pub fn default_control_url() -> String {
    format!("http://{DEFAULT_CONTROL_ADDR}")
}

/// Runs the Hyperion MCP server over process stdin/stdout.
pub async fn run_stdio_mcp_server(control_url: String) -> Result<()> {
    let reader = tokio::io::BufReader::new(tokio::io::stdin());
    let writer = tokio::io::stdout();
    run_mcp_server(reader, writer, control_url).await
}

/// Runs the Hyperion MCP JSON-RPC 2.0 server over arbitrary async streams.
///
/// Generic over `AsyncBufRead + Unpin` and `AsyncWrite + Unpin` so integration tests can drive
/// the full server (including bidirectional `elicitation/create`) over `tokio::io::duplex`.
pub async fn run_mcp_server<R, W>(mut reader: R, mut writer: W, control_url: String) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut server = McpServerState::new(control_url);
    let mut line = String::new();

    loop {
        line.clear();
        let bytes_read = read_bounded_line(&mut reader, &mut line, MAX_JSONRPC_LINE_BYTES).await?;
        if bytes_read == 0 {
            break;
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(val) => val,
            Err(err) => {
                let resp = jsonrpc_error(Value::Null, -32700, format!("parse error: {err}"));
                write_json_line(&mut writer, &resp).await?;
                continue;
            }
        };

        if let Some(response) = server
            .handle_message(&msg, &mut reader, &mut writer)
            .await?
        {
            write_json_line(&mut writer, &response).await?;
        }
    }

    Ok(())
}

#[derive(Debug, Default)]
struct ClientCapabilities {
    client_name: Option<String>,
    supports_elicitation: bool,
    supports_elicitation_form: bool,
    supports_elicitation_url: bool,
}

impl ClientCapabilities {
    fn is_t3_client(&self) -> bool {
        self.client_name
            .as_deref()
            .is_some_and(|name| name.to_ascii_lowercase().contains("t3"))
    }
}

struct McpServerState {
    control: ControlPlaneClient,
    client: ClientCapabilities,
    initialized: bool,
    next_request_id: u64,
}

impl McpServerState {
    fn new(control_url: String) -> Self {
        Self {
            control: ControlPlaneClient::new(control_url),
            client: ClientCapabilities::default(),
            initialized: false,
            next_request_id: 1,
        }
    }

    async fn handle_message<R, W>(
        &mut self,
        msg: &Value,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<Option<Value>>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let id = msg.get("id").cloned();
        let Some(method) = msg.get("method").and_then(Value::as_str) else {
            // Ignore stray responses or malformed notifications with no method.
            if let Some(req_id) = id {
                return Ok(Some(jsonrpc_error(
                    req_id,
                    -32600,
                    "invalid request: missing method".to_owned(),
                )));
            }
            return Ok(None);
        };

        let params = msg.get("params").cloned().unwrap_or(Value::Null);

        match method {
            "initialize" => {
                let result = self.handle_initialize(&params);
                Ok(id.map(|req_id| jsonrpc_result(req_id, result)))
            }
            "notifications/initialized" | "notifications/cancelled" => {
                if method == "notifications/initialized" {
                    self.initialized = true;
                }
                // JSON-RPC notifications MUST NOT receive a response.
                Ok(None)
            }
            "ping" => Ok(id.map(|req_id| jsonrpc_result(req_id, json!({})))),
            "tools/list" => {
                let result = self.handle_tools_list();
                Ok(id.map(|req_id| jsonrpc_result(req_id, result)))
            }
            "tools/call" => {
                let result = self.handle_tools_call(&params, reader, writer).await?;
                Ok(id.map(|req_id| jsonrpc_result(req_id, result)))
            }
            other => Ok(id
                .map(|req_id| jsonrpc_error(req_id, -32601, format!("method not found: {other}")))),
        }
    }

    fn handle_initialize(&mut self, params: &Value) -> Value {
        let requested_version = params
            .get("protocolVersion")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty());

        let negotiated_version = match requested_version {
            Some(v) if SUPPORTED_PROTOCOL_VERSIONS.contains(&v) => v.to_owned(),
            Some(v) if v.starts_with("2025-") || v.starts_with("2026-") => v.to_owned(),
            _ => MCP_PROTOCOL_VERSION.to_owned(),
        };

        self.client.client_name = params
            .get("clientInfo")
            .and_then(|info| info.get("name"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);

        if let Some(elicit) = params
            .get("capabilities")
            .and_then(|caps| caps.get("elicitation"))
        {
            if let Some(obj) = elicit.as_object() {
                self.client.supports_elicitation = true;
                let has_explicit_modes = obj.contains_key("form") || obj.contains_key("url");
                self.client.supports_elicitation_form =
                    !has_explicit_modes || obj.get("form").is_some_and(|v| !v.is_null());
                self.client.supports_elicitation_url = obj.get("url").is_some_and(|v| !v.is_null());
            } else if elicit.as_bool() == Some(true) {
                self.client.supports_elicitation = true;
                self.client.supports_elicitation_form = true;
                self.client.supports_elicitation_url = false;
            }
        }

        json!({
            "protocolVersion": negotiated_version,
            "capabilities": {
                "tools": {
                    "listChanged": false
                }
            },
            "serverInfo": {
                "name": "hyperion",
                "version": env!("CARGO_PKG_VERSION")
            }
        })
    }

    fn handle_tools_list(&self) -> Value {
        json!({
            "tools": [
                {
                    "name": "hyperion_list_pending",
                    "description": "List currently pending/frozen outbound request escalations from the running Hyperion control plane.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {},
                        "additionalProperties": false
                    }
                },
                {
                    "name": "hyperion_request_approval",
                    "description": "Prompt the human operator for approval of a pending Hyperion escalation (or described outbound request) using the host harness's native MCP elicitation UI.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "escalation_id": {
                                "type": "string",
                                "description": "Optional escalation ID. Defaults to the newest pending escalation."
                            },
                            "method": {
                                "type": "string",
                                "description": "HTTP method (used when describing a request not yet parked in the control plane)."
                            },
                            "host": {
                                "type": "string",
                                "description": "Target hostname (used when describing a request not yet parked in the control plane)."
                            },
                            "path": {
                                "type": "string",
                                "description": "Target request path (used when describing a request not yet parked in the control plane)."
                            },
                            "summary": {
                                "type": "string",
                                "description": "Optional human-readable summary of the outbound request."
                            }
                        }
                    }
                },
                {
                    "name": "hyperion_resolve_escalation",
                    "description": "Approve or deny a pending Hyperion escalation against the local Hyperion control plane.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "escalation_id": {
                                "type": "string",
                                "description": "ID of the pending escalation to resolve."
                            },
                            "decision": {
                                "type": "string",
                                "enum": ["approve", "deny"],
                                "description": "Decision to submit to Hyperion ('approve' or 'deny')."
                            },
                            "reason": {
                                "type": "string",
                                "description": "Optional reason recorded in the Hyperion audit ledger."
                            },
                            "remember_session": {
                                "type": "boolean",
                                "description": "When true with decision='approve', allow matching method + host + path for the rest of this Hyperion session."
                            }
                        },
                        "required": ["escalation_id", "decision"]
                    }
                }
            ]
        })
    }

    async fn handle_tools_call<R, W>(
        &mut self,
        params: &Value,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<Value>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
            return Ok(tool_error("missing tool name in tools/call params"));
        };
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        match tool_name {
            "hyperion_list_pending" => Ok(self.tool_list_pending().await),
            "hyperion_request_approval" => self.tool_request_approval(&args, reader, writer).await,
            "hyperion_resolve_escalation" => Ok(self.tool_resolve_escalation(&args).await),
            unknown => Ok(tool_error(&format!("unknown tool: {unknown}"))),
        }
    }

    async fn tool_list_pending(&self) -> Value {
        match self.control.list_pending().await {
            Ok(pending) => {
                let sanitized: Vec<PublicEscalationSummary> = pending
                    .into_iter()
                    .map(PublicEscalationSummary::from)
                    .collect();
                tool_json(json!({
                    "control_url": self.control.base_url(),
                    "pending_count": sanitized.len(),
                    "pending_escalations": sanitized
                }))
            }
            Err(err) => tool_error(&format!(
                "failed to query Hyperion control plane at {}: {err}",
                self.control.base_url()
            )),
        }
    }

    async fn tool_request_approval<R, W>(
        &mut self,
        args: &Value,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<Value>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let requested_id = args
            .get("escalation_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let fallback_method = args.get("method").and_then(Value::as_str);
        let fallback_host = args.get("host").and_then(Value::as_str);
        let fallback_path = args.get("path").and_then(Value::as_str);
        let fallback_summary = args.get("summary").and_then(Value::as_str);

        let has_manual_target = fallback_method.is_some()
            || fallback_host.is_some()
            || fallback_path.is_some()
            || fallback_summary.is_some();

        // Try to resolve a real pending escalation from the control plane when an ID is
        // specified or when no manual request description was supplied.
        let matched_escalation: Option<EscalationSummary> = match self.control.list_pending().await
        {
            Ok(pending) => {
                if let Some(id) = requested_id {
                    match pending.into_iter().find(|e| e.id == id) {
                        Some(found) => Some(found),
                        None if !has_manual_target => {
                            return Ok(tool_error(&format!(
                                "pending escalation '{id}' not found at {}",
                                self.control.base_url()
                            )));
                        }
                        None => None,
                    }
                } else {
                    pending.into_iter().max_by_key(|e| e.created_at_ms)
                }
            }
            Err(err) => {
                if has_manual_target {
                    None
                } else {
                    return Ok(tool_error(&format!(
                        "failed to query Hyperion control plane at {}: {err}",
                        self.control.base_url()
                    )));
                }
            }
        };

        if matched_escalation.is_none() && !has_manual_target {
            return Ok(tool_json(json!({
                "status": "no_pending_escalations",
                "message": "There are no pending Hyperion escalations awaiting approval.",
                "control_url": self.control.base_url()
            })));
        }

        let prompt_message = format_approval_prompt(
            matched_escalation.as_ref(),
            fallback_method,
            fallback_host,
            fallback_path,
            fallback_summary,
        );

        let escalation_id = matched_escalation
            .as_ref()
            .map(|e| e.id.clone())
            .or_else(|| requested_id.map(ToOwned::to_owned));

        if !self.client.supports_elicitation {
            return Ok(tool_json(json!({
                "status": "elicitation_unsupported",
                "native_prompt_required": true,
                "escalation_id": escalation_id,
                "control_url": self.control.base_url(),
                "summary": prompt_message,
                "options": ["Approve once", "Allow for this session", "Deny"],
                "instructions": "Ask the user directly using your host's native composer/question tool (e.g. ask_question), then call `hyperion_resolve_escalation` with their decision (set remember_session=true if they chose 'Allow for this session'). Do NOT open external browser windows."
            })));
        }

        // Send server-to-client `elicitation/create` with the minimal boolean schema.
        // Using a minimal boolean schema ensures compatibility with T3 Code (which auto-declines
        // complex value-seeking schemas) and renders cleanly across all MCP harnesses.
        let requested_schema = minimal_approval_schema(self.client.is_t3_client());
        let elicit_response = self
            .send_elicitation_create(reader, writer, &prompt_message, requested_schema)
            .await?;

        let (approved, elicit_action) = parse_elicitation_decision(&elicit_response);
        let client_label = self.client.client_name.as_deref().unwrap_or("mcp-client");

        // Some ACP clients (such as Antigravity inside T3 Code) advertise elicitation support
        // but silently return `cancel` without displaying a UI card. Leave the escalation pending
        // so the agent can immediately prompt the user via its native composer/question tool and
        // resolve via `hyperion_resolve_escalation`.
        if elicit_action == "cancel" && client_label.to_ascii_lowercase().contains("antigravity") {
            return Ok(tool_json(json!({
                "status": "native_prompt_required",
                "native_prompt_required": true,
                "escalation_id": escalation_id,
                "elicitation_action": elicit_action,
                "client": client_label,
                "summary": prompt_message,
                "options": ["Approve once", "Allow for this session", "Deny"],
                "resolved_in_control_plane": false,
                "instructions": "This client did not render MCP elicitation natively. Prompt the user immediately with your native composer/question tool (`ask_question`), then call `hyperion_resolve_escalation` with their decision."
            })));
        }

        let decision_str = if approved { "approve" } else { "deny" };
        let reason =
            format!("{decision_str} via MCP elicitation ({client_label}, action={elicit_action})");

        let mut control_resolution: Option<Value> = None;
        let mut control_error: Option<String> = None;

        if let Some(esc) = matched_escalation.as_ref() {
            match resolve_escalation_with_client(
                &self.control,
                esc,
                if approved {
                    DecisionAction::Approve
                } else {
                    DecisionAction::Deny
                },
                Some(reason),
                false,
            )
            .await
            {
                Ok(resp) => {
                    control_resolution = Some(json!({
                        "id": resp.id,
                        "status": resp.status,
                        "decided_at_ms": resp.decided_at_ms
                    }));
                }
                Err(err) => {
                    control_error = Some(err.to_string());
                }
            }
        }

        if let Some(err) = control_error {
            return Ok(tool_error(&format!(
                "elicitation decided '{decision_str}' (action={elicit_action}), but failed to submit to Hyperion control plane: {err}"
            )));
        }

        Ok(tool_json(json!({
            "escalation_id": escalation_id,
            "decision": decision_str,
            "approved": approved,
            "elicitation_action": elicit_action,
            "client": client_label,
            "resolved_in_control_plane": control_resolution.is_some(),
            "control_plane_response": control_resolution
        })))
    }

    async fn tool_resolve_escalation(&self, args: &Value) -> Value {
        let Some(escalation_id) = args
            .get("escalation_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return tool_error("missing required argument 'escalation_id'");
        };

        let decision = match args.get("decision").and_then(Value::as_str) {
            Some("approve") => DecisionAction::Approve,
            Some("deny") => DecisionAction::Deny,
            Some(other) => {
                return tool_error(&format!(
                    "invalid decision '{other}': expected 'approve' or 'deny'"
                ));
            }
            None => return tool_error("missing required argument 'decision'"),
        };

        let reason = args
            .get("reason")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let remember_session = args
            .get("remember_session")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let pending = match self.control.list_pending().await {
            Ok(list) => list,
            Err(err) => {
                return tool_error(&format!(
                    "failed to query Hyperion control plane at {}: {err}",
                    self.control.base_url()
                ));
            }
        };

        let Some(esc) = pending.into_iter().find(|e| e.id == escalation_id) else {
            return tool_error(&format!(
                "pending escalation '{escalation_id}' not found at {}",
                self.control.base_url()
            ));
        };

        match resolve_escalation_with_client(
            &self.control,
            &esc,
            decision,
            reason,
            remember_session,
        )
        .await
        {
            Ok(resp) => tool_json(json!({
                "id": resp.id,
                "status": resp.status,
                "decided_at_ms": resp.decided_at_ms
            })),
            Err(err) => tool_error(&format!("failed to resolve escalation: {err}")),
        }
    }

    async fn send_elicitation_create<R, W>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
        message: &str,
        requested_schema: Value,
    ) -> Result<Value>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let req_id = format!("hyperion-elicit-{}", self.next_request_id);
        self.next_request_id = self.next_request_id.saturating_add(1);

        let request = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "elicitation/create",
            "params": {
                "message": message,
                "requestedSchema": requested_schema
            }
        });
        write_json_line(writer, &request).await?;

        let mut line = String::new();
        loop {
            line.clear();
            let bytes_read = read_bounded_line(reader, &mut line, MAX_JSONRPC_LINE_BYTES).await?;
            if bytes_read == 0 {
                // Fail closed if the client disconnects while an elicitation is in flight.
                return Ok(json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": { "action": "cancel" }
                }));
            }

            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let Ok(incoming) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };

            // Check if this is the matching JSON-RPC response to our elicitation request.
            let is_matching_id = incoming
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| id == req_id);
            let is_response = incoming.get("result").is_some() || incoming.get("error").is_some();

            if is_matching_id && is_response {
                return Ok(incoming);
            }

            // Keep the connection alive if the client pings while waiting on human input.
            if incoming.get("method").and_then(Value::as_str) == Some("ping")
                && let Some(ping_id) = incoming.get("id").cloned()
            {
                write_json_line(writer, &jsonrpc_result(ping_id, json!({}))).await?;
            }
        }
    }
}

/// Returns the minimal boolean confirmation schema for MCP `elicitation/create`.
///
/// T3 Code auto-declines complex value-seeking schemas, and a single boolean confirmation
/// field is the cleanest universal approval prompt across all MCP hosts.
pub fn minimal_approval_schema(_is_t3: bool) -> Value {
    json!({
        "type": "object",
        "properties": {
            "approve": {
                "type": "boolean",
                "title": "Approve this outbound request?"
            }
        },
        "required": ["approve"]
    })
}

/// Evaluates an MCP `elicitation/create` JSON-RPC response fail-closed.
///
/// Returns `(true, "accept")` ONLY when `result.action == "accept"` AND
/// `result.content.approve == true`. Every other outcome (`decline`, `cancel`, `approve: false`,
/// missing field, or JSON-RPC error) returns `(false, reason)`.
pub fn parse_elicitation_decision(response: &Value) -> (bool, String) {
    if response.get("error").is_some() {
        return (false, "error".to_owned());
    }

    let Some(result) = response.get("result") else {
        return (false, "missing_result".to_owned());
    };

    let action = result
        .get("action")
        .and_then(Value::as_str)
        .unwrap_or("unknown");

    if action == "accept" {
        let approved = result
            .get("content")
            .and_then(|c| c.get("approve"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if approved {
            (true, "accept".to_owned())
        } else {
            (false, "accept_denied".to_owned())
        }
    } else {
        (false, action.to_owned())
    }
}

fn format_approval_prompt(
    esc: Option<&EscalationSummary>,
    method: Option<&str>,
    host: Option<&str>,
    path: Option<&str>,
    summary: Option<&str>,
) -> String {
    if let Some(esc) = esc {
        let mut msg = format!(
            "Hyperion paused an outbound request: {} https://{}{}",
            esc.method, esc.host, esc.path
        );
        if let Some(desc) = esc.rule_description.as_deref()
            && !desc.is_empty()
        {
            msg.push_str(&format!("\nPolicy rule: {desc}"));
        } else if let Some(rule_id) = esc.rule_id.as_deref() {
            msg.push_str(&format!("\nPolicy rule: {rule_id}"));
        }
        if !esc.ghost_placeholders.is_empty() {
            msg.push_str(&format!(
                "\nGhost credentials: {}",
                esc.ghost_placeholders.join(", ")
            ));
        }
        msg.push_str(&format!("\nEscalation ID: {}", esc.id));
        msg
    } else {
        let method = method.unwrap_or("REQUEST");
        let host = host.unwrap_or("<unknown-host>");
        let path = path.unwrap_or("/");
        let mut msg = format!("Hyperion approval requested: {method} https://{host}{path}");
        if let Some(s) = summary
            && !s.is_empty()
        {
            msg.push_str(&format!("\nSummary: {s}"));
        }
        msg
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PublicEscalationSummary {
    id: String,
    created_at_ms: u64,
    expires_at_ms: u64,
    method: String,
    host: String,
    path: String,
    rule_id: Option<String>,
    rule_description: Option<String>,
    ghost_placeholders: Vec<String>,
    status: hyperion_core::EscalationStatus,
}

impl From<EscalationSummary> for PublicEscalationSummary {
    fn from(esc: EscalationSummary) -> Self {
        Self {
            id: esc.id,
            created_at_ms: esc.created_at_ms,
            expires_at_ms: esc.expires_at_ms,
            method: esc.method,
            host: esc.host,
            path: esc.path,
            rule_id: esc.rule_id,
            rule_description: esc.rule_description,
            ghost_placeholders: esc.ghost_placeholders,
            status: esc.status,
        }
    }
}

fn jsonrpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: Value, code: i64, message: String) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

fn tool_json(payload: Value) -> Value {
    let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "isError": false
    })
}

fn tool_error(message: &str) -> Value {
    json!({
        "content": [
            {
                "type": "text",
                "text": message
            }
        ],
        "isError": true
    })
}

async fn write_json_line<W: AsyncWrite + Unpin>(writer: &mut W, value: &Value) -> Result<()> {
    let mut bytes = serde_json::to_vec(value).context("failed to serialize JSON-RPC message")?;
    bytes.push(b'\n');
    writer
        .write_all(&bytes)
        .await
        .context("failed to write JSON-RPC message")?;
    writer
        .flush()
        .await
        .context("failed to flush JSON-RPC writer")?;
    Ok(())
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut String,
    max_bytes: usize,
) -> Result<usize> {
    let mut total = 0usize;
    loop {
        let buf = reader
            .fill_buf()
            .await
            .context("failed to read from MCP input stream")?;
        if buf.is_empty() {
            return Ok(total);
        }

        let newline_pos = buf.iter().position(|&b| b == b'\n');
        let consume_len = match newline_pos {
            Some(pos) => pos + 1,
            None => buf.len(),
        };

        if total.saturating_add(consume_len) > max_bytes {
            bail!("incoming JSON-RPC line exceeds maximum size of {max_bytes} bytes");
        }

        let chunk = std::str::from_utf8(&buf[..consume_len])
            .context("incoming JSON-RPC line is not valid UTF-8")?;
        out.push_str(chunk);
        total += consume_len;
        reader.consume(consume_len);

        if newline_pos.is_some() {
            return Ok(total);
        }
    }
}

fn extract_capability_token(capability_path: &str) -> Option<&str> {
    let query = capability_path.split_once('?')?.1;
    for pair in query.split('&') {
        if let Some(val) = pair.strip_prefix("token=") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn validate_escalation_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.contains('/')
        || id.contains('\\')
        || id.contains('?')
        || id.contains('#')
        || id.contains("..")
        || id.chars().any(char::is_whitespace)
    {
        bail!("invalid escalation ID");
    }
    Ok(())
}

async fn resolve_escalation_with_client(
    client: &ControlPlaneClient,
    esc: &EscalationSummary,
    action: DecisionAction,
    reason: Option<String>,
    remember_session: bool,
) -> Result<DecisionResponse> {
    validate_escalation_id(&esc.id)?;
    let cap_path = esc
        .capability_path
        .as_deref()
        .ok_or_else(|| anyhow!("escalation '{}' has no capability token available", esc.id))?;
    let token = extract_capability_token(cap_path)
        .ok_or_else(|| anyhow!("escalation '{}' has malformed capability path", esc.id))?;

    let req = DecisionRequest {
        action,
        edited_headers: None,
        edited_body: None,
        reason,
        remember_session,
    };
    client.decide(&esc.id, token, &req).await
}

/// Minimal HTTP/1.1 client for talking to the local Hyperion control plane.
#[derive(Debug, Clone)]
struct ControlPlaneClient {
    base_url: String,
}

impl ControlPlaneClient {
    fn new(base_url: String) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_owned(),
        }
    }

    fn base_url(&self) -> &str {
        &self.base_url
    }

    async fn list_pending(&self) -> Result<Vec<EscalationSummary>> {
        let body = self
            .http_request("GET", "/api/audit?limit=1", None, None)
            .await?;
        let feed: AuditFeedResponse =
            serde_json::from_slice(&body).context("invalid JSON from /api/audit")?;
        Ok(feed.pending_escalations)
    }

    async fn decide(
        &self,
        escalation_id: &str,
        token: &str,
        decision: &DecisionRequest,
    ) -> Result<DecisionResponse> {
        validate_escalation_id(escalation_id)?;
        let payload =
            serde_json::to_vec(decision).context("failed to serialize decision request")?;
        let path = format!("/api/escalations/{escalation_id}/decide");
        let body = self
            .http_request("POST", &path, Some(token), Some(&payload))
            .await?;
        let resp: DecisionResponse =
            serde_json::from_slice(&body).context("invalid JSON from /api/escalations/decide")?;
        Ok(resp)
    }

    async fn http_request(
        &self,
        method: &str,
        path: &str,
        bearer_token: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let (host_header, connect_addr, base_path) = parse_http_base_url(&self.base_url)?;
        let full_path = if base_path.is_empty() {
            path.to_owned()
        } else {
            format!("{base_path}{path}")
        };

        let mut stream =
            tokio::time::timeout(CONTROL_HTTP_TIMEOUT, TcpStream::connect(&connect_addr))
                .await
                .context("timed out connecting to Hyperion control plane")?
                .with_context(|| format!("could not connect to {connect_addr}"))?;

        let mut req_buf = String::with_capacity(256);
        req_buf.push_str(&format!("{method} {full_path} HTTP/1.1\r\n"));
        req_buf.push_str(&format!("Host: {host_header}\r\n"));
        req_buf.push_str("Accept: application/json\r\n");
        req_buf.push_str("Connection: close\r\n");
        if let Some(token) = bearer_token {
            req_buf.push_str(&format!("Authorization: Bearer {token}\r\n"));
        }
        if let Some(bytes) = body {
            req_buf.push_str("Content-Type: application/json\r\n");
            req_buf.push_str(&format!("Content-Length: {}\r\n", bytes.len()));
        }
        req_buf.push_str("\r\n");

        tokio::time::timeout(CONTROL_HTTP_TIMEOUT, async {
            stream.write_all(req_buf.as_bytes()).await?;
            if let Some(bytes) = body {
                stream.write_all(bytes).await?;
            }
            stream.flush().await?;

            let mut raw = Vec::new();
            let mut limited = stream.take((MAX_CONTROL_RESPONSE_BYTES + 1) as u64);
            limited.read_to_end(&mut raw).await?;
            Ok::<Vec<u8>, std::io::Error>(raw)
        })
        .await
        .context("timed out waiting for Hyperion control plane response")?
        .context("I/O error communicating with Hyperion control plane")
        .and_then(|raw| parse_http_response(&raw))
    }
}

fn parse_http_base_url(base_url: &str) -> Result<(String, String, String)> {
    let rest = base_url
        .strip_prefix("http://")
        .ok_or_else(|| anyhow!("control URL must use http:// scheme"))?;

    let (authority, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/').to_owned()),
        None => (rest, String::new()),
    };

    if authority.is_empty() || authority.contains('@') {
        bail!("invalid control URL authority");
    }

    let connect_addr = if authority.starts_with('[') {
        if authority.contains("]:") {
            authority.to_owned()
        } else {
            format!("{authority}:80")
        }
    } else if authority.contains(':') {
        authority.to_owned()
    } else {
        format!("{authority}:80")
    };

    Ok((authority.to_owned(), connect_addr, base_path))
}

fn parse_http_response(raw: &[u8]) -> Result<Vec<u8>> {
    if raw.len() > MAX_CONTROL_RESPONSE_BYTES {
        bail!("control plane response exceeded maximum allowed size");
    }

    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("malformed HTTP response from control plane"))?;

    let header_text =
        std::str::from_utf8(&raw[..header_end]).context("invalid UTF-8 in HTTP headers")?;
    let mut lines = header_text.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| anyhow!("empty HTTP response from control plane"))?;
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow!("invalid HTTP status line: {status_line}"))?;

    let mut is_chunked = false;
    for line in lines {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("transfer-encoding")
            && val.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        }
    }

    let raw_body = &raw[header_end + 4..];
    let body = if is_chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };

    if !(200..300).contains(&status_code) {
        let detail = String::from_utf8_lossy(&body);
        bail!(
            "control plane returned HTTP {status_code}: {}",
            detail.trim()
        );
    }

    Ok(body)
}

fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") else {
            bail!("malformed chunked HTTP response");
        };
        let size_str = std::str::from_utf8(&input[..crlf])
            .context("invalid chunk size")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_str, 16)
            .with_context(|| format!("invalid hex chunk size '{size_str}'"))?;
        input = &input[crlf + 2..];
        if chunk_len == 0 {
            break;
        }
        if input.len() < chunk_len + 2 {
            bail!("truncated chunked HTTP response");
        }
        out.extend_from_slice(&input[..chunk_len]);
        input = &input[chunk_len + 2..];
    }
    Ok(out)
}
