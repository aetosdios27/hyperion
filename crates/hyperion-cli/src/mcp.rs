//! Lightweight stdio MCP (Model Context Protocol) server for Hyperion (`hyperion mcp`).
//!
//! Speaks newline-delimited JSON-RPC 2.0 over stdin/stdout (or any `AsyncBufRead` + `AsyncWrite`
//! pair for in-process testing) and bridges Hyperion's Freeze-and-Escalate control plane to any
//! MCP-capable AI harness (T3 Code, Claude Code, Cursor, VS Code, Codex CLI, OpenCode).
//!
//! # Zero-decide invariant
//!
//! The MCP client pipe and the agent harness are inside Hyperion's untrusted zone: a compromised
//! client, a rogue local script speaking JSON-RPC, or a headless harness that auto-accepts
//! elicitations could forge any answer. This server therefore has **no** code path that decides
//! an escalation. It can only list pending escalations and point the agent at the out-of-band
//! approval surfaces (`hyp prompt`, the dashboard, Slack/webhook), which already received the
//! escalation when the proxy froze the request. Any agent-supplied text it echoes back is
//! sanitized, length-capped, and labeled as untrusted agent context.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use hyperion_core::{
    AuditFeedResponse, DEFAULT_CONTROL_ADDR, EscalationSummary, MAX_AGENT_CONTEXT_CHARS,
    UNTRUSTED_AGENT_CONTEXT_LABEL, sanitize_untrusted_line,
};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// Default MCP protocol version advertised by Hyperion.
pub const MCP_PROTOCOL_VERSION: &str = "2025-06-18";

const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
const CONTROL_HTTP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONTROL_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_JSONRPC_LINE_BYTES: usize = 1024 * 1024;

const OUT_OF_BAND_INSTRUCTIONS: &str = "Hyperion paused this request and already notified the operator out-of-band. Ask the user to approve or deny it in the Hyperion terminal popup (`hyp prompt`), the Hyperion dashboard, or Slack/webhook. No MCP tool can approve it, and you must not retry the request until the user has decided.";

/// Default Hyperion localhost control-plane URL (`http://127.0.0.1:8788`).
pub fn default_control_url() -> String {
    format!("http://{DEFAULT_CONTROL_ADDR}")
}

/// Runs the Hyperion MCP server over process stdin/stdout.
///
/// `data_dir` is where the running daemon's `control.token` operator token is read from.
pub async fn run_stdio_mcp_server(control_url: String, data_dir: PathBuf) -> Result<()> {
    let reader = tokio::io::BufReader::new(tokio::io::stdin());
    let writer = tokio::io::stdout();
    run_mcp_server(reader, writer, control_url, data_dir).await
}

/// Runs the Hyperion MCP JSON-RPC 2.0 server over arbitrary async streams.
///
/// Generic over `AsyncBufRead + Unpin` and `AsyncWrite + Unpin` so integration tests can drive
/// the full server over `tokio::io::duplex`.
pub async fn run_mcp_server<R, W>(
    mut reader: R,
    mut writer: W,
    control_url: String,
    data_dir: PathBuf,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut server = McpServerState::new(control_url, data_dir);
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

        if let Some(response) = server.handle_message(&msg).await {
            write_json_line(&mut writer, &response).await?;
        }
    }

    Ok(())
}

struct McpServerState {
    control: ControlPlaneClient,
    initialized: bool,
}

impl McpServerState {
    fn new(control_url: String, data_dir: PathBuf) -> Self {
        Self {
            control: ControlPlaneClient::new(control_url, data_dir),
            initialized: false,
        }
    }

    async fn handle_message(&mut self, msg: &Value) -> Option<Value> {
        let id = msg.get("id").cloned();
        let Some(method) = msg.get("method").and_then(Value::as_str) else {
            // Ignore stray responses or malformed notifications with no method.
            if let Some(req_id) = id {
                return Some(jsonrpc_error(
                    req_id,
                    -32600,
                    "invalid request: missing method".to_owned(),
                ));
            }
            return None;
        };

        let params = msg.get("params").cloned().unwrap_or(Value::Null);

        match method {
            "initialize" => {
                let result = self.handle_initialize(&params);
                id.map(|req_id| jsonrpc_result(req_id, result))
            }
            "notifications/initialized" | "notifications/cancelled" => {
                if method == "notifications/initialized" {
                    self.initialized = true;
                }
                // JSON-RPC notifications MUST NOT receive a response.
                None
            }
            "ping" => id.map(|req_id| jsonrpc_result(req_id, json!({}))),
            "tools/list" => {
                let result = self.handle_tools_list();
                id.map(|req_id| jsonrpc_result(req_id, result))
            }
            "tools/call" => {
                let result = self.handle_tools_call(&params).await;
                id.map(|req_id| jsonrpc_result(req_id, result))
            }
            other => {
                id.map(|req_id| jsonrpc_error(req_id, -32601, format!("method not found: {other}")))
            }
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
                    "description": "Notify-only: report the pending Hyperion escalation (newest, or by ID) and where the human operator approves it out-of-band (`hyp prompt`, dashboard, Slack/webhook). This tool cannot approve, deny, or edit anything.",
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
                                "description": "Optional summary of the outbound request. Treated as untrusted agent context: sanitized and capped, never an approval signal."
                            },
                            "reason": {
                                "type": "string",
                                "description": "Optional reason the request is needed. Treated as untrusted agent context: sanitized and capped, never an approval signal."
                            }
                        },
                        "additionalProperties": false
                    }
                }
            ]
        })
    }

    async fn handle_tools_call(&self, params: &Value) -> Value {
        let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
            return tool_error("missing tool name in tools/call params");
        };
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        match tool_name {
            "hyperion_list_pending" => self.tool_list_pending().await,
            "hyperion_request_approval" => self.tool_request_approval(&args).await,
            unknown => tool_error(&format!(
                "unknown tool: {}",
                sanitize_untrusted_line(unknown, 64)
            )),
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

    /// Notify-only. Looks up the pending escalation and returns where the operator approves it.
    /// There is deliberately no path from here to `/decide` (see the module-level invariant).
    async fn tool_request_approval(&self, args: &Value) -> Value {
        let requested_id = args
            .get("escalation_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let agent_context = AgentContext::from_args(args);

        let pending = match self.control.list_pending().await {
            Ok(pending) => pending,
            Err(err) => {
                return tool_error(&format!(
                    "failed to query Hyperion control plane at {}: {err}",
                    self.control.base_url()
                ));
            }
        };

        let matched = match requested_id {
            Some(id) => match pending.into_iter().find(|e| e.id == id) {
                Some(found) => Some(found),
                None => {
                    return tool_json(json!({
                        "status": "escalation_not_pending",
                        "message": "That escalation is not pending (it may already have been decided or expired).",
                        "untrusted_agent_context": agent_context,
                        "control_url": self.control.base_url()
                    }));
                }
            },
            None => pending.into_iter().max_by_key(|e| e.created_at_ms),
        };

        let Some(esc) = matched else {
            return tool_json(json!({
                "status": "no_pending_escalations",
                "message": "No Hyperion escalation is pending. If an outbound request matches a policy rule, Hyperion pauses it when it is sent and notifies the operator out-of-band; there is nothing to approve from here.",
                "untrusted_agent_context": agent_context,
                "control_url": self.control.base_url()
            }));
        };

        tool_json(json!({
            "status": "approval_required_out_of_band",
            "escalation_id": esc.id,
            "summary": format_approval_prompt(&esc),
            "escalation": PublicEscalationSummary::from(esc),
            "untrusted_agent_context": agent_context,
            "can_approve_via_mcp": false,
            "approval_channels": ["hyp prompt", "dashboard", "slack/webhook"],
            "instructions": OUT_OF_BAND_INSTRUCTIONS,
            "control_url": self.control.base_url()
        }))
    }
}

/// Agent-supplied description of a request. Untrusted: every field is stripped of terminal
/// escapes and control characters, collapsed to one line, capped, and carries an explicit label.
#[derive(Debug, Serialize)]
struct AgentContext {
    label: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

impl AgentContext {
    fn from_args(args: &Value) -> Option<Self> {
        let field = |key: &str, max: usize| {
            args.get(key)
                .and_then(Value::as_str)
                .map(|v| sanitize_untrusted_line(v, max))
                .filter(|v| !v.is_empty())
        };
        let ctx = Self {
            label: UNTRUSTED_AGENT_CONTEXT_LABEL,
            method: field("method", 16),
            host: field("host", 253),
            path: field("path", 512),
            summary: field("summary", MAX_AGENT_CONTEXT_CHARS),
            reason: field("reason", MAX_AGENT_CONTEXT_CHARS),
        };
        let any = ctx.method.is_some()
            || ctx.host.is_some()
            || ctx.path.is_some()
            || ctx.summary.is_some()
            || ctx.reason.is_some();
        any.then_some(ctx)
    }
}

/// One-line-per-field summary of a parked escalation. Method/host/path originate from the agent's
/// request, so they are sanitized like any other untrusted text.
fn format_approval_prompt(esc: &EscalationSummary) -> String {
    let clean = |v: &str, max: usize| sanitize_untrusted_line(v, max);
    let mut msg = format!(
        "Hyperion paused an outbound request ({UNTRUSTED_AGENT_CONTEXT_LABEL}): {} https://{}{}",
        clean(&esc.method, 16),
        clean(&esc.host, 253),
        clean(&esc.path, 512)
    );
    if let Some(desc) = esc.rule_description.as_deref()
        && !desc.is_empty()
    {
        msg.push_str(&format!("\nPolicy rule: {}", clean(desc, 280)));
    } else if let Some(rule_id) = esc.rule_id.as_deref() {
        msg.push_str(&format!("\nPolicy rule: {}", clean(rule_id, 128)));
    }
    if !esc.ghost_placeholders.is_empty() {
        msg.push_str(&format!(
            "\nGhost credentials: {}",
            clean(&esc.ghost_placeholders.join(", "), 512)
        ));
    }
    msg.push_str(&format!("\nEscalation ID: {}", esc.id));
    msg
}

/// Escalation view returned to the agent. `method`, `host`, `path` and `ghost_placeholders`
/// originate from the agent's own request, so they are sanitized, capped, and labeled exactly
/// like the human-readable summary.
#[derive(Debug, Serialize)]
struct PublicEscalationSummary {
    id: String,
    created_at_ms: u64,
    expires_at_ms: u64,
    request_fields_label: &'static str,
    method: String,
    host: String,
    path: String,
    rule_id: Option<String>,
    rule_description: Option<String>,
    ghost_placeholders: Vec<String>,
    status: hyperion_core::EscalationStatus,
}

const REQUEST_FIELDS_LABEL: &str =
    "method, host, path and ghost_placeholders are untrusted agent context";

impl From<EscalationSummary> for PublicEscalationSummary {
    fn from(esc: EscalationSummary) -> Self {
        let clean = |v: &str, max: usize| sanitize_untrusted_line(v, max);
        Self {
            id: clean(&esc.id, 128),
            created_at_ms: esc.created_at_ms,
            expires_at_ms: esc.expires_at_ms,
            request_fields_label: REQUEST_FIELDS_LABEL,
            method: clean(&esc.method, 16),
            host: clean(&esc.host, 253),
            path: clean(&esc.path, 512),
            rule_id: esc.rule_id.as_deref().map(|v| clean(v, 128)),
            rule_description: esc.rule_description.as_deref().map(|v| clean(v, 280)),
            ghost_placeholders: esc
                .ghost_placeholders
                .iter()
                .take(32)
                .map(|p| clean(p, 128))
                .collect(),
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

/// Minimal HTTP/1.1 client for talking to the local Hyperion control plane.
#[derive(Debug, Clone)]
struct ControlPlaneClient {
    base_url: String,
    data_dir: PathBuf,
}

impl ControlPlaneClient {
    fn new(base_url: String, data_dir: PathBuf) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_owned(),
            data_dir,
        }
    }

    fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Re-read on every request: each daemon start generates a fresh operator token. The token
    /// is only ever attached for a loopback control URL, and is selected by its port.
    fn load_operator_token(&self) -> Option<zeroize::Zeroizing<String>> {
        let (_, connect_addr, _) = parse_http_base_url(&self.base_url).ok()?;
        let (host, port) = connect_addr.rsplit_once(':')?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let is_loopback = host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        if !is_loopback {
            return None;
        }
        let port = port.parse::<u16>().ok()?;
        crate::storage::read_control_token(&self.data_dir, port)
            .ok()
            .flatten()
    }

    async fn list_pending(&self) -> Result<Vec<EscalationSummary>> {
        let op_token = self.load_operator_token();
        let body = self
            .http_request(
                "GET",
                "/api/audit?limit=1",
                op_token.as_deref().map(|s| s.as_str()),
                None,
            )
            .await?;
        let feed: AuditFeedResponse =
            serde_json::from_slice(&body).context("invalid JSON from /api/audit")?;
        Ok(feed.pending_escalations)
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

#[cfg(test)]
mod tests {
    use super::{ControlPlaneClient, PublicEscalationSummary, format_approval_prompt};
    use crate::storage::write_control_token;
    use hyperion_core::{EscalationStatus, EscalationSummary};

    #[test]
    fn structured_and_summary_escalation_views_are_sanitized_capped_and_labeled() {
        let esc = EscalationSummary {
            id: "esc_1".to_owned(),
            created_at_ms: 1,
            expires_at_ms: 2,
            method: "POST\u{1b}[2J".to_owned(),
            host: "api.example.com".to_owned(),
            path: format!("/x\u{202E}\u{1b}]0;t\u{07}{}", "a".repeat(5_000)),
            rule_id: None,
            rule_description: None,
            ghost_placeholders: vec!["HYP_GHOST_A\nB".to_owned()],
            status: EscalationStatus::Pending,
            capability_path: Some("/api/escalations/esc_1?token=secret".to_owned()),
        };
        let summary = format_approval_prompt(&esc);
        let structured =
            serde_json::to_string(&PublicEscalationSummary::from(esc)).expect("serialize");
        for text in [&summary, &structured] {
            assert!(
                !text.contains('\u{1b}') && !text.contains('\u{202E}'),
                "{text}"
            );
            assert!(!text.contains("secret"), "capability token must never leak");
            assert!(text.contains("untrusted agent context"), "{text}");
            assert!(!text.contains(&"a".repeat(600)), "path must be capped");
        }
    }

    #[test]
    fn operator_token_is_selected_by_port_and_only_sent_to_loopback() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_control_token(dir.path(), 8788, "tok-8788").expect("write");
        write_control_token(dir.path(), 9000, "tok-9000").expect("write");
        let token_for = |url: &str| {
            ControlPlaneClient::new(url.to_owned(), dir.path().to_path_buf())
                .load_operator_token()
                .map(|t| t.as_str().to_owned())
        };

        assert_eq!(
            token_for("http://127.0.0.1:8788").as_deref(),
            Some("tok-8788")
        );
        assert_eq!(
            token_for("http://localhost:9000/").as_deref(),
            Some("tok-9000")
        );
        assert_eq!(token_for("http://[::1]:9000").as_deref(), Some("tok-9000"));
        // Never attach the operator token to a non-loopback control URL.
        assert_eq!(token_for("http://evil.example:8788"), None);
        assert_eq!(token_for("http://10.0.0.5:8788"), None);
        // No daemon on this port: no token.
        assert_eq!(token_for("http://127.0.0.1:1234"), None);
    }
}
