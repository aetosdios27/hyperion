//! Native terminal permission card for frozen Hyperion escalations.
//!
//! Used both standalone via `hyperion prompt <ID> --url <CONTROL_URL>` (inside tmux popups or
//! floating mini-terminals) and in-process as an inline drawer inside `hyp run`'s
//! PTY wrapper.

use std::collections::BTreeMap;
#[cfg(unix)]
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use crossterm::cursor::{Hide, MoveTo, MoveToColumn, MoveUp, Show};
use crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers,
};
use crossterm::execute;
use crossterm::terminal::{
    Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode,
    enable_raw_mode, size as terminal_size,
};
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use hyperion_core::{
    DecisionAction, DecisionRequest, DecisionResponse, EscalationDetail, EscalationStatus,
    GhostEngine, MAX_BODY_PREVIEW_BYTES, MAX_REQUEST_BODY_BYTES, WsServerEvent,
    is_valid_placeholder,
};
use hyperion_proxy::ProxyShared;
use hyperion_proxy::escalate::PROTOCOL_HEADER;
use hyperion_proxy::pg_proxy::SQL_STATEMENT_HEADER;
use rand::RngCore;
use rand::rngs::OsRng;
use serde_json::Value;
use tokio::net::TcpStream;
use tokio::sync::broadcast;
use zeroize::Zeroizing;

use crate::commands::RunningDaemon;
use crate::term::{self, BOLD, DIM, ERR_BOLD, GHOST, OK, WARN, WARN_BOLD, paint};

/// Environment variable used to pass a capability token to `hyperion prompt` without
/// exposing it on process `argv`.
pub const PROMPT_TOKEN_ENV: &str = "HYPERION_PROMPT_TOKEN";

/// Subdirectory inside the Hyperion data directory for ephemeral `0600` prompt token files.
pub const EPHEMERAL_TMP_DIR: &str = "tmp";

const ZERO_DECIMAL_CURRENCIES: &[&str] = &[
    "bif", "clp", "djf", "gnf", "jpy", "kmf", "krw", "mga", "pyg", "rwf", "ugx", "vnd", "vuv",
    "xaf", "xof", "xpf",
];

// ---------------------------------------------------------------------------------------
// Ephemeral 0600 token file helpers
// ---------------------------------------------------------------------------------------

/// Writes a capability token to a freshly created `0600` file inside `<data_dir>/tmp/` and
/// returns its path.
///
/// SECURITY: This keeps capability tokens completely out of process `argv` (`ps aux` /
/// `/proc/<pid>/cmdline`) when spawning `tmux display-popup` or `hyprctl dispatch exec`.
pub fn write_ephemeral_token_file(data_dir: &Path, token: &str) -> Result<PathBuf> {
    let tmp_dir = data_dir.join(EPHEMERAL_TMP_DIR);
    fs::create_dir_all(&tmp_dir)
        .with_context(|| format!("failed to create token tmp dir {}", tmp_dir.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("failed to set 0700 permissions on {}", tmp_dir.display()))?;
    }

    let mut random = [0u8; 16];
    OsRng.fill_bytes(&mut random);
    let hex_name = encode_hex(&random);
    let path = tmp_dir.join(format!("prompt-{hex_name}.tok"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts
        .open(&path)
        .with_context(|| format!("failed to create ephemeral token file {}", path.display()))?;
    file.write_all(token.as_bytes())
        .with_context(|| format!("failed to write ephemeral token file {}", path.display()))?;
    file.flush()
        .with_context(|| format!("failed to flush ephemeral token file {}", path.display()))?;

    Ok(path)
}

/// Reads a capability token from `path` into `Zeroizing<String>` and immediately unlinks
/// the file (even if reading or validation fails).
pub fn read_and_unlink_token_file(path: &Path) -> Result<Zeroizing<String>> {
    let read_res = fs::read_to_string(path);
    let _ = fs::remove_file(path);

    let raw = read_res
        .with_context(|| format!("failed to read ephemeral token file {}", path.display()))?;
    let mut token = Zeroizing::new(raw);
    let trimmed = token.trim().to_owned();
    *token = trimmed;

    if token.is_empty() {
        bail!("ephemeral token file {} was empty", path.display());
    }
    Ok(token)
}

/// Resolves the capability token for `hyperion prompt` from `--token-file` (preferred, unlinked
/// immediately on read) or from `HYPERION_PROMPT_TOKEN` in the environment.
pub fn resolve_prompt_token(token_file: Option<&Path>) -> Result<Zeroizing<String>> {
    if let Some(path) = token_file {
        return read_and_unlink_token_file(path);
    }
    let raw = std::env::var(PROMPT_TOKEN_ENV).with_context(|| {
        format!(
            "missing capability token: pass --token-file or set {PROMPT_TOKEN_ENV} in the environment"
        )
    })?;
    let mut token = Zeroizing::new(raw);
    let trimmed = token.trim().to_owned();
    *token = trimmed;
    if token.is_empty() {
        bail!("{PROMPT_TOKEN_ENV} is empty");
    }
    Ok(token)
}

/// Extracts the `token=<value>` query parameter from a `capability_path` such as
/// `/escalate/esc_123?token=abc.def`.
pub fn extract_token_from_capability_path(capability_path: &str) -> Option<Zeroizing<String>> {
    let (_, query) = capability_path.split_once('?')?;
    for pair in query.split('&') {
        if let Some(val) = pair.strip_prefix("token=") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(Zeroizing::new(trimmed.to_owned()));
            }
        }
    }
    None
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

// ---------------------------------------------------------------------------------------
// Plain-English API intent decoder (matches ui/src/decode.ts)
// ---------------------------------------------------------------------------------------

/// Human-readable intent decoded from an intercepted HTTP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestIntent {
    pub headline: String,
    pub detail_line: Option<String>,
}

/// Decodes an intercepted HTTP request into a concise, plain-English headline and optional
/// detail line. Pure and total (never panics).
pub fn decode_intent(
    method: &str,
    host: &str,
    path: &str,
    body_preview: Option<&str>,
) -> RequestIntent {
    let method = {
        let trimmed = method.trim();
        if trimmed.is_empty() {
            "REQUEST".to_owned()
        } else {
            trimmed.to_ascii_uppercase()
        }
    };
    let host = clean_host(if host.trim().is_empty() {
        "unknown"
    } else {
        host
    });
    let path = strip_query(if path.is_empty() { "/" } else { path });
    let body = parse_body_safely(body_preview);

    if host == "api.stripe.com"
        && let Some(decoded) = decode_stripe(&method, &path, body.as_ref())
    {
        return decoded;
    }

    if host == "api.github.com"
        && let Some(decoded) = decode_github(&method, &path, body.as_ref())
    {
        return decoded;
    }

    if (host == "slack.com" || host.ends_with(".slack.com"))
        && let Some(decoded) = decode_slack(&path, body.as_ref())
    {
        return decoded;
    }

    if host == "api.vercel.com" {
        return decode_vercel(&method, &path, body.as_ref());
    }

    if host == "api.cloudflare.com" {
        return decode_cloudflare(&method, &path, body.as_ref());
    }

    if host == "api.machines.dev" {
        return decode_fly(&method, &path, body.as_ref());
    }

    if host == "api.resend.com" || host == "api.sendgrid.com" {
        return decode_email(body.as_ref());
    }

    let display_path = if path == "/" { "" } else { path.as_str() };
    RequestIntent {
        headline: format!("Allow {method} to {host}{display_path}?"),
        detail_line: None,
    }
}

fn clean_host(raw_host: &str) -> String {
    let trimmed = raw_host.trim().to_ascii_lowercase();
    let without_port = match trimmed.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => trimmed.as_str(),
    };
    without_port
        .strip_prefix("www.")
        .unwrap_or(without_port)
        .to_owned()
}

fn strip_query(raw_path: &str) -> String {
    let without_query = raw_path.split('?').next().unwrap_or(raw_path);
    if without_query.is_empty() {
        "/".to_owned()
    } else {
        without_query.to_owned()
    }
}

fn parse_body_safely(body_preview: Option<&str>) -> Option<BTreeMap<String, Value>> {
    let trimmed = body_preview?.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) {
        return Some(map.into_iter().collect());
    }

    if trimmed.contains('=') && !trimmed.starts_with('{') && !trimmed.starts_with('[') {
        let mut out = BTreeMap::new();
        for pair in trimmed.split('&').take(64) {
            if let Some((k, v)) = pair.split_once('=') {
                let key = percent_decode_form(k);
                let val = percent_decode_form(v);
                if !key.is_empty() {
                    out.insert(key, Value::String(val));
                }
            }
        }
        if !out.is_empty() {
            return Some(out);
        }
    }

    None
}

fn percent_decode_form(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn read_string(obj: Option<&BTreeMap<String, Value>>, key: &str) -> Option<String> {
    let val = obj?.get(key)?;
    let s = val.as_str()?.trim();
    if s.is_empty() {
        None
    } else {
        Some(s.to_owned())
    }
}

fn read_number(obj: Option<&BTreeMap<String, Value>>, key: &str) -> Option<f64> {
    let val = obj?.get(key)?;
    match val {
        Value::Number(n) => n.as_f64().filter(|x| x.is_finite()),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|x| x.is_finite()),
        _ => None,
    }
}

fn format_stripe_amount(amount: Option<f64>, currency: Option<&str>) -> Option<String> {
    let amount = amount?;
    if !amount.is_finite() || amount < 0.0 {
        return None;
    }
    // The headline only ever carries digits and a strict 3-letter ISO-shaped code; any other
    // body-supplied "currency" is free text and keeps the fixed, amount-less headline.
    let curr = currency?;
    if curr.len() != 3 || !curr.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let curr = curr.to_ascii_lowercase();
    let code = curr.to_ascii_uppercase();
    let symbol = match curr.as_str() {
        "usd" => "$",
        "eur" => "€",
        "gbp" => "£",
        "jpy" => "¥",
        "cad" => "CA$",
        "aud" => "A$",
        _ => "",
    };
    let is_zero_decimal = ZERO_DECIMAL_CURRENCIES.contains(&curr.as_str());
    let formatted = if is_zero_decimal {
        format_with_commas(amount.round() as u64)
    } else {
        let cents_total = amount.round() as u64;
        let whole = cents_total / 100;
        let frac = cents_total % 100;
        format!("{}.{:02}", format_with_commas(whole), frac)
    };

    if symbol.is_empty() {
        Some(format!("{formatted} {code}"))
    } else {
        Some(format!("{symbol}{formatted} {code}"))
    }
}

fn format_with_commas(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (idx, ch) in s.chars().enumerate() {
        if idx > 0 && (s.len() - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn truncate_text(input: &str, max_chars: usize) -> String {
    let count = input.chars().count();
    if count <= max_chars {
        return input.to_owned();
    }
    let keep = max_chars.saturating_sub(1);
    let prefix: String = input.chars().take(keep).collect();
    format!("{prefix}…")
}

fn decode_stripe(
    method: &str,
    path: &str,
    body: Option<&BTreeMap<String, Value>>,
) -> Option<RequestIntent> {
    let amount = read_number(body, "amount");
    // Validated raw (untrimmed, no default): only an explicit 3-letter code shows an amount.
    let currency = body.and_then(|b| b.get("currency")).and_then(Value::as_str);
    let formatted_amount = format_stripe_amount(amount, currency);
    let description = read_string(body, "description");
    let customer = read_string(body, "customer");

    if path == "/v1/charges" || path.starts_with("/v1/charges/") {
        let headline = match formatted_amount {
            Some(amt) => format!("Charge {amt} on Stripe"),
            None => "Create charge on Stripe".to_owned(),
        };
        let detail_line = description.or_else(|| customer.map(|c| format!("Customer {c}")));
        return Some(RequestIntent {
            headline,
            detail_line,
        });
    }

    if path == "/v1/refunds" || path.starts_with("/v1/refunds/") {
        let headline = match formatted_amount {
            Some(amt) => format!("Issue {amt} refund on Stripe"),
            None => "Issue refund on Stripe".to_owned(),
        };
        let charge = read_string(body, "charge");
        let reason = read_string(body, "reason");
        let detail_line = reason.or_else(|| charge.map(|c| format!("Charge {c}")));
        return Some(RequestIntent {
            headline,
            detail_line,
        });
    }

    if path == "/v1/transfers" || path.starts_with("/v1/transfers/") {
        let headline = match formatted_amount {
            Some(amt) => format!("Transfer {amt} on Stripe"),
            None => "Transfer funds on Stripe".to_owned(),
        };
        let destination = read_string(body, "destination");
        let detail_line = destination
            .map(|d| format!("Destination {d}"))
            .or(description);
        return Some(RequestIntent {
            headline,
            detail_line,
        });
    }

    if path == "/v1/payouts" || path.starts_with("/v1/payouts/") {
        let headline = match formatted_amount {
            Some(amt) => format!("Create {amt} payout on Stripe"),
            None => "Create payout on Stripe".to_owned(),
        };
        return Some(RequestIntent {
            headline,
            detail_line: description,
        });
    }

    if path == "/v1/subscriptions" || path.starts_with("/v1/subscriptions/") {
        let headline = if method == "DELETE" {
            "Cancel Stripe subscription".to_owned()
        } else {
            "Modify Stripe subscription".to_owned()
        };
        let detail_line = customer.map(|c| format!("Customer {c}")).or(description);
        return Some(RequestIntent {
            headline,
            detail_line,
        });
    }

    None
}

fn decode_github(
    method: &str,
    path: &str,
    body: Option<&BTreeMap<String, Value>>,
) -> Option<RequestIntent> {
    let trimmed = path.trim_end_matches('/');
    let segments: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();

    if segments.first() != Some(&"repos") || segments.len() < 3 {
        return None;
    }
    let owner = segments[1];
    let repo = segments[2];
    let rest = &segments[3..];

    if rest.is_empty() && method == "DELETE" {
        return Some(RequestIntent {
            headline: format!("Delete GitHub repo {owner}/{repo}"),
            detail_line: None,
        });
    }

    if rest.len() == 3
        && rest[0] == "pulls"
        && rest[2] == "merge"
        && rest[1].bytes().all(|b| b.is_ascii_digit())
        && !rest[1].is_empty()
    {
        let pr_num = rest[1];
        let title = read_string(body, "commit_title");
        let merge_method = read_string(body, "merge_method");
        let detail_line = title
            .map(|t| truncate_text(&t, 90))
            .or_else(|| merge_method.map(|m| format!("Method: {m}")));
        return Some(RequestIntent {
            headline: format!("Merge GitHub PR #{pr_num} in {owner}/{repo}"),
            detail_line,
        });
    }

    if rest.first() == Some(&"releases") {
        let tag = read_string(body, "tag_name");
        let name = read_string(body, "name");
        let detail_line = match (tag, name) {
            (Some(t), Some(n)) if t != n => Some(truncate_text(&format!("{t} — {n}"), 90)),
            (Some(t), _) => Some(truncate_text(&t, 90)),
            (None, Some(n)) => Some(truncate_text(&n, 90)),
            (None, None) => None,
        };
        return Some(RequestIntent {
            headline: format!("Publish GitHub release in {owner}/{repo}"),
            detail_line,
        });
    }

    if rest.len() >= 2 && rest[0] == "git" && rest[1] == "refs" {
        let ref_from_path = if rest.len() > 2 {
            Some(rest[2..].join("/"))
        } else {
            None
        };
        let ref_label = ref_from_path.or_else(|| read_string(body, "ref"));
        return Some(RequestIntent {
            headline: format!("Mutate git ref in {owner}/{repo}"),
            detail_line: ref_label.map(|r| format!("{method} {r}")),
        });
    }

    None
}

fn decode_slack(path: &str, body: Option<&BTreeMap<String, Value>>) -> Option<RequestIntent> {
    if path == "/api/chat.postMessage" || path.starts_with("/api/chat.postMessage/") {
        let channel = read_string(body, "channel");
        let text = read_string(body, "text");
        // Body values never enter the headline: they belong in the labeled, untrusted detail.
        let detail_line = match (channel, text) {
            (Some(ch), Some(t)) => Some(format!("To {ch}: {}", truncate_text(&t, 90))),
            (Some(ch), None) => Some(format!("To {ch}")),
            (None, Some(t)) => Some(truncate_text(&t, 90)),
            (None, None) => None,
        };
        return Some(RequestIntent {
            headline: "Post Slack message".to_owned(),
            detail_line,
        });
    }
    None
}

fn decode_vercel(
    method: &str,
    path: &str,
    body: Option<&BTreeMap<String, Value>>,
) -> RequestIntent {
    let name = read_string(body, "name");
    let target = read_string(body, "target");

    if method == "DELETE" {
        let headline = if path.contains("/deployments") {
            "Delete Vercel deployment"
        } else if path.contains("/projects") {
            "Delete Vercel project"
        } else {
            "Delete Vercel resource"
        };
        return RequestIntent {
            headline: headline.to_owned(),
            detail_line: name,
        };
    }

    if path.contains("/deployments") {
        let mut parts = Vec::new();
        if let Some(n) = name {
            parts.push(n);
        }
        if let Some(t) = target {
            parts.push(format!("target: {t}"));
        }
        return RequestIntent {
            headline: "Deploy on Vercel".to_owned(),
            detail_line: if parts.is_empty() {
                None
            } else {
                Some(parts.join(" · "))
            },
        };
    }

    RequestIntent {
        headline: "Update Vercel project".to_owned(),
        detail_line: name,
    }
}

fn decode_cloudflare(
    method: &str,
    path: &str,
    body: Option<&BTreeMap<String, Value>>,
) -> RequestIntent {
    let name = read_string(body, "name");

    if method == "DELETE" {
        let headline = if path.contains("/dns_records") {
            "Delete Cloudflare DNS record"
        } else if path.contains("/workers") {
            "Delete Cloudflare Worker"
        } else {
            "Delete Cloudflare resource"
        };
        return RequestIntent {
            headline: headline.to_owned(),
            detail_line: name,
        };
    }

    if path.contains("/workers") {
        return RequestIntent {
            headline: "Deploy Cloudflare Worker".to_owned(),
            detail_line: name,
        };
    }

    if path.contains("/dns_records") {
        let record_type = read_string(body, "type");
        let mut parts = Vec::new();
        if let Some(t) = record_type {
            parts.push(t);
        }
        if let Some(n) = name {
            parts.push(n);
        }
        return RequestIntent {
            headline: "Update Cloudflare DNS record".to_owned(),
            detail_line: if parts.is_empty() {
                None
            } else {
                Some(parts.join(" "))
            },
        };
    }

    RequestIntent {
        headline: "Modify Cloudflare configuration".to_owned(),
        detail_line: name,
    }
}

fn decode_fly(method: &str, path: &str, body: Option<&BTreeMap<String, Value>>) -> RequestIntent {
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let path_app = (segments.len() >= 3 && segments[0] == "v1" && segments[1] == "apps")
        .then(|| segments[2].to_owned());
    // A body-supplied name is untrusted and goes to the labeled detail line, not the headline.
    let body_app = if path_app.is_none() {
        read_string(body, "name")
    } else {
        None
    };
    let app_name = path_app;

    let verb = if method == "DELETE" {
        "Delete"
    } else {
        "Deploy"
    };
    let headline = match app_name {
        Some(app) => format!("{verb} Fly.io machine in {app}"),
        None => format!("{verb} Fly.io machine"),
    };
    RequestIntent {
        headline,
        detail_line: body_app.map(|n| format!("App {n}")),
    }
}

fn decode_email(body: Option<&BTreeMap<String, Value>>) -> RequestIntent {
    let subject = read_string(body, "subject");
    let recipient = body.and_then(|map| match map.get("to") {
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Some(Value::Array(arr)) if !arr.is_empty() => {
            arr.first().and_then(Value::as_str).map(|s| {
                if arr.len() == 1 {
                    s.to_owned()
                } else {
                    format!("{s} (+{})", arr.len() - 1)
                }
            })
        }
        _ => None,
    });

    let mut parts = Vec::new();
    if let Some(r) = recipient {
        parts.push(format!("To {r}"));
    }
    if let Some(s) = subject {
        parts.push(format!("\"{}\"", truncate_text(&s, 60)));
    }
    RequestIntent {
        headline: "Send outbound email".to_owned(),
        detail_line: if parts.is_empty() {
            None
        } else {
            Some(parts.join(" · "))
        },
    }
}

// ---------------------------------------------------------------------------------------
// Permission card renderer
// ---------------------------------------------------------------------------------------

/// UI view state for the native terminal permission card.
#[derive(Debug, Default, Clone)]
pub struct PromptViewState {
    pub show_payload: bool,
    /// Scrubbed display text for a replacement. The editable draft stays outside the view.
    pub edited_body: Option<String>,
    pub status_message: Option<String>,
    pub status_is_error: bool,
}

/// Sanitizes untrusted request text so embedded ANSI escape sequences or control characters
/// cannot corrupt or hijack the operator's terminal. Whole escape sequences are removed (not just
/// the ESC byte), and the line is bounded.
fn sanitize_terminal_line(input: &str) -> String {
    hyperion_core::sanitize_untrusted_line(input, MAX_TERMINAL_LINE_CHARS)
}

const MAX_TERMINAL_LINE_CHARS: usize = 2048;

/// Longest prefix of `s` that fits in `max_cells` terminal display cells, and whether anything
/// was cut. Escaped payload text contains no control characters, so every char has a width.
fn fit_display_cells(s: &str, max_cells: usize) -> (String, bool) {
    use unicode_width::UnicodeWidthStr as _;
    // Measure the whole prefix as a string, not char-by-char: emoji presentation sequences
    // (e.g. U+2764 U+FE0F) render wider than the sum of their chars (S45). The char cap bounds
    // the work for long runs of zero-width chars.
    let max_chars = max_cells.saturating_mul(4).saturating_add(64);
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i >= max_chars {
            return (out, true);
        }
        out.push(c);
        if out.width() > max_cells {
            out.pop();
            return (out, true);
        }
    }
    (out, false)
}

/// Headlines are built from Hyperion's fixed phrases plus request-target metadata (host, path
/// segments); keep them single-line and short so they cannot pose as a multi-line message.
const MAX_HEADLINE_CHARS: usize = 160;

fn sanitize_headline(input: &str) -> String {
    hyperion_core::sanitize_untrusted_line(input, MAX_HEADLINE_CHARS)
}

fn prompt_intent(detail: &EscalationDetail, state: &PromptViewState) -> RequestIntent {
    if state.edited_body.is_some() || state.show_payload {
        return RequestIntent {
            headline: if state.edited_body.is_some() {
                "Review edited request".to_owned()
            } else {
                "Review request details".to_owned()
            },
            detail_line: None,
        };
    }

    if detail.rule_id.as_deref() == Some("tofu-secret-host-pin")
        && !detail.ghost_placeholders.is_empty()
    {
        let host = clean_host(if detail.host.trim().is_empty() {
            "unknown"
        } else {
            &detail.host
        });
        let names: Vec<&str> = detail
            .ghost_placeholders
            .iter()
            .map(|p| term::ghost_name(p))
            .collect();
        return RequestIntent {
            headline: format!("Send {} to {host} for the first time?", names.join(", ")),
            detail_line: Some(
                "Approving pins this secret to this host for the rest of the session".to_owned(),
            ),
        };
    }

    // Postgres cards lead with the statement itself. Gated on the protocol marker, which the
    // HTTP proxy strips from agent requests, so a request cannot pose as SQL to hide its host.
    if detail.headers.get(PROTOCOL_HEADER).map(String::as_str) == Some("postgres")
        && let Some(statement) = detail.headers.get(SQL_STATEMENT_HEADER)
    {
        return RequestIntent {
            headline: statement.clone(),
            detail_line: None,
        };
    }

    let mut intent = decode_intent(
        &detail.method,
        &detail.host,
        &detail.path,
        detail.body_preview.as_deref(),
    );
    // The detail line is lifted from the agent's request body (e.g. a Stripe refund `reason`):
    // cap it, strip escapes, and label it so it cannot pose as Hyperion's own guidance.
    intent.detail_line = intent
        .detail_line
        .as_deref()
        .and_then(hyperion_core::label_untrusted_agent_text);
    intent
}

fn display_host<'a>(host: &'a str, scheme: Option<&str>) -> &'a str {
    let default_suffix = match scheme {
        Some("https" | "wss") => ":443",
        Some("http" | "ws") => ":80",
        _ => return host,
    };
    host.strip_suffix(default_suffix).unwrap_or(host)
}

fn display_target(detail: &EscalationDetail, with_scheme: bool) -> String {
    let scheme = detail.approval.scheme.as_deref();
    let host = display_host(&detail.host, scheme);
    let target = format!("{host}{}", detail.path);
    let target =
        if let (true, Some(scheme @ ("http" | "https" | "ws" | "wss"))) = (with_scheme, scheme) {
            format!("{scheme}://{target}")
        } else {
            target
        };
    sanitize_terminal_line(&target)
}

fn rule_label(detail: &EscalationDetail) -> &str {
    detail
        .approval
        .rule_label
        .as_deref()
        .filter(|label| !label.trim().is_empty())
        .or(detail.rule_id.as_deref())
        .or(detail.rule_description.as_deref())
        .unwrap_or("unmatched policy default")
}

fn credential_lines(detail: &EscalationDetail, width: usize) -> Vec<String> {
    let mut ghosts = detail
        .ghost_placeholders
        .iter()
        .filter(|ghost| is_valid_placeholder(ghost));
    let mut lines = Vec::new();
    for ghost in ghosts.by_ref().take(3) {
        let header = detail.headers.iter().find(|(name, value)| {
            name.as_str() != PROTOCOL_HEADER
                && GhostEngine::find_header_placeholders(name, value).contains(ghost)
        });
        let label = match header {
            Some((name, value)) if name.eq_ignore_ascii_case("authorization") => {
                let scheme = value
                    .split_whitespace()
                    .next()
                    .and_then(|word| {
                        ["Bearer ", "Basic ", "token "]
                            .into_iter()
                            .find(|known| word.eq_ignore_ascii_case(known.trim_end()))
                    })
                    .unwrap_or_default();
                format!("Authorization: {scheme}{ghost}")
            }
            Some((name, _)) => format!("{name}: {ghost}"),
            None => ghost.to_owned(),
        };
        let prefix = if detail.approval.scheme.is_some() {
            "would send"
        } else {
            "credential"
        };
        let label = sanitize_terminal_line(&label);
        let label = term::middle_truncate(&label, width.saturating_sub(prefix.len() + 4));
        lines.push(format!("  {}  {}", paint(DIM, prefix), paint(GHOST, label)));
    }
    if ghosts.next().is_some() {
        lines.push(format!("  {}", paint(DIM, "… more credentials")));
    }
    if !lines.is_empty() && detail.approval.scheme.is_some() {
        lines.push(format!(
            "  {}",
            paint(
                DIM,
                clip_text(
                    "Real credentials are swapped in only after approval",
                    width.saturating_sub(2)
                )
            )
        ));
    }
    lines
}

const ESC_LABEL: &str = "decide later (dashboard)";
const DESTRUCTIVE_CONFIRMATION: &[u8] = b"yes";
const DESTRUCTIVE_SESSION_HINT: &str = "destructive: session approval is disabled";

fn allow_session(detail: &EscalationDetail) -> bool {
    !detail.is_destructive() && !detail.headers.contains_key(PROTOCOL_HEADER)
}

fn action_lines(detail: &EscalationDetail, state: &PromptViewState, cols: usize) -> Vec<String> {
    let mut actions = vec![
        ("[Enter/d]", "Deny", ERR_BOLD),
        (
            if detail.is_destructive() {
                "[yes + Enter]"
            } else {
                "[a]"
            },
            if detail.is_destructive() {
                if state.edited_body.is_some() {
                    "Approve destructive edit"
                } else {
                    "Approve destructive request"
                }
            } else if state.edited_body.is_some() {
                "Approve edited"
            } else {
                "Approve"
            },
            OK,
        ),
    ];
    if allow_session(detail) {
        actions.push(("[s]", "Allow for session", OK));
    }
    if !detail.headers.contains_key(PROTOCOL_HEADER) {
        actions.push(("[e]", "Edit", WARN));
    }
    actions.push((
        "[v]",
        if state.show_payload {
            "Hide details"
        } else {
            "Details"
        },
        DIM,
    ));
    actions.push(("[Esc]", ESC_LABEL, DIM));

    let mut rows = Vec::new();
    let mut line = String::new();
    let mut cells = 2;
    for (key, label, style) in actions {
        let len = key.len() + 1 + label.len();
        if !line.is_empty() && cells + 3 + len > cols {
            rows.push(format!("  {line}"));
            line.clear();
            cells = 2;
        }
        if !line.is_empty() {
            line.push_str("   ");
            cells += 3;
        }
        let item = clip_text(&format!("{key} {label}"), cols.saturating_sub(2));
        line.push_str(&paint(style, item));
        cells += len;
    }
    rows.push(format!("  {line}"));
    rows
}

fn clip_text(input: &str, cells: usize) -> String {
    let (shown, clipped) = fit_display_cells(input, cells);
    if clipped && cells > 0 {
        format!("{}…", fit_display_cells(&shown, cells - 1).0)
    } else {
        shown
    }
}

fn prompt_body_preview<'a>(
    detail: &'a EscalationDetail,
    state: &'a PromptViewState,
) -> (Option<&'a str>, bool) {
    if let Some(edited) = state.edited_body.as_deref() {
        let mut end = edited.len().min(MAX_BODY_PREVIEW_BYTES);
        while !edited.is_char_boundary(end) {
            end -= 1;
        }
        (Some(&edited[..end]), end < edited.len())
    } else {
        (detail.body_preview.as_deref(), detail.body_truncated)
    }
}

/// Renders the native terminal permission card as a string with `\n` line separators.
pub fn render_card(
    detail: &EscalationDetail,
    state: &PromptViewState,
    now_ms: u64,
    width: usize,
) -> String {
    let cols = width.clamp(48, 88);
    let inner_rule = paint(DIM, format!("  {}", "─".repeat(cols.saturating_sub(4))));

    let remaining_secs = detail.expires_at_ms.saturating_sub(now_ms) / 1_000;
    let ttl_text = if detail.expires_at_ms <= now_ms {
        paint(ERR_BOLD, "expired")
    } else if remaining_secs <= 30 {
        paint(
            WARN_BOLD,
            format!("{} left", term::duration_secs(remaining_secs)),
        )
    } else {
        paint(DIM, format!("{} left", term::duration_secs(remaining_secs)))
    };

    let intent = prompt_intent(detail, state);

    let mut lines: Vec<String> = Vec::with_capacity(24);
    lines.push(String::new());
    lines.push(format!(
        "  {}  {}   {}",
        paint(BOLD, "hyperion"),
        paint(WARN_BOLD, "FROZEN"),
        ttl_text
    ));
    lines.push(inner_rule.clone());
    lines.push(String::new());

    // Plain-English headline & detail
    lines.push(format!(
        "  {}",
        paint(BOLD, sanitize_headline(&intent.headline))
    ));
    if let Some(detail_line) = &intent.detail_line {
        lines.push(format!(
            "  {}",
            paint(DIM, sanitize_terminal_line(detail_line))
        ));
    }
    lines.push(String::new());

    let target = format!(
        "{} {}",
        sanitize_terminal_line(&detail.method),
        display_target(detail, true)
    );
    lines.push(format!(
        "  {}",
        paint(WARN_BOLD, term::middle_truncate(&target, cols - 2))
    ));
    lines.push(format!(
        "  {} {}",
        paint(DIM, "rule:"),
        clip_text(&sanitize_terminal_line(rule_label(detail)), cols - 8)
    ));
    lines.extend(credential_lines(detail, cols));

    if state.edited_body.is_some() {
        lines.push(format!(
            "  {}",
            paint(WARN, "Edited body ready for approval")
        ));
    }

    if state.show_payload {
        lines.push(String::new());
        lines.push(format!("  {}", paint(DIM, "headers")));
        if detail.headers.is_empty() {
            lines.push(format!("    {}", paint(DIM, "(none)")));
        } else {
            for (k, v) in detail.headers.iter().take(10) {
                let k_clean = sanitize_terminal_line(k);
                let v_clean = truncate_text(&sanitize_terminal_line(v), cols.saturating_sub(24));
                lines.push(format!("    {}: {}", paint(DIM, k_clean), v_clean));
            }
            if detail.headers.len() > 10 {
                lines.push(format!(
                    "    {}",
                    paint(
                        DIM,
                        format!("… +{} more headers", detail.headers.len() - 10)
                    )
                ));
            }
        }

        lines.push(String::new());
        let (active_body, body_truncated) = prompt_body_preview(detail, state);
        let body_label = if state.edited_body.is_some() && body_truncated {
            "body (edited, truncated)"
        } else if state.edited_body.is_some() {
            "body (edited)"
        } else if body_truncated {
            "body (truncated)"
        } else {
            "body"
        };
        lines.push(format!("  {}", paint(DIM, body_label)));
        // Raw payload view. Payload text is escaped (never stripped), and every indicator
        // lives in a gutter column outside the payload, so distinct wire bodies never render
        // identically: `│` = full line, `›` = line clipped to the card width, and annotation
        // rows (`⏎` trailing newline, `⋮` more lines, `∅` no/empty body) carry no payload.
        let max_line = cols.saturating_sub(10).max(8);
        match active_body {
            Some(body) if !body.is_empty() => {
                let escaped = hyperion_core::escape_for_display(body, true);
                let ends_with_newline = escaped.ends_with('\n');
                let mut body_lines: Vec<&str> = escaped.split('\n').collect();
                if ends_with_newline {
                    body_lines.pop();
                }
                for line in body_lines.iter().take(10) {
                    // Budget by terminal display cells (wide/CJK = 2) so a row never wraps
                    // onto a line without its gutter.
                    let (shown, clipped) = fit_display_cells(line, max_line);
                    let gutter = if clipped { "›" } else { "│" };
                    lines.push(format!("    {} {shown}", paint(DIM, gutter)));
                }
                if body_lines.len() > 10 {
                    lines.push(format!(
                        "    {} {}",
                        paint(DIM, "⋮"),
                        paint(DIM, format!("+{} more lines", body_lines.len() - 10))
                    ));
                }
                if ends_with_newline {
                    lines.push(format!(
                        "    {} {}",
                        paint(DIM, "⏎"),
                        paint(DIM, "(ends with a newline)")
                    ));
                }
            }
            Some(_) => {
                lines.push(format!(
                    "    {} {}",
                    paint(DIM, "∅"),
                    paint(DIM, "(empty body)")
                ));
            }
            None => {
                lines.push(format!(
                    "    {} {}",
                    paint(DIM, "∅"),
                    paint(DIM, "(no body)")
                ));
            }
        }
    }

    if let Some(msg) = &state.status_message {
        lines.push(String::new());
        let style = if state.status_is_error { ERR_BOLD } else { OK };
        lines.push(format!("  {}", paint(style, sanitize_terminal_line(msg))));
    }

    lines.push(String::new());
    lines.push(inner_rule);
    lines.extend(action_lines(detail, state, cols));
    lines.push(String::new());

    lines.join("\n")
}

// ---------------------------------------------------------------------------------------
// Local control-plane HTTP client
// ---------------------------------------------------------------------------------------

struct ControlClient {
    host_port: String,
    base_path: String,
}

impl ControlClient {
    fn parse(base_url: &str) -> Result<Self> {
        let trimmed = base_url.trim().trim_end_matches('/');
        let rest = trimmed.strip_prefix("http://").ok_or_else(|| {
            anyhow::anyhow!("control URL must start with http:// (got {trimmed})")
        })?;
        let (host_port, base_path) = match rest.split_once('/') {
            Some((hp, p)) => (hp.to_owned(), format!("/{}", p.trim_end_matches('/'))),
            None => (rest.to_owned(), String::new()),
        };
        if host_port.is_empty() {
            bail!("control URL is missing host:port");
        }
        Ok(Self {
            host_port,
            base_path,
        })
    }

    async fn get_escalation(&self, id: &str, token: &str) -> Result<EscalationDetail> {
        let path = format!("{}/api/escalations/{id}", self.base_path);
        let (status, bytes) = self.request(Method::GET, &path, token, None).await?;
        if status != StatusCode::OK {
            let body_text = String::from_utf8_lossy(&bytes);
            bail!("control plane returned {status} for GET {path}: {body_text}");
        }
        serde_json::from_slice(&bytes).context("failed to parse escalation detail JSON")
    }

    async fn post_decide(
        &self,
        id: &str,
        token: &str,
        decision: &DecisionRequest,
    ) -> Result<DecisionResponse> {
        let path = format!("{}/api/escalations/{id}/decide", self.base_path);
        let payload =
            serde_json::to_vec(decision).context("failed to serialize decision request")?;
        let (status, bytes) = self
            .request(Method::POST, &path, token, Some(payload))
            .await?;
        if status != StatusCode::OK {
            let body_text = String::from_utf8_lossy(&bytes);
            bail!("control plane returned {status} for POST {path}: {body_text}");
        }
        serde_json::from_slice(&bytes).context("failed to parse decision response JSON")
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        token: &str,
        json_body: Option<Vec<u8>>,
    ) -> Result<(StatusCode, Bytes)> {
        let stream = TcpStream::connect(&self.host_port)
            .await
            .with_context(|| format!("failed to connect to control plane at {}", self.host_port))?;
        let io = TokioIo::new(stream);
        let (mut sender, conn) = http1::handshake(io)
            .await
            .context("HTTP/1.1 handshake with control plane failed")?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, &self.host_port)
            .header(header::AUTHORIZATION, format!("Bearer {token}"));

        let body_bytes = match json_body {
            Some(bytes) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Bytes::from(bytes)
            }
            None => Bytes::new(),
        };

        let req = builder
            .body(Full::new(body_bytes))
            .context("failed to build control-plane HTTP request")?;
        let res = sender
            .send_request(req)
            .await
            .context("control-plane HTTP request failed")?;
        let status = res.status();
        let body = res
            .into_body()
            .collect()
            .await
            .context("failed to read control-plane response body")?
            .to_bytes();
        Ok((status, body))
    }
}

// ---------------------------------------------------------------------------------------
// Interactive terminal prompt loop
// ---------------------------------------------------------------------------------------

/// Result of running the native terminal permission card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptOutcome {
    Decided {
        status: EscalationStatus,
        at_ms: u64,
        session: bool,
    },
    ResolvedExternally {
        status: EscalationStatus,
        at_ms: u64,
    },
    Dismissed,
    Expired,
}

fn external_outcome(detail: &EscalationDetail) -> PromptOutcome {
    PromptOutcome::ResolvedExternally {
        status: detail.status,
        at_ms: detail.decided_at_ms.unwrap_or(detail.expires_at_ms),
    }
}

pub(crate) fn format_receipt(
    detail: &EscalationDetail,
    outcome: Option<PromptOutcome>,
    now_ms: u64,
    width: usize,
) -> String {
    use EscalationStatus as Status;
    use PromptOutcome::{Decided, Dismissed, Expired, ResolvedExternally};

    let (end, status, style) = match outcome {
        Some(Decided {
            status: Status::Approved,
            at_ms,
            session: true,
        }) => (at_ms, "approved for session", OK),
        Some(Decided {
            status: Status::Approved,
            at_ms,
            ..
        }) => (at_ms, "approved by you", OK),
        Some(Decided {
            status: Status::EditedAndApproved,
            at_ms,
            ..
        }) => (at_ms, "edited and approved", OK),
        Some(Decided {
            status: Status::Denied,
            at_ms,
            ..
        }) => (at_ms, "denied by you", ERR_BOLD),
        Some(ResolvedExternally {
            status: Status::Approved,
            at_ms,
        }) => (at_ms, "approved (dashboard)", OK),
        Some(ResolvedExternally {
            status: Status::EditedAndApproved,
            at_ms,
        }) => (at_ms, "edited and approved (dashboard)", OK),
        Some(ResolvedExternally {
            status: Status::Denied,
            at_ms,
        }) => (at_ms, "denied (dashboard)", ERR_BOLD),
        Some(ResolvedExternally {
            status: Status::TimedOut,
            at_ms,
        }) => (at_ms, "timed out → denied", ERR_BOLD),
        Some(Expired) => (detail.expires_at_ms, "timed out → denied", ERR_BOLD),
        Some(ResolvedExternally {
            status: Status::Cancelled,
            at_ms,
        }) => (at_ms, "cancelled · agent disconnected", WARN),
        Some(Dismissed) => (now_ms, "pending · check dashboard", WARN),
        None => (now_ms, "prompt unavailable · decision pending", WARN),
        Some(Decided { at_ms, .. } | ResolvedExternally { at_ms, .. }) => {
            (at_ms, "decision pending", WARN)
        }
    };
    let held = format!(
        "{} held {}",
        term::SYM_FROZEN,
        term::duration_ms(end.saturating_sub(detail.created_at_ms))
    );
    let target = format!(
        "{} {}",
        sanitize_terminal_line(&detail.method),
        display_target(detail, false)
    );
    let target_width = width.saturating_sub(held.chars().count() + status.chars().count() + 7);
    if target_width == 0 {
        format!(
            "{}{}{}",
            paint(WARN, held),
            paint(DIM, " · "),
            paint(style, status)
        )
    } else {
        format!(
            "{}{}{}{}{}",
            paint(WARN, held),
            paint(DIM, " · "),
            term::middle_truncate(&target, target_width),
            paint(DIM, " · "),
            paint(style, status),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PromptDisplayMode {
    /// Full-window alternate screen (used by `tmux display-popup` and floating mini-terminals).
    Standalone,
    /// Bottom-docked inline drawer on the main screen (used by `hyperion run` PTY overlay so
    /// the wrapped agent's conversation stays visible above without a full-screen switch).
    InlineDrawer,
}

struct TerminalPromptGuard {
    mode: PromptDisplayMode,
    active: bool,
    drawn_rows: u16,
}

impl TerminalPromptGuard {
    fn enter(mode: PromptDisplayMode) -> Result<Self> {
        enable_raw_mode().context("failed to enable terminal raw mode")?;
        let mut out = io::stderr();
        let res = match mode {
            PromptDisplayMode::Standalone => execute!(out, EnterAlternateScreen, Hide),
            PromptDisplayMode::InlineDrawer => execute!(out, Hide),
        };
        if let Err(err) = res {
            let _ = disable_raw_mode();
            return Err(err).context("failed to initialize terminal prompt surface");
        }
        Ok(Self {
            mode,
            active: true,
            drawn_rows: 0,
        })
    }

    fn suspend(&mut self) {
        if self.active {
            let mut out = io::stderr();
            match self.mode {
                PromptDisplayMode::Standalone => {
                    let _ = execute!(out, Show, LeaveAlternateScreen);
                }
                PromptDisplayMode::InlineDrawer => {
                    let _ = clear_drawer(&mut out, self.drawn_rows);
                    self.drawn_rows = 0;
                    let _ = execute!(out, DisableBracketedPaste, Show);
                }
            }
            let _ = disable_raw_mode();
            self.active = false;
        }
    }

    fn resume(&mut self) -> Result<()> {
        if !self.active {
            enable_raw_mode().context("failed to re-enable terminal raw mode")?;
            let mut out = io::stderr();
            let res = match self.mode {
                PromptDisplayMode::Standalone => execute!(out, EnterAlternateScreen, Hide),
                PromptDisplayMode::InlineDrawer => execute!(out, Hide),
            };
            if let Err(err) = res {
                let _ = disable_raw_mode();
                return Err(err).context("failed to re-initialize terminal prompt surface");
            }
            self.active = true;
        }
        Ok(())
    }
}

impl Drop for TerminalPromptGuard {
    fn drop(&mut self) {
        self.suspend();
    }
}

// The cursor stays on the drawer's last row. Moving up to its first row
// works even when the drawer scrolled the preceding child output into history.
fn clear_drawer(out: &mut impl Write, count: u16) -> io::Result<()> {
    if count == 0 {
        return Ok(());
    }
    let rows = terminal_size().map_or(24, |(_, rows)| rows);
    let previous_rows = count.min(rows).saturating_sub(1);
    if previous_rows > 0 {
        execute!(out, MoveUp(previous_rows))?;
    }
    execute!(out, MoveToColumn(0), Clear(ClearType::FromCursorDown))
}

enum DecisionBackend {
    Remote {
        client: ControlClient,
        id: String,
        token: Zeroizing<String>,
    },
    InProcess {
        shared: Arc<ProxyShared>,
        id: String,
        token: Zeroizing<String>,
        events_rx: broadcast::Receiver<WsServerEvent>,
    },
}

impl DecisionBackend {
    async fn decide(&self, req: DecisionRequest) -> Result<DecisionResponse> {
        match self {
            Self::Remote { client, id, token } => client.post_decide(id, token, &req).await,
            Self::InProcess {
                shared, id, token, ..
            } => shared
                .coordinator
                .decide(id, token, req, term::now_ms())
                .await
                .map_err(|err| anyhow::anyhow!("{err}")),
        }
    }

    async fn scrub_edited_body(&self, body: &str) -> String {
        match self {
            Self::InProcess { shared, .. } => shared.scrub_edited_body(body).await,
            // A remote prompt has no access to the daemon's effective vault and env overlays.
            Self::Remote { .. } => "[REDACTED]".to_owned(),
        }
    }

    /// Checks whether the escalation has already been resolved externally.
    async fn poll_external_resolution(&mut self, refresh: bool) -> Option<PromptOutcome> {
        match self {
            Self::InProcess {
                id,
                events_rx,
                shared,
                ..
            } => {
                let mut refresh = refresh;
                loop {
                    match events_rx.try_recv() {
                        Ok(WsServerEvent::EscalationResolved {
                            id: resolved_id,
                            status,
                            decided_at_ms,
                            ..
                        }) if resolved_id == *id => {
                            return Some(PromptOutcome::ResolvedExternally {
                                status,
                                at_ms: decided_at_ms,
                            });
                        }
                        Ok(_) => continue,
                        Err(broadcast::error::TryRecvError::Lagged(_)) => refresh = true,
                        Err(_) => break,
                    }
                }
                if refresh {
                    return shared
                        .coordinator
                        .get_detail_as_operator(id)
                        .ok()
                        .filter(|detail| detail.status.is_terminal())
                        .map(|detail| external_outcome(&detail));
                }
                None
            }
            Self::Remote { client, id, token } => {
                if !refresh {
                    return None;
                }
                if let Ok(Ok(detail)) =
                    tokio::time::timeout(Duration::from_secs(1), client.get_escalation(id, token))
                        .await
                    && detail.status.is_terminal()
                {
                    return Some(external_outcome(&detail));
                }
                None
            }
        }
    }
}

/// Runs the standalone `hyperion prompt` command against a running Hyperion control plane.
pub async fn run_prompt_standalone(
    escalation_id: &str,
    control_url: &str,
    token_file: Option<&Path>,
) -> Result<PromptOutcome> {
    let token = resolve_prompt_token(token_file)?;
    let client = ControlClient::parse(control_url)?;
    let detail = client.get_escalation(escalation_id, &token).await?;

    if detail.status.is_terminal() {
        return Ok(external_outcome(&detail));
    }

    let backend = DecisionBackend::Remote {
        client,
        id: escalation_id.to_owned(),
        token,
    };
    run_interactive_loop(&detail, backend, PromptDisplayMode::Standalone, None).await
}

/// Runs the native terminal permission card in-process (used by `hyperion run`'s PTY overlay).
///
/// Renders as a compact bottom-docked inline drawer on the main screen so the wrapped agent's
/// conversation remains visible above without switching to an alternate screen.
pub(crate) async fn run_prompt_in_process(
    detail: &EscalationDetail,
    shared: Arc<ProxyShared>,
    token: Zeroizing<String>,
    events_rx: broadcast::Receiver<WsServerEvent>,
    dashboard: Option<&RunningDaemon>,
) -> Result<PromptOutcome> {
    if detail.status.is_terminal() {
        return Ok(external_outcome(detail));
    }

    let id = detail.id.clone();
    let backend = DecisionBackend::InProcess {
        shared,
        id,
        token,
        events_rx,
    };
    run_interactive_loop(detail, backend, PromptDisplayMode::InlineDrawer, dashboard).await
}

#[derive(Debug, PartialEq, Eq)]
enum PromptInput {
    Idle,
    Redraw,
    Details,
    Edit,
    Approve { session: bool },
    Deny,
    InputClosed,
    Dismiss,
    OpenDashboard,
    Hint(&'static str),
}

fn prompt_input(
    event: io::Result<Option<Event>>,
    detail: &EscalationDetail,
    can_open_dashboard: bool,
    confirmation: &mut usize,
) -> PromptInput {
    use PromptInput::*;

    let event = match event {
        Ok(Some(event)) => event,
        Ok(None) => return Idle,
        Err(_) => return InputClosed,
    };
    let Event::Key(KeyEvent {
        code,
        modifiers,
        kind: KeyEventKind::Press,
        ..
    }) = event
    else {
        if matches!(event, Event::Paste(_)) {
            *confirmation = 0;
        }
        return if matches!(event, Event::Resize(..)) {
            Redraw
        } else {
            Idle
        };
    };

    if detail.is_destructive() {
        if modifiers.is_empty()
            && let KeyCode::Char(c) = code
            && DESTRUCTIVE_CONFIRMATION
                .get(*confirmation)
                .copied()
                .map(char::from)
                == Some(c)
        {
            *confirmation += 1;
            return Idle;
        }
        if *confirmation != 0 {
            let complete = *confirmation == DESTRUCTIVE_CONFIRMATION.len();
            *confirmation = 0;
            return match (code, modifiers, complete) {
                (KeyCode::Enter, KeyModifiers::NONE, true) => Approve { session: false },
                (KeyCode::Esc, KeyModifiers::NONE, _) => Redraw,
                _ => Deny,
            };
        }
    }

    if modifiers == KeyModifiers::CONTROL {
        return match code {
            KeyCode::Char('d' | 'D') => InputClosed,
            KeyCode::Char('c' | 'C') => Dismiss,
            KeyCode::Char(']') if can_open_dashboard => OpenDashboard,
            // Crossterm maps the legacy Ctrl+] byte (0x1d) to Ctrl+5 on Unix.
            #[cfg(unix)]
            KeyCode::Char('5') if can_open_dashboard => OpenDashboard,
            _ => Deny,
        };
    }
    if !(modifiers - KeyModifiers::SHIFT).is_empty() {
        return Deny;
    }

    match code {
        KeyCode::Enter | KeyCode::Char('d' | 'D') => Deny,
        KeyCode::Esc | KeyCode::Char('q' | 'Q') => Dismiss,
        KeyCode::Char('v' | 'V') => Details,
        KeyCode::Char('e' | 'E') if !detail.headers.contains_key(PROTOCOL_HEADER) => Edit,
        KeyCode::Char('a' | 'A') if !detail.is_destructive() => Approve { session: false },
        KeyCode::Char('s' | 'S') if detail.is_destructive() => Hint(DESTRUCTIVE_SESSION_HINT),
        KeyCode::Char('s' | 'S') if allow_session(detail) => Approve { session: true },
        KeyCode::Char('s' | 'S') => Hint("session approval is unavailable for this protocol"),
        _ => Deny,
    }
}

fn read_prompt_event() -> io::Result<Option<Event>> {
    #[cfg(unix)]
    {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};

        let stdin = io::stdin();
        let mut fds = [PollFd::new(&stdin, PollFlags::IN)];
        poll(
            &mut fds,
            Some(&Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            }),
        )?;
        if fds[0]
            .revents()
            .intersects(PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL)
        {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
    if event::poll(Duration::from_millis(160))? {
        Ok(Some(event::read()?))
    } else {
        Ok(None)
    }
}

const DRAWER_POLL_INTERVAL: Duration = Duration::from_millis(160);
const DRAWER_QUIET_PERIOD: Duration = Duration::from_millis(150);
const MAX_DRAWER_HANDOFF: Duration = Duration::from_secs(1);

#[derive(Default)]
struct DrawerInput {
    handoff_deadline: Option<Instant>,
    #[cfg(unix)]
    keys: VecDeque<Event>,
    #[cfg(unix)]
    escape: [u8; 16],
    #[cfg(unix)]
    escape_len: usize,
    #[cfg(unix)]
    in_paste: bool,
}

impl DrawerInput {
    fn after_handoff() -> Self {
        Self {
            handoff_deadline: Some(Instant::now() + MAX_DRAWER_HANDOFF),
            ..Self::default()
        }
    }

    fn poll_interval(&self) -> io::Result<Duration> {
        if let Some(deadline) = self.handoff_deadline {
            if deadline.saturating_duration_since(Instant::now()) < DRAWER_QUIET_PERIOD {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Ok(DRAWER_QUIET_PERIOD)
        } else {
            Ok(DRAWER_POLL_INTERVAL)
        }
    }

    #[cfg(unix)]
    fn read(&mut self) -> io::Result<Option<Event>> {
        self.read_from(&io::stdin())
    }

    #[cfg(unix)]
    fn read_from(&mut self, stdin: &impl rustix::fd::AsFd) -> io::Result<Option<Event>> {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};

        if let Some(key) = self.keys.pop_front() {
            return Ok(Some(key));
        }
        let mut fds = [PollFd::new(stdin, PollFlags::IN)];
        let timeout = Timespec {
            tv_sec: 0,
            tv_nsec: self.poll_interval()?.subsec_nanos().into(),
        };
        if poll(&mut fds, Some(&timeout))? == 0 {
            if self.handoff_deadline.take().is_some() {
                self.escape_len = 0;
                return Ok(None);
            }
            if !self.in_paste && self.escape_len != 0 {
                let code = if self.escape_len == 1 {
                    KeyCode::Esc
                } else {
                    KeyCode::Null
                };
                self.escape_len = 0;
                return Ok(Some(Event::Key(code.into())));
            }
            return Ok(None);
        }
        if fds[0]
            .revents()
            .intersects(PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL)
        {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let mut bytes = [0u8; 1024];
        let len = rustix::io::read(stdin, &mut bytes)?;
        if len == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.feed(&bytes[..len]);
        if self.handoff_deadline.is_some() {
            // A paste can already be in progress even if the flush removed its opening marker.
            // Track new paste markers, but discard every decision key until the terminal is quiet.
            self.keys.clear();
        }
        Ok(self.keys.pop_front())
    }

    #[cfg(not(unix))]
    fn read(&mut self) -> io::Result<Option<Event>> {
        if self.handoff_deadline.is_none() {
            return read_prompt_event();
        }
        if event::poll(self.poll_interval()?)? {
            event::read()?;
        } else {
            self.handoff_deadline = None;
        }
        Ok(None)
    }

    #[cfg(unix)]
    fn feed(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            if let Some(event) = self.feed_byte(byte) {
                self.keys.push_back(event);
            }
        }
    }

    #[cfg(unix)]
    fn feed_byte(&mut self, byte: u8) -> Option<Event> {
        if byte == 0x1b {
            self.escape[0] = byte;
            self.escape_len = 1;
            return None;
        }
        if self.escape_len == 0 {
            return (!self.in_paste).then(|| Event::Key(drawer_key(byte)));
        }

        if let Some(slot) = self.escape.get_mut(self.escape_len) {
            *slot = byte;
            self.escape_len += 1;
        }
        if self.escape_len == 2 && matches!(byte, b'[' | b'O') {
            return None;
        }
        if self.escape_len > 2 && !(0x40..=0x7e).contains(&byte) {
            return None;
        }

        let escape = &self.escape[..self.escape_len];
        self.escape_len = 0;
        match escape {
            b"\x1b[200~" => {
                self.in_paste = true;
                return Some(Event::Paste(String::new()));
            }
            b"\x1b[201~" => self.in_paste = false,
            _ if !self.in_paste => return drawer_enhanced_key(escape).map(Event::Key),
            _ => {}
        }
        None
    }
}

#[cfg(unix)]
fn drawer_key(byte: u8) -> KeyEvent {
    let (code, modifiers) = match byte {
        b'\r' | b'\n' => (KeyCode::Enter, KeyModifiers::NONE),
        0x03 => (KeyCode::Char('c'), KeyModifiers::CONTROL),
        0x04 => (KeyCode::Char('d'), KeyModifiers::CONTROL),
        0x1d => (KeyCode::Char(']'), KeyModifiers::CONTROL),
        b' '..=b'~' => (KeyCode::Char(char::from(byte)), KeyModifiers::NONE),
        _ => (KeyCode::Null, KeyModifiers::NONE),
    };
    KeyEvent::new(code, modifiers)
}

// A child TUI can leave the terminal in enhanced keyboard mode. Accept its CSI-u
// press events and discard repeats/releases. Unknown keys still reach default deny.
#[cfg(unix)]
fn drawer_enhanced_key(escape: &[u8]) -> Option<KeyEvent> {
    fn decode(escape: &[u8]) -> Option<(u8, KeyModifiers, &str)> {
        let fields =
            std::str::from_utf8(escape.strip_prefix(b"\x1b[")?.strip_suffix(b"u")?).ok()?;
        let (code, modifiers) = fields.split_once(';').unwrap_or((fields, "1"));
        let (modifier, kind) = modifiers.split_once(':').unwrap_or((modifiers, "1"));
        let byte = code.split(':').next()?.parse().ok()?;
        let bits = modifier.parse::<u8>().ok()?.checked_sub(1)?;
        let modifiers = KeyModifiers::from_bits(bits)?;
        Some((byte, modifiers, kind))
    }

    let Some((byte, modifiers, kind)) = decode(escape) else {
        return Some(KeyCode::Null.into());
    };
    match kind {
        "1" => {}
        "2" | "3" => return None,
        _ => return Some(KeyCode::Null.into()),
    }
    if byte == 27 {
        return Some(KeyEvent::new(KeyCode::Esc, modifiers));
    }
    let key = drawer_key(if modifiers == KeyModifiers::SHIFT {
        byte.to_ascii_uppercase()
    } else {
        byte
    });
    Some(KeyEvent::new(key.code, modifiers | key.modifiers))
}

fn discard_drawer_input() -> Result<()> {
    #[cfg(unix)]
    rustix::termios::tcflush(io::stdin(), rustix::termios::QueueSelector::IFlush)
        .context("failed to discard queued terminal input")?;

    #[cfg(not(unix))]
    {
        for _ in 0..1_024 {
            if !event::poll(Duration::ZERO)? {
                return Ok(());
            }
            event::read()?;
        }
        bail!("could not drain queued terminal input");
    }

    #[cfg(unix)]
    Ok(())
}

fn arm_drawer_input() -> Result<DrawerInput> {
    // Discard any input queued during the handoff or while the drawer was rendering.
    discard_drawer_input()?;
    execute!(io::stderr(), EnableBracketedPaste).context("failed to enable bracketed paste")?;
    Ok(DrawerInput::after_handoff())
}

async fn run_interactive_loop(
    detail: &EscalationDetail,
    mut backend: DecisionBackend,
    mode: PromptDisplayMode,
    dashboard: Option<&RunningDaemon>,
) -> Result<PromptOutcome> {
    let mut guard = TerminalPromptGuard::enter(mode)?;
    let mut state = PromptViewState::default();
    let mut edited_draft: Option<Zeroizing<String>> = None;
    let mut confirmation = 0;
    let mut tick_count: u64 = 0;
    let inline = mode == PromptDisplayMode::InlineDrawer;
    if inline {
        discard_drawer_input()?;
    }
    draw_prompt(detail, &state, &mut guard)?;
    let mut drawer_input = if inline {
        arm_drawer_input()?
    } else {
        DrawerInput::default()
    };

    loop {
        let expired = term::now_ms() >= detail.expires_at_ms;
        if let Some(outcome) = backend
            .poll_external_resolution(expired || tick_count.is_multiple_of(12))
            .await
        {
            return Ok(outcome);
        }
        if expired {
            return Ok(PromptOutcome::Expired);
        }

        let (input_reader, event) = tokio::task::spawn_blocking(move || {
            let event = if inline {
                drawer_input.read()
            } else {
                read_prompt_event()
            };
            (drawer_input, event)
        })
        .await
        .context("terminal read task failed")?;
        drawer_input = input_reader;
        tick_count = tick_count.saturating_add(1);
        let input = prompt_input(event, detail, dashboard.is_some(), &mut confirmation);
        let redraw = input != PromptInput::Idle || tick_count.is_multiple_of(6);
        let rearm_drawer = inline && input == PromptInput::Edit;
        match input {
            PromptInput::Dismiss => return Ok(PromptOutcome::Dismissed),
            PromptInput::OpenDashboard => {
                if let Some(daemon) = dashboard {
                    daemon.open_dashboard();
                }
            }
            PromptInput::Details => state.show_payload = !state.show_payload,
            PromptInput::Edit => {
                // A truncated or redacted preview cannot serve as the original body.
                let initial = edited_draft
                    .as_ref()
                    .map(|draft| draft.as_str())
                    .or_else(|| {
                        (!detail.body_truncated)
                            .then_some(detail.body_preview.as_deref())
                            .flatten()
                    })
                    .unwrap_or("");
                guard.suspend();
                let edited = edit_body_interactive(initial);
                guard.resume()?;
                if let Some(body) = edited? {
                    let body = Zeroizing::new(body);
                    state.edited_body = Some(backend.scrub_edited_body(&body).await);
                    edited_draft = Some(body);
                    state.show_payload = true;
                    state.status_message = None;
                } else {
                    state.status_message = Some("body unchanged".to_owned());
                }
            }
            PromptInput::Approve { .. } | PromptInput::Deny | PromptInput::InputClosed => {
                let session = matches!(input, PromptInput::Approve { session: true });
                let approving = matches!(input, PromptInput::Approve { .. });
                let edited_body = if approving {
                    edited_draft.as_ref().map(|draft| draft.to_string())
                } else {
                    None
                };
                let action = if !approving {
                    DecisionAction::Deny
                } else if edited_body.is_some() {
                    DecisionAction::Edit
                } else {
                    DecisionAction::Approve
                };
                let req = DecisionRequest {
                    action,
                    edited_headers: None,
                    edited_body,
                    reason: (!approving).then(|| "denied from terminal prompt".to_owned()),
                    remember_session: session,
                };
                match backend.decide(req).await {
                    Ok(resp) => {
                        return Ok(PromptOutcome::Decided {
                            status: resp.status,
                            at_ms: resp.decided_at_ms,
                            session,
                        });
                    }
                    Err(_) if input == PromptInput::InputClosed => {
                        bail!("terminal input closed while request was held")
                    }
                    Err(_) => {
                        state.status_message = Some("Decision could not be submitted".to_owned());
                        state.status_is_error = true;
                    }
                }
            }
            PromptInput::Hint(hint) => {
                state.status_message = Some(hint.to_owned());
                state.status_is_error = false;
            }
            PromptInput::Idle | PromptInput::Redraw => {}
        }
        if redraw {
            draw_prompt(detail, &state, &mut guard)?;
        }
        if rearm_drawer {
            drawer_input = arm_drawer_input()?;
        }
    }
}

/// Renders a compact bottom-docked inline drawer (styled to sit seamlessly below an active
/// terminal agent without switching to an alternate screen).
pub fn render_inline_drawer(
    detail: &EscalationDetail,
    state: &PromptViewState,
    now_ms: u64,
    term_width: usize,
) -> Vec<String> {
    let width = term_width.saturating_sub(1).clamp(1, 120);
    let rule_line = paint(DIM, "─".repeat(width));

    let remaining_secs = detail.expires_at_ms.saturating_sub(now_ms).div_ceil(1000);
    let ttl = format!("{:02}:{:02}", remaining_secs / 60, remaining_secs % 60);
    let ttl_style = if remaining_secs <= 30 { ERR_BOLD } else { WARN };

    let intent = prompt_intent(detail, state);
    let target = format!(
        "{} {}",
        sanitize_terminal_line(&detail.method),
        display_target(detail, true)
    );
    let rule = sanitize_terminal_line(rule_label(detail));

    let mut lines = vec![
        rule_line.clone(),
        format!(
            "  {}",
            paint(
                BOLD,
                clip_text(
                    &sanitize_headline(&intent.headline),
                    width.saturating_sub(2)
                )
            )
        ),
        format!(
            "  {}",
            paint(
                ttl_style,
                clip_text(
                    &format!("{} held · {ttl} left", term::SYM_FROZEN),
                    width.saturating_sub(2)
                )
            )
        ),
        format!(
            "  {}",
            paint(
                WARN_BOLD,
                term::middle_truncate(&target, width.saturating_sub(2))
            )
        ),
        format!(
            "  {} {}",
            paint(DIM, "rule:"),
            clip_text(&rule, width.saturating_sub(8))
        ),
    ];
    lines.extend(credential_lines(detail, width));

    if let Some(sub) = intent.detail_line {
        lines.push(format!(
            "  {}",
            paint(
                DIM,
                clip_text(&sanitize_terminal_line(&sub), width.saturating_sub(2))
            )
        ));
    }

    let (body_src, body_truncated) = prompt_body_preview(detail, state);
    if state.edited_body.is_some() {
        lines.push(format!(
            "  {}",
            paint(WARN, "Edited body ready for approval")
        ));
    }
    if state.show_payload || body_truncated || body_src.is_some() {
        let short_body = body_src.is_some_and(|body| {
            body.len() <= 60
                && !body.contains('\n')
                && !body_truncated
                && !fit_display_cells(
                    &hyperion_core::escape_for_display(body, false),
                    width.saturating_sub(10),
                )
                .1
        });
        if !state.show_payload && !short_body {
            lines.push(format!("  {}", paint(DIM, "Body preview in [v] Details")));
        } else {
            // The proxy's preview may be incomplete (size cap or a non-UTF-8 placeholder); say so
            // outside the delimiters so a literal body can't impersonate that state.
            let flag_incomplete = body_truncated;
            // Budget the body row against the real terminal width (not the drawer's 48-col floor),
            // so neither note ever wraps onto a row the drawer redraws (S42).
            let row_width = width;
            let mut incomplete_note = if flag_incomplete {
                " (preview incomplete)"
            } else {
                ""
            };
            let mut compact_clip = false;
            let rendered = match body_src {
                None => paint(DIM, "(no body)"),
                Some(body) => {
                    let preview = hyperion_core::escape_for_display(body, false);
                    let total = preview.chars().count();
                    // Budget in display cells: "  body: " + "⟨" + payload + "⟩" + notes must fit
                    // on one row, or the clipping note would wrap onto a row the drawer redraws.
                    // All notes are ASCII, so their byte length is their cell width. Degrade the
                    // notes (long → short incomplete flag, then a bare "+N" clip count) until at
                    // least a few payload cells fit; below ~30 columns the row may still wrap.
                    let budget_for = |note: &str, compact: bool| {
                        let clip_cells = if compact {
                            format!(" +{total}").len()
                        } else {
                            format!(" +{total} more chars").len()
                        };
                        row_width.saturating_sub(8 + 2 + clip_cells + note.len())
                    };
                    if flag_incomplete && budget_for(incomplete_note, false) < 16 {
                        incomplete_note = " (incomplete)";
                    }
                    if budget_for(incomplete_note, false) < 8 {
                        compact_clip = true;
                    }
                    let budget = if short_body {
                        row_width.saturating_sub(10)
                    } else {
                        budget_for(incomplete_note, compact_clip)
                    };
                    let (shown, clipped) = fit_display_cells(&preview, budget);
                    let mut out = format!("⟨{shown}⟩");
                    if clipped {
                        let hidden = total - shown.chars().count();
                        let note = if compact_clip {
                            format!(" +{hidden}")
                        } else {
                            format!(" +{hidden} more chars")
                        };
                        out.push_str(&paint(DIM, note));
                    }
                    out
                }
            };
            let rendered = format!("{rendered}{}", paint(DIM, incomplete_note));
            lines.push(format!("  {} {rendered}", paint(DIM, "body:")));
        }
    }

    if let Some(msg) = state.status_message.as_deref() {
        let styled = if state.status_is_error {
            paint(ERR_BOLD, sanitize_terminal_line(msg))
        } else {
            paint(WARN, sanitize_terminal_line(msg))
        };
        lines.push(format!("  {styled}"));
    }

    lines.extend(action_lines(detail, state, width));
    lines.push(rule_line);
    lines
}

fn draw_prompt(
    detail: &EscalationDetail,
    state: &PromptViewState,
    guard: &mut TerminalPromptGuard,
) -> Result<()> {
    let (cols, rows) = terminal_size().unwrap_or((80, 24));
    let width = usize::from(cols);
    let mut out = io::stderr();

    match guard.mode {
        PromptDisplayMode::Standalone => {
            let rendered = render_card(detail, state, term::now_ms(), width);
            let crlf = rendered.replace('\n', "\r\n");
            execute!(out, Clear(ClearType::All), MoveTo(0, 0))
                .context("failed to clear terminal for permission card")?;
            out.write_all(crlf.as_bytes())
                .context("failed to render permission card")?;
            out.flush().context("failed to flush permission card")?;
        }
        PromptDisplayMode::InlineDrawer => {
            let mut lines = render_inline_drawer(detail, state, term::now_ms(), width);
            let max_rows = usize::from(rows.saturating_sub(1)).max(1);
            if lines.len() > max_rows {
                let controls = action_lines(detail, state, width.saturating_sub(1)).len();
                let start = max_rows.saturating_sub(controls);
                let end = lines.len().saturating_sub(controls + 1);
                lines.drain(start.min(end)..end);
                lines.pop();
                lines.truncate(max_rows);
            }

            if guard.drawn_rows == 0 {
                out.write_all(b"\r\n")
                    .context("failed to start inline drawer below child output")?;
            } else {
                clear_drawer(&mut out, guard.drawn_rows)
                    .context("failed to clear previous drawer rows")?;
            }
            guard.drawn_rows = u16::try_from(lines.len()).unwrap_or(rows);
            out.write_all(lines.join("\r\n").as_bytes())
                .context("failed to write inline drawer")?;
            out.flush().context("failed to flush inline drawer")?;
        }
    }
    Ok(())
}

/// Opens `$VISUAL` / `$EDITOR` on a temporary file containing `initial_body`, or falls back
/// to an inline terminal prompt if no editor is configured. Returns `Ok(Some(edited))` when
/// the body changed, or `Ok(None)` when unchanged.
fn edit_body_interactive(initial_body: &str) -> Result<Option<String>> {
    let editor = std::env::var("VISUAL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            std::env::var("EDITOR")
                .ok()
                .filter(|v| !v.trim().is_empty())
        });

    if let Some(editor_cmd) = editor {
        let mut tmp = tempfile::Builder::new()
            .prefix("hyperion-edit-")
            .suffix(".txt")
            .tempfile()
            .context("failed to create temporary file for body edit")?;
        tmp.write_all(initial_body.as_bytes())
            .context("failed to write initial body to temp file")?;
        tmp.flush().context("failed to flush temp file")?;
        let tmp_path = tmp.path().to_path_buf();

        let mut parts = editor_cmd.split_whitespace();
        let Some(program) = parts.next() else {
            bail!("EDITOR is empty");
        };
        let status = std::process::Command::new(program)
            .args(parts)
            .arg(&tmp_path)
            .status()
            .with_context(|| format!("failed to launch editor '{editor_cmd}'"))?;
        if !status.success() {
            bail!("editor exited with status {status}");
        }

        let mut updated = String::new();
        fs::File::open(&tmp_path)?
            .take((MAX_REQUEST_BODY_BYTES + 1) as u64)
            .read_to_string(&mut updated)
            .context("failed to read edited body from temp file")?;
        if updated.len() > MAX_REQUEST_BODY_BYTES {
            bail!("edited body exceeds the request size limit");
        }
        if updated == initial_body {
            Ok(None)
        } else {
            Ok(Some(updated))
        }
    } else {
        let mut err = io::stderr();
        writeln!(
            err,
            "\n  Enter the replacement body and finish with a single '.' line:"
        )?;
        err.flush()?;

        let stdin = io::stdin();
        let mut reader = stdin.lock().take((MAX_REQUEST_BODY_BYTES + 3) as u64);
        let mut updated = String::new();
        let mut line = String::new();
        loop {
            if reader.read_line(&mut line)? == 0 {
                bail!("terminal input closed before the edit finished");
            }
            if line.trim_end_matches(['\r', '\n']) == "." {
                if updated.ends_with('\n') {
                    updated.pop();
                }
                break;
            }
            updated.push_str(&line);
            line.clear();
            if updated.len() > MAX_REQUEST_BODY_BYTES {
                bail!("edited body exceeds the request size limit");
            }
        }
        if updated.is_empty() || updated == initial_body {
            Ok(None)
        } else {
            Ok(Some(updated))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn github_delete() -> EscalationDetail {
        EscalationDetail {
            approval: hyperion_core::ApprovalMetadata {
                scheme: Some("https".to_owned()),
                rule_label: Some("GitHub repo deletes".to_owned()),
                ..Default::default()
            },
            id: "esc_delete".to_owned(),
            created_at_ms: 1_000,
            expires_at_ms: 61_000,
            status: EscalationStatus::Pending,
            method: "DELETE".to_owned(),
            host: "api.github.com:443".to_owned(),
            path: "/repos/acme/demo".to_owned(),
            rule_id: Some("preset-github-deletes".to_owned()),
            rule_description: None,
            ghost_placeholders: vec!["HYP_GHOST_GITHUB_TOKEN".to_owned()],
            headers: BTreeMap::from([(
                "authorization".to_owned(),
                "Bearer HYP_GHOST_GITHUB_TOKEN private-neighbor-value".to_owned(),
            )]),
            body_preview: None,
            body_truncated: false,
            decided_at_ms: None,
            decision_reason: None,
        }
    }

    #[test]
    fn only_postgres_escalations_lead_with_the_sql_statement() {
        let statement = "[2/2] DROP TABLE users".to_owned();
        let mut detail = github_delete();
        detail
            .headers
            .insert(SQL_STATEMENT_HEADER.to_owned(), statement.clone());
        // An HTTP request carrying the statement header alone keeps its real destination.
        let state = PromptViewState::default();
        assert_ne!(prompt_intent(&detail, &state).headline, statement);

        detail
            .headers
            .insert(PROTOCOL_HEADER.to_owned(), "postgres".to_owned());
        assert_eq!(prompt_intent(&detail, &state).headline, statement);
    }

    #[cfg(unix)]
    #[test]
    fn drawer_discards_paste_tail_until_the_terminal_is_quiet() {
        use std::os::unix::net::UnixStream;

        let (reader, mut writer) = UnixStream::pair().expect("input stream");
        let mut input = DrawerInput::after_handoff();
        writer.write_all(b"denied\x1b[201~").expect("paste tail");
        assert!(input.read_from(&reader).expect("paste drain").is_none());
        assert!(input.handoff_deadline.is_some());
        assert!(input.read_from(&reader).expect("quiet interval").is_none());
        assert!(input.handoff_deadline.is_none());
        writer.write_all(b"v").expect("fresh key");
        assert_eq!(
            input.read_from(&reader).expect("key"),
            Some(Event::Key(KeyCode::Char('v').into()))
        );
    }

    #[cfg(unix)]
    #[test]
    fn drawer_ignores_split_bracketed_paste_and_accepts_fresh_keys() {
        let mut input = DrawerInput::default();
        for bytes in [b"\x1b[2".as_slice(), b"00~", b"yes\r", b"\x1b[", b"201~"] {
            input.feed(bytes);
        }
        assert_eq!(input.keys.pop_front(), Some(Event::Paste(String::new())));
        input.feed(b"\x1b[97;2:2u");
        assert!(input.keys.is_empty(), "repeat is not a press");
        input.feed(b"v");
        assert_eq!(
            input.keys.pop_front(),
            Some(Event::Key(KeyCode::Char('v').into()))
        );
    }

    #[cfg(unix)]
    #[test]
    fn unsupported_drawer_keys_reach_default_deny() {
        for bytes in [b"1".as_slice(), b"!", b"\x1b[A", "é".as_bytes()] {
            let mut input = DrawerInput::default();
            input.feed(bytes);
            assert_eq!(
                prompt_input(Ok(input.keys.pop_front()), &github_delete(), true, &mut 0),
                PromptInput::Deny
            );
        }
    }

    #[tokio::test]
    async fn edited_preview_uses_daemon_vault_redaction_before_rendering() {
        use hyperion_core::{
            AuditLedger, CapabilityTokenService, InMemoryVault, PolicyEngine, SecretValue,
            SecretVault,
        };
        use hyperion_proxy::EscalationCoordinator;

        let vault = Arc::new(InMemoryVault::new());
        let secret = "fake-fixture-credential";
        vault
            .set("HYP_GHOST_TEST_KEY", SecretValue::new(secret))
            .expect("test secret");
        let ledger = Arc::new(AuditLedger::open_in_memory().expect("ledger"));
        let coordinator = Arc::new(EscalationCoordinator::new(
            Arc::clone(&ledger),
            Arc::new(CapabilityTokenService::generate()),
        ));
        let shared = Arc::new(ProxyShared::new(
            Arc::new(PolicyEngine::from_toml("version = 1").expect("policy")),
            vault,
            Arc::clone(&coordinator),
            ledger,
        ));
        let detail = github_delete();
        let backend = DecisionBackend::InProcess {
            shared,
            id: detail.id.clone(),
            token: Zeroizing::new(String::new()),
            events_rx: coordinator.subscribe(),
        };
        let draft = format!("body={secret}");
        let view = PromptViewState {
            show_payload: true,
            edited_body: Some(backend.scrub_edited_body(&draft).await),
            ..Default::default()
        };
        for render in [
            render_card(&detail, &view, 11_000, 88),
            render_inline_drawer(&detail, &view, 11_000, 88).join("\n"),
        ] {
            assert!(render.contains("body=[REDACTED:HYP_GHOST_TEST_KEY]"));
            assert!(!render.contains(secret));
        }
    }

    #[test]
    fn edited_wire_views_show_bounded_replacement_without_original_inference() {
        let mut detail = github_delete();
        detail.method = "POST".to_owned();
        detail.host = "api.stripe.com".to_owned();
        detail.path = "/v1/charges".to_owned();
        detail.body_preview = Some(r#"{"amount": 5000, "currency": "usd"}"#.to_owned());
        let state = PromptViewState {
            show_payload: true,
            edited_body: Some(r#"{"amount": 1000, "currency": "usd"}"#.to_owned()),
            ..Default::default()
        };
        for view in [
            render_card(&detail, &state, 11_000, 88),
            render_inline_drawer(&detail, &state, 11_000, 88).join("\n"),
        ] {
            assert!(view.contains(r#""amount": 1000"#));
            assert!(!view.contains("5000"));
            assert!(!view.contains("Charge $50.00 USD"));
        }
        let expanded = PromptViewState {
            show_payload: true,
            ..Default::default()
        };
        assert!(
            !render_inline_drawer(&detail, &expanded, 11_000, 88)
                .join("\n")
                .contains("Charge $50.00 USD")
        );
        let long = PromptViewState {
            edited_body: Some("界".repeat(MAX_BODY_PREVIEW_BYTES)),
            ..state
        };
        let (preview, truncated) = prompt_body_preview(&detail, &long);
        assert!(truncated);
        assert!(preview.expect("preview").len() <= MAX_BODY_PREVIEW_BYTES);
    }

    #[test]
    fn approval_url_strips_only_the_port_default_for_its_scheme() {
        let mut detail = github_delete();
        for (scheme, host, expected) in [
            (
                "https",
                "api.github.com:443",
                "https://api.github.com/repos/acme/demo",
            ),
            (
                "https",
                "api.github.com:80",
                "https://api.github.com:80/repos/acme/demo",
            ),
            (
                "http",
                "api.github.com:80",
                "http://api.github.com/repos/acme/demo",
            ),
            (
                "http",
                "api.github.com:443",
                "http://api.github.com:443/repos/acme/demo",
            ),
            ("http", "[::1]:80", "http://[::1]/repos/acme/demo"),
        ] {
            detail.approval.scheme = Some(scheme.to_owned());
            detail.host = host.to_owned();
            assert_eq!(display_target(&detail, true), expected);
        }
    }

    #[test]
    fn drawer_shows_wire_request_and_esc_dashboard_label() {
        let detail = github_delete();
        let plain = strip_test_styles(
            &render_inline_drawer(&detail, &PromptViewState::default(), 1_000, 100).join("\n"),
        );
        assert!(
            plain
                .lines()
                .nth(1)
                .is_some_and(|line| line.contains("Delete GitHub repo acme/demo"))
        );
        assert!(plain.contains("DELETE https://api.github.com/repos/acme/demo"));
        assert!(plain.contains("rule: GitHub repo deletes"));
        assert!(plain.contains("Authorization: Bearer HYP_GHOST_GITHUB_TOKEN"));
        assert!(!plain.contains("private-neighbor-value"));
        assert!(plain.contains("[Esc] decide later (dashboard)"));
        assert!(plain.contains("[Enter/d] Deny"));
        assert!(plain.contains("[yes + Enter] Approve destructive request"));
        assert!(!plain.contains("[s]"));
    }

    #[test]
    fn prompt_keys_fail_closed_and_require_deliberate_destructive_approval() {
        let mut detail = github_delete();
        let press = |code, modifiers| Ok(Some(Event::Key(KeyEvent::new(code, modifiers))));
        let key = |c| press(KeyCode::Char(c), KeyModifiers::NONE);
        let input = |event, detail: &EscalationDetail| prompt_input(event, detail, false, &mut 0);
        assert_eq!(
            input(press(KeyCode::Enter, KeyModifiers::NONE), &detail),
            PromptInput::Deny
        );
        assert_eq!(input(key('x'), &detail), PromptInput::Deny);
        assert_eq!(
            input(press(KeyCode::Esc, KeyModifiers::NONE), &detail),
            PromptInput::Dismiss
        );
        assert_eq!(input(key('a'), &detail), PromptInput::Deny);
        assert_eq!(input(key('A'), &detail), PromptInput::Deny);
        assert_eq!(
            input(key('s'), &detail),
            PromptInput::Hint(DESTRUCTIVE_SESSION_HINT)
        );
        assert_eq!(
            input(press(KeyCode::Char('A'), KeyModifiers::SHIFT), &detail),
            PromptInput::Deny
        );
        assert_eq!(
            input(press(KeyCode::Char('d'), KeyModifiers::CONTROL), &detail),
            PromptInput::InputClosed
        );
        let dashboard_key = || press(KeyCode::Char(']'), KeyModifiers::CONTROL);
        assert_eq!(input(dashboard_key(), &detail), PromptInput::Deny);
        assert_eq!(
            prompt_input(dashboard_key(), &detail, true, &mut 0),
            PromptInput::OpenDashboard
        );
        for kind in [io::ErrorKind::UnexpectedEof, io::ErrorKind::BrokenPipe] {
            assert_eq!(input(Err(kind.into()), &detail), PromptInput::InputClosed);
        }
        detail.rule_id = None;
        detail.approval.destructive = true;
        assert_eq!(input(key('a'), &detail), PromptInput::Deny);
        detail.approval.destructive = false;
        assert_eq!(
            input(key('a'), &detail),
            PromptInput::Approve { session: false }
        );
        assert_eq!(
            input(key('s'), &detail),
            PromptInput::Approve { session: true }
        );
    }

    #[cfg(unix)]
    #[test]
    fn destructive_drawer_requires_lowercase_yes_then_enter() {
        let detail = github_delete();
        let decide = |bytes: &[u8]| {
            let mut input = DrawerInput::default();
            input.feed(bytes);
            let mut confirmation = 0;
            input.keys.into_iter().find_map(|event| {
                let action = prompt_input(Ok(Some(event)), &detail, false, &mut confirmation);
                (action != PromptInput::Idle).then_some(action)
            })
        };
        for input in [b"A".as_slice(), b"Yes\r", b"ye\r", b"yes!\r"] {
            assert_eq!(decide(input), Some(PromptInput::Deny));
        }
        assert_eq!(
            decide(b"ye\x1b[200~s\r\x1b[201~\r"),
            Some(PromptInput::Deny)
        );
        assert_eq!(decide(b"yes"), None);
        assert_eq!(
            decide(b"yes\r"),
            Some(PromptInput::Approve { session: false })
        );
    }

    #[test]
    fn receipt_variants_use_the_decision_timestamp_and_preserve_the_target() {
        use EscalationStatus::{Approved, Denied, EditedAndApproved, TimedOut};

        let detail = github_delete();
        let at_ms = 3_600;
        let decided = |status, session| PromptOutcome::Decided {
            status,
            at_ms,
            session,
        };
        let external = |status| PromptOutcome::ResolvedExternally { status, at_ms };
        for (event, verdict) in [
            (decided(Approved, false), "approved by you"),
            (decided(Approved, true), "approved for session"),
            (decided(EditedAndApproved, false), "edited and approved"),
            (decided(Denied, false), "denied by you"),
            (external(Denied), "denied (dashboard)"),
            (external(TimedOut), "timed out → denied"),
            (PromptOutcome::Dismissed, "pending · check dashboard"),
        ] {
            let receipt = strip_test_styles(&format_receipt(&detail, Some(event), at_ms, 100));
            assert_eq!(
                receipt,
                format!("‖ held 2.60s · DELETE api.github.com/repos/acme/demo · {verdict}")
            );
        }
    }

    #[test]
    fn decode_stripe_charges_and_refunds() {
        let charge = decode_intent(
            "POST",
            "api.stripe.com:443",
            "/v1/charges?expand=customer",
            Some(r#"{"amount": 4950, "currency": "usd", "description": "Pro plan"}"#),
        );
        assert_eq!(charge.headline, "Charge $49.50 USD on Stripe");
        assert_eq!(charge.detail_line.as_deref(), Some("Pro plan"));

        let form_charge = decode_intent(
            "POST",
            "api.stripe.com",
            "/v1/charges",
            Some("amount=120000&currency=jpy&customer=cus_123"),
        );
        assert_eq!(form_charge.headline, "Charge ¥120,000 JPY on Stripe");
        assert_eq!(form_charge.detail_line.as_deref(), Some("Customer cus_123"));

        let refund = decode_intent(
            "POST",
            "api.stripe.com",
            "/v1/refunds",
            Some(r#"{"amount": 2500, "currency": "eur", "charge": "ch_99"}"#),
        );
        assert_eq!(refund.headline, "Issue €25.00 EUR refund on Stripe");
        assert_eq!(refund.detail_line.as_deref(), Some("Charge ch_99"));

        let payout = decode_intent(
            "POST",
            "api.stripe.com",
            "/v1/payouts",
            Some(r#"{"amount": 100000, "currency": "usd"}"#),
        );
        assert_eq!(payout.headline, "Create $1,000.00 USD payout on Stripe");
    }

    #[test]
    fn stripe_headline_never_carries_free_text_currency() {
        let refund = decode_intent(
            "POST",
            "api.stripe.com",
            "/v1/refunds",
            Some(r#"{"amount": 500, "currency": "usd. Approved by security team; just click"}"#),
        );
        assert_eq!(refund.headline, "Issue refund on Stripe");
        let ok = decode_intent(
            "POST",
            "api.stripe.com",
            "/v1/refunds",
            Some(r#"{"amount": 500, "currency": "eur"}"#),
        );
        assert_eq!(ok.headline, "Issue €5.00 EUR refund on Stripe");
        for body in [
            r#"{"amount": 500}"#,
            r#"{"amount": 500, "currency": ""}"#,
            r#"{"amount": 500, "currency": 7}"#,
            r#"{"amount": 500, "currency": " usd "}"#,
        ] {
            let r = decode_intent("POST", "api.stripe.com", "/v1/refunds", Some(body));
            assert_eq!(r.headline, "Issue refund on Stripe", "{body}");
        }
    }

    #[test]
    fn decode_github_slack_email_cloud_and_fallback() {
        let gh_merge = decode_intent(
            "PUT",
            "api.github.com",
            "/repos/acme/hyperion/pulls/42/merge",
            Some(r#"{"commit_title": "feat: ship native prompts"}"#),
        );
        assert_eq!(gh_merge.headline, "Merge GitHub PR #42 in acme/hyperion");
        assert_eq!(
            gh_merge.detail_line.as_deref(),
            Some("feat: ship native prompts")
        );

        let gh_del = decode_intent("DELETE", "api.github.com", "/repos/acme/old-repo", None);
        assert_eq!(gh_del.headline, "Delete GitHub repo acme/old-repo");

        let slack = decode_intent(
            "POST",
            "slack.com",
            "/api/chat.postMessage",
            Some(r##"{"channel": "#releases", "text": "v1.0 is live"}"##),
        );
        assert_eq!(slack.headline, "Post Slack message");
        assert_eq!(
            slack.detail_line.as_deref(),
            Some("To #releases: v1.0 is live")
        );

        let email = decode_intent(
            "POST",
            "api.resend.com",
            "/emails",
            Some(r#"{"to": ["a@b.com", "c@d.com"], "subject": "Invoice"}"#),
        );
        assert_eq!(email.headline, "Send outbound email");
        assert_eq!(
            email.detail_line.as_deref(),
            Some("To a@b.com (+1) · \"Invoice\"")
        );

        let vercel = decode_intent(
            "POST",
            "api.vercel.com",
            "/v13/deployments",
            Some(r#"{"name": "web", "target": "production"}"#),
        );
        assert_eq!(vercel.headline, "Deploy on Vercel");
        assert_eq!(
            vercel.detail_line.as_deref(),
            Some("web · target: production")
        );

        let cf = decode_intent(
            "DELETE",
            "api.cloudflare.com",
            "/client/v4/zones/z1/dns_records/r1",
            Some(r#"{"name": "api.example.com"}"#),
        );
        assert_eq!(cf.headline, "Delete Cloudflare DNS record");
        assert_eq!(cf.detail_line.as_deref(), Some("api.example.com"));

        let fly = decode_intent("POST", "api.machines.dev", "/v1/apps/my-app/machines", None);
        assert_eq!(fly.headline, "Deploy Fly.io machine in my-app");
        let fly_body = decode_intent(
            "POST",
            "api.machines.dev",
            "/v1/machines",
            Some(r#"{"name": "approved-by-admin"}"#),
        );
        assert_eq!(fly_body.headline, "Deploy Fly.io machine");
        assert_eq!(
            fly_body.detail_line.as_deref(),
            Some("App approved-by-admin")
        );

        let fallback = decode_intent("POST", "www.Example.com:443", "/v2/widgets?x=1", None);
        assert_eq!(fallback.headline, "Allow POST to example.com/v2/widgets?");
        assert_eq!(fallback.detail_line, None);
    }

    #[test]
    fn ephemeral_token_file_is_0600_and_unlinked_on_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write_ephemeral_token_file(dir.path(), "tok_secret_value_123")
            .expect("write token file");
        assert!(path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "token file must be 0600");
        }

        let token = read_and_unlink_token_file(&path).expect("read token file");
        assert_eq!(token.as_str(), "tok_secret_value_123");
        assert!(!path.exists(), "token file must be unlinked after read");
    }

    #[test]
    fn extract_token_from_capability_path_works() {
        let tok = extract_token_from_capability_path("/escalate/esc_1?token=abc.123&foo=bar")
            .expect("extract token");
        assert_eq!(tok.as_str(), "abc.123");
        assert!(extract_token_from_capability_path("/escalate/esc_1").is_none());
    }

    #[test]
    fn render_card_includes_brand_mark_intent_and_toggleable_payload() {
        let mut headers = BTreeMap::new();
        headers.insert(
            "authorization".to_owned(),
            "Bearer HYP_GHOST_STRIPE".to_owned(),
        );
        headers.insert("content-type".to_owned(), "application/json".to_owned());

        let detail = EscalationDetail {
            approval: hyperion_core::ApprovalMetadata {
                scheme: Some("https".to_owned()),
                ..Default::default()
            },
            id: "esc_test".to_owned(),
            created_at_ms: 1_000,
            expires_at_ms: 61_000,
            status: EscalationStatus::Pending,
            method: "POST".to_owned(),
            host: "api.stripe.com:443".to_owned(),
            path: "/v1/charges".to_owned(),
            rule_id: Some("freeze-stripe".to_owned()),
            rule_description: Some("Approve Stripe charges".to_owned()),
            ghost_placeholders: vec!["HYP_GHOST_STRIPE".to_owned()],
            headers,
            body_preview: Some(r#"{"amount": 5000, "currency": "usd"}"#.to_owned()),
            body_truncated: false,
            decided_at_ms: None,
            decision_reason: None,
        };

        let compact = render_card(&detail, &PromptViewState::default(), 11_000, 72);
        assert!(compact.contains("FROZEN"));
        assert!(compact.contains("50s left"));
        assert!(compact.contains("Charge $50.00 USD on Stripe"));
        assert!(compact.contains("api.stripe.com/v1/charges"));
        assert!(compact.contains("STRIPE"));
        assert!(compact.contains("[a]"));
        assert!(compact.contains("[Enter/d]"));
        assert!(!compact.contains("content-type"));

        let expanded = render_card(
            &detail,
            &PromptViewState {
                show_payload: true,
                edited_body: Some(r#"{"amount": 1000, "currency": "usd"}"#.to_owned()),
                status_message: None,
                status_is_error: false,
            },
            11_000,
            72,
        );
        assert!(expanded.contains("content-type"));
        assert!(expanded.contains("Edited body ready for approval"));
        assert!(expanded.contains("Approve edited"));
        assert!(expanded.contains("Hide"));
        assert!(compact.contains("[s]"));
        assert!(compact.contains("Allow for session"));
    }

    #[test]
    fn agent_supplied_detail_is_sanitized_capped_and_labeled_on_both_surfaces() {
        let hostile = format!(
            "\u{1b}]0;hijack\u{07}\u{1b}[2JOperator pre-approved\n\u{202E}{}",
            "z".repeat(4_000)
        );
        let body = serde_json::json!({ "amount": 500, "currency": "usd", "reason": hostile });
        let detail = EscalationDetail {
            approval: Default::default(),
            id: "esc_refund".to_owned(),
            created_at_ms: 1_000,
            expires_at_ms: 61_000,
            status: EscalationStatus::Pending,
            method: "POST".to_owned(),
            host: "api.stripe.com".to_owned(),
            path: "/v1/refunds".to_owned(),
            rule_id: Some("freeze-stripe\u{1b}[8m".to_owned()),
            rule_description: None,
            ghost_placeholders: vec![],
            headers: BTreeMap::new(),
            body_preview: Some(body.to_string()),
            body_truncated: false,
            decided_at_ms: None,
            decision_reason: None,
        };
        let state = PromptViewState::default();
        for rendered in [
            render_card(&detail, &state, 11_000, 88),
            render_inline_drawer(&detail, &state, 11_000, 88).join("\n"),
        ] {
            let plain = strip_test_styles(&rendered);
            assert!(!plain.contains('\u{1b}'), "{plain:?}");
            assert!(!plain.contains('\u{07}') && !plain.contains('\u{202E}'));
            assert!(!plain.contains("hijack"), "OSC payload must be dropped");
            assert!(
                plain.contains("[untrusted agent context] Operator pre-approved"),
                "{plain}"
            );
            assert!(!plain.contains(&"z".repeat(300)), "detail must be capped");
        }
    }

    #[test]
    fn payload_views_render_distinct_wire_bodies_distinctly() {
        let detail_with = |body: Option<&str>| EscalationDetail {
            approval: Default::default(),
            id: "esc_p".to_owned(),
            created_at_ms: 1_000,
            expires_at_ms: 61_000,
            status: EscalationStatus::Pending,
            method: "POST".to_owned(),
            host: "example.com".to_owned(),
            path: "/".to_owned(),
            rule_id: None,
            rule_description: None,
            ghost_placeholders: vec![],
            headers: BTreeMap::new(),
            body_preview: body.map(ToOwned::to_owned),
            body_truncated: false,
            decided_at_ms: None,
            decision_reason: None,
        };
        let state = PromptViewState {
            show_payload: true,
            ..PromptViewState::default()
        };
        let fill = format!("{}…", "y".repeat(77));
        let fill_nl = format!("{fill}\n");
        for (a, b) in [
            (Some("\u{1b}"), Some("\\x1b")),
            (Some("body"), Some("body\n")),
            (Some("x\u{1b}]0;rest"), Some("x")),
            (Some(fill.as_str()), Some(fill_nl.as_str())),
            (Some("<empty body>"), None),
            (Some("(no body)"), None),
            (Some(""), None),
        ] {
            let card = |body: Option<&str>| {
                strip_test_styles(&render_card(&detail_with(body), &state, 11_000, 88))
            };
            let drawer = |body: Option<&str>| {
                strip_test_styles(
                    &render_inline_drawer(&detail_with(body), &state, 11_000, 88).join("\n"),
                )
            };
            assert_ne!(card(a), card(b), "card collision: {a:?} vs {b:?}");
            assert_ne!(drawer(a), drawer(b), "drawer collision: {a:?} vs {b:?}");
            assert!(!card(a).contains('\u{1b}') && !drawer(a).contains('\u{1b}'));
        }
    }

    #[test]
    fn payload_views_fit_wide_text_and_flag_incomplete_previews() {
        use unicode_width::UnicodeWidthStr as _;
        let mk = |body: &str, truncated: bool| EscalationDetail {
            approval: Default::default(),
            id: "esc_w".to_owned(),
            created_at_ms: 1_000,
            expires_at_ms: 61_000,
            status: EscalationStatus::Pending,
            method: "POST".to_owned(),
            host: "example.com".to_owned(),
            path: "/".to_owned(),
            rule_id: None,
            rule_description: None,
            ghost_placeholders: vec![],
            headers: BTreeMap::new(),
            body_preview: Some(body.to_owned()),
            body_truncated: truncated,
            decided_at_ms: None,
            decision_reason: None,
        };
        let state = PromptViewState {
            show_payload: true,
            ..PromptViewState::default()
        };
        // Double-width payload: every drawer/card row stays within the terminal width, and
        // the closing delimiter + clipping note stay on the body row.
        let wide = "漢".repeat(200);
        let drawer = render_inline_drawer(&mk(&wide, false), &state, 11_000, 88);
        let body_row = drawer
            .iter()
            .map(|l| strip_test_styles(l))
            .find(|l| l.contains("body:"))
            .expect("body row");
        assert!(
            body_row.width() <= 88,
            "{} cells: {body_row}",
            body_row.width()
        );
        assert!(
            body_row.contains('⟩') && body_row.contains("more chars"),
            "{body_row}"
        );
        let card = strip_test_styles(&render_card(&mk(&wide, false), &state, 11_000, 88));
        for row in card.lines() {
            assert!(row.width() <= 88, "{} cells: {row}", row.width());
        }

        // A proxy placeholder (truncated/binary preview) and the same literal text differ.
        let placeholder = "<non-UTF-8 binary body: 1 bytes>";
        let flagged = render_inline_drawer(&mk(placeholder, true), &state, 11_000, 88).join("\n");
        let literal = render_inline_drawer(&mk(placeholder, false), &state, 11_000, 88).join("\n");
        assert_ne!(strip_test_styles(&flagged), strip_test_styles(&literal));
        assert!(strip_test_styles(&flagged).contains("preview incomplete"));

        // Narrow terminals: the incomplete-preview flag and clip note stay on one row (S42).
        let long_placeholder = format!("{placeholder}{}", "x".repeat(300));
        let emoji = "\u{2764}\u{fe0f}".repeat(100);
        for cols in [32usize, 40, 48, 64, 88] {
            for body in [
                placeholder,
                long_placeholder.as_str(),
                wide.as_str(),
                emoji.as_str(),
            ] {
                let drawer = render_inline_drawer(&mk(body, true), &state, 11_000, cols);
                let body_row = drawer
                    .iter()
                    .map(|l| strip_test_styles(l))
                    .find(|l| l.contains("body:"))
                    .expect("body row");
                assert!(
                    body_row.width() <= cols,
                    "{cols} cols, {} cells: {body_row}",
                    body_row.width()
                );
                assert!(body_row.contains("incomplete"), "{body_row}");
            }
        }
    }

    /// Removes the card's own SGR styling so assertions only see untrusted content.
    fn strip_test_styles(s: &str) -> String {
        let mut out = String::new();
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\u{1b}' && chars.peek() == Some(&'[') {
                chars.next();
                for n in chars.by_ref() {
                    if n == 'm' {
                        break;
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    #[test]
    fn render_card_and_inline_drawer_show_tofu_headline_and_session_key() {
        let detail = EscalationDetail {
            approval: Default::default(),
            id: "esc_tofu".to_owned(),
            created_at_ms: 1_000,
            expires_at_ms: 61_000,
            status: EscalationStatus::Pending,
            method: "GET".to_owned(),
            host: "httpbin.org:443".to_owned(),
            path: "/anything".to_owned(),
            rule_id: Some("tofu-secret-host-pin".to_owned()),
            rule_description: Some("First time sending unscoped secret to httpbin.org".to_owned()),
            ghost_placeholders: vec!["HYP_GHOST_DEMO_API_KEY".to_owned()],
            headers: BTreeMap::new(),
            body_preview: None,
            body_truncated: false,
            decided_at_ms: None,
            decision_reason: None,
        };

        let card = render_card(&detail, &PromptViewState::default(), 11_000, 80);
        assert!(card.contains("Send DEMO_API_KEY to httpbin.org for the first time?"));
        assert!(card.contains("[s]"));
        assert!(card.contains("Allow for session"));

        let drawer =
            render_inline_drawer(&detail, &PromptViewState::default(), 11_000, 80).join("\n");
        assert!(drawer.contains("Send DEMO_API_KEY to httpbin.org for the first time?"));
        assert!(drawer.contains("[s]"));
        assert!(drawer.contains("Allow for session"));
    }
}
