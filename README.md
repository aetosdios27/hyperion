# Hyperion

**Zero-trust credential proxy & human-in-the-loop command fabric for AI agents.**

Hyperion is a single static Rust binary that sits on the wire between your AI agents and the outside world. It keeps raw API keys out of agent processes and lets you pause, inspect, edit, or deny high-risk outbound HTTP/S requests before they ever reach production.

Works out of the box with **Claude Code**, **Codex**, **OpenCode**, and any HTTP/S-speaking agent—with zero changes to the agent itself.

---

## The Problem

Prompt-level guardrails are not a security boundary. Any agent with shell access and real credentials in its environment can leak keys through tool output, logs, or prompt injection—and can issue irreversible writes to Stripe, GitHub, cloud APIs, or production databases the moment a reasoning step goes sideways.

Hyperion enforces credential isolation and human authorization **at the network layer**, where the agent cannot bypass, hallucinate around, or inspect the enforcement boundary.

---

## How Hyperion Works

```text
  +--------------------+
  |      AI Agent      |  Env: OPENAI_API_KEY=HYP_GHOST_OPENAI
  | (Claude/Codex/etc) |       HTTP_PROXY / HTTPS_PROXY=http://127.0.0.1:8787
  +---------+----------+       SSL_CERT_FILE / NODE_EXTRA_CA_CERTS / ...
            |
            |  Outbound HTTP/S with HYP_GHOST_* placeholders
            v
  +-------------------------------------------------------------------+
  |                   Hyperion Local MITM Proxy                       |
  |                                                                   |
  |   1. Policy Engine (hyperion.toml)                                |
  |      - allow  -> proceed directly                                 |
  |      - deny   -> reject immediately (fail closed)                 |
  |      - freeze -> pause in-flight (oneshot) + mint capability URL  |
  |                                              |                    |
  |   2. Ghost Credential Vault                  v                    |
  |      - Resolve HYP_GHOST_* in memory     +---------------------+  |
  |        (OS keyring / encrypted vault)    |  Live Web Console   |  |
  |      - Scrub reflected secrets from      |  127.0.0.1:8788     |  |
  |        upstream responses                | Approve / Edit/Deny |  |
  |                                          +----------+----------+  |
  |   3. Local SQLite WAL Audit Ledger                  |             |
  +-------------------------+---------------------------+-------------+
                            |
                            |  Real credentials injected on the wire
                            v
                  +--------------------+
                  |   Upstream APIs    |
                  | (OpenAI, Stripe,   |
                  |  GitHub, AWS, ...) |
                  +--------------------+
```

Hyperion is built around two composable primitives:

1. **Ghost Credentials**
   Agents never receive real secrets. Instead, Hyperion injects placeholder tokens matching `HYP_GHOST_*` (for example, `HYP_GHOST_OPENAI`). When an outbound request crosses the local MITM proxy, Hyperion swaps placeholders for real secrets in memory from the OS keyring (or an encrypted local vault) across non-hop-by-hop headers and UTF-8 request bodies, and forces `Accept-Encoding: identity` (failing closed on compressed upstream responses). On the way back, Hyperion scrubs every raw and percent-encoded occurrence of any injected secret—including incremental rolling-window scrubbing across streaming `text/event-stream` (SSE) responses—replacing matches with `[REDACTED:HYP_GHOST_<NAME>]`.

2. **Freeze-and-Escalate**
   When an outbound request matches a `freeze` rule in `hyperion.toml`, Hyperion pauses the HTTP/S connection in-flight, mints a cryptographically random, single-use signed capability URL, and broadcasts the escalation over WebSocket to the embedded web console (`127.0.0.1:8788`). You or a teammate can inspect the exact method, URL, headers, and payload, then **Approve**, **Edit**, or **Deny** before the request is released upstream. If the timeout expires or the escalation channel drops, the request is denied automatically.

---

## Install

### Prebuilt binary (Linux & macOS)

```bash
curl -fsSL https://raw.githubusercontent.com/aetosdios27/hyperion/main/scripts/install.sh | sh
```

### Build from source

Requires **Rust 1.88+** and **Bun**:

```bash
cd ui && bun install --frozen-lockfile && bun run build && cd .. && cargo build --release --bin hyperion
```

---

## Quickstart

### 1. Initialize Hyperion

Generate your local MITM root CA, default `hyperion.toml`, and SQLite audit ledger:

```bash
hyperion init
```

### 2. Store a secret in the Ghost Credential vault

Save your real API key under a logical name (stored in the OS keyring or encrypted local vault—never written in plaintext to disk or `.env`):

```bash
hyperion secret set OPENAI
```

### 3. Configure policy (`hyperion.toml`)

Define which requests pass through, which are blocked, and which require human approval:

```toml
version = 1

[defaults]
unmatched_action = "allow"
escalation_timeout_secs = 300

[[rules]]
id = "freeze-stripe-writes"
description = "Require human approval for Stripe mutating requests"
action = "freeze"
hosts = ["api.stripe.com"]
methods = ["POST", "PUT", "PATCH", "DELETE"]
timeout_secs = 300
```

### 4. Launch your agent behind Hyperion

Hyperion starts the proxy and control plane, injects proxy settings (`HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, `https_proxy`), multi-runtime CA trust for OpenSSL, Node.js, Python, and curl (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`), and `OPENAI_API_KEY=HYP_GHOST_OPENAI`, then runs your agent:

```bash
hyperion run --secret OPENAI_API_KEY=OPENAI -- claude
```

Need a teammate on another device to approve frozen requests? Pass `--tunnel` for one-command multiplayer approval URLs over `cloudflared` (bound strictly to the isolated relay surface—never exposing `/api/audit` or `/api/events`):

```bash
hyperion run --tunnel --secret OPENAI_API_KEY=OPENAI -- claude
```

You can also run the proxy and web console standalone with `hyperion up` (proxy on `127.0.0.1:8787`, control plane & UI on `127.0.0.1:8788`) and inspect the local audit log at any time with `hyperion audit`.

---

## Declarative Policy (`hyperion.toml`)

Rules are evaluated top-to-bottom; **first matching rule wins**. Unmatched requests fall back to `[defaults].unmatched_action`. Any policy parse or evaluation error fails closed (`deny`).

```toml
version = 1

[defaults]
unmatched_action = "allow"
escalation_timeout_secs = 300
max_request_body_bytes = 1048576
max_response_body_bytes = 4194304

[[rules]]
id = "allow-llm-inference"
description = "Allow standard LLM API calls with Ghost Credentials"
action = "allow"
hosts = ["api.openai.com", "api.anthropic.com"]
methods = ["POST"]
paths = ["/v1/*"]

[[rules]]
id = "freeze-stripe-charges"
description = "Pause Stripe charge and payout mutations for human review"
action = "freeze"
hosts = ["api.stripe.com"]
methods = ["POST", "DELETE"]
paths = ["/v1/charges*", "/v1/payouts*", "/v1/refunds*"]
timeout_secs = 300

[[rules]]
id = "freeze-github-releases-and-refs"
description = "Escalate GitHub release publishing and ref updates"
action = "freeze"
hosts = ["api.github.com"]
methods = ["POST", "PATCH", "DELETE"]
paths = ["/repos/*/*/releases*", "/repos/*/*/git/refs/*"]
timeout_secs = 600

[[rules]]
id = "deny-production-destructive"
description = "Hard-block destructive calls to production control planes"
action = "deny"
hosts = ["*.prod.internal"]
methods = ["DELETE"]
```

Supported rule fields: `id`, `description`, `action` (`"allow" | "deny" | "freeze"`), `hosts` (case-insensitive hostname globs), `methods`, `paths` (path globs), `header_present`, `body_contains`, and `timeout_secs` (`1..=3600` for `freeze` rules).

---

## Security Model

Hyperion is engineered as security infrastructure first:

- **Fail closed by default:** Policy evaluation errors, unknown `HYP_GHOST_*` placeholders, vault read failures, non-UTF-8 request bodies containing `HYP_GHOST_`, compressed upstream responses when secrets are injected, oversized bodies, and timed-out or dropped escalations all deny the request.
- **Streaming response scrubbing:** Chunked and `text/event-stream` (SSE) responses are scrubbed incrementally with a rolling sliding window so secrets split across chunk boundaries cannot leak without buffering multi-megabyte streams.
- **Localhost-only audit & event isolation:** `/api/audit` and `/api/events` remain strictly localhost-only; public escalation relays enforce a strict route allowlist limited to signed `/escalate/*` and `/api/escalations/*` capability endpoints and static assets.
- **Zero secret logging or persistence:** Real secret values are never written to `tracing` logs, error messages, SQLite audit rows, or child process environments. Only placeholder names (e.g., `HYP_GHOST_OPENAI`) or redacted hashes are recorded.
- **Zeroized secret memory:** Resolved secret buffers are zeroized in memory when dropped.
- **Memory safety:** `#![forbid(unsafe_code)]` across all workspace crates, with no `.unwrap()` or `.expect()` in core or proxy request-handling paths.
- **Bounded everything:** Request bodies (default 1 MiB), response bodies (default 4 MiB), escalation wait timeouts (default 300s, max 3600s), pending escalation queues (256), and WebSocket broadcast buffers (512) are strictly bounded to prevent OOMs and deadlocks.
- **Single-use signed capability URLs:** Escalation links carry an HMAC-SHA256-signed token with an expiration timestamp and 16-byte random nonce. Decisions atomically consume the nonce so tokens cannot be replayed.
- **Local SQLite WAL audit trail:** Every policy decision, ghost credential substitution (by placeholder name), and human escalation outcome is recorded locally in SQLite WAL mode.

---

## Repository Architecture

| Path | Responsibility |
| --- | --- |
| `crates/hyperion-core` | Pure, deterministic TOML policy engine, Ghost Credential vault & substitution, HMAC capability tokens, SQLite WAL audit ledger, and domain types. |
| `crates/hyperion-proxy` | `hudsucker` MITM HTTP/S proxy, `axum` control plane HTTP & WebSocket API, and in-flight Freeze-and-Escalate state machine. |
| `crates/hyperion-cli` | `clap` CLI entrypoint (`init`, `secret`, `up`, `run`, `audit`), child process environment wrapper, and embedded web UI assets (`rust-embed`). |
| `ui/` | Embedded Freeze-and-Escalate live web console (Vite 8 + Tailwind CSS), compiled into the CLI binary. |
| `vendor/hudsucker` | hudsucker 0.25 with a fail-closed `CONNECT` tunnel patch (non-TLS, non-HTTP tunnels are closed and audited, never blindly forwarded). See `HYPERION_PATCHES.md` there. |

---

## Security

Report security vulnerabilities privately—see [`SECURITY.md`](./SECURITY.md).

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
