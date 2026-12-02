# Security Policy & Threat Model

Hyperion is a local-first MITM credential proxy and human-in-the-loop authorization gate for autonomous agents. This document specifies what Hyperion enforces in code today, where its trust boundaries end, what it explicitly does not cover, and how to report vulnerabilities.

## 1. Security Guarantees (Enforced Today)

Every guarantee below corresponds to active enforcement in `hyperion-core`, `hyperion-proxy`, and `hyperion-cli`.

### Ghost Credential Isolation
- **Placeholder-only child environment:** Child processes only receive `HYP_GHOST_*` placeholders matching `HYP_GHOST_[A-Z][A-Z0-9_]{0,63}`. Real credentials are resolved from the vault in memory at the proxy boundary immediately before upstream transmission.
- **Zeroized memory & constant-time comparison:** Secret values are wrapped in `SecretValue(Zeroizing<String>)` (`zeroize`), compared in constant time (`subtle::ConstantTimeEq`), and render as `[REDACTED]` in `Debug` and `Display`.
- **No secret persistence in logs or audit rows:** SQLite WAL tables (`audit_events` and `escalations`) record only placeholder names and pre-substitution request previews. Real secret values are never written to logs, error messages, or SQLite rows.

### Host-Scoped Substitution, LLM Body Protection, & TOFU Pinning
- **Built-in provider host bindings:** Well-known placeholders are automatically restricted to their provider hosts (for example, `HYP_GHOST_ANTHROPIC*` -> `api.anthropic.com`, `HYP_GHOST_OPENAI*` -> `api.openai.com`, `HYP_GHOST_GEMINI*` / `HYP_GHOST_GOOGLE_API_KEY` -> `generativelanguage.googleapis.com`, `HYP_GHOST_STRIPE*` -> `api.stripe.com`, `HYP_GHOST_GITHUB*` / `HYP_GHOST_GH_TOKEN` -> `api.github.com` and `uploads.github.com`, `HYP_GHOST_SLACK*` -> `slack.com` and `*.slack.com`, plus Vercel, Cloudflare, Fly, Resend, and SendGrid). Explicit `[secrets.<NAME>]` scopes in `hyperion.toml` override defaults and support `allow_body = false`.
- **LLM inference host body protection:** Request bodies sent to known LLM inference API hosts (`api.anthropic.com`, `api.openai.com`, `generativelanguage.googleapis.com`, `api.mistral.ai`, `api.cohere.com`, `api.groq.com`, `api.together.xyz`, `api.fireworks.ai`, `openrouter.ai`, `api.x.ai`, `api.deepseek.com`, `api.perplexity.ai`) never receive ghost credential substitution. Unscoped custom placeholders are also skipped on known LLM hosts.
- **`[REDACTED:HYP_GHOST_*]` skip:** Placeholders immediately preceded by `[REDACTED:` are skipped during scanning and substitution so previously scrubbed markers echoed back in later requests are never re-hydrated.
- **Trust-On-First-Use (TOFU) host pinning:** Enabled by default (`defaults.tofu_pin_unscoped_secrets = true`). The first time an unscoped custom placeholder (no `[secrets.*]` override and no built-in provider binding) targets a non-LLM host in a session, Hyperion freezes the request (`tofu-secret-host-pin`) for operator approval before pinning `(placeholder, host)` in memory.
- **Framing & binary safety:** Hop-by-hop headers (`host`, `content-length`, `transfer-encoding`, `connection`) are excluded from substitution. Non-UTF-8 request bodies containing an unredacted `HYP_GHOST_` prefix fail closed.

### Streaming Response Scrubbing & Compression Guards
- **Forced `Accept-Encoding: identity`:** Whenever one or more secrets are injected into an outbound request, Hyperion strips existing `Accept-Encoding` headers and sets `Accept-Encoding: identity`.
- **Fail-closed compressed response rejection:** If an upstream server ignores `Accept-Encoding: identity` and returns any non-empty `Content-Encoding` other than `identity`, Hyperion rejects the response with `502 Bad Gateway` so compressed payloads cannot bypass scrubbing.
- **Rolling sliding-window streaming scrubber (`StreamScrubber`):** Chunked and `text/event-stream` (SSE) responses are scrubbed inline while holding back `max_needle_len - 1` trailing bytes across chunk boundaries, catching secrets split across chunks with `O(max_secret_len)` memory. Rules match raw and percent-encoded (upper/lowercase) variants sorted longest-first, and all internal buffers and needles are zeroized on `Drop`.
- **Bounded fixed-length scrubbing:** Non-streaming responses with injected secrets are buffered up to `max_response_body_bytes` (default/max 4 MiB) and scrubbed across both headers and body; oversized bodies fail closed with `502 Bad Gateway`.

### Fail-Closed Policy, Tunneling, Disconnect Handling, & Capability Tokens
- **Fail-closed policy evaluation:** Malformed request metadata (empty host or method) is unconditionally denied. Request bodies exceeding `max_request_body_bytes` (default/max 1 MiB), stream read errors, vault resolution failures, escalation queue exhaustion (256 concurrent pending limit), and escalation timeouts (default 300s, max 3600s) all fail closed.
- **Fail-closed unknown `CONNECT` tunnels:** `should_tunnel_unknown` returns `false`, closing any `CONNECT` tunnel whose payload is neither TLS nor HTTP/1 and recording a `deny` audit event instead of blindly forwarding uninspectable traffic.
- **Fail-closed client disconnect cancellation (`AbandonGuard`):** If an agent disconnects while a request is parked in Freeze-and-Escalate, `AbandonGuard` immediately transitions the escalation to `cancelled`, frees the pending slot, invalidates the capability link, and writes the `cancelled` audit row.
- **Single-use HMAC-SHA256 capability tokens:** Escalation URLs carry tokens signed with an ephemeral 32-byte `OsRng` key (`Zeroizing<[u8; 32]>`), verified in constant time, bound to a single `escalation_id` and expiration timestamp, and backed by a 16-byte random nonce. Viewing (`verify_view`) is non-consuming; deciding (`verify_and_consume`) consumes the nonce once in a bounded replay cache (`16,384` entries, pruning expired nonces).
- **No tokens in process `argv`:** Native approval surfaces (`tmux` popups, floating terminals) pass capability tokens via an ephemeral `0600` file (`--token-file <path>`) that `hyperion prompt` unlinks immediately on read, keeping raw tokens out of `argv` and process listings.

### Strict Public Relay Isolation
- The localhost control plane (`local_router`, default `127.0.0.1:8788`) serves `/api/health`, `/api/audit`, `/api/events` (WebSocket), and escalation endpoints.
- When `--relay` is enabled, `relay_router` enforces a strict path allowlist (`is_relay_allowed_path`) in middleware: only `/escalate/{id}`, `/api/escalations/{id}`, `/api/escalations/{id}/decide`, `/assets/*`, `/favicon.ico`, and `/favicon.svg` are allowed.
- `/api/audit`, `/api/events`, `/api/health`, `/`, and any path containing traversal or encoded-separator sequences (`..`, `\`, `\0`, `%2e`, `%2f`, `%5c`) are rejected with `403 Forbidden`, preventing anyone holding the relay hostname from scraping pending capability tokens or audit history.

### Memory Safety
- `#![forbid(unsafe_code)]` is enforced across all workspace crates (`hyperion-core`, `hyperion-proxy`, `hyperion-cli`) and configured at the workspace level via `[workspace.lints.rust]`.

---

## 2. Trust Boundaries

### Local Mode (`hyp <agent>` / `hyperion up`)

| Threat | Protected? | Notes |
| --- | --- | --- |
| LLM prompt injection triggering unauthorized API writes | **Yes** | Policy rules (`deny` / `freeze`) evaluate every HTTP(S) request before leaving the proxy. |
| Accidental secret echo or exfiltration into LLM context | **Yes** | Child sees only `HYP_GHOST_*`; LLM host bodies never receive substitution; responses are scrubbed before reaching the agent. |
| Untrusted scripts or dependencies reading `environ` | **Yes** | Process environment contains placeholders only, never raw vault values. |
| Host-hopping credential exfiltration to attacker domains | **Yes** | Built-in provider bindings, `[secrets.*]` scopes, and TOFU host pinning block substitution to unapproved hosts. |
| Hostile `root` (or same-UID `ptrace`-capable) process on the **same OS kernel** | **No** | A privileged local attacker on the same kernel can read Hyperion's process memory, inspect local vault/CA material, or open direct sockets bypassing `HTTP_PROXY`. |

> **Trust boundary note:** Local `hyp run` shares your host UID (protecting against accidental leaks, LLM context exfiltration, and unapproved writes), whereas `hyp docker run` / Split-Plane Gateway isolates the agent in a sterile container with zero secrets on disk or in RAM while trusting the host Docker daemon socket.

> **Approvals are out-of-band:** each daemon mints a random operator token (`~/.hyperion/control-<port>.token`, `0600`, never in child env). The local control plane requires it (header/bearer only; no cookies, which browsers share across loopback ports) for the audit feed, and authenticates dashboard WebSockets with single-use, ~20 s tickets from `POST /api/ws-ticket`. Host/Origin are restricted to loopback. `hyp mcp` is notify-only: the agent harness and its MCP client pipe are inside the untrusted zone (a compromised client, a rogue script speaking JSON-RPC, or a harness that auto-accepts elicitations could forge any answer), so the MCP server has no decide path at all, sends no elicitation prompts, and only lists pending escalations. Decisions come only from `hyp prompt`, the dashboard, or Slack/webhook. Agent-controlled text shown on those surfaces (request fields, body-derived descriptions such as a refund `reason`, MCP tool arguments) is stripped of ANSI/terminal escapes, control and bidi characters, length-capped, and labeled as untrusted agent context.

---

## 3. Explicit Non-Goals & Known Limits

Hyperion does **not** attempt to cover the following cases:

1. **AWS SigV4 / client-side HMAC request signing:** Protocols where the client must sign the request using the raw secret before sending it over HTTP cannot use Ghost Credentials. The client only holds `HYP_GHOST_*` placeholders, and substituting the secret inside the proxy invalidates client-computed signatures.
2. **Raw non-HTTP TCP connections:** Hyperion is an HTTP/HTTPS MITM proxy. Non-HTTP protocols (raw TCP, UDP, SSH, database wire protocols such as PostgreSQL or Redis) are not inspected; non-TLS/non-HTTP `CONNECT` tunnels are closed fail-closed.
3. **Binaries ignoring `HTTP_PROXY` / `HTTPS_PROXY`:** Local mode routes traffic via standard environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, `https_proxy`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`). Binaries or runtimes that ignore these variables bypass the proxy unless egress is enforced at the OS or network layer.
4. **Hardcoded TLS certificate pinning:** Clients that pin specific upstream leaf/intermediate certificates or ignore custom CA bundles will fail TLS handshakes through the local MITM CA and cannot be inspected unless pinning is disabled in the client.

---

## 4. Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Report vulnerabilities privately through GitHub Security Advisories:

- **Private report URL:** <https://github.com/aetosdios27/hyperion/security/advisories/new>

### What to Include
- Affected component (`hyperion-core`, `hyperion-proxy`, `hyperion-cli`, or `ui`)
- Clear description of the vulnerability and security impact
- Minimal reproduction steps or proof of concept
- **Do not include real API keys, tokens, or production credentials** in reports

### Response & Disclosure Policy
- **Acknowledgment:** Within 48 hours of submission.
- **Initial triage:** Within 5 business days, including severity assessment and remediation plan.
- **Coordinated disclosure:** We target a 90-day coordinated disclosure window (or earlier once a fix is released on `main`). Credit is given in the advisory if requested.

### Supported Versions
Hyperion is in active pre-1.0 development. Security fixes apply to the latest commit on `main`.
