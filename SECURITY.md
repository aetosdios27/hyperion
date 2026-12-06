# Security Policy & Threat Model

Hyperion is a local-first MITM credential proxy and human-in-the-loop authorization gate for autonomous agents. This document specifies what Hyperion enforces in code today, where its trust boundaries end, what it explicitly does not cover, and how to report vulnerabilities.

## 1. Security Guarantees (Enforced Today)

Every guarantee below corresponds to active enforcement in `hyperion-core`, `hyperion-proxy`, and `hyperion-cli`.

### Ghost Credential Isolation
- **Placeholder-only child environment:** Child processes only receive `HYP_GHOST_*` placeholders matching `HYP_GHOST_[A-Z][A-Z0-9_]{0,63}`. Real credentials are resolved from the vault in memory at the proxy boundary immediately before upstream transmission.
- **Zeroized memory & constant-time comparison:** Secret values are wrapped in `SecretValue(Zeroizing<String>)` (`zeroize`), compared in constant time (`subtle::ConstantTimeEq`), and render as `[REDACTED]` in `Debug` and `Display`.
- **No secret persistence in logs or audit rows:** SQLite WAL tables (`audit_events` and `escalations`) record only placeholder names and pre-substitution request previews. Real secret values are never written to logs, error messages, or SQLite rows.

### Host-Scoped Substitution, LLM Body Protection, & TOFU Pinning
- **Header-only substitution by default:** Request body substitution is **OFF by default** (`allow_body = false` unless explicitly opted in per secret) to prevent accidental credential hydration inside opaque or agent-controlled payloads.
- **Built-in provider host bindings:** Well-known placeholders are automatically restricted to their provider hosts (for example, `HYP_GHOST_ANTHROPIC*` -> `api.anthropic.com`, `HYP_GHOST_OPENAI*` -> `api.openai.com`, `HYP_GHOST_GEMINI*` / `HYP_GHOST_GOOGLE_API_KEY` -> `generativelanguage.googleapis.com`, `HYP_GHOST_STRIPE*` -> `api.stripe.com`, `HYP_GHOST_GITHUB*` / `HYP_GHOST_GH_TOKEN` -> `api.github.com` and `uploads.github.com`, `HYP_GHOST_SLACK*` -> `slack.com` and `*.slack.com`, plus Vercel, Cloudflare, Fly, Resend, and SendGrid). Explicit `[secrets.<NAME>]` scopes in `hyperion.toml` override defaults and support `allow_body = true` when a specific API requires body credentials.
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

### Env-Var-Scoped CA Trust Only (Never System or Keychain Trust)
- Hyperion scopes trust in its local MITM CA (`~/.hyperion/ca.pem` / `ca-bundle.pem`) strictly to wrapped child processes via standard environment variables (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, etc.).
- **Never install `~/.hyperion/ca.pem` into the macOS login keychain, Windows certificate store, or OS system trust store.** Trusting a local agent MITM CA system-wide expands the blast radius of the CA private key to every browser, system service, and non-agent application on the host.
- For runtimes on macOS that ignore `SSL_CERT_FILE` in favor of the macOS Keychain (such as native macOS Go binaries), run them inside a Linux container via `hyp docker run` rather than trusting the CA system-wide.

### Protocol Guards (Strict Allowlists & Fail-Closed Mutation Gates)
All four built-in protocol guards enforce strict allowlists and fail-closed mutation gates:
- **Postgres guard:** Per-run loopback Postgres v3 proxy with a random per-run password, strict upstream TLS verification, and fail-closed mid-flight freeze (SQLSTATE `42501`) on destructive SQL statements.
- **Redis guard:** Per-run loopback Redis proxy with verified upstream TLS (`rediss://`), strict command allowlisting, and fail-closed freeze on destructive, administrative, scripting, or unknown commands (`FLUSHALL`, `CONFIG`, `EVAL`, `KEYS`, `MONITOR`, Pub/Sub, `DEL` > 16 keys, and unrecognized commands; `MULTI` checked at `EXEC`). Previews show command names and keys only, never values.
- **AWS guard (SigV4 credential broker):** Child receives a ghost `AWS_ACCESS_KEY_ID` + random per-run ghost secret with empty `~/.aws` and IMDS disabled. Hyperion verifies the ghost SigV4 signature and re-signs with real vault credentials, freezing `iam:*`, `sts:*`, `organizations:*`, destructive actions, and unclassifiable S3 operations, while failing closed (denying) credential-returning STS/SSO actions, ghost presigned URLs, signed `aws-chunked` streams, and unsupported services such as CodeArtifact.
- **GitHub preset & Git force-push guard:** Freezes destructive GitHub API mutations (`DELETE`, releases, PR merges, git ref mutations) and enforces a fail-closed force-push and protected-branch deletion gate (`refs/heads/main`/`master`, hash-verified commit walk) over HTTPS `git-receive-pack`.

### Strict Public Relay & `--tunnel` Cloudflare Disclosure
- The localhost control plane (`local_router`, default `127.0.0.1:8788`) serves `/api/health`, `/api/audit`, `/api/events` (WebSocket), and escalation endpoints.
- When `--relay` is enabled, `relay_router` enforces a strict path allowlist (`is_relay_allowed_path`) in middleware: only `/escalate/{id}`, `/api/escalations/{id}`, `/api/escalations/{id}/decide`, `/assets/*`, `/favicon.ico`, and `/favicon.svg` are allowed.
- `/api/audit`, `/api/events`, `/api/health`, `/`, and any path containing traversal or encoded-separator sequences (`..`, `\`, `\0`, `%2e`, `%2f`, `%5c`) are rejected with `403 Forbidden`, preventing anyone holding the relay hostname from scraping pending capability tokens or audit history.
- **`--tunnel` Cloudflare relay disclosure:** Enabling `--tunnel` exposes the restricted relay router through Cloudflare's `trycloudflare.com` quick-tunnel service. Redacted escalation metadata—HTTP method, target host, path, and placeholder-only payload preview (**never** real vault secrets)—is routed through Cloudflare's relay infrastructure so operators can approve or deny requests remotely. Do not enable `--tunnel` if even redacted hostnames/paths must remain strictly on-premises.

### Memory Safety
- `#![forbid(unsafe_code)]` is enforced across all workspace crates (`hyperion-core`, `hyperion-proxy`, `hyperion-cli`) and configured at the workspace level via `[workspace.lints.rust]`.

---

## 2. Three-Tier Security Model & Trust Boundaries

Hyperion operates across three explicit security tiers depending on platform and isolation flags:

### Tier 1 — Default Mode (`hyp run`, Linux / macOS / Windows)
- Keeps real secrets out of agent environment variables, LLM prompts, and logs.
- Intercepts cooperative HTTP/S, Postgres, Redis, MySQL, AWS, and SSH-agent traffic.
- Body substitution is **OFF by default** (header-only unless explicitly opted in).
- `hyp run` keeps its per-session operator token strictly in memory (never passed to the child or written to disk).
- `SSH_AUTH_SOCK` is stripped from the child environment unless `--ssh-agent` is explicitly enabled.
- Default-mode `HYPERION_ACTIVE` guards (blocking nested `hyp run` and `unghost --allow-secret` inside an active session) are accidental-use / defense-in-depth checks—a hostile same-UID process can unset environment variables—while `--strict` is the kernel-enforced boundary.
- **Boundary:** Same-OS-user processes still share user-level filesystem privileges. Default mode protects against prompt injection, accidental secret echo/exfiltration, and unapproved writes, but cannot stop a hostile same-UID process from reading local user files or opening direct sockets that ignore `HTTP_PROXY`.

### Tier 2 — Strict Mode (`hyp run --strict`, Linux and macOS)
- Linux 6.7+ enforces isolation without root through user, network, PID and mount namespaces, Landlock ABI v4+ and seccomp:
  - `$HOME` is mounted read-only.
  - Well-known credential paths (`~/.hyperion`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.npmrc`, `~/.kube`, `~/.docker`, etc.) are hidden, and loaded `.env` files are masked.
  - Ambient secret-named shell environment variables are stripped from the child environment.
  - Filesystem writes are restricted to the workspace and `/tmp`.
  - Outbound sockets are restricted to Hyperion's own loopback listeners (no direct external network route).
  - Unmatched hosts default to **Freeze**.

- macOS uses `/usr/bin/sandbox-exec` with a deny-by-default Seatbelt profile. It blocks the data directory, loaded env files, known credential paths, Keychains, and Unix-domain socket connections. Writes are limited to the project directory, temp directories, and selected devices. Outbound TCP is limited to this run's listener ports through Seatbelt's `localhost` filter.

### Tier 3 — Windows
- `--strict` fails closed on Windows. Run Hyperion in WSL 2 with a Linux 6.7+ kernel and Landlock enabled, use `hyp docker run`, or use a remote Linux VM with `hyp gateway`.
- The Windows installer places binaries in `%LOCALAPPDATA%\hyperion\bin` (user-writable).

### Threat Matrix (Default Mode vs. Strict / Container Mode)

| Threat | Default Mode | Strict Mode / `hyp docker run` | Notes |
| --- | --- | --- | --- |
| LLM prompt injection triggering unauthorized API writes | **Yes** | **Yes** | Policy rules (`deny` / `freeze`) and protocol guards evaluate every intercepted request before it leaves the proxy. |
| Accidental secret echo or exfiltration into LLM context | **Yes** | **Yes** | Child sees only `HYP_GHOST_*`; body substitution is OFF by default; LLM host bodies never receive substitution; responses are scrubbed. |
| Untrusted scripts or dependencies reading `environ` | **Yes** | **Yes** | Process environment contains placeholders only, never raw vault values; `SSH_AUTH_SOCK` stripped unless `--ssh-agent`. |
| Host-hopping credential exfiltration to attacker domains | **Yes** | **Yes** | Built-in provider bindings, `[secrets.*]` scopes, and TOFU host pinning block substitution to unapproved hosts. |
| Agent reading `~/.ssh`, `~/.aws`, `~/.hyperion`, or bypassing `HTTP_PROXY` | **No** | **Yes** | Requires `--strict` (Linux Landlock + netns or macOS Seatbelt) or `hyp docker run` / remote VM + `hyp gateway`. |
| Hostile `root` (or same-UID `ptrace`-capable) process on the **same OS kernel** | **No** | **No** | A privileged local attacker on the same kernel can read Hyperion's process memory or inspect local vault/CA material. |

> **Approvals are out-of-band (`hyp mcp` is notify-only):** Each daemon mints a random operator token (`hyp run` keeps its token in memory; background daemons write `~/.hyperion/control-<port>.token`, `0600`, never in child env). The local control plane requires it (header/bearer only; no cookies, which browsers share across loopback ports) for the audit feed, and authenticates dashboard WebSockets with single-use, ~20 s tickets from `POST /api/ws-ticket`. Host/Origin are restricted to loopback. **`hyp mcp` is strictly notify-only: it never swaps credentials and never approves escalations.** Because the agent harness and its MCP client pipe sit inside the untrusted zone (a compromised client, rogue JSON-RPC script, or auto-accepting harness could forge any answer), the MCP server has no decide path at all, sends no elicitation prompts, and only lists pending escalations. Decisions come only from `hyp prompt`, the dashboard, or Slack/webhook. Agent-controlled text shown on those surfaces (request fields, body-derived descriptions such as a refund `reason`, MCP tool arguments) is stripped of ANSI/terminal escapes, control and bidi characters, length-capped, and labeled as untrusted agent context.

---

## 3. Explicit Non-Goals & Known Limits

Hyperion does **not** attempt to cover the following cases:

1. **Arbitrary client-side HMAC / custom-signed HTTP protocols:** Protocols other than AWS SigV4 (handled by the dedicated `--aws` broker) where the client must sign a request using a raw secret before sending it over HTTP cannot use transparent Ghost header substitution, because swapping the placeholder in the proxy invalidates client-computed signatures.
2. **Arbitrary raw non-HTTP TCP/UDP protocols:** Aside from the dedicated loopback protocol guards (Postgres, Redis, MySQL, SSH-agent), raw TCP/UDP protocols are not inspected; non-TLS/non-HTTP `CONNECT` tunnels are closed fail-closed.
3. **Binaries ignoring `HTTP_PROXY` / `HTTPS_PROXY` in default mode:** Default mode routes traffic via standard environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, `https_proxy`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`). Binaries that ignore these variables bypass the proxy unless egress is enforced via `--strict` (Linux or macOS), `hyp docker run`, or network-layer isolation.
4. **Hardcoded TLS certificate pinning:** Clients that pin specific upstream leaf/intermediate certificates or ignore custom CA bundles will fail TLS handshakes through the local MITM CA and cannot be inspected unless pinning is disabled or the host is explicitly spliced.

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
