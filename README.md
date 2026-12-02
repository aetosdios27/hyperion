<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/svg/banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/svg/banner-light.svg">
    <img alt="hyperion: zero-trust command fabric for AI agents" src="assets/brand/svg/banner-light.svg" width="100%">
  </picture>
</p>

# Hyperion

**Single-binary zero-trust Ghost Credentials proxy and Freeze-and-Escalate human-in-the-loop approvals for AI agents.**
Hyperion sits on the local wire between your agents (`claude`, `codex`, `opencode`, or any HTTP/S tool) and upstream APIs—keeping raw API keys out of agent processes and pausing high-risk writes for your approval before they ever hit production.

---

## Install

### Prebuilt binary (Linux, macOS & Windows)

```bash
# macOS / Linux (curl)
curl -fsSL https://raw.githubusercontent.com/aetosdios27/hyperion/main/scripts/install.sh | sh

# macOS / Linux (Homebrew)
brew install aetosdios27/tap/hyperion
```

```powershell
# Windows (PowerShell)
irm https://raw.githubusercontent.com/aetosdios27/hyperion/main/scripts/install.ps1 | iex
```

### Build from source

Requires **Rust 1.88+** (and **Bun** if rebuilding the embedded web UI in `ui/`):

```bash
cargo build --release --bin hyperion
```

---

## 60-Second Quickstart

Initialize your local MITM root CA, starter `hyperion.toml`, and SQLite audit ledger, then wrap your agent:

```bash
hyperion init
hyperion run --preset default --env-file .env -- <your-agent>   # e.g. codex, opencode, claude, python agent.py
```

Hyperion starts an ephemeral MITM proxy and control plane, wires proxy and CA trust env vars across OpenSSL, Node.js, Python, and curl, replaces `.env` secrets with `HYP_GHOST_*` placeholders in memory, and freezes dangerous writes (Stripe charges, GitHub releases/merges/deletes, cloud deploys, Slack/email sends) for your approval.

### 10-Second Safe Demo (`httpbin.org`)

Test Ghost Credentials + Freeze-and-Escalate without touching a real API:

```bash
hyperion secret set DEMO_TOKEN --value "super-secret-value"
hyperion run --preset demo --secret DEMO_TOKEN=DEMO_TOKEN -- \
  sh -c 'curl -sS -X POST https://httpbin.org/post -H "Authorization: Bearer $DEMO_TOKEN" -d "{\"hello\":\"world\"}"'
```

1. The child process only sees `DEMO_TOKEN=HYP_GHOST_DEMO_TOKEN`.
2. `--preset demo` freezes `POST https://httpbin.org/post` and opens the inline approval drawer.
3. Approve it (`[a]`) — Hyperion injects the real token outbound and scrubs the echoed response back to `[REDACTED:HYP_GHOST_DEMO_TOKEN]`.

---

## How Ghost Credentials Work

```text
  AI Agent (sees HYP_GHOST_* only)
       │
       │  HTTP/S + HYP_GHOST_* placeholders
       ▼
  Hyperion Local MITM Proxy
       ├── 1. Policy Engine (presets + hyperion.toml) → allow / deny / freeze
       ├── 2. Ghost Vault (OS keyring / vault / --env-file) → host-scoped injection
       ├── 3. Approval Surface → inline PTY / tmux / MCP / floating / tunnel card
       └── 4. SQLite WAL Audit Ledger + response scrubbing ([REDACTED:HYP_GHOST_*])
       │
       │  Real credentials injected in memory on the wire
       ▼
  Upstream APIs (Stripe, GitHub, Anthropic, OpenAI, Cloud, ...)
```

**Security guarantees:**

- **Agents never see raw secrets:** Child processes only receive `HYP_GHOST_*` placeholders in environment variables and tool outputs. Resolved secret buffers are zeroized in memory on drop and never written to logs, errors, or audit rows.
- **Response scrubbing & streaming SSE protection:** Real secrets are injected in memory outbound and stripped (`[REDACTED:HYP_GHOST_*]`) from upstream responses—both raw and percent-encoded—including rolling-window incremental scrubbing across streaming SSE (`text/event-stream`) and chunked responses. Hyperion forces `Accept-Encoding: identity` and fails closed if an upstream returns a compressed response on a secret-bearing request.
- **Host-scoped & LLM body-protected:** Known keys (`STRIPE_*`, `GITHUB_*`, `ANTHROPIC_*`, `OPENAI_*`, etc.) only substitute on their real API hosts. Non-LLM secrets never substitute into LLM inference hosts (`api.anthropic.com`, `api.openai.com`, etc.), and LLM API request bodies are never substituted.
- **Trust-On-First-Use (TOFU) host pinning:** Unscoped custom `.env` secrets automatically freeze on first contact with an unseen host so you explicitly approve and pin the destination for the session.
- **Fail closed by default:** Policy parse/evaluation errors, unknown `HYP_GHOST_*` placeholders, vault errors, oversized bodies, non-TLS/non-HTTP `CONNECT` tunnels, and timed-out or dropped escalations all deny the request.

---

## Native-to-Source Approval Surfaces (`--surface`)

Hyperion auto-detects the most native approval surface (`--surface auto|terminal|tmux|floating|browser|none`, or `HYPERION_SURFACE`, or `--no-popup`):

- **Terminal CLI agents (`claude`, `codex`, `opencode`, etc.):**
  Bottom-docked inline PTY drawer right inside your session with single-keystroke controls:
  `[a]` Approve · `[s]` Allow for session · `[d]` Deny · `[e]` Edit · `[v]` Details.
  When running inside tmux, Hyperion automatically opens a centered `tmux display-popup`.
- **AI Harnesses & ADEs (T3 Code, Claude Code, Cursor, VS Code, Codex, OpenCode):**
  Run `hyperion mcp` so the agent can see pending escalations and tell you where to approve them (it is notify-only: no MCP tool can approve, because the harness is untrusted), and auto-configure any installed harness with:
  ```bash
  hyperion adapter detect
  hyperion adapter show cursor
  hyperion adapter install cursor --apply
  ```
- **Detached & Mobile (`hyperion up --tunnel`):**
  On Wayland/Hyprland, Hyperion spawns a centered floating mini-terminal (`ghostty`, `foot`, `alacritty`, or `kitty`). Add `--tunnel` to expose an isolated `cloudflared` relay serving the embedded graphite/amber permission card over single-use HMAC-SHA256 capability URLs—strictly blocking `/api/audit` and `/api/events` on the public relay.

---

## Built-in Policy Presets (`--preset`)

Pass one or more `--preset` flags to `hyperion run` or `hyperion up`:

| Preset | Freezes |
| --- | --- |
| `default` | Combines `stripe`, `github`, `cloud`, and `messaging` |
| `stripe` | `api.stripe.com` `POST`/`PUT`/`DELETE` on charges, refunds, transfers, payouts, payment intents, subscriptions |
| `github` | `api.github.com` all `DELETE` requests, plus releases, PR merges, and git ref mutations |
| `cloud` | `api.vercel.com`, `api.machines.dev`, `api.cloudflare.com` `POST`/`PUT`/`DELETE` |
| `messaging` | Slack `chat.postMessage`, Resend `/emails*`, SendGrid `/v3/mail/send*` |
| `demo` | `httpbin.org` `POST`/`PUT`/`DELETE` (safe sandbox testing) |

### Custom Policy (`hyperion.toml`)

Rules evaluate top-to-bottom (**first match wins**). Supported rule fields: `id`, `description`, `action` (`"allow" | "deny" | "freeze"`), `hosts`, `methods`, `paths`, `header_present`, `body_contains`, and `timeout_secs` (`1..=3600`).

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
paths = ["/v1/charges*", "/v1/refunds*", "/v1/payouts*"]
timeout_secs = 300

[[rules]]
id = "deny-prod-deletes"
description = "Hard-block destructive calls to internal production APIs"
action = "deny"
hosts = ["*.prod.internal"]
methods = ["DELETE"]
```

---

## Capability Leases

A lease gives an agent narrow, time-limited authority. Requests outside the lease are denied with `403` before any real key is swapped in. Revoking a lease takes effect on the next request.

```bash
# Scope a whole agent session; the lease is revoked when the command exits.
hyperion run --lease-scope github:read -- <your-agent>

# Or mint one by hand (the token is printed once) and revoke it later.
hyperion lease mint --subject ci-bot --scope stripe:read --ttl 1h
hyperion lease list
hyperion lease revoke <lease_id>
```

Built-in scopes are `github:read`, `github:pr`, `stripe:read`, `stripe:write`, `vercel:preview`, `vercel:prod`, `cloudflare:read` and `resend:send`. They only match HTTPS on port 443.

Define your own scopes in `hyperion.toml` and reference them as `policy:<name>`:

```toml
[leases.scopes.linear_read]
hosts = ["api.linear.app"]
methods = ["POST"]
paths = ["/graphql"]
# schemes = ["https"]   # default
# ports = [443]         # default
```

```bash
hyperion run --lease-scope policy:linear_read -- <your-agent>
```

Custom scopes fail closed: an unknown scheme, a non-matching port, a mismatched method, or an ambiguous path (`..`, `;`, or encoded forms like `%2F` and `%3B`) is denied.

---

## Committable Ghost `.env` (`hyp env`)

Convert plaintext `.env` secrets into vault-backed `HYP_GHOST_*` placeholders while leaving non-secret config (`PORT`, `NODE_ENV`, etc.) untouched:

```bash
hyp env ghost              # smart-filter secrets into vault, rewrite .env with HYP_GHOST_*
hyp env status             # inspect ready, missing, plaintext, and config entries
hyp env unghost            # restore non-secret config values (refuses secrets unless --allow-secret)
```

---

## Container Egress Gateway & `hyp docker run`

Run containers with **zero host secrets** behind Hyperion's split-plane egress gateway (data plane is lease-authenticated proxy *only*; control plane stays strictly on host loopback):

```bash
# One-command zero-secret container (ephemeral gateway + lease + 0600 temp --env-file + auto-cleanup)
hyp docker run --lease-scope github:read -- --rm alpine curl -s https://api.github.com/user

# Or run a long-lived split-plane gateway for multiple containers
hyp gateway --listen 172.17.0.1:8787 --control-addr 127.0.0.1:8788
```

`hyp docker run` enforces a fail-closed Docker flag allowlist (blocking `--network=host`, `--privileged`, `--cap-add`, `--env-file`, `--sig-proxy`, sensitive bind mounts / Docker socket / `~/.hyperion`, and host-backed named volumes), pins the active Docker daemon (`DOCKER_HOST`/`DOCKER_CONTEXT`), tracks containers via `--cidfile` + a reserved `hyperion.run_id` label, stops/kills them on every exit, and revokes the lease before tearing down.

---

## Multiplayer Approvals (Slack & Signed Webhooks)

Send Freeze-and-Escalate approval cards to Slack or any HTTPS webhook endpoint with HMAC-SHA256 signatures (`X-Hyperion-Signature-256` + `X-Hyperion-Timestamp`):

```bash
# Store the webhook signing secret in the vault (outside HYP_GHOST_*; never in any process env)
hyp notify set-secret
```

```toml
[notifications]
webhook_url = "https://hooks.example.com/hyperion"
slack_webhook_url = "https://hooks.slack.com/services/T000/B000/XXXX"
timeout_secs = 5
```

Each sink runs with independent concurrency permits and bounded queues so a hung webhook never delays Slack.

---

## Audit, Verification & Compliance

Every policy decision, Ghost Credential substitution (placeholder name only—never secret values), and human approval outcome is recorded locally in a SQLite WAL ledger:

```bash
hyperion audit --limit 50
hyperion audit --json
```

- **Memory safety:** `#![forbid(unsafe_code)]` across all workspace crates.
- **Formal verification:** 4 Kani (CBMC) bounded model-checking harnesses on `hyperion-core` run as a required CI gate, proving Ghost host-scoping isolation, streaming response scrubbing across arbitrary chunk boundaries, and escalation terminal-state invariants.
- **Zero-trust boundaries:** Localhost-only `/api/audit` and `/api/events`, single-use HMAC-SHA256 capability tokens, bounded request/response/queue limits, and fail-closed `CONNECT` tunnels.
- **Security disclosures:** See [`SECURITY.md`](./SECURITY.md).
- **License:** [Apache-2.0](./LICENSE).
