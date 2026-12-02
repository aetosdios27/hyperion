# Hyperion — Agents get placeholders. You keep the keys.

**Hyperion** is a single-binary, local-first Rust proxy for AI coding agents (`claude`, `codex`, `opencode`, `cursor`, `t3`). Agents only ever see fake placeholder credentials (`HYP_GHOST_*`), real secrets are swapped in memory on the wire and scrubbed from responses, and dangerous outbound writes pause until you approve, edit, or deny them.

## Install

```bash
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/aetosdios27/hyperion/main/scripts/install.sh | sh
# or: brew install aetosdios27/tap/hyperion
```

```powershell
# Windows (PowerShell)
irm https://raw.githubusercontent.com/aetosdios27/hyperion/main/scripts/install.ps1 | iex
```

## Run

```bash
hyp <your-agent>   # e.g. hyp codex, hyp opencode, hyp claude, hyp python agent.py
hyp docker run --lease-scope github:read -- --rm alpine curl -s https://api.github.com/user
```

- Auto-initializes `~/.hyperion` (local CA, policy, SQLite WAL audit log) on first run.
- Auto-loads `./.env` ephemerally: secrets become `HYP_GHOST_*` placeholders without being written to disk, and non-secret config such as `PORT` passes through as plaintext. Use `hyp env ghost` to rewrite `.env` with committable `HYP_GHOST_*` placeholders.
- Auto-applies the built-in `default` dangerous-write policy preset (Stripe, GitHub, Cloud, Messaging).

## What It Does

- **Key on the wire, never in the prompt:** Placeholders are bound to their real API hosts. Non-LLM secrets never substitute on LLM API hosts (`api.anthropic.com`, `api.openai.com`, etc.), and LLM request bodies are never substituted.
- **Capability Leases & custom scopes:** Mint scoped, TTL-bounded, instantly revocable leases (`hyp lease mint`, `hyp run --lease-scope ...`) using 8 HTTPS/443-pinned built-in scopes or declarative `[leases.scopes.<name>]` (`policy:<name>`) rules.
- **Zero-secret containers:** `hyp docker run` and `hyp gateway` expose a lease-authenticated proxy data plane while keeping the control plane strictly on host loopback.
- **Inline & multiplayer approvals:** Bottom-docked terminal drawer (`[a]` Approve, `[s]` Session, `[d]` Deny, `[e]` Edit, `[v]` Details), `tmux display-popup`, notify-only MCP tools (`hyperion mcp`: list/report pending escalations, never approve), mobile web card (`--tunnel`), or Slack Block Kit + HMAC-SHA256 signed webhooks (`[notifications]` + `hyp notify set-secret`).
- **Streaming response scrubbing:** Rolling-window redaction strips echoed secrets from SSE/chunked responses and rejects compressed responses fail-closed when secrets are injected.
- **Formally verified zero-unsafe binary:** Written in Rust (`#![forbid(unsafe_code)]`), 4 Kani formal proofs in CI, Apache-2.0 licensed, no cloud account, no telemetry.

## By the Numbers

| Metric | Measured Value |
| :--- | :--- |
| Startup | **4 ms** median |
| Idle memory | **13.3 MB** |
| Added latency | **0.23 ms** median per request |

## Known Limits

- AWS-style request signing (SigV4)
- Raw non-HTTP TCP connections
- Agents that ignore `HTTP_PROXY` / `HTTPS_PROXY`
- Hardcoded TLS certificate pinning
- `hyp docker run` requires Linux or macOS (pre-mint Unix signal handling)

## Links

- Machine-readable index: [`/llms.txt`](./llms.txt)
- Full agent reference: [`/llms-full.txt`](./llms-full.txt)
- GitHub: https://github.com/aetosdios27/hyperion
- Releases: https://github.com/aetosdios27/hyperion/releases
