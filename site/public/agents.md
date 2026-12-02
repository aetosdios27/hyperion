# Hyperion — Agents get placeholders. You keep the keys.

**Hyperion** is a single-binary, local-first Rust proxy for AI coding agents (`claude`, `codex`, `opencode`, `cursor`, `t3`). Agents only ever see fake placeholder credentials (`HYP_GHOST_*`), real secrets are swapped in memory on the wire and scrubbed from responses, and dangerous outbound writes pause until you approve, edit, or deny them.

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/aetosdios27/hyperion/main/scripts/install.sh | sh
```

## Run

```bash
hyp claude
```

- Auto-initializes `~/.hyperion` (local CA, policy, SQLite WAL audit log) on first run.
- Auto-loads `./.env` ephemerally: secrets become `HYP_GHOST_*` placeholders without being written to disk, and non-secret config such as `PORT` passes through as plaintext.
- Auto-applies the built-in `default` dangerous-write policy preset (Stripe, GitHub, Cloud, Messaging).

## What It Does

- **Key on the wire, never in the prompt:** Placeholders are bound to their real API hosts. Non-LLM secrets never substitute on LLM API hosts (`api.anthropic.com`, `api.openai.com`, etc.), and LLM request bodies are never substituted.
- **TOFU host pinning:** Unscoped custom `.env` keys freeze on first contact with an unseen host before pinning for the session.
- **Inline approvals:** Bottom-docked terminal drawer (`[a]` Approve, `[s]` Session, `[d]` Deny, `[e]` Edit, `[v]` Details), `tmux display-popup`, MCP `elicitation/create` (`hyperion mcp`), or mobile web card (`--tunnel`).
- **Streaming response scrubbing:** Rolling-window redaction strips echoed secrets from SSE/chunked responses and rejects compressed responses fail-closed when secrets are injected.
- **Zero-unsafe local binary:** Written in Rust (`#![forbid(unsafe_code)]`), Apache-2.0 licensed, no cloud account, no telemetry.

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
- No Windows build yet

## Links

- Machine-readable index: [`/llms.txt`](./llms.txt)
- Full agent reference: [`/llms-full.txt`](./llms-full.txt)
- GitHub: https://github.com/aetosdios27/hyperion
- Releases: https://github.com/aetosdios27/hyperion/releases
