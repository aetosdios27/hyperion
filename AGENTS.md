# AGENTS.md — Hyperion

Hyperion is a single-binary, zero-trust & multiplayer command fabric for AI agents.

V0 ships two core primitives in a 10-day sprint:
1. **Ghost Credentials Proxy:** Agents only see placeholder tokens (`HYP_GHOST_*`). The local MITM proxy swaps placeholders for real secrets in memory on outbound requests and strips secrets from responses.
2. **Freeze-and-Escalate:** Policy-matched outbound requests pause in-flight (`tokio::sync::oneshot`), emit an escalation event with a short-lived signed capability URL, and wait for human **Approve / Deny / Edit** before resuming or rejecting.

## Repository Layout

Keep the workspace strictly to **3 Rust crates + 1 embedded UI directory**:

```text
hyperion/
├── Cargo.toml                # Workspace root
├── crates/
│   ├── hyperion-core/        # Policy engine (TOML), Ghost Credential vault, SQLite WAL ledger, domain types
│   ├── hyperion-proxy/       # hudsucker MITM proxy, axum API + WS/SSE server, Freeze-and-Escalate state machine
│   └── hyperion-cli/         # CLI entrypoint (clap), child process/sandbox-agent wrapper, embedded UI assets
├── ui/                       # Freeze-and-Escalate web UI (Vite 8 + Effect UI / Tailwind), built to ui/dist
└── SPEC.md                   # Protocol & state machine specification
```

## Tech Stack (Locked for V0)

- **Language:** Rust (2024 edition), `tokio` async runtime.
- **MITM Proxy:** `hudsucker` (v0.25) + `rcgen` + `rustls`.
- **HTTP / WS Control Plane:** `axum`.
- **Local Ledger:** SQLite in WAL mode (`rusqlite` or `sqlx`).
- **Secrets Vault:** OS keyring (`keyring` crate) with encrypted local fallback.
- **CLI:** `clap` (derive).
- **Agent Adapter:** Wrap Rivet `sandbox-agent` or spawn child processes with `HTTP_PROXY`, `HTTPS_PROXY`, and `SSL_CERT_FILE` injected.
- **Frontend (`ui/`):** Vite 8 (Rolldown) + Effect UI (`@effect/ui`) + Tailwind CSS, embedded into `hyperion-cli` via `rust-embed`.
  - *Escape hatch:* If `@effect/ui` preview quirks block progress for >48h, swap `ui/` to React + Tailwind. Do not let UI tooling delay the proxy.

## Build, Test & Check Commands

Run these before finishing any task (once the Cargo workspace / `ui/` directory are scaffolded):

```bash
# Rust workspace checks
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# UI build (required before release builds so rust-embed picks up ui/dist/)
cd ui && bun install && bun run build
```

## Hard Engineering Rules

### Security & Secret Hygiene (Non-Negotiable)

- **Never log real secret values** in `tracing`, `println!`, error messages, or SQLite audit rows. Always log the placeholder name (e.g., `HYP_GHOST_OPENAI`) or a redacted hash.
- **Zeroize secret memory** where practical; never write decrypted real secrets to disk or child environment variables.
- **Fail closed:** If the policy engine errors or an escalation channel drops/times out, deny the intercepted request. Never fail open.
- **Capability URLs:** Escalation links must use cryptographically random, single-use, short-lived signed tokens.

### Rust Code Standards

- `#![forbid(unsafe_code)]` across all crates unless explicitly justified and isolated.
- **No `.unwrap()` or `.expect()`** in library or proxy request-handling paths. Use typed errors (`thiserror` in `hyperion-core` and `hyperion-proxy`, `anyhow` only in `hyperion-cli`).
- **Keep `hyperion-core` pure and testable:** Policy evaluation and secret substitution logic must not depend on live sockets, clocks, or `hudsucker` internals so they can be unit- and property-tested deterministically.
- **Bounded everything:** Cap request/response body buffering sizes, escalation wait timeouts, and WebSocket broadcast channel capacities to prevent OOMs or deadlocks.

## Explicit V0 Non-Goals (Do NOT Build)

Do not introduce or refactor toward any of the following during the V0 sprint:
- No custom HTTP/TLS parser (use `hudsucker` + `hyper`).
- No custom storage engine, LSM-tree, or Raft consensus (use SQLite WAL).
- No RBAC, OAuth, SSO, or multi-tenant cloud auth (use signed capability tokens).
- No Next.js or Node.js runtime inside the local binary.
- No agent-specific stdout scraping (rely on HTTP/S proxy interception + `sandbox-agent`).

## Git & PR-Only Workflow

- **`main` is strictly protected:** Never commit or push directly to `main`.
- **Feature branches only:** Land all changes via `<type>/<short-slug>` branches (e.g., `feat/ghost-proxy`, `fix/oneshot-timeout`, `chore/ci-cache`) and pull requests targeting `main`.
- **Conventional Commit PR titles:** `main` enforces squash-merge with the PR title as the commit subject, so PR titles must match `<type>(<optional-scope>): <description>` (valid types: `feat`, `fix`, `chore`, `docs`, `refactor`, `test`, `perf`, `ci`, `build`, `style`, `revert`).
- **Merge readiness:** Keep PRs small and focused; ensure the required `ci` check passes and all review threads are resolved before merging.
- **Local git hooks:** Enable tracked hooks once per clone with `git config core.hooksPath .githooks`.

## Working With This Repo

1. **Read `SPEC.md` first** (once present) before changing protocol types, policy schema, or escalation states.
2. **Small, vertical slices:** Prefer shipping one working end-to-end path (e.g., intercept -> swap placeholder -> forward -> log to SQLite) over designing speculative traits or plugin systems.
3. **Test failure paths:** Every proxy handler and policy rule change must include tests for malformed inputs, missing secrets, timeouts, and denied escalations.
