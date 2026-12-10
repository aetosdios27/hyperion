<p align="center">
  <img alt="hyperion. Let it run. A request frozen mid-flight: DELETE api.github.com/repos/acme/prod, held until you approve or deny." src="assets/brand/png/readme-cover.png" width="100%">
</p>

# Hyperion

**[runhyperion.dev](https://runhyperion.dev)** · **[Docs](https://docs.runhyperion.dev)** · **[Security Internals](https://docs.runhyperion.dev/internals/security)** · **[Releases (v0.4.0)](https://github.com/aetosdios27/hyperion/releases/tag/v0.4.0)**

**Let it run.** Your agent calls real APIs holding fake keys (`HYP_GHOST_*`). Hyperion — a single local Rust binary — swaps the real secrets onto the wire outside the agent, pinned to their host, and freezes destructive calls (`DELETE`, `DROP TABLE`, `FLUSHALL`, force-pushes) mid-flight until you approve or deny.

Works unmodified with `gh`, `curl`, `psql`, AI coding tools, and any other CLI or script. No cloud account, no OAuth app, no `.env` rewrite.

## Install

```bash
# macOS / Linux
curl -fsSL https://runhyperion.dev/install.sh | sh

# Homebrew
brew install aetosdios27/tap/hyperion

# Windows (PowerShell)
irm https://runhyperion.dev/install.ps1 | iex

# Docker (linux/amd64 + linux/arm64)
docker pull ghcr.io/aetosdios27/hyperion:latest

# Agent Skill (Claude Code, Codex, Cursor, OpenCode)
npx skills add aetosdios27/hyperion
```

The installer verifies SHA-256 checksums and uses `gh attestation` to verify SLSA provenance when available. Set `HYPERION_REQUIRE_PROVENANCE=1` to require provenance verification.

## Quickstart

```bash
hyp env ghost                           # replace secrets in .env with committable HYP_GHOST_* placeholders
hyp <cmd>                               # run any command behind the local proxy (e.g. hyp psql, hyp gh pr list)
hyp -S <cmd>                            # --strict: Linux Landlock+seccomp+netns / macOS Seatbelt
hyp gateway --tailscale                 # keep vault on your laptop, run agents on a remote VPS
hyp lease mint --subject bot --scope custom:api.anthropic.com:POST:/v1 --max-spend 5.00
```

<p align="center">
  <img alt="Hyperion live demo: hyp claude launches with HYP_GHOST_GITHUB_TOKEN, GET passes and scrubs the response, DELETE api.github.com/repos/acme/prod freezes mid-flight in the AMOLED gate and is denied before a single byte leaves." src="assets/brand/gif/hyperion-demo.gif" width="100%">
</p>

## What it does

- **[Ghost Credentials](https://docs.runhyperion.dev/concepts/ghost-credentials):** Wrapped agents are handed `HYP_GHOST_*` placeholders. In default mode Hyperion keeps real keys out of the agent's environment, files and wire traffic, but a determined agent running as your user can still reach the vault; `hyp -S` (`--strict`, Linux Landlock/seccomp or macOS Seatbelt) is what enforces the boundary. Real secrets are substituted in memory on the wire (HTTP/1.1, HTTP/2, HTTPS, WebSocket, Basic auth, AWS SigV4). Hyperion scrubs credentials injected into a request from its corresponding response to prevent reflection.
- **[Freeze-and-Escalate](https://docs.runhyperion.dev/concepts/freeze-and-escalate):** Policy-matched calls pause mid-flight, unsent. Approve, deny, or edit from your terminal, tmux, the embedded dashboard (`Ctrl+]`), desktop notifications (`--notify-desktop`), or Slack / Discord / `ntfy.sh` / HMAC webhooks.
- **[Protocol Guards](https://docs.runhyperion.dev/concepts/protocol-guards):** Ghost PostgreSQL (`DROP`/`TRUNCATE`/`DELETE`), Ghost Redis (`FLUSHALL`/`CONFIG`/`EVAL`), AWS SigV4 broker (`--aws`), SSH-agent sign gate (`--ssh-agent`), and Git force-push guard.
- **[`--strict` Sandbox](https://docs.runhyperion.dev/concepts/strict-sandbox):** Kernel-enforced confinement on Linux 6.7+ (Landlock + user/net/PID/mount namespaces + seccomp) and macOS (deny-by-default Seatbelt). Fails closed on Windows (use WSL 2).
- **[Scoped Leases & Spend Limits](https://docs.runhyperion.dev/reference/cli):** Short-lived capability leases with live LLM token & USD spend caps (`--max-spend`, `--max-tokens`, HTTP 402/429 fail-closed, persisted in SQLite).
- **[Remote Gateways](https://docs.runhyperion.dev/reference/cli#remote-gateway-flags):** `hyp gateway --tailscale` and `--allow-cidr <CIDR>` enforce source-IP filtering at the TCP accept boundary before TLS/HTTP parsing.

Full CLI flags, `hyperion.toml` policy schema, and guides live at **[docs.runhyperion.dev](https://docs.runhyperion.dev)**.

## Building from source

Requires Rust 1.89+ (2024 edition) and [Bun](https://bun.sh). Build the web dashboard first: the binary embeds `ui/dist` at compile time, and without it you get only a placeholder page.

```bash
(cd ui && bun install && bun run build)    # before any cargo install / cargo build --release
cargo install --path crates/hyperion-cli   # installs both `hyperion` and `hyp`
```

## Security & Verification

- `#![forbid(unsafe_code)]` across the entire workspace, zero cloud telemetry, fail-closed by default.
- 6 Kani formal-verification harnesses, 12 fuzz targets, `cargo-deny` in CI, and 21 red-team findings fixed.
- Every release archive carries SLSA build provenance (`gh attestation verify hyperion-v0.4.0-<target>.tar.gz --repo aetosdios27/hyperion`).

Read the full threat model and cryptography internals at **[docs.runhyperion.dev/internals/security](https://docs.runhyperion.dev/internals/security)** or [`SECURITY.md`](./SECURITY.md).

## License

[Apache-2.0](./LICENSE) · [Brand assets](./assets/brand)
