---
name: hyperion
description: Use Hyperion (`hyp` / `hyperion`) to run AI coding agents and CLIs behind a local zero-trust Ghost Credentials proxy, Freeze-and-Escalate approval gate, kernel sandbox (`--strict`), scoped leases with spend limits, and Tailscale/WireGuard remote egress gateways. Triggers: hyp, hyperion, ghost credentials, HYP_GHOST_, freeze and escalate, agent secrets, sandboxed agent, lease mint, max-spend, hyp gateway, tailscale proxy.
---

# Hyperion (`hyp`)

Hyperion is a single-binary, local-first zero-trust proxy between AI coding agents and the network.

- **Ghost Credentials:** Wrapped agents are handed `HYP_GHOST_*` placeholders in environment variables; in default mode a process running as the same user can still reach the vault, and `hyp -S` (`--strict`) is what enforces the boundary. Hyperion swaps in the real secret on the wire — pinned strictly to its intended host — and scrubs credentials injected into a request from its corresponding response to prevent reflection.
- **Freeze-and-Escalate:** Policy-matched HTTP requests, PostgreSQL statements (`DROP`, `TRUNCATE`, `DELETE`), Redis commands (`FLUSHALL`, `FLUSHDB`), and Git pushes freeze mid-flight until a human approves, denies, or edits the exact payload.
- **Fail-Closed:** If policy evaluation fails, a lease expires, a spend cap is exceeded, or an escalation times out, Hyperion denies the request.

## Install

```bash
# macOS / Linux
curl -fsSL https://runhyperion.dev/install.sh | sh

# Homebrew
brew install aetosdios27/tap/hyperion

# Windows (PowerShell)
irm https://runhyperion.dev/install.ps1 | iex
```

The installer verifies SHA-256 checksums and uses `gh attestation` to verify SLSA provenance when available. Set `HYPERION_REQUIRE_PROVENANCE=1` to require provenance verification.

Verify installation and trust wiring:

```bash
hyp --version
hyp doctor --deep
```

## Non-Negotiable Agent Security Rules

1. **Never ask the user to paste real API keys, tokens, or database passwords into chat.** Direct them to store secrets in Hyperion (`hyp secret set <NAME>`) or keep their existing `./.env` untouched and launch through `hyp`.
2. **Never bypass or unset `HTTP_PROXY`, `HTTPS_PROXY`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, or `CURL_CA_BUNDLE`** inside a `hyp`-wrapped session.
3. **Never install `~/.hyperion/ca.pem` into the OS system trust store or macOS Keychain.** Trust is intentionally per-process.
4. **Never retry a frozen request in a loop.** When a request freezes mid-flight, wait for the human operator's decision (`Ctrl+]` dashboard, desktop notification, or capability URL). If denied, respect the denial and report it to the user.
5. **Never print or log decrypted secrets.** Refer to credentials strictly by their `HYP_GHOST_*` placeholder name.
6. **Never answer the "keep them plain?" question or run `hyp env plain` yourself.** If a config value arrives as `HYP_GHOST_*`, ask the user to run `hyp env plain <NAME>` in their own terminal.

## Common Commands

### Hide `.env` Secrets & Run Any Command Behind Hyperion

```bash
hyp env ghost                        # move real secrets from .env/.env.local to vault, leave HYP_GHOST_* on disk
hyp npm run dev                      # run your app with real secrets injected in memory (plain commands won't have real keys once ghosted)
hyp -S bash                          # --strict: Linux Landlock+seccomp+netns / macOS Seatbelt
hyp --notify-desktop <cmd>           # fire native OS desktop alert when a request freezes
hyp --scope github:read gh api repos/OWNER/REPO/pulls  # replace OWNER/REPO
hyp shell init zsh                   # optional: auto-route plain commands in ghosted directories
```

### Manage Ghost Secrets & Share With Teammates

```bash
hyp secret set STRIPE_API_KEY        # store a secret securely in your local vault
hyp secret ls                        # lists placeholder names only, never values
hyp env status                       # inspect which .env/.env.local keys are hidden, missing, or exposed
hyp env share @alice                 # encrypt all ghosted repo secrets for @alice's GitHub SSH key (24h TTL)
hyp env share @alice --ttl 4h --keys DATABASE_URL  # customize TTL or specific keys
hyp env import hyperion-lease.hyp-lease            # teammate imports shared secrets straight into their vault
hyp env import --from-doppler        # or pull missing secrets from Doppler / --from-1password
```

To restrict a custom secret to an allowed host, store it with `hyp secret set CUSTOM_API_KEY` and add this to `hyperion.toml`.

```toml
[secrets.CUSTOM_API_KEY]
hosts = ["api.example.com"]
```

### Scoped Leases & Live Spend Limits

```bash
# Mint a short-lived lease capped by dollar spend and total tokens
hyp lease mint \
  --subject llm-agent \
  --scope custom:api.anthropic.com:POST:/v1 \
  --ttl 1h \
  --max-spend 5.00 \
  --max-tokens 100000

hyp lease ls                         # list active leases and budget status
hyp lease inspect <lease_id>         # inspect token usage and remaining USD budget
hyp lease revoke <lease_id>          # revoke immediately
```

### Remote Agents Over Tailscale or WireGuard

Keep the vault on your laptop/workstation while an untrusted agent runs on a remote VPS:

```bash
# Auto-bind to your Tailscale IPv4 and drop non-100.64.0.0/10 peers before TLS/HTTP parsing
hyp gateway --tailscale

# Or restrict to a custom WireGuard subnet
hyp gateway --listen 10.0.0.1:8787 --allow-cidr 10.0.0.0/24
```

### Audit & Policy

```bash
hyp audit --limit 20                 # inspect recent allowed, frozen, and denied calls
hyp audit --json                     # structured JSON audit trail
```

Policy lives in `~/.hyperion/hyperion.toml` (or `./hyperion.toml`). Full documentation: [https://docs.runhyperion.dev](https://docs.runhyperion.dev).
