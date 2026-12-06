<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/svg/banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/svg/banner-light.svg">
    <img alt="hyperion: runtime credential isolation and blast-radius control for AI agents" src="assets/brand/svg/banner-light.svg" width="100%">
  </picture>
</p>

# Hyperion

**Runtime credential isolation and blast-radius control for AI agents.**

Hyperion is a single-binary Rust runtime authority layer that sits on the wire between your AI agents (Codex, OpenCode, Claude Code, custom Python/Node/Go scripts, or containers) and upstream APIs—so a prompt-injected agent can neither steal your raw API keys nor execute destructive production writes without your approval:

- **Zero raw secrets in agent RAM:** Agents only ever hold `HYP_GHOST_*` placeholders in `.env` and process memory (`echo $GITHUB_TOKEN` prints `HYP_GHOST_GITHUB_TOKEN`). Real credentials are swapped in memory at the TLS boundary—host-pinned to their intended API—and scrubbed back out of every response.
- **Drop-in with unmodified tools:** Works out of the box with unmodified `gh`, `curl`, `python3`, `node`, `bun`, `deno`, and standard SDKs—no bespoke SaaS adapters, no OAuth apps, and zero application code changes.
- **Mid-flight TLS packet freeze:** Destructive mutations (`gh repo delete`, Stripe charges/refunds, GitHub releases/merges, cloud deploys, Slack/email sends) pause at the TLS layer *before a single byte leaves the box*, opening a human approval card (`[a]` Approve · `[d]` Deny · `[e]` Edit).

---

## 30-Second Quickstart

### 1. Install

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

<details>
<summary>Install from source (Rust 1.88+)</summary>

```bash
# Installs both `hyperion` and `hyp` into ~/.cargo/bin
cargo install --path crates/hyperion-cli
```

</details>

### 2. Initialize, ghost your `.env`, and run unmodified `gh`

```bash
# Create ~/.hyperion, a 10-year local MITM CA, combined ca-bundle.pem, starter policy, and SQLite ledger
hyp init

# Move plaintext secrets from ./.env into the encrypted vault and rewrite .env with HYP_GHOST_* placeholders
hyp env ghost

# Run unmodified `gh pr list` — child sees GITHUB_TOKEN=HYP_GHOST_GITHUB_TOKEN, wire swap happens in memory
hyp run -- gh pr list

# Verify end-to-end MITM trust, Ghost swap + scrub, and SSE flush latency across installed runtimes
hyp doctor --deep
```

> **Shorthand:** `hyp <agent>` is equivalent to `hyp run -- <agent>` (e.g. `hyp codex`, `hyp opencode`, `hyp claude`, `hyp python agent.py`).
>
> **CA trust scope (env vars only — never system/keychain trust):** Hyperion injects its local MITM CA exclusively via per-process environment variables (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`). **Do not** add `~/.hyperion/ca.pem` to the macOS login keychain or OS system trust store: trusting a local agent MITM CA system-wide exposes every browser and non-agent application on the host to that CA key. For macOS Go binaries (`gh`, `kubectl`) that ignore `SSL_CERT_FILE` in favor of the macOS Keychain, run them inside a Linux container via `hyp docker run` instead.

---

## Shipped vs. Roadmap

Clear boundary between what works in the binary today and what is queued next:

| Capability | Status | Command / Notes |
| --- | --- | --- |
| **Ghost Credentials (`HYP_GHOST_*`) + `.env` smart ghosting** | **Shipped (`v0.2`)** | `hyp env ghost`, `hyp secret set`, host-pinned header/URI swap (body substitution OFF by default unless explicitly opted in), zeroized memory |
| **Mid-flight TLS Freeze-and-Escalate + native surfaces** | **Shipped (`v0.2`)** | Inline PTY drawer, `tmux` popup, operator-authenticated local UI, `--tunnel` relay, Slack & HMAC webhooks |
| **Cross-runtime CA bundle + `hyp doctor --deep` / `--fix`** | **Shipped (`v0.2`)** | Merged `ca-bundle.pem`, `NODE_USE_ENV_PROXY=1`, `ALL_PROXY` strip, live loopback probe across `curl`/`python3`/`node`/`bun`/`deno` |
| **Revocable Capability Leases (`hyp lease`)** | **Shipped (`v0.2`)** | Time-bounded scoped leases (`github:read`, `stripe:write`, declarative `policy:<name>`) |
| **Local / Docker Split-Plane Egress Gateway** | **Shipped (`v0.2`)** | `hyp gateway` + `hyp docker run` (zero-secret containers, strict Docker flag allowlist) |
| **SNI-Selective TLS Splicing & Shell Hook** | **Shipped (`v0.3`)** | TLS `ClientHello` SNI must match the CONNECT host (mismatches are closed and audited); opt-in `[defaults] splice_unmatched_tls = true` passes cert-pinned hosts that no rule or Ghost secret touches through at the TCP layer + `hyp hook <zsh\|bash\|fish>` |
| **Team Repo Hydration & TTL Lease Bundles** | **Shipped (`v0.3`)** | `hyp lease share` (SSH-pubkey `age`-encrypted, ssh-ed25519-signed, host-scoped TTL bundles) + `hyp env hydrate` (bundle verified before decrypt, pin the sender with `--signer`; also Doppler, 1Password) |
| **Native Postgres Ghost Loopback Proxy** | **Shipped (`v0.3`)** | Per-run loopback Postgres v3 proxy under `hyp run` (random per-run password, only the DSNs bound to that run; strict upstream TLS) + mid-flight destructive SQL freeze (SQLSTATE `42501`). Not yet available with `--lease-scope`. |
| **Native Redis Ghost Loopback Proxy** | **Shipped (`v0.4`)** | Under `hyp run`, any `redis://` or `rediss://` DSN stored as a `HYP_GHOST_*` secret gets its own loopback listener and a ghost user with a per-run password. Hyperion authenticates upstream with the real credentials, over verified TLS for `rediss`. `FLUSHALL`, `CONFIG`, `EVAL`, `KEYS`, `MONITOR`, Pub/Sub, `DEL` with more than 16 keys and unknown commands freeze for approval. For `MULTI`, approval is checked at `EXEC`. Previews show command names and keys, never values. Not yet available with `--lease-scope`. |
| **SSH-Agent Sign Gate & Git Force-Push Guard** | **Shipped (`v0.4`)** | Opt-in `hyp run --ssh-agent` / `[ssh_agent]`: private per-run `SSH_AUTH_SOCK`; signs auto-approve only for allowlisted destinations proven by a Hyperion-verified `session-bind` (KEX binding) + `known_hosts` snapshot, everything else freezes; key add/remove/lock denied. Force-push guard **on by default** (`[git_guard] enabled = false` to opt out): deletions and non-provable fast-forwards (hash-verified commit walk) of `refs/heads/main`/`master` (case-insensitive) over HTTPS `git-receive-pack` freeze. Server-side symbolic refs that alias a protected ref are not detected |
| **AWS Credential Broker (SigV4 re-signing)** | **Shipped (`v0.4`)** | `hyp run --aws` (or `[aws] enabled = true`): the child gets a ghost `AWS_ACCESS_KEY_ID` + random per-run ghost secret, empty per-run `~/.aws` files and IMDS disabled; Hyperion verifies the ghost SigV4 signature and re-signs with the real vault creds (`hyp secret set AWS` as `AKID:SECRET[:TOKEN]`). `[aws]` escalates `iam:*`, `sts:*`, `organizations:*` and destructive actions; credential-returning STS/SSO actions, ghost presigned URLs and signed `aws-chunked` streams are denied; S3 operations it cannot classify with certainty always escalate; v0.4 limitation: every CodeArtifact operation is denied (fail closed) |
| **Remote Tailscale / WireGuard Split-Plane Egress** | **Roadmap (`v0.4–v1.0`)** | Remote multi-host gateway fleets & kernel-enforced egress over Tailscale/WireGuard |
| **Live LLM Dollar / Token Spend Circuit Breakers** | **Roadmap (`v0.4–v1.0`)** | Real-time per-lease token & USD budget enforcement across inference providers |
| **Strict Sandbox (`hyp run --strict`)** | **Linux and macOS** | Linux (v0.4), kernel-enforced without root: the agent runs in a private user + network + PID namespace whose only interface is `lo`, so no external address is routable; Hyperion's proxy and Ghost listeners are re-exposed there on their exact loopback addresses through per-run UNIX-socket forwarders, and everything the agent leaves running dies with the run. Landlock (ABI 4+) hides `HYPERION_HOME` (vault, CA key, ledger, tokens) and makes the policy read-only; the loaded `.env`/`--env-file`s are masked with a read-only `/dev/null` bind in a private mount namespace, so the project root stays usable; seccomp blocks kernel keyrings, io_uring and every socket family except IPv4/IPv6/route-netlink. Sandbox helpers start from a cleared environment (no `LD_*`) and the agent's environment travels only through tmpfs; inherited descriptors are closed and socket or protected-file stdio is refused. Unix-domain sockets are blocked on kernels without Landlock ABI 9, so ssh-agent, the docker CLI and the like do not work inside strict there. Refuses to start (exit 125) without Landlock, without unprivileged user namespaces, or when a protected file is hard-linked; `hyp doctor` reports both. Also refuses as root or with CAP_SYS_ADMIN. Editing a loaded .env on the host while a strict run is active can expose the new file to that run; restart the run after editing. On macOS, Seatbelt protects the data directory, loaded env files and Keychains, limits writes to the workspace and temporary directories, and permits TCP only on the run's proxy and database ports. |

---

## How Runtime Credential Isolation Works

```text
  AI Agent / CLI (sees HYP_GHOST_* only — zero raw keys in env or RAM)
       │
       │  HTTP/S (HTTP/1.1 & HTTP/2) + HYP_GHOST_* placeholders
       ▼
  Hyperion Local MITM Proxy
       ├── 1. Policy Engine (presets + hyperion.toml) → allow / deny / freeze
       ├── 2. Capability Lease Gate → host, method, scheme, port, path verification
       ├── 3. Ghost Vault → host-pinned substitution (headers, body, PathAndQuery)
       ├── 4. Freeze-and-Escalate → pause in-flight until human approves / edits / denies
       └── 5. Response Scrubber + SQLite WAL Ledger → scrub raw/base64/percent/JSON leaks
       │
       │  Real credentials injected in memory on the wire
       ▼
  Upstream APIs (GitHub, Stripe, OpenAI, Anthropic, Cloud, Internal APIs...)
```

---

## Security & Architecture

Hyperion is engineered fail-closed with deterministic wire guarantees—not probabilistic LLM guardrails:

- **Formal verification (`cargo kani`) & property testing (`proptest`):**
  - 6 **Kani (CBMC) bounded model-checking harnesses** run as a required CI gate on `hyperion-core`, mathematically proving escalation terminal-state invariants, fail-closed capability lease evaluation and expiry boundaries, bounded TLS `ClientHello` SNI parsing & unmatched-host splicing, and zero-false-negative destructive SQL classification.
  - **`proptest` fuzz suites** exercise rolling-window chunk-boundary secret splitting, percent/Base64/JSON-escaped secret encodings, URL/path normalization edge cases, fragmented TLS `ClientHello` SNI reassembly, and Postgres `'Q'`/`'P'` framing + SQL comment obfuscation.
- **Memory & secret hygiene:** `#![forbid(unsafe_code)]` across all workspace crates; zero `.unwrap()`/`.expect()` in proxy request paths; secrets wrapped in `zeroize::Zeroizing` and compared in constant time (`subtle`); never logged to stdout, errors, or SQLite.
- **Host-pinned substitution & LLM body protection:** Built-in provider host bindings (`api.github.com`, `api.stripe.com`, `api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, etc.), Trust-On-First-Use (TOFU) host pinning for custom `.env` secrets, and hard blocking of secret substitution inside LLM inference request bodies.
- **Streaming response scrubbing & bounded compression fallback:** Rolling-window `StreamScrubber` scrubs raw, percent-encoded, standard/URL-safe Base64, HTTP Basic Auth, and JSON-escaped secret forms across chunked/SSE responses. Forces `Accept-Encoding: identity` and falls back to bounded `gzip`/`deflate` decompression + scrubbing (16 MiB / 20× ratio cap) if an upstream ignores `Accept-Encoding`.
- **Locked-down local control plane:** `127.0.0.1:8788` requires a 32-byte per-session operator token (kept strictly in memory for `hyp run`, or `0600` token files for daemon mode) with strict `Origin`/`Host` loopback allowlisting (blocking agent self-approval and browser CSWSH). Public `--tunnel` / `--relay` isolates strictly to single-use HMAC-SHA256 capability URLs and routes redacted escalation metadata (never real secrets) through Cloudflare's `trycloudflare.com` relay.

### Three-Tier Security Model

Hyperion draws an explicit boundary between cooperative ergonomic isolation and kernel-enforced containment:

1. **Default mode (`hyp run`, Linux / macOS / Windows):** Keeps real secrets out of agent environment variables, prompts, and logs; intercepts cooperative HTTP/S, Postgres, Redis, MySQL, AWS, and SSH-agent traffic; body substitution is **OFF by default** (header-only unless explicitly opted in); `hyp run` keeps its operator token in memory; and `SSH_AUTH_SOCK` is stripped unless `--ssh-agent` is enabled. Same-OS-user processes still share user-level filesystem privileges.
2. **Strict mode (`hyp run --strict`, Linux 6.7+ Landlock ABI v4):** Kernel-enforced isolation without root — `$HOME` is read-only, well-known credential paths (`~/.hyperion`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.npmrc`, `~/.kube`, `~/.docker`, etc.) are hidden, writes are restricted to the workspace and `/tmp`, outbound sockets are restricted to Hyperion's own loopback listeners (requiring Landlock ABI v4 TCP socket scoping), and unmatched hosts default to Freeze.
3. **macOS strict mode (`/usr/bin/sandbox-exec`):** Seatbelt hides loaded env files and credential paths, including Keychains. The child can write to the workspace and temp directories and connect to this run's proxy and database listener ports.
4. **Windows:** `--strict` fails closed. Run Hyperion in WSL 2 with a Linux 6.7+ kernel and Landlock enabled, or use `hyp docker run` or a remote VM with `hyp gateway`.

See [`SECURITY.md`](./SECURITY.md) for the full threat model, protocol guard guarantees, and vulnerability disclosure policy.

---

## Built-in Policy Presets & Custom Rules

Pass `--preset <name>` (or let `hyp run` auto-apply `default` when `hyperion.toml` has no custom rules):

| Preset | Freezes Mid-Flight |
| --- | --- |
| `default` | Combines `stripe`, `github`, `cloud`, and `messaging` |
| `github` | `api.github.com` all `DELETE` requests (`gh repo delete`), plus releases, PR merges, and git ref mutations |
| `stripe` | `api.stripe.com` `POST`/`PUT`/`DELETE` on charges, refunds, transfers, payouts, payment intents, subscriptions |
| `cloud` | `api.vercel.com`, `api.machines.dev`, `api.cloudflare.com` `POST`/`PUT`/`DELETE` |
| `messaging` | Slack `chat.postMessage`, Resend `/emails*`, SendGrid `/v3/mail/send*` |
| `demo` | `httpbin.org` `POST`/`PUT`/`DELETE` (safe sandbox testing) |

Custom rules in `~/.hyperion/hyperion.toml` evaluate top-to-bottom (**first match wins**):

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

## Capability Leases, Docker Gateway & Multiplayer Approvals

- **Scoped Capability Leases (`hyp lease`):**
  ```bash
  hyp run --lease-scope github:read -- <your-agent>
  hyp lease mint --subject ci-bot --scope stripe:read --ttl 1h
  hyp lease revoke <lease_id>
  ```
  Define declarative custom scopes under `[leases.scopes.<name>]` in `hyperion.toml` and pass `--lease-scope policy:<name>`.
- **Zero-Secret Containers (`hyp docker run` / `hyp gateway`):**
  ```bash
  hyp docker run --lease-scope github:read -- --rm alpine curl -s https://api.github.com/user
  ```
  Runs the container with zero host secrets behind an ephemeral lease-authenticated split-plane gateway, enforcing a fail-closed Docker flag/mount allowlist and automatic container/lease cleanup.
- **Native Approval Surfaces & Multiplayer Alerts:**
  - Inline PTY drawer (`[a]` Approve · `[s]` Allow for session · `[d]` Deny · `[e]` Edit), `tmux` popups, `--tunnel` remote approval cards, notify-only `hyp mcp` + `hyp adapter install`, and Slack / HMAC-SHA256 webhooks (`hyp notify set-secret`).
- **Diagnostics & Audit Trail:**
  ```bash
  hyp status              # Read-only CA, vault, policy, lease & ledger summary (--json supported)
  hyp doctor --deep       # Live loopback wire probe across curl, python3, node, bun, deno, SSE
  hyp doctor --fix        # Safe auto-repair for permissions, init, legacy CA, and `hyp` symlink
  hyp audit --limit 50    # Local SQLite WAL audit trail (--json supported)
  ```

---

## Demo Walkthrough

Want to record or dry-run the 3-beat 15-second demo (`cat .env` -> `gh pr list` with ghost `$GITHUB_TOKEN` -> `gh repo delete` mid-flight freeze)? See [`docs/demo-15s.sh`](./docs/demo-15s.sh).

- **Security disclosures:** [`SECURITY.md`](./SECURITY.md)
- **License:** [Apache-2.0](./LICENSE)
