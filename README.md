<p align="center">
  <img alt="hyperion. Let it run. A request frozen mid-flight: DELETE api.github.com/repos/acme/prod, held until you approve or deny." src="assets/brand/png/readme-cover.png" width="100%">
</p>

# Hyperion

**Let it run.** Your agent calls real APIs holding fake keys. The real ones go on the wire outside the agent. Repo deletes, `DROP TABLE`, anything your policy names freezes mid-flight until you approve it.

Hyperion is one Rust binary that runs on your machine, between your agent and the network. It works with Claude Code, Codex, OpenCode, `gh`, `curl`, `psql` and your own scripts, unmodified. No SaaS account, no OAuth app, no `.env` rewrite required.

```bash
hyp claude
```

The agent sees `GH_TOKEN=HYP_GHOST_GITHUB_TOKEN`. When it calls `api.github.com`, Hyperion swaps the real token in on the wire, pinned to that host, and scrubs it back out of every response. When it sends `DELETE /repos/acme/prod`, Hyperion holds that exact request, unsent, until you press approve or deny.

**Current release: [v0.4.0](https://github.com/aetosdios27/hyperion/releases/tag/v0.4.0)** · [Docs](https://docs.runhyperion.dev) · Linux, macOS, Windows · Apache-2.0

---

## Hiding the key is half the job

A proxy that swaps in your real token will swap it straight into `DELETE /repos/acme/prod`. Secret managers (`doppler run`, `op run`) put the real key in the agent's environment. Short-lived tokens are still real keys for their lifetime. Sandboxes block the call and make you approve a retry.

Hyperion does both halves on the same wire:

1. **The real key never enters the agent.** The agent's environment, `.env` and memory hold `HYP_GHOST_*` placeholders. Substitution happens in the proxy, only for the hosts that key belongs to.
2. **The original request waits for you.** Not a retry, not a re-run: the exact HTTP request or SQL statement the agent sent is parked in flight. Approve sends it. Deny returns an error to the agent. For HTTP, edit lets you change it first.

---

## Quickstart

```bash
# macOS / Linux
curl -fsSL https://runhyperion.dev/install.sh | sh
# or
brew install aetosdios27/tap/hyperion
```

```powershell
# Windows (PowerShell)
irm https://runhyperion.dev/install.ps1 | iex
```

```bash
# Docker (multi-arch linux/amd64 + linux/arm64)
docker pull ghcr.io/aetosdios27/hyperion:latest
```

```bash
# Agent Skill (Claude Code, Codex, Cursor, OpenCode)
npx skills add aetosdios27/hyperion
```

<details>
<summary>From source (Rust 1.88+)</summary>

```bash
cargo install --path crates/hyperion-cli   # installs both `hyperion` and `hyp`
```

</details>

Then run your agent through it:

```bash
hyp claude                 # run Claude Code behind the local proxy
hyp --strict claude        # shorthand: hyp -S claude (kernel-enforced sandbox)
hyp --scope github:read gh pr list
hyp --push fly deploy      # single-request high-risk wire swap for deploy CLIs
```

On first run Hyperion creates `~/.hyperion` (local CA, encrypted vault, starter policy, SQLite audit ledger), loads `./.env` ephemerally (secret-looking values become placeholders, config like `PORT` passes through), and applies the `default` policy preset. Your `.env` is not touched.

When you want a `.env` you can commit:

```bash
hyp env ghost              # move secrets into the vault, write HYP_GHOST_* placeholders back
hyp env status             # which keys are ghosted, missing from the vault, or still exposed
hyp doctor --deep          # live loopback probe: CA trust, swap + scrub, SSE flush, per runtime
```

> **CA trust is per process, never system-wide.** Hyperion hands its local CA to the child through `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE` and `CURL_CA_BUNDLE`. Do not add `~/.hyperion/ca.pem` to your OS trust store or the macOS keychain. On macOS, Go binaries that ignore `SSL_CERT_FILE` (some `gh`/`kubectl` builds) should run under `hyp docker run` instead.

---

## What ships in v0.4.0

### Ghost Credentials proxy

| What | Detail |
| --- | --- |
| HTTP/1.1, HTTP/2, HTTPS | Local MITM proxy. Placeholders in headers and the request URI are swapped in memory immediately before the request leaves. Body substitution is off unless a secret opts in with `allow_body = true`. |
| Host pinning | Built-in bindings for GitHub, Stripe, OpenAI, Anthropic, Gemini, Slack, Vercel, Cloudflare, Fly, Resend and SendGrid keys. `[secrets.<NAME>]` scopes in `hyperion.toml` for the rest. Unscoped custom secrets freeze on first contact with a new host (TOFU), then pin for the session. |
| LLM hosts | Request bodies to inference APIs (Anthropic, OpenAI, Gemini, Mistral, Groq, OpenRouter and others) never get substitution, so a prompt cannot carry a hydrated key. |
| HTTP Basic auth | `curl -u user:HYP_GHOST_X` works. Hyperion decodes the `Authorization: Basic` credential, swaps the placeholder, re-encodes it, and applies host pinning and TOFU to it like any other header. |
| Response scrubbing | Raw, percent-encoded, Base64 (standard and URL-safe, padded and unpadded, including phase-shifted `user:secret` Basic forms), hex, JSON-escaped and reversed forms are replaced with `[REDACTED:HYP_GHOST_*]`. Streaming (chunked, SSE) responses are scrubbed with a rolling window, so a secret split across chunks is still caught. If upstream ignores `Accept-Encoding: identity`, single `gzip`/`deflate` bodies are decompressed (bounded: 16 MiB, 20x ratio) and scrubbed; anything else is rejected with `502`. |
| WebSocket (`ws://`, `wss://`) | The upgrade request goes through policy and gets host-pinned header substitution. Every server-to-client message (text, binary, ping, pong, close reason) is scrubbed. Client-to-server frames are passed through, never substituted. Upgrades are refused under a capability lease. |
| SNI checks and splicing | The TLS `ClientHello` SNI must match the `CONNECT` host; mismatches are closed and audited. Opt-in `[defaults] splice_unmatched_tls = true` passes certificate-pinned hosts that no rule or secret touches straight through at TCP. |
| Ghost Postgres | Under `hyp run`, each Postgres DSN stored as a secret gets a per-run loopback listener with a random password. Hyperion connects upstream with the real credentials over verified TLS. Destructive SQL freezes mid-statement; deny returns SQLSTATE `42501`. |
| Ghost Redis | Same model for `redis://` and `rediss://`. `FLUSHALL`, `CONFIG`, `EVAL`, `KEYS`, `MONITOR`, Pub/Sub, `DEL` of more than 16 keys and unknown commands freeze. `MULTI` is checked at `EXEC`. Previews show command names and keys, never values. |
| AWS SigV4 broker | `hyp run --aws`: the child gets a ghost access key and a random per-run secret, empty `~/.aws`, IMDS disabled. Hyperion verifies the ghost signature and re-signs with the real credentials. `iam:*`, `sts:*`, `organizations:*` and destructive actions freeze; credential-returning STS/SSO calls, ghost presigned URLs and signed `aws-chunked` streams are denied. CodeArtifact is denied entirely in this release. |
| Team hydration | `hyp env share` encrypts selected secrets to a teammate's SSH key (`age`), signed with ssh-ed25519, with a UTC expiry and host scopes. `hyp env import` verifies the signature before decrypting (`--signer` pins the sender). Also imports from Doppler and 1Password. |
| Deploy symbiote (`--push`) | `hyp --push <cmd>` (e.g., `hyp --push fly deploy`, `vercel deploy`, `wrangler deploy`) pairs a high-risk deploy command with a single-request host-pinned wire swap that freezes for human approval before leaving. For one-off operator handoffs, `hyp secret export <NAME>` is strictly TTY-gated and never works non-interactively. |

### Freeze-and-Escalate

- **In-flight pause.** A request matching a `freeze` rule is held inside the proxy before any byte reaches upstream. If the agent disconnects, the escalation is cancelled and its link invalidated.
- **Approval surfaces.** An inline terminal drawer under the running agent (`[a]` approve · `[s]` allow for session · `[d]` deny · `[e]` edit · `[v]` details) with typed `yes`+Enter confirmation on destructive requests, a 150ms paste guard, and scrubbed CONNECT/TOFU/edit previews; `tmux` popups, a floating terminal, the embedded web dashboard, or `--surface none`. Pick with `--surface auto|terminal|tmux|floating|browser|none`.
- **Signed single-use links.** Each escalation gets an HMAC-SHA256 capability URL bound to that escalation and an expiry. Viewing is free; deciding consumes it once. Native prompts read the token from a `0600` file that is unlinked on read, never from `argv`.
- **Remote approval.** `--tunnel` exposes only the escalation pages through a Cloudflare quick tunnel; Slack and HMAC-signed webhooks (`hyp secret add --webhook`) ping you.
- **TOFU and session allow.** First use of an unscoped secret on a new host freezes once; `[s]` allows the same method, host and path for the rest of the session.
- **The agent cannot approve itself.** `hyp mcp` is notify-only: it lists pending escalations and has no decide path. The control plane needs a per-session operator token the child never sees.

### `--strict`: the agent cannot route around it

Default mode keeps keys out of the agent, but anything running as your user can still read your files or open a socket that ignores `HTTP_PROXY`. `hyp run --strict` makes that a wall. It refuses to start where it cannot be enforced (exit `125`), and `hyp doctor` tells you why.

| Platform | What `--strict` does |
| --- | --- |
| **Linux** (kernel 6.7+, Landlock ABI 4+, unprivileged user namespaces) | The agent runs in a private user, network, PID and mount namespace whose only interface is `lo`. Hyperion's proxy and Ghost listeners are re-exposed there on the same loopback ports; no external address is routable. Landlock hides `~/.hyperion` and credential paths (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker`, `~/.npmrc`, `~/.config/gh`, …), makes the policy and the rest of `$HOME` read-only, and limits writes to the workspace and `/tmp`. Loaded `.env` files are masked. seccomp blocks kernel keyrings, `io_uring` and non-IP socket families. Refuses to run as root or with `CAP_SYS_ADMIN`. |
| **macOS** | `/usr/bin/sandbox-exec` with a deny-by-default Seatbelt profile, live-tested on macOS runners in CI. Hides the data directory, loaded env files, credential paths and Keychains. `.git/config`, `.git/hooks` and submodule metadata are read-only, so the agent cannot plant a hook or rewrite a remote. Writes are limited to the workspace and temp directories; outbound TCP only to this run's proxy and database listener ports; Unix-domain socket connections are blocked. (Linux `--strict` does not yet protect the workspace `.git`.) |
| **Windows** | Fails closed. Use WSL 2 with a 6.7+ kernel and Landlock enabled, `hyp docker run`, or a Linux VM behind `hyp gateway`. |

Related guards, usable with or without `--strict`:

- **SSH-agent sign gate** (`hyp run --ssh-agent`): a private per-run `SSH_AUTH_SOCK`. Signatures auto-approve only for allowlisted hosts proven by a verified `session-bind` and a `known_hosts` snapshot; everything else freezes. Key add, remove and lock are refused. Without the flag, `SSH_AUTH_SOCK` is stripped from the child.
- **Git force-push guard** (on by default): deleting or non-fast-forwarding `main`/`master` over HTTPS `git-receive-pack` freezes. Fast-forwards are proven with a hash-verified commit walk.
- **Policy anti-tamper**: `hyp policy trust|lock` pins a repo-local `hyperion.toml` by SHA-256; a changed policy fails closed until you re-trust it.

### Leases, containers, operations

```bash
hyp --notify-desktop claude                                # native OS alert on freeze (Linux/macOS)
hyp --scope github:read <agent>                            # every request must fit the scope
hyp lease mint --subject ci-bot --scope stripe:read --ttl 1h
hyp lease mint --subject llm-agent --scope custom:api.openai.com:POST:/v1 --max-spend 5.00 --max-tokens 100000
hyp lease inspect <lease_id>                              # show usage and remaining budget
hyp docker run --lease-scope github:read -- --rm alpine curl -s https://api.github.com/user
hyp gateway                                                # long-lived split-plane egress gateway
hyp secret ls                                              # list stored vault keys (never values)
hyp mcp install                                            # wire notify-only MCP into Claude/Codex/Cursor
hyp shell hook zsh                                         # auto-route ghosted directories
hyp status --json                                          # CA, vault, policy, leases, ledger
hyp audit --limit 50                                       # local SQLite audit trail
hyp doctor --fix                                           # repair permissions, init, legacy CA, symlink
hyp update                                                 # install the latest verified release (Linux/macOS)
hyp uninstall --dry-run                                    # see exactly what would be removed
```

Lease budgets use token usage reported by the Anthropic Messages, OpenAI Chat Completions and Responses, and Gemini APIs. The proxy stores token counts and estimated USD charges in SQLite. Once either limit is reached, later requests using the lease receive HTTP 402 for dollars or 429 for tokens. In-flight requests can finish and exceed the remaining allowance. Responses without usage data or outside the inspection limits can go unmetered. Dollar charges use built-in token rates and may differ from provider invoices.

`hyp uninstall` removes the local CA, vault, OS keyring entries, data directory, the `hyp hook` lines in `.zshrc`/`.bashrc`/`config.fish`, and the installed binaries. `--keep-vault` keeps your secrets and scopes, `--keep-binary` keeps `hyp`, `--yes` skips the prompt.

### Remote egress gateways

Run `hyp gateway --tailscale` on a connected Tailscale host to serve lease-authenticated proxy traffic on its Tailscale IPv4 at port 8787. The startup banner gives the agent's `HTTPS_PROXY` setting and CA certificate path.

For WireGuard or another private network, bind the host's tunnel or bridge address and allow the agent subnet. Repeat `--allow-cidr` for multiple IPv4 or IPv6 networks. The control plane stays on host loopback.

```bash
hyp gateway --listen 10.0.0.1:8787 --allow-cidr 10.0.0.0/24
```

---

## How it works

```text
  agent / CLI  (env and memory hold HYP_GHOST_* only)
       │  HTTP/1.1 · HTTP/2 · WebSocket · Postgres · Redis · AWS SigV4 · ssh-agent
       ▼
  hyperion (local, one process per run)
       ├─ 1. policy           presets + hyperion.toml → allow / deny / freeze
       ├─ 2. lease gate       host, method, scheme, port, path
       ├─ 3. ghost vault      host-pinned swap, in memory, zeroized after
       ├─ 4. freeze           hold the original request until approve / deny / edit
       └─ 5. scrub + audit    redact every encoding on the way back; SQLite WAL ledger
       │  real credentials exist only here, on the wire
       ▼
  upstream  (GitHub, Stripe, OpenAI, Anthropic, AWS, your Postgres, …)
```

---

## Threat model, briefly

The best reply we got to the launch post: *"If it runs as the same user as the agent, the agent can just go get the keys."* It is right about default mode.

| Threat | `hyp run` | `hyp run --strict` / `hyp docker run` |
| --- | --- | --- |
| Prompt injection triggers a destructive write | Stopped (policy + freeze) | Stopped |
| Agent echoes a key into its context, logs or a commit | Stopped (it only has placeholders) | Stopped |
| Agent sends a key to an attacker's host | Stopped (host pinning, TOFU) | Stopped |
| Agent reads `~/.hyperion`, `~/.ssh`, `~/.aws` or ignores `HTTP_PROXY` | **Not stopped** | Stopped |
| Root, or a same-user process that can `ptrace` Hyperion | Not stopped | Not stopped |

Hyperion does not cover custom HMAC signing schemes other than SigV4, raw TCP/UDP protocols other than Postgres, Redis and ssh-agent, or clients with hard-coded certificate pins (splice them instead). Full detail in [`SECURITY.md`](./SECURITY.md).

---

## Policy

`hyp run` applies the `default` preset when your policy has no rules. Pass `--preset <name>` to choose.

| Preset | Freezes |
| --- | --- |
| `default` | `stripe` + `github` + `cloud` + `messaging` |
| `github` | Every `DELETE` on `api.github.com` (`gh repo delete`), releases, PR merges, git ref changes |
| `stripe` | Writes to charges, refunds, transfers, payouts, payment intents, subscriptions |
| `cloud` | Writes to `api.vercel.com`, `api.machines.dev`, `api.cloudflare.com` |
| `messaging` | Slack `chat.postMessage`, Resend `/emails*`, SendGrid `/v3/mail/send*` |
| `demo` | `httpbin.org` writes, for trying it out |

Custom rules in `~/.hyperion/hyperion.toml` (or a trusted repo-local `hyperion.toml`) evaluate top to bottom; first match wins.

```toml
version = 1

[defaults]
unmatched_action = "allow"
escalation_timeout_secs = 300

[[rules]]
id = "freeze-stripe-writes"
action = "freeze"
hosts = ["api.stripe.com"]
methods = ["POST", "PUT", "PATCH", "DELETE"]
paths = ["/v1/charges*", "/v1/refunds*", "/v1/payouts*"]

[[rules]]
id = "deny-prod-deletes"
action = "deny"
hosts = ["*.prod.internal"]
methods = ["DELETE"]
```

---

## We tried to break it

- **Red team.** 21 findings from an adversarial review across the sandbox, proxy, protocol guards, installers and docs were fixed in v0.3.0 ([#64](https://github.com/aetosdios27/hyperion/pull/64)).
- **Fuzzing.** 12 `cargo-fuzz` targets over the parsers an agent controls: SQL and the Postgres wire, RESP commands and replies, the Redis scrubber, SigV4 and AWS classification, git pkt-lines, TLS SNI, ssh-agent frames, policy. Plus differential tests and an instruction-count performance baseline.
- **Model checking.** 6 Kani (CBMC) harnesses run as a required CI gate: escalation terminal states, lease evaluation and expiry, bounded SNI parsing and splicing, destructive-SQL classification.
- **Code hygiene.** `#![forbid(unsafe_code)]` in every crate. Secrets are `Zeroizing`, compared in constant time, and never logged or written to the ledger.
- **Supply chain.** `cargo-deny` gates advisories, licenses, bans and sources on every PR. Release archives for all five targets (`x86_64`/`aarch64` Linux, `x86_64`/`aarch64` macOS, `x86_64` Windows) and `SHA256SUMS.txt` carry SLSA build provenance:

  ```bash
  gh attestation verify hyperion-v0.4.0-<target>.tar.gz --repo aetosdios27/hyperion
  ```

Found a hole? See [`SECURITY.md`](./SECURITY.md). Please report privately.

---

[Security policy](./SECURITY.md) · [Releases](https://github.com/aetosdios27/hyperion/releases) · [15-second demo script](./docs/demo-15s.sh) · [Brand assets](./assets/brand) · [Apache-2.0](./LICENSE)
