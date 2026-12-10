# Hyperion: Let it run.

Your agent calls real APIs holding **fake keys**. The real ones go on the wire outside the agent. Repo deletes, `DROP TABLE`, anything your policy names **freezes mid-flight** until you approve it.

In default mode Hyperion keeps real keys out of the agent's environment, files and wire traffic, but a determined agent running as your user can still reach the vault. `hyp -S` (`--strict`: Linux Landlock/seccomp, macOS Seatbelt) is what enforces the boundary.

Hyperion is one Rust binary that runs on your machine. It works with `gh`, `curl`, `psql` and AI coding tools, unmodified. Current release: **v0.4.0**. Docs: https://docs.runhyperion.dev.

## Install

```bash
# macOS / Linux
curl -fsSL https://runhyperion.dev/install.sh | sh
# or: brew install aetosdios27/tap/hyperion
```

```powershell
# Windows (PowerShell)
irm https://runhyperion.dev/install.ps1 | iex
```

```bash
# Docker & Agent Skill
docker pull ghcr.io/aetosdios27/hyperion:latest
npx skills add aetosdios27/hyperion
```

## Run

```bash
hyp env ghost                 # replace secrets in .env/.env.local with HYP_GHOST_* placeholders
hyp <cmd>                     # run any command behind the local proxy (real keys stay off disk)
hyp --strict <cmd>            # shorthand: hyp -S <cmd> (child can't read the vault or route around the proxy)
hyp env share @alice          # encrypt and share this repo's secrets via @alice's GitHub SSH key (24h)
hyp env import team.hyp-lease # import a teammate's shared secrets straight into your vault
hyp --push fly deploy         # single-request high-risk wire swap for deploy CLIs
hyp docker run --scope github:read -- --rm alpine curl -s https://api.github.com/user
```

## Hiding the key is half the job

A proxy that swaps in your real token will swap it straight into `DELETE /repos/acme/prod`. Hyperion holds that exact request, unsent, until you decide.

- **Ghost Credentials:** the agent sees `GH_TOKEN=HYP_GHOST_GITHUB_TOKEN`. The real key is swapped in on the wire, only for its own host, over HTTP, HTTPS, WebSocket and HTTP Basic auth. Hyperion scrubs credentials injected into a request from its corresponding response to prevent reflection.
- **Freeze-and-Escalate:** policy-matched requests wait in flight. Approve, deny, edit or allow for session from your terminal, tmux, the AMOLED dashboard, a `--tunnel` link, desktop notifications (`--notify-desktop`), or Slack / Discord / `ntfy.sh` / HMAC webhooks. The agent cannot approve itself: `hyp mcp` is notify-only.
- **Scoped leases, spend limits & remote gateways:** `hyp lease mint --subject llm-agent --scope custom:api.anthropic.com:POST:/v1 --max-spend 5.00 --max-tokens 100000` caps live LLM token/USD spend per lease (HTTP 402/429 fail-closed, persisted in SQLite). `hyp gateway --tailscale` and `--allow-cidr` let remote VPS agents use your local vault over Tailscale or WireGuard without storing keys on the remote host.
- **Protocol guards:** Ghost Postgres and Ghost Redis freeze destructive statements; the AWS broker re-signs SigV4; the ssh-agent gate holds signatures for unknown hosts; force-pushes to `main` freeze.
- **`--strict`:** Linux Landlock + namespaces + seccomp, or macOS Seatbelt. In default mode a same-user process can still read your files; `--strict` makes that a wall.

## We tried to break it

21 red-team findings fixed in v0.3.0. 12 fuzz targets. 6 Kani model-checking harnesses as a CI gate. `cargo-deny` on every PR. SLSA build provenance on every release archive.

## Known limits

- Custom request signing other than AWS SigV4
- Raw TCP/UDP other than Postgres, Redis and ssh-agent
- Default mode does not stop a same-user agent from reading local files (use `--strict`)
- Clients with hard-coded certificate pins
- `--strict` fails closed on Windows (use WSL 2)

## Links

- Machine-readable index: [`/llms.txt`](./llms.txt)
- Full agent reference: [`/llms-full.txt`](./llms-full.txt)
- GitHub: https://github.com/aetosdios27/hyperion
- Releases: https://github.com/aetosdios27/hyperion/releases
- Security: https://github.com/aetosdios27/hyperion/blob/main/SECURITY.md
