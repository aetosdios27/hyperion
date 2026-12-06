// Every claim on /security comes from README.md, SECURITY.md or the site's own copy
// on main. Copied (not imported) from Features.tsx and Limits.tsx so the home page
// can drop those components without breaking this page.

import { RED_TEAM_PR, RELEASE_URL, REPO_URL, SECURITY_URL, VERSION } from "../links";

export { REPO_URL, RELEASE_URL, VERSION };
export const SECURITY_MD_URL = SECURITY_URL;
export const ADVISORY_URL = `${REPO_URL}/security/advisories/new`;
export const RED_TEAM_PR_URL = RED_TEAM_PR;

export const TOC = [
  ["threats", "Threat model"],
  ["ships", `What ships in ${VERSION}`],
  ["red-team", "Red team"],
  ["limits", "Not covered"],
  ["verify", "Verify a release"],
  ["report", "Report a vulnerability"],
] as const;

export type SectionId = (typeof TOC)[number][0];

export const TIERS = [
  {
    cmd: "hyp run",
    where: "Linux · macOS · Windows",
    body: "Real keys stay out of the agent's environment, prompts and logs, and anything your policy names waits for you. A hostile process running as you can still read your files or open sockets that ignore HTTP_PROXY.",
  },
  {
    cmd: "hyp run --strict",
    where: "Linux · macOS",
    body: "Kernel-enforced. The agent can open TCP only to this run's Hyperion listeners, cannot read the Hyperion data directory or loaded env files, and cannot write the policy. If that can't be enforced it refuses to start (exit 125).",
  },
  {
    cmd: "--strict on Windows",
    where: "fails closed",
    body: "Exits 125 instead of running unconfined. Use WSL 2 with a Linux 6.7+ kernel and Landlock, or a Linux VM behind hyp gateway.",
  },
] as const;

export type Verdict = "stopped" | "partial" | "not";
export type Cell = { v: Verdict; label: string; detail?: string };
export type Threat = { threat: string; run: Cell; strict: Cell };

const STOPPED: Cell = { v: "stopped", label: "stopped" };
const NOT: Cell = { v: "not", label: "not stopped" };

export const THREATS: readonly Threat[] = [
  {
    threat: "Prompt injection triggers a destructive write",
    run: { v: "stopped", label: "stopped", detail: "policy + freeze" },
    strict: STOPPED,
  },
  {
    threat: "Agent echoes a key into its context, logs or a commit",
    run: { v: "stopped", label: "stopped", detail: "it only has placeholders" },
    strict: STOPPED,
  },
  {
    threat: "Agent sends a key to an attacker's host",
    run: {
      v: "partial",
      label: "partly",
      detail: "Stopped for the ghost it holds (host pinning, TOFU); not if it reads the vault from disk.",
    },
    strict: STOPPED,
  },
  {
    threat: "Agent reads ~/.hyperion, ~/.ssh, ~/.aws or ignores HTTP_PROXY",
    run: NOT,
    strict: STOPPED,
  },
  {
    threat: "Agent plants a git hook or rewrites .git/config",
    run: NOT,
    strict: {
      v: "partial",
      label: "macOS only",
      detail: "Seatbelt makes hooks and config read-only. Linux --strict leaves the workspace .git writable.",
    },
  },
  {
    threat: "Root, or a same-user process that can ptrace Hyperion",
    run: NOT,
    strict: NOT,
  },
];

export const STATS = [
  { n: "21", label: "red-team findings fixed", note: "sandbox, proxy, guards, installers, docs" },
  { n: "12", label: "cargo-fuzz targets", note: "every parser an agent controls" },
  { n: "6", label: "Kani proof harnesses", note: "a required CI gate" },
  { n: "5", label: "release targets", note: "each with SLSA provenance" },
] as const;

export type Feature = { name: string; body: string };

export const GROUPS: readonly { title: string; items: readonly Feature[] }[] = [
  {
    title: "On the wire",
    items: [
      { name: "http · https · h2", body: "Placeholders in headers and the URI are swapped in memory, pinned to the key's hosts. Body swap is off unless a secret opts in." },
      { name: "curl -u", body: "HTTP Basic auth is decoded, swapped, re-encoded, and gets the same host pinning and first-use freeze." },
      { name: "ws:// · wss://", body: "The upgrade goes through policy and gets the swap. When a key was swapped into the upgrade, server-to-client messages are scrubbed." },
      { name: "ghost postgres · redis", body: "Per-run loopback listeners with random passwords. DROP, FLUSHALL, EVAL and friends freeze mid-statement." },
      { name: "--aws", body: "SigV4 broker: verifies the ghost signature, re-signs with the real key. iam, sts and organizations freeze." },
      { name: "sni", body: "The ClientHello must match the CONNECT host. Opt-in splicing for certificate-pinned hosts nothing touches." },
      { name: "scrub", body: "Raw, base64, hex, percent-encoded, JSON-escaped and reversed echoes, even split across SSE chunks." },
    ],
  },
  {
    title: "Around the agent",
    items: [
      { name: "--strict · linux", body: "Private namespaces with only lo, Landlock over ~/.hyperion and credential paths, seccomp. Kernel 6.7+." },
      { name: "--strict · macos", body: "Deny-by-default Seatbelt, live-tested on macOS runners in CI. .git hooks and config are read-only." },
      { name: "--strict · windows", body: "Fails closed (exit 125). Use WSL 2 or a Linux VM behind hyp gateway." },
      { name: "--ssh-agent", body: "A private per-run socket. Signatures auto-approve only for verified, allowlisted hosts; the rest freeze." },
      { name: "hyp policy trust", body: "A repo-local hyperion.toml is pinned by SHA-256. Change it and Hyperion fails closed until you re-trust." },
      { name: "hyp mcp", body: "Notify-only. It lists what's frozen and has no decide path, so the agent can't approve itself." },
      { name: "hyp --push", body: "Single-request high-risk wire swap for deploy CLIs (fly, vercel, wrangler), frozen until approved. hyp secret export is strictly TTY-gated." },
      { name: "terminal drawer", body: "Destructive approvals require typing yes+Enter, guarded by a 150ms paste delay and scrubbed CONNECT/TOFU/edit previews." },
      { name: "hyp uninstall", body: "Removes the CA, vault, keyring entries, shell hooks and binaries. --dry-run shows every path first." },
    ],
  },
  {
    title: "How it's checked",
    items: [
      { name: "red team", body: "21 findings from an adversarial review, all fixed in v0.3.0." },
      { name: "cargo-fuzz", body: "SQL and the Postgres wire, RESP, SigV4, git pkt-lines, TLS SNI, ssh-agent frames, policy." },
      { name: "kani", body: "Escalation terminal states, lease expiry, bounded SNI parsing, destructive-SQL classification." },
      { name: "forbid(unsafe_code)", body: "In every crate. Secrets are zeroized, compared in constant time, never logged." },
      { name: "cargo-deny", body: "Advisories, licenses, bans and sources gated on every PR." },
      { name: "slsa", body: "x86_64 and aarch64 Linux and macOS, x86_64 Windows, plus SHA256SUMS.txt, all attested." },
    ],
  },
];

export const NOT_COVERED = [
  "Custom request-signing schemes other than AWS SigV4. Swapping the key would break the client's signature.",
  "Raw TCP and UDP other than Postgres, Redis and ssh-agent. Unknown CONNECT tunnels are closed, not forwarded.",
  "Clients with hard-coded certificate pins. Splice those hosts instead.",
  "Binaries that ignore HTTP_PROXY, in default mode and under hyp docker run. Use --strict, or a host firewall that only allows Hyperion out.",
  "Linux --strict leaves the workspace .git writable. macOS makes hooks and config read-only.",
] as const;

export const NOT_SHIPPED = [
  "Remote multi-host egress gateways over Tailscale / WireGuard.",
  "Live token and dollar spend limits per lease.",
] as const;

export const TARGETS = [
  "x86_64-unknown-linux-gnu",
  "aarch64-unknown-linux-gnu",
  "x86_64-apple-darwin",
  "aarch64-apple-darwin",
  "x86_64-pc-windows-msvc",
] as const;
