import { InstallCommand } from "./InstallCommand";
import { REPO_URL } from "./links";
import { Section } from "./Section";

const STATS = [
  { n: "21", label: "red-team findings fixed", note: "sandbox, proxy, guards, installers", href: `${REPO_URL}/pull/64` },
  { n: "12", label: "cargo-fuzz targets", note: "every parser an agent controls" },
  { n: "6", label: "Kani proof harnesses", note: "a required CI gate" },
  { n: "5", label: "release targets", note: "each with SLSA provenance" },
] as const;

type Item = { name: string; body: string };

const GROUPS: readonly { title: string; items: readonly Item[] }[] = [
  {
    title: "On the wire",
    items: [
      { name: "http · https · h2", body: "Placeholders in headers and the URI are swapped in memory, pinned to the key's hosts. Body swap is off unless a secret opts in." },
      { name: "curl -u", body: "HTTP Basic auth is decoded, swapped, re-encoded, and gets the same host pinning and first-use freeze." },
      { name: "ws:// · wss://", body: "The upgrade goes through policy and gets the swap. Every server-to-client message is scrubbed." },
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
      { name: "--strict · windows", body: "Fails closed (exit 125). Use WSL 2, hyp docker run, or a Linux VM behind hyp gateway." },
      { name: "--ssh-agent", body: "A private per-run socket. Signatures auto-approve only for verified, allowlisted hosts; the rest freeze." },
      { name: "hyp policy trust", body: "A repo-local hyperion.toml is pinned by SHA-256. Change it and Hyperion fails closed until you re-trust." },
      { name: "hyp mcp", body: "Notify-only. It lists what's frozen and has no decide path, so the agent can't approve itself." },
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

export function Features() {
  return (
    <Section
      id="break"
      n="03"
      label="what ships in v0.3.0"
      title={
        <>
          We tried to <span className="pix">break</span> it.
        </>
      }
      lede={
        <p>
          v0.3.0 is what was left after an adversarial review across the sandbox, the proxy, the protocol guards and the
          installers. Here is everything that ships, and how it's checked.
        </p>
      }
    >
      <div className="mt-16 grid grid-cols-2 gap-px border-y border-border bg-border lg:grid-cols-4">
        {STATS.map((s) => (
          <div key={s.label} className="bg-bg py-7 pr-4 [&:nth-child(even)]:pl-5 lg:[&:not(:first-child)]:pl-7">
            <p className="font-pixel text-[64px] leading-none text-fg sm:text-[84px]">{s.n}</p>
            <p className="mt-4 text-[15px] font-medium">
              {"href" in s ? (
                <a href={s.href} className="link">
                  {s.label}
                </a>
              ) : (
                s.label
              )}
            </p>
            <p className="mt-0.5 font-mono text-[11.5px] text-muted">{s.note}</p>
          </div>
        ))}
      </div>

      <div className="mt-16 grid gap-14 lg:grid-cols-3 lg:gap-10">
        {GROUPS.map((group) => (
          <div key={group.title}>
            <h3 className="eyebrow text-soft">{group.title}</h3>
            <ul className="mt-4 border-t border-border">
              {group.items.map((item) => (
                <li key={item.name} className="border-b border-border py-4">
                  <p className="font-mono text-[12.5px] text-fg">
                    <span className="tick mr-2.5 mb-[1px] bg-violet" aria-hidden="true" />
                    {item.name}
                  </p>
                  <p className="mt-1.5 text-[14.5px] leading-[1.55] text-soft">{item.body}</p>
                </li>
              ))}
            </ul>
          </div>
        ))}
      </div>

      <div className="mt-14 grid grid-cols-[minmax(0,1fr)] items-center gap-4 lg:grid-cols-[auto_minmax(0,1fr)] lg:gap-8">
        <p className="font-mono text-[12px] text-muted">verify any release archive:</p>
        <InstallCommand command="gh attestation verify hyperion-v0.3.0-<target>.tar.gz --repo aetosdios27/hyperion" />
      </div>
    </Section>
  );
}
