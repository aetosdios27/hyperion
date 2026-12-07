import { useEffect, useRef, useState } from "react";
import Scritto from "@scritto/react";
import { InstallCommand } from "./InstallCommand";
import { RED_TEAM_PR, SECURITY_PAGE, SECURITY_URL, VERSION } from "./links";
import { SandboxWall } from "./SandboxWall";
import { Section } from "./Section";

type Verdict = { v: "stopped" | "not" | "partial"; text: string };
const stopped: Verdict = { v: "stopped", text: "stopped" };
const not: Verdict = { v: "not", text: "not stopped" };

// Default = `hyp run` / `hyp claude`. A same-user agent can read ~/.hyperion (vault.enc + vault.key) in default
// mode, so default never claims more than "stopped for the ghost it holds".
const THREATS: readonly { threat: string; run: Verdict; strict: Verdict }[] = [
  {
    threat: "Prompt injection triggers a destructive write",
    run: { v: "stopped", text: "frozen, if your policy names it" },
    strict: { v: "stopped", text: "frozen, if your policy names it" },
  },
  { threat: "Agent echoes a key into its context, logs or a commit", run: stopped, strict: stopped },
  {
    threat: "Agent sends a key to an attacker's host",
    run: { v: "partial", text: "stopped for the ghost it holds; not if it reads the vault from disk" },
    strict: stopped,
  },
  { threat: "Agent reads ~/.hyperion, ~/.ssh, ~/.aws or ignores HTTP_PROXY", run: not, strict: stopped },
  { threat: "Agent plants a git hook or rewrites .git/config", run: not, strict: { v: "partial", text: "macOS only" } },
  { threat: "Root, or a same-user process that can ptrace Hyperion", run: not, strict: not },
];

const NOT_COVERED = [
  "Request signing other than AWS SigV4",
  "Raw TCP and UDP other than Postgres, Redis and ssh-agent",
  "Clients with hard-coded certificate pins (splice them instead)",
  "--strict on Windows: it fails closed. Use WSL 2 or a Linux VM",
];

function VerdictCell({ verdict }: { verdict: Verdict }) {
  return (
    <span className={`flex gap-2.5 ${verdict.v === "not" ? "text-muted" : "text-fg"}`}>
      <span
        className={`tick mt-[0.5em] ${verdict.v === "stopped" ? "bg-fg" : verdict.v === "partial" ? "bg-soft/50" : ""}`}
        aria-hidden="true"
      />
      <span>{verdict.text}</span>
    </span>
  );
}

export function Trust() {
  const [seen, setSeen] = useState(false);
  const countRef = useRef<HTMLAnchorElement>(null);

  useEffect(() => {
    const el = countRef.current;
    if (!el || seen) return;
    const io = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          setSeen(true);
          io.disconnect();
        }
      },
      { threshold: 0.4 },
    );
    io.observe(el);
    return () => io.disconnect();
  }, [seen]);

  return (
    <Section
      id="trust"
      label="trust"
      title="What it stops — and where the wall is."
      lede={
        <p>
          Run <code className="ic">hyp --strict claude</code> on Linux or macOS and the OS locks the agent in:{" "}
          <code className="ic">~/.hyperion</code>, <code className="ic">.env</code> files,{" "}
          <code className="ic">~/.ssh</code>, and <code className="ic">~/.aws</code> vanish from disk, and every socket
          must go through Hyperion. (In default mode, a same-user process can still read your files.)
        </p>
      }
    >
      <div className="grid gap-10">
        <a
          ref={countRef}
          href={RED_TEAM_PR}
          className="group flex items-end gap-5 border-b border-border pb-8 transition-colors"
          aria-label="21 red-team findings fixed: read the pull request"
        >
          <span className="font-pixel text-[clamp(72px,8vw,104px)] leading-[0.8] text-fg tabular-nums">
            <Scritto value={seen ? "21" : "00"} trend={1} respectMotionPreference />
          </span>
          <span className="pb-1">
            <span className="block text-[19px] font-semibold tracking-[-0.015em] underline decoration-muted underline-offset-4 group-hover:decoration-fg">
              red-team findings fixed
            </span>
            <span className="mt-1 block font-mono text-[13px] text-muted">
              adversarial review of the sandbox, proxy, guards and installers · PR #64
            </span>
          </span>
        </a>

        <SandboxWall />

        {/* Threats. A table on desktop, stacked rows on phones. */}
        <div>
          <div className="hidden grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)_minmax(0,0.7fr)] gap-6 border-b border-border pb-3 font-mono text-[13px] text-muted md:grid">
            <span>threat</span>
            <span>default (hyp run)</span>
            <span>--strict</span>
          </div>
          <ul>
            {THREATS.map((t) => (
              <li
                key={t.threat}
                className="grid gap-2 border-b border-border py-4 md:grid-cols-[minmax(0,1.25fr)_minmax(0,1fr)_minmax(0,0.85fr)] md:gap-6"
              >
                <span className="text-[16px] leading-[1.5] text-soft">{t.threat}</span>
                <span className="font-mono text-[13px] leading-[1.6]">
                  <span className="text-muted md:hidden">default: </span>
                  <VerdictCell verdict={t.run} />
                </span>
                <span className="font-mono text-[13px] leading-[1.6]">
                  <span className="text-muted md:hidden">--strict: </span>
                  <VerdictCell verdict={t.strict} />
                </span>
              </li>
            ))}
          </ul>
        </div>

        <div>
          <h3 className="eyebrow">not covered</h3>
          <ul className="mt-3 grid gap-x-8 gap-y-2 text-[15px] leading-[1.55] text-muted sm:grid-cols-2">
            {NOT_COVERED.map((item) => (
              <li key={item} className="flex gap-2.5">
                <span className="tick mt-[0.55em]" aria-hidden="true" />
                {item}
              </li>
            ))}
          </ul>
        </div>

        <div>
          <h3 className="eyebrow">verify a release archive · linux x86_64</h3>
          <div className="mt-3">
            <InstallCommand command={`gh attestation verify hyperion-${VERSION}-x86_64-unknown-linux-gnu.tar.gz --repo aetosdios27/hyperion`} />
          </div>
        </div>

        <p className="flex flex-wrap gap-x-8 gap-y-2 font-mono text-[13px]">
          <a href={SECURITY_PAGE} className="link text-soft">
            full security detail →
          </a>
          <a href={SECURITY_URL} className="link text-soft">
            report a vulnerability privately (SECURITY.md)
          </a>
        </p>
      </div>
    </Section>
  );
}
