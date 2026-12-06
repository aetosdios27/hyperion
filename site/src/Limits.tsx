import { REPO_URL, SECURITY_URL } from "./links";
import { Section } from "./Section";

type Verdict = "stopped" | "not" | "partial";
const THREATS: readonly { threat: string; run: Verdict; strict: Verdict; note?: string }[] = [
  { threat: "Prompt injection triggers a destructive write", run: "stopped", strict: "stopped" },
  { threat: "Agent echoes a key into its context, logs or a commit", run: "stopped", strict: "stopped" },
  { threat: "Agent sends a key to an attacker's host", run: "stopped", strict: "stopped" },
  { threat: "Agent reads ~/.hyperion, ~/.ssh, ~/.aws or ignores HTTP_PROXY", run: "not", strict: "stopped" },
  { threat: "Agent plants a git hook or rewrites .git/config", run: "not", strict: "partial", note: "macOS only" },
  { threat: "Root, or a same-user process that can ptrace Hyperion", run: "not", strict: "not" },
];

const LABEL: Record<Verdict, string> = { stopped: "stopped", not: "not stopped", partial: "" };

function VerdictCell({ v, note }: { v: Verdict; note?: string | undefined }) {
  return (
    <span className={`flex items-center gap-2.5 ${v === "not" ? "text-muted" : "text-fg"}`}>
      <span className={`tick ${v === "stopped" ? "bg-violet" : v === "partial" ? "bg-violet/45" : ""}`} aria-hidden="true" />
      {note ?? LABEL[v]}
    </span>
  );
}

const NOT_COVERED = [
  "Custom request-signing schemes other than AWS SigV4. Swapping the key would break the client's signature.",
  "Raw TCP and UDP other than Postgres, Redis and ssh-agent. Unknown CONNECT tunnels are closed, not forwarded.",
  "Clients with hard-coded certificate pins. Splice those hosts instead.",
  "Binaries that ignore HTTP_PROXY, in default mode. Use --strict, hyp docker run, or network isolation.",
  "Linux --strict leaves the workspace .git writable. macOS makes hooks and config read-only.",
];

const NOT_SHIPPED = ["Remote multi-host egress gateways over Tailscale / WireGuard.", "Live token and dollar spend limits per lease."];

export function Limits() {
  return (
    <Section
      id="limits"
      n="04"
      label="known limits"
      title={
        <>
          What it <span className="pix">doesn't</span> stop.
        </>
      }
      lede={
        <p>
          Default mode keeps keys out of the agent and holds what your policy names. It doesn't stop a hostile process
          running as you from reading your files. That's what <code className="ic">--strict</code> is for.
        </p>
      }
    >
      {/* Phones: one card per threat. */}
      <ul className="mt-12 border-t border-border md:hidden">
        {THREATS.map((row) => (
          <li key={row.threat} className="border-b border-border py-4">
            <p className="text-[15px] leading-[1.45] text-fg/90">{row.threat}</p>
            <dl className="mt-2.5 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 font-mono text-[12px]">
              <dt className="text-muted">hyp run</dt>
              <dd>
                <VerdictCell v={row.run} />
              </dd>
              <dt className="text-muted">--strict</dt>
              <dd>
                <VerdictCell v={row.strict} note={row.note} />
              </dd>
            </dl>
          </li>
        ))}
      </ul>

      <div className="mt-14 hidden md:block">
        <table className="w-full border-collapse text-left">
          <colgroup>
            <col className="w-[56%]" />
            <col className="w-[20%]" />
            <col className="w-[24%]" />
          </colgroup>
          <thead>
            <tr className="border-b border-border">
              <th scope="col" className="eyebrow pb-4 font-normal">Threat</th>
              <th scope="col" className="eyebrow pb-4 font-normal normal-case">
                <code>hyp run</code>
              </th>
              <th scope="col" className="eyebrow pb-4 font-normal normal-case">
                <code>--strict</code> / <code>hyp docker run</code>
              </th>
            </tr>
          </thead>
          <tbody>
            {THREATS.map((row) => (
              <tr key={row.threat} className="border-b border-border">
                <th scope="row" className="py-4 pr-6 text-[15px] font-normal text-fg/90">
                  {row.threat}
                </th>
                <td className="py-4 font-mono text-[12.5px]">
                  <VerdictCell v={row.run} />
                </td>
                <td className="py-4 font-mono text-[12.5px]">
                  <VerdictCell v={row.strict} note={row.note} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="mt-16 grid gap-12 lg:grid-cols-[1.4fr_1fr] lg:gap-16">
        <div>
          <h3 className="eyebrow text-soft">Not covered</h3>
          <ul className="mt-4 border-t border-border">
            {NOT_COVERED.map((item) => (
              <li key={item} className="border-b border-border py-3.5 text-[15px] leading-[1.55] text-soft">
                {item}
              </li>
            ))}
          </ul>
        </div>
        <div>
          <h3 className="eyebrow text-soft">Not shipped yet</h3>
          <ul className="mt-4 border-t border-border">
            {NOT_SHIPPED.map((item) => (
              <li key={item} className="border-b border-border py-3.5 text-[15px] leading-[1.55] text-soft">
                {item}
              </li>
            ))}
          </ul>
          <p className="mt-6 font-mono text-[12px] leading-[1.7] text-muted">
            found a hole?{" "}
            <a href={`${REPO_URL}/security/advisories/new`} className="link text-soft">
              report it privately
            </a>
            . full detail in{" "}
            <a href={SECURITY_URL} className="link text-soft">
              SECURITY.md
            </a>
            .
          </p>
        </div>
      </div>
    </Section>
  );
}
