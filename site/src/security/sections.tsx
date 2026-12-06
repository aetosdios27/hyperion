import {
  ADVISORY_URL,
  GROUPS,
  NOT_COVERED,
  NOT_SHIPPED,
  RED_TEAM_PR_URL,
  RELEASE_URL,
  SECURITY_MD_URL,
  STATS,
  TARGETS,
  THREATS,
} from "./content";
import { C, Command, SectionHead, Verdict } from "./ui";

const STRICT_HEAD = (
  <>
    <code>hyp run --strict</code> / <code>hyp docker run</code>
  </>
);

export function Threats() {
  return (
    <section id="threats" aria-labelledby="threats-title">
      <SectionHead id="threats" n="01" label="threat model" title="What each mode stops, and what it doesn't.">
        <p>
          Default mode keeps keys out of the agent and holds what your policy names. It doesn't stop a hostile process
          running as you from reading your files. That's what <C>--strict</C> is for.
        </p>
      </SectionHead>

      {/* Phones: one card per threat. */}
      <ul className="mt-10 space-y-3 sm:hidden">
        {THREATS.map((row) => (
          <li key={row.threat} className="border border-border bg-surface p-4">
            <p className="text-[16px] leading-[1.45] font-medium text-fg">{row.threat}</p>
            <dl className="mt-4 space-y-3.5">
              <div>
                <dt className="font-mono text-[13px] text-soft">hyp run</dt>
                <dd className="mt-1">
                  <Verdict cell={row.run} />
                </dd>
              </div>
              <div className="border-t border-border pt-3.5">
                <dt className="font-mono text-[13px] text-soft">hyp run --strict / hyp docker run</dt>
                <dd className="mt-1">
                  <Verdict cell={row.strict} />
                </dd>
              </div>
            </dl>
          </li>
        ))}
      </ul>

      <div className="mt-12 hidden sm:block">
        <table className="w-full border-collapse text-left">
          <caption className="sr-only">Threats and whether each Hyperion mode stops them</caption>
          <colgroup>
            <col className="w-[42%]" />
            <col className="w-[29%]" />
            <col className="w-[29%]" />
          </colgroup>
          <thead>
            <tr className="border-b border-border-strong">
              <th scope="col" className="pr-6 pb-3.5 font-mono text-[13px] font-normal text-soft">
                Threat
              </th>
              <th scope="col" className="pr-6 pb-3.5 font-mono text-[13px] font-normal text-soft">
                <code>hyp run</code> <span className="text-soft">(default)</span>
              </th>
              <th scope="col" className="pb-3.5 font-mono text-[13px] font-normal text-soft">
                {STRICT_HEAD}
              </th>
            </tr>
          </thead>
          <tbody>
            {THREATS.map((row) => (
              <tr key={row.threat} className="border-b border-border align-top">
                <th scope="row" className="py-5 pr-6 text-[15px] leading-[1.5] font-normal text-fg">
                  {row.threat}
                </th>
                <td className="py-5 pr-6">
                  <Verdict cell={row.run} />
                </td>
                <td className="py-5">
                  <Verdict cell={row.strict} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="mt-8 grid gap-6 text-[15px] leading-[1.6] text-soft md:grid-cols-2 md:gap-10">
        <p>
          <span className="text-fg">Why "partly".</span> In default mode the agent holds only ghosts, and a ghost is
          swapped only for the hosts it's pinned to. But a same-user agent can read <C>~/.hyperion</C>, which holds the
          vault and its key, and decrypt it. <C>--strict</C> hides <C>~/.hyperion</C> from the agent.
        </p>
        <p>
          <span className="text-fg">Root and ptrace.</span> A privileged local attacker on the same kernel can read
          Hyperion's process memory or inspect local vault and CA material. No mode stops that.
        </p>
      </div>
    </section>
  );
}

export function Ships() {
  return (
    <section id="ships" aria-labelledby="ships-title">
      <SectionHead id="ships" n="02" label="what ships" title="Everything that ships in v0.3.0.">
        <p>
          Grouped by where it acts: on the wire between the agent and upstream, around the agent process, and in how
          the code itself is checked.
        </p>
      </SectionHead>

      <div className="mt-12 space-y-14">
        {GROUPS.map((group) => (
          <div key={group.title}>
            <h3 className="text-[20px] font-semibold tracking-[-0.02em]">{group.title}</h3>
            <dl className="mt-4 border-t border-border-strong">
              {group.items.map((item) => (
                <div
                  key={item.name}
                  className="grid gap-1.5 border-b border-border py-4 sm:grid-cols-[220px_minmax(0,1fr)] sm:gap-8"
                >
                  <dt className="flex items-center gap-2.5 font-mono text-[13.5px] leading-[1.5] text-fg sm:items-start sm:pt-[3px]">
                    <span className="tick bg-violet sm:mt-[6px]" aria-hidden="true" />
                    {item.name}
                  </dt>
                  <dd className="pl-[17px] text-[15px] leading-[1.6] text-soft sm:pl-0">{item.body}</dd>
                </div>
              ))}
            </dl>
          </div>
        ))}
      </div>
    </section>
  );
}

export function RedTeam() {
  return (
    <section id="red-team" aria-labelledby="red-team-title">
      <SectionHead id="red-team" n="03" label="red team" title="21 findings, all fixed before release.">
        <p>
          v0.3.0 fixes all 21 findings from an adversarial review spanning the strict sandbox, the proxy, the protocol
          guards, the installers and the documentation.{" "}
          <a href={RED_TEAM_PR_URL} className="link text-fg">
            Read the findings and fixes in #64
          </a>
          .
        </p>
      </SectionHead>

      <ul className="mt-12 grid grid-cols-2 gap-px border-y border-border bg-border lg:grid-cols-4">
        {STATS.map((s) => (
          <li key={s.label} className="bg-bg py-7 pr-4 even:pl-5 lg:not-first:pl-6">
            <p className="font-pixel text-[56px] leading-none text-fg sm:text-[72px]">{s.n}</p>
            <p className="mt-4 text-[15px] font-medium text-fg">{s.label}</p>
            <p className="mt-1 font-mono text-[13px] leading-[1.5] text-soft">{s.note}</p>
          </li>
        ))}
      </ul>
    </section>
  );
}

export function Limits() {
  return (
    <section id="limits" aria-labelledby="limits-title">
      <SectionHead id="limits" n="04" label="known limits" title="Not covered, and not shipped yet.">
        <p>
          These are explicit non-goals or gaps today, not bugs. If your setup depends on one of them, plan around it.
        </p>
      </SectionHead>

      <div className="mt-12 grid gap-12 lg:grid-cols-[1.5fr_1fr] lg:gap-14">
        <div>
          <h3 className="text-[20px] font-semibold tracking-[-0.02em]">Not covered</h3>
          <ul className="mt-4 border-t border-border-strong">
            {NOT_COVERED.map((item) => (
              <li key={item} className="border-b border-border py-4 text-[15px] leading-[1.6] text-soft">
                {item}
              </li>
            ))}
          </ul>
        </div>
        <div>
          <h3 className="text-[20px] font-semibold tracking-[-0.02em]">Not shipped yet</h3>
          <ul className="mt-4 border-t border-border-strong">
            {NOT_SHIPPED.map((item) => (
              <li key={item} className="border-b border-border py-4 text-[15px] leading-[1.6] text-soft">
                {item}
              </li>
            ))}
          </ul>
        </div>
      </div>
    </section>
  );
}

export function Verify() {
  return (
    <section id="verify" aria-labelledby="verify-title">
      <SectionHead id="verify" n="05" label="verify a release" title="Check what you install.">
        <p>
          Every release archive for the five targets, and <C>SHA256SUMS.txt</C>, carries a SLSA build-provenance
          attestation from GitHub Actions. <C>hyp update</C> checks the release checksum before installing.
        </p>
      </SectionHead>

      <ol className="mt-12 space-y-9">
        <li>
          <p className="text-[16px] text-fg">
            <span className="pr-3 font-mono text-[13px] text-violet-hi">1</span>Verify the archive's provenance
          </p>
          <div className="mt-3">
            <Command cmd="gh attestation verify hyperion-v0.3.0-<target>.tar.gz --repo aetosdios27/hyperion" />
          </div>
          <p className="mt-3 text-[14px] leading-[1.6] text-soft">
            The Windows archive is a <C>.zip</C>. Targets:
          </p>
          <ul className="mt-2 flex flex-wrap gap-2">
            {TARGETS.map((t) => (
              <li key={t} className="border border-border px-2.5 py-1 font-mono text-[13px] text-soft">
                {t}
              </li>
            ))}
          </ul>
        </li>
        <li>
          <p className="text-[16px] text-fg">
            <span className="pr-3 font-mono text-[13px] text-violet-hi">2</span>Verify the checksum list
          </p>
          <div className="mt-3">
            <Command cmd="gh attestation verify SHA256SUMS.txt --repo aetosdios27/hyperion" />
          </div>
        </li>
        <li>
          <p className="text-[16px] text-fg">
            <span className="pr-3 font-mono text-[13px] text-violet-hi">3</span>Match your download against it
          </p>
          <div className="mt-3">
            <Command cmd="sha256sum --check --ignore-missing SHA256SUMS.txt" />
          </div>
        </li>
      </ol>

      <p className="mt-9 text-[15px] text-soft">
        Archives and <C>SHA256SUMS.txt</C> are on the{" "}
        <a href={RELEASE_URL} className="link text-fg">
          v0.3.0 release page
        </a>
        .
      </p>
    </section>
  );
}

export function Report() {
  return (
    <section id="report" aria-labelledby="report-title">
      <SectionHead id="report" n="06" label="report a vulnerability" title="Found a hole? Report it privately.">
        <p>
          Do not open a public GitHub issue. Use a private GitHub Security Advisory. The full policy is in{" "}
          <a href={SECURITY_MD_URL} className="link text-fg">
            SECURITY.md
          </a>
          .
        </p>
      </SectionHead>

      <a
        href={ADVISORY_URL}
        className="group mt-10 flex items-center justify-between gap-6 border border-border-strong bg-surface px-5 py-5 transition-colors duration-150 hover:border-violet/60 hover:bg-raised sm:px-6"
      >
        <span className="min-w-0">
          <span className="block text-[17px] font-medium text-fg">Open a private security advisory</span>
          <span className="mt-1 block truncate font-mono text-[13px] text-soft">
            github.com/aetosdios27/hyperion/security/advisories/new
          </span>
        </span>
        <span
          className="shrink-0 font-mono text-[18px] text-violet-hi transition-transform duration-150 group-hover:translate-x-0.5"
          aria-hidden="true"
        >
          →
        </span>
      </a>

      <div className="mt-12 grid gap-12 lg:grid-cols-2 lg:gap-14">
        <div>
          <h3 className="text-[20px] font-semibold tracking-[-0.02em]">What to include</h3>
          <ul className="mt-4 border-t border-border-strong text-[15px] leading-[1.6] text-soft">
            <li className="border-b border-border py-3.5">
              The affected component: <C>hyperion-core</C>, <C>hyperion-proxy</C>, <C>hyperion-cli</C> or <C>ui</C>.
            </li>
            <li className="border-b border-border py-3.5">A clear description of the vulnerability and its impact.</li>
            <li className="border-b border-border py-3.5">Minimal reproduction steps or a proof of concept.</li>
            <li className="border-b border-border py-3.5">
              <span className="text-fg">Never</span> real API keys, tokens or production credentials.
            </li>
          </ul>
        </div>
        <div>
          <h3 className="text-[20px] font-semibold tracking-[-0.02em]">What happens next</h3>
          <dl className="mt-4 border-t border-border-strong text-[15px] leading-[1.6]">
            {[
              ["acknowledged", "Within 48 hours of submission."],
              ["triaged", "Within 5 business days, with a severity assessment and remediation plan."],
              ["disclosed", "90-day coordinated window, or earlier once a fix ships on main. Credit on request."],
              ["supported", "Pre-1.0: only the latest release (v0.3.0) gets fixes. Upgrade with hyp update (Linux, macOS) or re-run the installer."],
            ].map(([k, v]) => (
              <div key={k} className="grid grid-cols-[112px_minmax(0,1fr)] gap-4 border-b border-border py-3.5">
                <dt className="pt-px font-mono text-[13px] text-fg">{k}</dt>
                <dd className="text-soft">{v}</dd>
              </div>
            ))}
          </dl>
        </div>
      </div>
    </section>
  );
}
