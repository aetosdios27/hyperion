// Text names only, no logos. Commands are set in mono, services in Geist.
const NAMES: readonly { name: string; mono?: true; note?: string }[] = [
  { name: "Claude Code" },
  { name: "gh", mono: true },
  { name: "curl", mono: true },
  { name: "psql", mono: true },
  { name: "git", mono: true },
  { name: "Stripe" },
  { name: "AWS", note: "SigV4" },
  { name: "Postgres" },
  { name: "Redis" },
  { name: "ssh-agent", mono: true },
];

/** The page's full-bleed band: the names run edge to edge. */
export function WorksWith() {
  return (
    <section id="works-with" aria-labelledby="works-with-title" className="border-t border-border bg-surface">
      <div className="wrap pt-20 sm:pt-24">
        <div className="grid gap-4 lg:grid-cols-12 lg:items-end lg:gap-16">
          <div className="lg:col-span-6">
            <p className="eyebrow">
              <span className="text-muted">04</span>
              <span className="pl-3">works with</span>
            </p>
            <h2 id="works-with-title" className="mt-5">
              Works with what you run.
            </h2>
          </div>
          <p className="max-w-[520px] text-[17px] leading-[1.6] text-soft lg:col-span-6 lg:pb-1.5 sm:text-[18px]">
            Stock binaries and your own scripts, unmodified. HTTP goes through the proxy. Postgres and Redis get per-run
            ghost listeners, ssh-agent a private per-run socket, AWS a SigV4 re-signer.
          </p>
        </div>
      </div>
      <ul className="mt-14 flex flex-wrap items-center justify-center gap-x-[clamp(24px,3.4vw,56px)] gap-y-5 border-t border-border px-4 py-12 sm:py-16">
        {NAMES.map(({ name, mono, note }) => (
          <li key={name} className="flex items-center gap-[clamp(10px,1.1vw,16px)]">
            <span className="tick bg-violet-hi" aria-hidden="true" />
            <span
              className={`whitespace-nowrap leading-none text-fg ${
                mono
                  ? "font-mono text-[clamp(26px,3.6vw,52px)] tracking-[-0.03em]"
                  : "text-[clamp(28px,4vw,58px)] font-semibold tracking-[-0.04em]"
              }`}
            >
              {name}
              {note && (
                <span className="ml-2 align-middle font-mono text-[clamp(13px,1.2vw,16px)] font-normal tracking-normal text-muted">
                  ({note})
                </span>
              )}
            </span>
          </li>
        ))}
      </ul>
    </section>
  );
}
