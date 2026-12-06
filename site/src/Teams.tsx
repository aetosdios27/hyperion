import { useState, type FormEvent } from "react";

const TEAM_SIZES = ["1", "2-10", "11-50", "51+"] as const;
type TeamSize = (typeof TEAM_SIZES)[number];
const AGENTS_MAX = 200;

const PLANNED = [
  "One shared vault. Keys never land on laptops.",
  "Approvals routed to the right person's phone.",
  "One-click revoke, for everyone, at once.",
  "A team audit log of every held and sent request.",
];

type Status =
  | { kind: "idle" }
  | { kind: "submitting" }
  | { kind: "done" }
  | { kind: "error"; message: string };

const FALLBACK =
  "Signups are opening shortly. Please try again later (the SECURITY.md contact is for vulnerabilities, not this).";

async function submit(body: { email: string; team_size: TeamSize; agents: string; website: string }): Promise<Status> {
  let res: Response;
  try {
    res = await fetch("/api/waitlist", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
  } catch {
    return { kind: "error", message: FALLBACK };
  }
  if (res.status === 200) {
    const data: unknown = await res.json().catch(() => null);
    if (data && typeof data === "object" && "ok" in data && data.ok === true) return { kind: "done" };
    return { kind: "error", message: FALLBACK };
  }
  if (res.status === 400) {
    const data: unknown = await res.json().catch(() => null);
    const error =
      data && typeof data === "object" && "error" in data && typeof data.error === "string" && data.error
        ? data.error
        : "Check the form and try again.";
    return { kind: "error", message: error };
  }
  if (res.status === 429) {
    const secs = Number(res.headers.get("retry-after"));
    const mins = Number.isFinite(secs) && secs > 0 ? Math.ceil(secs / 60) : 10;
    return {
      kind: "error",
      message: `Too many tries. Wait ${mins} minute${mins === 1 ? "" : "s"}; trying earlier restarts the wait.`,
    };
  }
  return { kind: "error", message: FALLBACK };
}

const FIELD =
  "mt-2 block h-11 w-full border border-border-strong bg-bg px-3.5 font-mono text-[14px] text-fg placeholder:text-muted transition-colors focus:border-violet-hi focus:outline-none";

export function Teams() {
  const [email, setEmail] = useState("");
  const [teamSize, setTeamSize] = useState<TeamSize>("2-10");
  const [agents, setAgents] = useState("");
  const [website, setWebsite] = useState("");
  const [status, setStatus] = useState<Status>({ kind: "idle" });
  const submitting = status.kind === "submitting";

  async function onSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (submitting) return;
    setStatus({ kind: "submitting" });
    setStatus(await submit({ email: email.trim(), team_size: teamSize, agents: agents.trim(), website }));
  }

  return (
    <section id="teams" aria-labelledby="teams-title" className="relative border-t border-border">
      <div className="wrap py-20 sm:py-28">
        <div className="grid gap-12 lg:grid-cols-12 lg:gap-16">
          <div className="lg:col-span-6">
            <p className="eyebrow">
              <span className="text-muted">07</span>
              <span className="pl-3">hyperion cloud</span>
            </p>
            <h2 id="teams-title" className="mt-5">
              Hyperion for <span className="pix">teams.</span>
            </h2>
            <p className="mt-6 inline-flex items-center gap-2 border border-border-strong px-3 py-1 font-mono text-[13px] text-soft">
              <span className="size-1.5 bg-violet-hi" aria-hidden="true" />
              in development · not available yet
            </p>
            <p className="mt-6 max-w-[520px] text-[17px] leading-[1.6] text-soft sm:text-[18px]">
              The CLI is free and open source. We&apos;re building a team plane on top of it, with a few design
              partners. Here is what we plan to build:
            </p>
            <ul className="mt-6 grid max-w-[520px] gap-3">
              {PLANNED.map((item) => (
                <li key={item} className="flex gap-3 text-[16px] leading-[1.5] text-fg">
                  <span className="tick mt-[0.55em] bg-violet-hi" aria-hidden="true" />
                  {item}
                </li>
              ))}
            </ul>
          </div>

          <div className="lg:col-span-6">
            <div className="border border-border-strong bg-surface p-5 sm:p-7">
              {status.kind === "done" ? (
                <div role="status" className="py-6">
                  <p className="text-[22px] font-semibold tracking-[-0.02em]">You&apos;re on the list.</p>
                  <p className="mt-2 text-[16px] leading-[1.6] text-soft">
                    Thanks. We&apos;ll be in touch about Hyperion for teams.
                  </p>
                </div>
              ) : (
                <form onSubmit={onSubmit} aria-describedby="teams-form-note">
                  <h3 className="text-[20px] font-semibold tracking-[-0.02em]">Become a design partner</h3>
                  <p id="teams-form-note" className="mt-1.5 text-[15px] leading-[1.55] text-soft">
                    Tell us about your team and the agents you run.
                  </p>

                  <label className="mt-6 block">
                    <span className="font-mono text-[13px] text-soft">work email</span>
                    <input
                      type="email"
                      name="email"
                      required
                      autoComplete="email"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="you@company.com"
                      className={FIELD}
                    />
                  </label>

                  <fieldset className="mt-4 block border-0 p-0">
                    <legend className="font-mono text-[13px] text-soft">team size</legend>
                    <div
                      role="radiogroup"
                      aria-label="team size"
                      className="mt-2 grid grid-cols-2 gap-px border border-border-strong bg-border-strong sm:grid-cols-4"
                    >
                      {TEAM_SIZES.map((s) => {
                        const active = teamSize === s;
                        return (
                          <button
                            key={s}
                            type="button"
                            role="radio"
                            aria-checked={active}
                            onClick={() => setTeamSize(s)}
                            className={`h-11 cursor-pointer font-mono text-[13px] transition-colors focus-visible:z-10 ${
                              active
                                ? "bg-violet/18 font-medium text-fg shadow-[inset_0_-2px_0_var(--violet-hi)]"
                                : "bg-bg text-muted hover:bg-raised hover:text-soft"
                            }`}
                          >
                            {s === "1" ? "solo" : s}
                          </button>
                        );
                      })}
                    </div>
                  </fieldset>

                  <label className="mt-4 block">
                    <span className="flex justify-between font-mono text-[13px] text-soft">
                      <span>which agents do you run?</span>
                      <span className="text-muted tabular-nums">
                        {agents.length}/{AGENTS_MAX}
                      </span>
                    </span>
                    <input
                      type="text"
                      name="agents"
                      maxLength={AGENTS_MAX}
                      value={agents}
                      onChange={(e) => setAgents(e.target.value.slice(0, AGENTS_MAX))}
                      placeholder="e.g. Claude Code, our own scripts"
                      className={FIELD}
                    />
                  </label>

                  {/* Honeypot: hidden from people and assistive tech; bots that fill it get dropped server-side. */}
                  <div aria-hidden="true" className="absolute -left-[9999px] h-px w-px overflow-hidden">
                    <label>
                      website
                      <input
                        type="text"
                        name="website"
                        tabIndex={-1}
                        autoComplete="off"
                        value={website}
                        onChange={(e) => setWebsite(e.target.value)}
                      />
                    </label>
                  </div>

                  <div className="mt-7 flex flex-wrap items-center gap-x-5 gap-y-3">
                    <button
                      type="submit"
                      disabled={submitting}
                      className="hud inline-flex h-12 cursor-pointer items-center bg-violet/14 px-6 font-mono text-[14px] font-medium tracking-[0.04em] text-fg hover:bg-violet/24 disabled:cursor-wait disabled:opacity-60"
                    >
                      {submitting ? "Sending…" : "Request early access"}
                    </button>
                  </div>

                  <p role="alert" aria-live="polite" className="mt-4 min-h-[1.5em] text-[15px] leading-[1.5] text-fg">
                    {status.kind === "error" && (
                      <span className="flex gap-2.5">
                        <span className="tick mt-[0.55em] bg-fg" aria-hidden="true" />
                        {status.message}
                      </span>
                    )}
                  </p>
                </form>
              )}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
