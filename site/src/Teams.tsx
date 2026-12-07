import { useState, type FormEvent } from "react";
import Scritto from "@scritto/react";
import { SmoothInput } from "./SmoothInput";

const PILLARS = [
  {
    n: "01",
    title: "Shared vault",
    body: "Keys never land on developer laptops.",
  },
  {
    n: "02",
    title: "Mobile & Slack approvals",
    body: "Frozen requests route straight to the right owner.",
  },
  {
    n: "03",
    title: "Fleet-wide revoke",
    body: "Kill every active lease across the org in one click.",
  },
  {
    n: "04",
    title: "Central audit log",
    body: "Tamper-evident history of every held and sent call.",
  },
] as const;

type Status =
  | { kind: "idle" }
  | { kind: "submitting" }
  | { kind: "done" }
  | { kind: "error"; message: string };

const FALLBACK = "Signups are opening shortly. Try again in a moment.";

async function submit(body: { email: string; team_size: "2-10"; agents: string; website: string }): Promise<Status> {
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
        : "Enter a valid work email.";
    return { kind: "error", message: error };
  }
  if (res.status === 429) {
    const secs = Number(res.headers.get("retry-after"));
    const mins = Number.isFinite(secs) && secs > 0 ? Math.ceil(secs / 60) : 10;
    return {
      kind: "error",
      message: `Too many tries. Wait ${mins} minute${mins === 1 ? "" : "s"}.`,
    };
  }
  return { kind: "error", message: FALLBACK };
}

export function Teams() {
  const [email, setEmail] = useState("");
  const [website, setWebsite] = useState("");
  const [status, setStatus] = useState<Status>({ kind: "idle" });
  const submitting = status.kind === "submitting";

  async function onSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (submitting || !email.trim()) return;
    setStatus({ kind: "submitting" });
    setStatus(await submit({ email: email.trim(), team_size: "2-10", agents: "", website }));
  }

  return (
    <section id="teams" aria-labelledby="teams-title" className="border-t border-border">
      <div className="wrap py-20 sm:py-24">
        <div className="grid gap-12 lg:grid-cols-12 lg:items-center lg:gap-16">
          <div className="lg:col-span-6">
            <p className="eyebrow">hyperion cloud · early access</p>
            <h2 id="teams-title" className="mt-5">
              Hyperion for <span className="pix">teams.</span>
            </h2>
            <p className="mt-5 max-w-[480px] text-[17px] leading-[1.6] text-soft">
              The local CLI is free and Apache-2.0 forever. Hyperion Cloud brings shared vaults, Slack approvals, and
              org-wide kill switches to your whole engineering team.
            </p>

            {status.kind === "done" ? (
              <div
                role="status"
                className="mt-8 inline-flex items-center gap-3 border border-violet/40 bg-violet/10 px-4 py-3 font-mono text-[13px] text-fg"
              >
                <span className="tick bg-violet-hi" aria-hidden="true" />
                You&apos;re on the list — we&apos;ll reach out when team access opens.
              </div>
            ) : (
              <form onSubmit={onSubmit} className="mt-8 max-w-[480px]">
                <div className="flex flex-col gap-1.5 border border-border-strong bg-surface p-1.5 shadow-[inset_0_1px_0_rgb(255_255_255/0.05)] transition-[border-color,box-shadow] duration-200 focus-within:border-violet-hi/70 focus-within:shadow-[inset_0_1px_0_rgb(155_126_255/0.25),0_0_0_1px_rgb(155_126_255/0.18)] sm:flex-row sm:items-center">
                  <label className="min-w-0 flex-1">
                    <span className="sr-only">Work email</span>
                    <SmoothInput
                      type="email"
                      name="email"
                      required
                      autoComplete="email"
                      value={email}
                      onChange={setEmail}
                      placeholder="you@company.com"
                      className="h-10 w-full bg-transparent px-3 font-mono text-[13.5px] text-fg placeholder:text-muted focus:outline-none"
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

                  <button
                    type="submit"
                    disabled={submitting}
                    className="hud inline-flex h-10 shrink-0 cursor-pointer items-center justify-center gap-2 bg-violet/16 px-4 font-mono text-[12.5px] font-medium tracking-[0.03em] text-fg transition-colors duration-150 hover:bg-violet/26 disabled:cursor-wait disabled:opacity-60"
                  >
                    <Scritto value={submitting ? "Sending…" : "Request access"} respectMotionPreference />
                    {!submitting && <span aria-hidden="true">→</span>}
                  </button>
                </div>

                <p role="alert" aria-live="polite" className="mt-3 min-h-[1.4em] font-mono text-[12px] text-soft">
                  {status.kind === "error" ? (
                    <span className="inline-flex items-center gap-2 text-fg">
                      <span className="tick bg-violet-hi" aria-hidden="true" />
                      {status.message}
                    </span>
                  ) : (
                    <span className="text-muted">One field. No spam, no sales calls.</span>
                  )}
                </p>
              </form>
            )}
          </div>

          <div className="lg:col-span-6">
            <ol className="grid grid-cols-1 gap-px border border-border bg-border sm:grid-cols-2">
              {PILLARS.map((item) => (
                <li key={item.n} className="bg-surface p-6">
                  <p className="font-mono text-[11px] tracking-[0.12em] text-violet-hi">{item.n}</p>
                  <h3 className="mt-3 text-[17px] font-semibold tracking-[-0.015em] text-fg">{item.title}</h3>
                  <p className="mt-1.5 text-[14px] leading-[1.6] text-muted">{item.body}</p>
                </li>
              ))}
            </ol>
          </div>
        </div>
      </div>
    </section>
  );
}
