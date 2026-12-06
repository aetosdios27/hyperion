import { useState } from "react";

// Official wordmarks (svgl.app / Wikimedia Commons), shown monochrome. `h` is the optical height in px.
type Logo = { file: string; name: string; h: number };

// Stock tools that run through Hyperion unmodified.
const TOOLS: readonly Logo[] = [
  { file: "claude", name: "Claude Code", h: 30 },
  { file: "github", name: "GitHub CLI", h: 26 },
  { file: "curl", name: "curl", h: 30 },
  { file: "git", name: "Git", h: 34 },
  { file: "postgresql", name: "PostgreSQL", h: 42 },
  { file: "redis", name: "Redis", h: 28 },
  { file: "docker", name: "Docker", h: 26 },
  { file: "aws", name: "AWS", h: 34 },
];

// APIs with a built-in binding: the key is pinned to their hosts with no config.
const KEYS: readonly Logo[] = [
  { file: "openai", name: "OpenAI", h: 64 },
  { file: "anthropic", name: "Anthropic", h: 17 },
  { file: "gemini", name: "Gemini", h: 34 },
  { file: "stripe", name: "Stripe", h: 40 },
  { file: "cloudflare", name: "Cloudflare", h: 38 },
  { file: "vercel", name: "Vercel", h: 24 },
  { file: "slack", name: "Slack", h: 30 },
  { file: "resend", name: "Resend", h: 22 },
];

function Row({ label, logos, reverse }: { label: string; logos: readonly Logo[]; reverse?: true }) {
  const list = (dupe: boolean) => (
    <ul
      className={`flex shrink-0 items-center ${dupe ? "marquee-dupe" : ""}`}
      aria-hidden={dupe || undefined}
      aria-label={dupe ? undefined : label}
    >
      {logos.map((l) => (
        <li key={l.file} className="flex h-16 shrink-0 items-center px-[clamp(28px,3.6vw,56px)]">
          <img
            src={`/logos/${l.file}.svg`}
            alt={dupe ? "" : l.name}
            style={{ height: l.h }}
            className="logo w-auto max-w-none"
            draggable={false}
          />
        </li>
      ))}
    </ul>
  );
  return (
    <div className="marquee border-t border-border py-8 sm:py-10" data-reverse={reverse ? "" : undefined}>
      <p className="wrap eyebrow mb-4 text-muted">
        <span className="tick mr-3 bg-violet-hi" aria-hidden="true" />
        {label}
      </p>
      <div className="marquee-mask overflow-hidden">
        <div className="marquee-track flex w-max">
          {list(false)}
          {list(true)}
        </div>
      </div>
    </div>
  );
}

/** The page's full-bleed band: two logo rails running in opposite directions. */
export function WorksWith() {
  const [paused, setPaused] = useState(false);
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
      <div className="mt-14" data-paused={paused ? "" : undefined}>
        <div className="wrap -mb-px flex justify-end">
          <button
            type="button"
            onClick={() => setPaused((p) => !p)}
            aria-pressed={paused}
            className="cursor-pointer pb-3 font-mono text-[11px] tracking-[0.08em] text-muted uppercase transition-colors hover:text-fg"
          >
            {paused ? "play logos" : "pause logos"}
          </button>
        </div>
        <Row label="runs unmodified" logos={TOOLS} />
        <Row label="keys pinned out of the box" logos={KEYS} reverse />
      </div>
      <div className="border-t border-border">
        <p className="wrap py-4 font-mono text-[11px] text-faint">
          Also built in: Fly.io, SendGrid. Any other API: a [secrets.NAME] scope in hyperion.toml, or it freezes on first
          contact. Logos are trademarks of their owners.
        </p>
      </div>
    </section>
  );
}
