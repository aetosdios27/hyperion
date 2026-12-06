// Official wordmarks (svgl.app / Wikimedia Commons), rendered monochrome in one unified marquee.
type Logo = { file: string; name: string; h: number };

const LOGOS: readonly Logo[] = [
  { file: "claude", name: "Claude Code", h: 24 },
  { file: "openai", name: "OpenAI", h: 48 },
  { file: "anthropic", name: "Anthropic", h: 15 },
  { file: "gemini", name: "Gemini", h: 28 },
  { file: "github", name: "GitHub", h: 24 },
  { file: "stripe", name: "Stripe", h: 32 },
  { file: "postgresql", name: "PostgreSQL", h: 34 },
  { file: "redis", name: "Redis", h: 24 },
  { file: "aws", name: "AWS", h: 28 },
  { file: "cloudflare", name: "Cloudflare", h: 30 },
  { file: "vercel", name: "Vercel", h: 20 },
  { file: "docker", name: "Docker", h: 24 },
  { file: "git", name: "Git", h: 28 },
  { file: "curl", name: "curl", h: 26 },
  { file: "slack", name: "Slack", h: 25 },
  { file: "resend", name: "Resend", h: 19 },
];

function Strip({ dupe }: { dupe: boolean }) {
  return (
    <ul
      className={`flex shrink-0 items-center ${dupe ? "marquee-dupe" : ""}`}
      aria-hidden={dupe || undefined}
      aria-label={dupe ? undefined : "Supported tools and APIs"}
    >
      {LOGOS.map((l) => (
        <li key={l.file} className="flex h-16 shrink-0 items-center px-[clamp(28px,3.6vw,52px)]">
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
}

/** One clean, unified infinite logo marquee — pauses on hover, respects reduced motion. */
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

      <div className="marquee mt-14 border-y border-border py-9 sm:py-11">
        <div className="marquee-mask overflow-hidden">
          <div className="marquee-track flex w-max">
            <Strip dupe={false} />
            <Strip dupe={true} />
          </div>
        </div>
      </div>

      <p className="wrap py-4 font-mono text-[11px] text-faint">
        Also built in: Fly.io, SendGrid. Any other API: a [secrets.NAME] scope in hyperion.toml, or it freezes on first
        contact. Logos are trademarks of their owners.
      </p>
    </section>
  );
}
