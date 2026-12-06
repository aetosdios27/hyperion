// Official wordmarks (svgl.app / Wikimedia Commons), shown monochrome inside a clean architectural grid.
type Logo = { file: string; name: string; h: number };

const TOOLS: readonly Logo[] = [
  { file: "claude", name: "Claude Code", h: 20 },
  { file: "github", name: "GitHub CLI", h: 20 },
  { file: "curl", name: "curl", h: 22 },
  { file: "git", name: "Git", h: 24 },
  { file: "postgresql", name: "PostgreSQL", h: 28 },
  { file: "redis", name: "Redis", h: 20 },
  { file: "docker", name: "Docker", h: 20 },
  { file: "aws", name: "AWS", h: 24 },
];

const KEYS: readonly Logo[] = [
  { file: "openai", name: "OpenAI", h: 40 },
  { file: "anthropic", name: "Anthropic", h: 13 },
  { file: "gemini", name: "Gemini", h: 24 },
  { file: "stripe", name: "Stripe", h: 26 },
  { file: "cloudflare", name: "Cloudflare", h: 26 },
  { file: "vercel", name: "Vercel", h: 17 },
  { file: "slack", name: "Slack", h: 21 },
  { file: "resend", name: "Resend", h: 16 },
];

function LogoGrid({ label, logos }: { label: string; logos: readonly Logo[] }) {
  return (
    <div>
      <p className="eyebrow mb-3 text-muted">
        <span className="tick mr-3 bg-violet-hi" aria-hidden="true" />
        {label}
      </p>
      <ul
        aria-label={label}
        className="grid grid-cols-2 gap-px border border-border bg-border sm:grid-cols-4 lg:grid-cols-8"
      >
        {logos.map((l) => (
          <li
            key={l.file}
            className="flex h-20 items-center justify-center bg-bg px-4 transition-colors duration-150 hover:bg-raised"
          >
            <img
              src={`/logos/${l.file}.svg`}
              alt={l.name}
              style={{ height: l.h }}
              className="logo max-w-[112px] w-auto object-contain"
              draggable={false}
            />
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Static, crisp architectural logo grids — zero scrolling marquee noise. */
export function WorksWith() {
  return (
    <section id="works-with" aria-labelledby="works-with-title" className="border-t border-border bg-surface">
      <div className="wrap py-20 sm:py-24">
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

        <div className="mt-14 space-y-8">
          <LogoGrid label="runs unmodified" logos={TOOLS} />
          <LogoGrid label="keys pinned out of the box" logos={KEYS} />
        </div>

        <p className="mt-6 font-mono text-[11px] text-faint">
          Also built in: Fly.io, SendGrid. Any other API: a [secrets.NAME] scope in hyperion.toml, or it freezes on
          first contact. Logos are trademarks of their owners.
        </p>
      </div>
    </section>
  );
}
