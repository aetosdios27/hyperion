import { ICONS, type IconName } from "./brandIcons";

type Glyph = { icon: IconName } | { stroke: "key" | "cloud" };
type Item = Glyph & { name: string; mono?: true; note?: string };

// Stock tools that run through Hyperion unmodified.
const TOOLS: readonly Item[] = [
  { icon: "claude", name: "Claude Code" },
  { icon: "github", name: "gh", mono: true },
  { icon: "curl", name: "curl", mono: true },
  { icon: "git", name: "git", mono: true },
  { icon: "postgresql", name: "psql", mono: true },
  { icon: "redis", name: "Redis" },
  { icon: "docker", name: "Docker", note: "hyp docker" },
  { stroke: "key", name: "ssh-agent", mono: true },
  { stroke: "cloud", name: "AWS", note: "SigV4" },
];

// APIs with a built-in binding: the key is pinned to these hosts with no config.
const KEYS: readonly Item[] = [
  { icon: "openai", name: "OpenAI" },
  { icon: "anthropic", name: "Anthropic" },
  { icon: "gemini", name: "Gemini" },
  { icon: "github", name: "GitHub" },
  { icon: "stripe", name: "Stripe" },
  { icon: "cloudflare", name: "Cloudflare" },
  { icon: "vercel", name: "Vercel" },
  { icon: "slack", name: "Slack" },
  { icon: "flydotio", name: "Fly.io" },
  { icon: "resend", name: "Resend" },
  { icon: "sendgrid", name: "SendGrid" },
];

const STROKES = {
  key: (
    <>
      <circle cx="7.5" cy="15.5" r="4.5" />
      <path d="m10.7 12.3 9.8-9.8M17 6l3 3M14.5 8.5l2 2" />
    </>
  ),
  cloud: <path d="M17.5 19H7a5 5 0 1 1 1.1-9.88A6 6 0 0 1 19.6 11 4 4 0 0 1 17.5 19Z" />,
};

function Icon(g: Glyph) {
  const cls = "size-[clamp(20px,2vw,26px)] shrink-0 transition-colors duration-300";
  if ("icon" in g) {
    return (
      <svg viewBox="0 0 24 24" className={cls} fill="currentColor" aria-hidden="true">
        <path d={ICONS[g.icon]} />
      </svg>
    );
  }
  return (
    <svg
      viewBox="0 0 24 24"
      className={cls}
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {STROKES[g.stroke]}
    </svg>
  );
}

function Chip({ item }: { item: Item }) {
  return (
    <li className="group flex shrink-0 items-center gap-3 px-[clamp(18px,2.4vw,36px)] text-muted transition-colors duration-300 hover:text-fg">
      <Icon {...item} />
      <span
        className={`whitespace-nowrap leading-none ${
          item.mono
            ? "font-mono text-[clamp(19px,1.9vw,26px)] tracking-[-0.02em]"
            : "text-[clamp(20px,2vw,28px)] font-semibold tracking-[-0.03em]"
        }`}
      >
        {item.name}
        {item.note && (
          <span className="ml-2 align-middle font-mono text-[12px] font-normal tracking-normal text-faint group-hover:text-muted">
            {item.note}
          </span>
        )}
      </span>
    </li>
  );
}

function Row({ label, items, reverse }: { label: string; items: readonly Item[]; reverse?: true }) {
  return (
    <div className="marquee group/row border-t border-border py-7 sm:py-9" data-reverse={reverse ? "" : undefined}>
      <p className="wrap eyebrow mb-6 text-muted">
        <span className="tick mr-3 bg-violet-hi" aria-hidden="true" />
        {label}
      </p>
      <div className="marquee-mask overflow-hidden">
        <div className="marquee-track flex w-max">
          <ul className="flex shrink-0 items-center" aria-label={label}>
            {items.map((it) => (
              <Chip key={it.name} item={it} />
            ))}
          </ul>
          <ul className="marquee-dupe flex shrink-0 items-center" aria-hidden="true">
            {items.map((it) => (
              <Chip key={it.name} item={it} />
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}

/** The page's full-bleed band: two logo rails running in opposite directions. */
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
      <div className="mt-14">
        <Row label="runs unmodified" items={TOOLS} />
        <Row label="keys pinned out of the box" items={KEYS} reverse />
      </div>
      <div className="border-t border-border">
        <p className="wrap py-4 font-mono text-[11px] text-faint">
        Any other API: a [secrets.NAME] scope in hyperion.toml, or it freezes on first contact. Logos are trademarks of their owners.
        </p>
      </div>
    </section>
  );
}
