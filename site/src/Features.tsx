import type { ReactNode } from "react";
import { generate, parse } from "sugar-high/core";
import * as toml from "sugar-high/lang/toml";

const RULE = `[[rules]]
id      = "freeze-stripe-writes"
action  = "freeze"
hosts   = ["api.stripe.com"]
methods = ["POST", "DELETE"]
paths   = ["/v1/refunds*"]`;

const RULE_LINES = generate(parse(RULE, toml));

// A vignette is a cut-out of the product: it runs past the card's bottom edge, which crops it.
const PANEL = "-mb-6 rounded-xl border border-border bg-bg px-4 pt-3.5 pb-10 font-mono text-[12px] leading-[1.7]";

function Card({ title, body, wide, children }: { title: string; body: string; wide?: boolean; children: ReactNode }) {
  return (
    <article
      className={`bg-card flex flex-col overflow-hidden rounded-[20px] border border-border px-7 pt-7 ${wide ? "lg:col-span-3" : "lg:col-span-2"}`}
    >
      <h3 className="text-[19px] leading-snug font-semibold tracking-[-0.01em]">{title}</h3>
      <p className="mt-1.5 max-w-[440px] text-[15px] text-muted">{body}</p>
      <div aria-hidden="true" className="mt-auto pt-8">
        {children}
      </div>
    </article>
  );
}

function Keycap({ children }: { children: string }) {
  return (
    <kbd className="inline-grid size-[18px] place-items-center rounded-[4px] border border-border font-sans text-[11px] leading-none text-muted">
      {children}
    </kbd>
  );
}

function Placeholders() {
  return (
    <div className={PANEL}>
      <div className="text-muted">agent sees</div>
      <div className="text-ghost">
        STRIPE_API_KEY=
        <wbr />
        HYP_GHOST_STRIPE_API_KEY
      </div>
      <div className="mt-2.5 border-t border-border pt-2.5 text-muted">api.stripe.com gets</div>
      <div>Authorization: Bearer sk_live_••••••••4242</div>
    </div>
  );
}

function Approval() {
  return (
    <div className={PANEL}>
      <div className="text-paused">Request paused</div>
      <div className="truncate">POST api.stripe.com/v1/refunds</div>
      <div className="mt-3 flex flex-wrap gap-x-4 gap-y-2 font-sans text-[12px] text-muted">
        {(
          [
            ["A", "approve"],
            ["S", "session"],
            ["D", "deny"],
            ["E", "edit"],
          ] as const
        ).map(([key, label]) => (
          <span key={key} className="flex items-center gap-1.5">
            <Keycap>{key}</Keycap>
            {label}
          </span>
        ))}
      </div>
    </div>
  );
}

function TinyButtons({ stacked }: { stacked?: boolean }) {
  return (
    <span className={`mt-1.5 flex gap-1 font-sans text-[9px] leading-none ${stacked ? "flex-col text-center" : ""}`}>
      <span className="rounded-[4px] bg-fg px-1.5 py-1 text-bg">Approve</span>
      <span className="rounded-[4px] border border-border px-1.5 py-[3px] text-muted">Deny</span>
    </span>
  );
}

// A terminal drawer, a tmux popup and a phone, stacked back to front.
function Surfaces() {
  return (
    <div className="relative -mb-6 h-[168px] font-mono text-[10px] leading-[1.5]">
      <div className="absolute top-0 left-0 w-[78%] rounded-lg border border-border bg-bg px-3 pt-2 pb-8">
        <span className="text-paused">‖ </span>POST /v1/refunds
        <TinyButtons />
      </div>
      <div className="bg-window absolute top-[46px] left-[14%] w-[58%] rounded-lg border border-border px-3 pt-2 pb-10 shadow-(--window-shadow)">
        POST /v1/refunds
        <TinyButtons />
      </div>
      <div className="absolute top-[22px] right-[-4px] h-[170px] w-[88px] rounded-[16px] border border-border bg-bg px-2.5 pt-5">
        <span className="absolute top-1.5 left-1/2 h-1 w-6 -translate-x-1/2 rounded-full bg-fg/12" />
        POST /v1/refunds
        <TinyButtons stacked />
      </div>
    </div>
  );
}

function Scrubbed() {
  return (
    <div className={PANEL}>
      <div className="text-muted">{"{"}</div>
      <div className="pl-[2ch]">
        "authorization"<span className="text-muted">:</span>
      </div>
      <div className="-indent-[1ch] pl-[5ch] text-ghost">
        "[REDACTED:
        <wbr />
        HYP_GHOST_STRIPE_API_KEY]"
      </div>
      <div className="text-muted">{"}"}</div>
    </div>
  );
}

function Rule() {
  return (
    <pre className={`sh ${PANEL} overflow-hidden`}>
      <code>
        {RULE_LINES.map((line, i) => (
          <span key={i} className={line.properties.className}>
            {line.children.map((token, j) => (
              <span key={j} className={token.properties.className} style={token.properties.style}>
                {token.children.map((text) => text.value).join("")}
              </span>
            ))}
            {"\n"}
          </span>
        ))}
      </code>
    </pre>
  );
}

export function Features() {
  return (
    <section aria-labelledby="features" className="wrap">
      <h2 id="features">What it does</h2>
      <div className="mt-12 grid gap-4 lg:grid-cols-6">
        <Card
          wide
          title="Placeholders, not keys."
          body="The agent's environment holds placeholders. Hyperion puts the real key on the wire, only for the host it belongs to."
        >
          <Placeholders />
        </Card>
        <Card
          wide
          title="Risky requests wait for you."
          body="Refunds, merges, deploys and sends pause in flight. One key approves, allows for the session, denies or edits."
        >
          <Approval />
        </Card>
        <Card
          title="Answer from anywhere."
          body="An inline drawer in your terminal, a tmux popup, a prompt in your editor over MCP, or a one-time link on your phone."
        >
          <Surfaces />
        </Card>
        <Card
          title="Echoed keys are scrubbed."
          body="If an API sends a key back, Hyperion removes it before the agent reads it, even in streamed responses."
        >
          <Scrubbed />
        </Card>
        <Card
          title="Policy in one file."
          body="Start from presets for Stripe, GitHub, cloud and messaging, or write your own rules in hyperion.toml."
        >
          <Rule />
        </Card>
      </div>
    </section>
  );
}
