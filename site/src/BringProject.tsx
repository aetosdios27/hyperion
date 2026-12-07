import { useState, type ReactNode } from "react";
import { motion, useReducedMotion } from "motion/react";
import Scritto from "@scritto/react";
import { Section } from "./Section";

type EnvMode = "ephemeral" | "ghost";

function Pane({
  label,
  note,
  accent = false,
  children,
}: {
  label: string;
  note?: ReactNode;
  accent?: boolean;
  children: ReactNode;
}) {
  return (
    <div
      className={`min-w-0 border bg-bg transition-colors duration-200 ${
        accent ? "border-violet-hi/55" : "border-border"
      }`}
    >
      <div className="flex h-10 items-center justify-between gap-3 border-b border-border px-4 font-mono text-[12.5px]">
        <span className="text-soft">{label}</span>
        {note && <span className={accent ? "text-violet-hi" : "text-muted"}>{note}</span>}
      </div>
      <pre className="px-4 py-3.5 font-mono text-[13px] leading-[1.75] whitespace-pre-wrap [overflow-wrap:anywhere]">
        {children}
      </pre>
    </div>
  );
}

const Key = ({ children }: { children: ReactNode }) => <span className="text-fg">{children}</span>;
const Dim = ({ children }: { children: ReactNode }) => <span className="text-muted">{children}</span>;
const Ghost = ({ children }: { children: ReactNode }) => <span className="text-violet-hi">{children}</span>;

export function BringProject() {
  const reduced = useReducedMotion();
  const [mode, setMode] = useState<EnvMode>("ephemeral");
  const isGhost = mode === "ghost";

  return (
    <Section
      id="env"
      label="your .env"
      title="Keep your .env. Change nothing."
      lede={
        <>
          <p>
            Your agent needs <code className="ic">./.env</code> to run tests, not to steal your keys.{" "}
            <code className="ic">hyp claude</code> loads your secrets into an in-memory vault and hands the agent safe
            placeholders instead. Non-secrets like <code className="ic">PORT</code> pass right through, and your file on
            disk is untouched.
          </p>
          <p className="mt-4">
            Want a <code className="ic">.env</code> you can safely commit to git? Run{" "}
            <code className="ic">hyp env ghost</code> to replace every raw key with a placeholder.
          </p>
        </>
      }
    >
      <div className="grid gap-3 border border-border bg-surface p-3 sm:p-4">
        {/* Interactive mode toggle: ephemeral session vs committable ghost .env */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-3 font-mono text-[12px]">
          <div className="flex items-center gap-1.5" role="tablist" aria-label=".env handling mode">
            {(
              [
                ["ephemeral", "$ hyp claude"],
                ["ghost", "$ hyp env ghost"],
              ] as const
            ).map(([id, label]) => {
              const on = mode === id;
              return (
                <button
                  key={id}
                  type="button"
                  role="tab"
                  aria-selected={on}
                  onClick={() => setMode(id)}
                  className={`cursor-pointer border px-3 py-1 transition-colors ${
                    on
                      ? "border-violet-hi/70 bg-violet/16 text-fg"
                      : "border-border bg-bg text-muted hover:text-soft"
                  }`}
                >
                  {label}
                </button>
              );
            })}
          </div>
          <span className="text-[11.5px] text-muted">
            <Scritto value={isGhost ? "git-safe .env on disk" : "ephemeral · disk untouched"} respectMotionPreference />
          </span>
        </div>

        <Pane
          label="./.env"
          note={isGhost ? "rewritten · safe to commit" : "your app's keys · untouched"}
          accent={isGhost}
        >
          <motion.div
            key={mode}
            initial={reduced ? false : { opacity: 0.45, y: 2 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.2, ease: [0.23, 1, 0.32, 1] }}
          >
            <Key>STRIPE_SECRET_KEY</Key>=
            {isGhost ? (
              <Ghost>HYP_GHOST_STRIPE_SECRET_KEY</Ghost>
            ) : (
              <>
                sk_live_<Dim>••••••••</Dim>
              </>
            )}
            {"\n"}
            <Key>GITHUB_TOKEN</Key>=
            {isGhost ? (
              <Ghost>HYP_GHOST_GITHUB_TOKEN</Ghost>
            ) : (
              <>
                ghp_<Dim>••••••••</Dim>
              </>
            )}
            {"\n"}
            <Key>PORT</Key>=3000
          </motion.div>
        </Pane>

        <div className="grid gap-3 sm:grid-cols-2">
          <Pane label="claude's env" note="what the agent holds">
            <Key>STRIPE_SECRET_KEY</Key>=<wbr />
            <Ghost>HYP_GHOST_STRIPE_SECRET_KEY</Ghost>
            {"\n"}
            <Key>GITHUB_TOKEN</Key>=<wbr />
            <Ghost>HYP_GHOST_GITHUB_TOKEN</Ghost>
            {"\n"}
            <Key>PORT</Key>=3000
          </Pane>
          <Pane label="on the wire" note="host-pinned by Hyperion">
            <Dim>→ api.stripe.com</Dim> <span className="text-violet-hi">✓ pinned</span>
            {"\n"}
            <Key>Bearer</Key> sk_live_<Dim>••••••••</Dim>
            {"\n"}
            <Dim>→ evil.attacker.io</Dim> <span className="text-[#f5b942]">× unpinned</span>
            {"\n"}
            <Key>Bearer</Key> <Ghost>HYP_GHOST_STRIPE_SECRET_KEY</Ghost>
          </Pane>
        </div>

        <p className="px-1 font-mono text-[13px] leading-[1.6] text-muted">
          Your Stripe key only ever leaves for <span className="text-soft">api.stripe.com</span>. Sent anywhere else, it
          stays a useless placeholder.
        </p>
      </div>
    </Section>
  );
}
