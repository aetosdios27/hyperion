import { useEffect, useRef, useState, type ReactNode } from "react";
import { AnimatePresence, motion, useReducedMotion } from "motion/react";
import Scritto from "@scritto/react";
import { Section } from "./Section";
import { AMBER, EASE_OUT, ModeTabs, TRACE, VIOLET, useInView } from "./circuit";

type EnvMode = "ephemeral" | "ghost";
type Host = "stripe" | "evil";

const Key = ({ children }: { children: ReactNode }) => <span className="text-fg">{children}</span>;
const Dim = ({ children }: { children: ReactNode }) => <span className="text-muted">{children}</span>;
const Ghost = ({ children }: { children: ReactNode }) => <span className="text-violet-hi">{children}</span>;

/** A hairline-framed pane with a mono title bar. */
function Pane({
  label,
  note,
  tone = "rest",
  children,
  className = "",
}: {
  label: ReactNode;
  note?: ReactNode;
  tone?: "rest" | "violet";
  children: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={`relative min-w-0 border bg-bg transition-colors duration-300 ${
        tone === "violet" ? "border-violet-hi/55" : "border-border-strong"
      } ${className}`}
    >
      <div className="flex min-h-9 items-center justify-between gap-3 border-b border-border px-3.5 py-2 font-mono text-[11.5px]">
        <span className="text-soft">{label}</span>
        {note && <span className={tone === "violet" ? "text-violet-hi" : "text-muted"}>{note}</span>}
      </div>
      {children}
    </div>
  );
}

/** A vertical trace segment between panes, with an optional travelling packet. */
function Spine({ h, lit, run, reduced }: { h: number; lit: boolean; run: number; reduced: boolean }) {
  return (
    <div className="relative mx-auto w-px" style={{ height: h }} aria-hidden="true">
      <span
        className="absolute inset-0 transition-colors duration-300"
        style={{ background: lit ? VIOLET : TRACE, opacity: lit ? 0.75 : 1 }}
      />
      {!reduced && (
        <motion.span
          key={run}
          className="absolute -left-[0.5px] w-[2px]"
          style={{ height: 12, background: VIOLET, boxShadow: `0 0 8px ${VIOLET}` }}
          initial={{ top: 0, opacity: 0 }}
          animate={{ top: h - 12, opacity: [0, 1, 1, 0] }}
          transition={{ duration: 0.55, ease: [0.45, 0, 0.25, 1] }}
        />
      )}
    </div>
  );
}

/** One row of the intercept bridge: what's on disk → what the agent gets, joined by a live trace. */
function BridgeRow({
  from,
  to,
  secret,
  run,
  reduced,
  delay = 0,
}: {
  from: ReactNode;
  to: ReactNode;
  secret: boolean;
  run: number;
  reduced: boolean;
  delay?: number;
}) {
  return (
    <div className="grid grid-cols-[auto_minmax(24px,1fr)_auto] items-center gap-2.5 font-mono text-[10.5px] sm:text-[11.5px]">
      <span className={secret ? "text-fg" : "text-muted"}>{from}</span>
      <span className="relative h-px" aria-hidden="true">
        <span className="absolute inset-0" style={{ background: secret ? VIOLET : TRACE, opacity: secret ? 0.5 : 1 }} />
        <span
          className="absolute -top-[3px] right-0 h-0 w-0 border-y-[3.5px] border-l-[6px] border-y-transparent"
          style={{ borderLeftColor: secret ? VIOLET : "rgb(255 255 255 / 0.32)" }}
        />
        {!reduced && secret && (
          <motion.span
            key={run}
            className="absolute -top-[0.5px] h-[2px] w-3"
            style={{ background: VIOLET, boxShadow: `0 0 8px ${VIOLET}` }}
            initial={{ left: "0%", opacity: 0 }}
            animate={{ left: "calc(100% - 12px)", opacity: [0, 1, 1, 0] }}
            transition={{ duration: 0.7, delay, ease: [0.45, 0, 0.25, 1] }}
          />
        )}
      </span>
      <span className={`text-right [overflow-wrap:anywhere] ${secret ? "text-violet-hi" : "text-muted"}`}>{to}</span>
    </div>
  );
}

export function BringProject() {
  const reduced = useReducedMotion() ?? false;
  const rigRef = useRef<HTMLDivElement>(null);
  const inView = useInView(rigRef, 0.3);
  const [mode, setMode] = useState<EnvMode>("ephemeral");
  const [host, setHost] = useState<Host>("stripe");
  const [touched, setTouched] = useState(false);
  const [run, setRun] = useState(0);
  const isGhost = mode === "ghost";
  const pinned = host === "stripe";

  // Until someone clicks a host, the probe alternates on its own, so the verdict is never a still life.
  useEffect(() => {
    if (reduced || touched || !inView) return;
    const t = window.setInterval(() => {
      setHost((h) => (h === "stripe" ? "evil" : "stripe"));
      setRun((r) => r + 1);
    }, 3600);
    return () => window.clearInterval(t);
  }, [reduced, touched, inView]);

  // Replay the bridge whenever it comes back on screen.
  useEffect(() => {
    if (inView) setRun((r) => r + 1);
  }, [inView]);

  function probe(h: Host) {
    setTouched(true);
    setHost(h);
    setRun((r) => r + 1);
  }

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
      <div ref={rigRef} className="border border-border bg-surface">
        {/* Mode switch */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-3 py-3 sm:px-4">
          <ModeTabs<EnvMode>
            label=".env handling mode"
            value={mode}
            onChange={(m) => {
              setMode(m);
              setRun((r) => r + 1);
            }}
            options={[
              { id: "ephemeral", label: "$ hyp claude" },
              { id: "ghost", label: "$ hyp env ghost" },
            ]}
          />
          <span className="font-mono text-[11px] tracking-[0.08em] text-muted uppercase">
            <Scritto value={isGhost ? "git-safe .env on disk" : "ephemeral · disk untouched"} respectMotionPreference />
          </span>
        </div>

        <div className="p-3 sm:p-4">
          {/* 1. The file on disk */}
          <Pane
            label={
              <>
                <Dim>disk ·</Dim> ./.env
              </>
            }
            note={isGhost ? "rewritten · safe to commit" : "untouched"}
            tone={isGhost ? "violet" : "rest"}
          >
            <pre className="px-3.5 py-3 font-mono text-[12.5px] leading-[1.8] whitespace-pre-wrap [overflow-wrap:anywhere]">
              <EnvLine k="STRIPE_SECRET_KEY" ghost={isGhost} real="sk_live_" ghostVal="HYP_GHOST_STRIPE_SECRET_KEY" reduced={reduced} i={0} />
              {"\n"}
              <EnvLine k="GITHUB_TOKEN" ghost={isGhost} real="ghp_" ghostVal="HYP_GHOST_GITHUB_TOKEN" reduced={reduced} i={1} />
              {"\n"}
              <Key>PORT</Key>=3000
            </pre>
          </Pane>

          {/* 2. The bridge: where hyp intercepts */}
          <Spine h={22} lit run={run} reduced={reduced} />
          <div className="relative border border-dashed border-violet-hi/45 bg-violet/[0.05] px-3.5 py-3">
            <div className="mb-2.5 flex flex-wrap items-center justify-between gap-x-3 gap-y-1 font-mono text-[10.5px] tracking-[0.08em] uppercase">
              <span className="text-violet-hi">{isGhost ? "hyp env ghost · rewrite" : "hyp claude · intercept"}</span>
              <span className="text-muted normal-case tracking-normal">
                {isGhost ? "real values → ~/.hyperion vault" : "real values → in-memory vault"}
              </span>
            </div>
            <div className="grid gap-2">
              <BridgeRow
                from={
                  <>
                    sk_live_<Dim>••••</Dim>
                  </>
                }
                to="HYP_GHOST_STRIPE_SECRET_KEY"
                secret
                run={run}
                reduced={reduced}
              />
              <BridgeRow
                from={
                  <>
                    ghp_<Dim>••••</Dim>
                  </>
                }
                to="HYP_GHOST_GITHUB_TOKEN"
                secret
                run={run}
                reduced={reduced}
                delay={0.12}
              />
              <BridgeRow from="3000" to="3000 · passthrough" secret={false} run={run} reduced={reduced} />
            </div>
          </div>
          <Spine h={22} lit run={run + 0.5} reduced={reduced} />

          {/* 3. What the agent holds, and what actually leaves */}
          <div className="grid gap-3 md:grid-cols-[minmax(0,0.85fr)_minmax(0,1.15fr)]">
            <Pane label="claude's env" note="what the agent holds">
              <pre className="px-3.5 py-3 font-mono text-[12px] leading-[1.8] whitespace-pre-wrap [overflow-wrap:anywhere]">
                <Key>STRIPE_SECRET_KEY</Key>=<wbr />
                <Ghost>HYP_GHOST_STRIPE_SECRET_KEY</Ghost>
                {"\n"}
                <Key>GITHUB_TOKEN</Key>=<wbr />
                <Ghost>HYP_GHOST_GITHUB_TOKEN</Ghost>
                {"\n"}
                <Key>PORT</Key>=3000
                {"\n\n"}
                <Dim># tests run. keys are worthless off-host.</Dim>
              </pre>
            </Pane>
            <Probe host={host} pinned={pinned} run={run} reduced={reduced} onProbe={probe} />
          </div>
        </div>
      </div>
    </Section>
  );
}

function EnvLine({
  k,
  ghost,
  real,
  ghostVal,
  reduced,
  i,
}: {
  k: string;
  ghost: boolean;
  real: string;
  ghostVal: string;
  reduced: boolean;
  i: number;
}) {
  return (
    <>
      <Key>{k}</Key>=
      <AnimatePresence mode="wait" initial={false}>
        <motion.span
          key={ghost ? "g" : "r"}
          className="inline-block"
          initial={reduced ? false : { opacity: 0, filter: "blur(3px)" }}
          animate={{ opacity: 1, filter: "blur(0px)" }}
          exit={reduced ? { opacity: 1 } : { opacity: 0, filter: "blur(3px)" }}
          transition={{ duration: 0.18, delay: reduced ? 0 : i * 0.06, ease: EASE_OUT }}
        >
          {ghost ? (
            <Ghost>{ghostVal}</Ghost>
          ) : (
            <>
              {real}
              <Dim>••••••••</Dim>
            </>
          )}
        </motion.span>
      </AnimatePresence>
    </>
  );
}

/** Click a destination and watch what Hyperion puts on the wire for it. */
function Probe({
  host,
  pinned,
  run,
  reduced,
  onProbe,
}: {
  host: Host;
  pinned: boolean;
  run: number;
  reduced: boolean;
  onProbe: (h: Host) => void;
}) {
  const color = pinned ? VIOLET : AMBER;
  return (
    <Pane label="host-pinning probe" note="pick a destination">
      <div className="px-3.5 py-3">
        <div role="radiogroup" aria-label="Destination host" className="grid grid-cols-2 gap-1.5">
          {(
            [
              ["stripe", "api.stripe.com", "✓ pinned"],
              ["evil", "evil.attacker.io", "× unpinned"],
            ] as const
          ).map(([id, name, tag]) => {
            const on = host === id;
            const amber = id === "evil";
            return (
              <button
                key={id}
                type="button"
                role="radio"
                aria-checked={on}
                onClick={() => onProbe(id)}
                className={`relative cursor-pointer border px-2.5 py-2 text-left font-mono transition-colors duration-200 ${
                  on
                    ? amber
                      ? "border-amber/65 bg-amber/[0.07]"
                      : "border-violet-hi/70 bg-violet/[0.12]"
                    : "border-border-strong hover:border-white/25"
                }`}
              >
                <span className={`block truncate text-[11.5px] ${on ? "text-fg" : "text-soft"}`}>{name}</span>
                <span
                  className={`mt-0.5 block text-[10.5px] ${on ? (amber ? "text-amber" : "text-violet-lit") : "text-muted"}`}
                >
                  {tag}
                </span>
              </button>
            );
          })}
        </div>

        {/* agent → hyperion → host, drawn as a short vertical trace */}
        <div className="relative mt-3 grid grid-cols-[14px_minmax(0,1fr)] gap-x-2.5 font-mono text-[11px] leading-[1.5]">
          <div className="relative row-span-3" aria-hidden="true">
            <span className="absolute top-[7px] bottom-[7px] left-1/2 w-px -translate-x-1/2" style={{ background: TRACE }} />
            <motion.span
              className="absolute bottom-[7px] left-1/2 top-[50%] w-px -translate-x-1/2"
              initial={false}
              animate={{ background: color }}
            />
            {!reduced && (
              <motion.span
                key={`${host}-${run}`}
                className="absolute left-1/2 w-[2px] -translate-x-1/2"
                style={{ height: 12, background: color, boxShadow: `0 0 8px ${color}` }}
                initial={{ top: 0, opacity: 0 }}
                animate={{ top: "calc(100% - 12px)", opacity: [0, 1, 1, 0] }}
                transition={{ duration: 0.8, ease: [0.45, 0, 0.25, 1] }}
              />
            )}
            {[0, 50, 100].map((top, i) => (
              <span
                key={top}
                className={`absolute left-1/2 h-[7px] w-[7px] -translate-x-1/2 -translate-y-1/2 ${
                  i === 1 ? "bg-violet-lit" : i === 2 ? "" : "bg-faint"
                }`}
                style={{
                  top: i === 0 ? 7 : i === 2 ? "calc(100% - 7px)" : "50%",
                  ...(i === 2 ? { background: color } : {}),
                }}
              />
            ))}
          </div>
          <p className="pb-2 text-muted">
            agent sends <Ghost>Bearer HYP_GHOST_STRIPE_…</Ghost>
          </p>
          <p className="pb-2 text-muted">
            hyperion checks: <span className="text-soft">{pinned ? "api.stripe.com" : "evil.attacker.io"}</span>{" "}
            {pinned ? "is pinned for this key" : "isn't pinned for this key"}
          </p>
          <AnimatePresence mode="wait" initial={false}>
            <motion.p
              key={host}
              initial={reduced ? false : { opacity: 0, x: -4 }}
              animate={{ opacity: 1, x: 0 }}
              exit={reduced ? { opacity: 1 } : { opacity: 0 }}
              transition={{ duration: 0.2, delay: reduced ? 0 : 0.45, ease: EASE_OUT }}
              className="[overflow-wrap:anywhere]"
            >
              {pinned ? (
                <span className="text-fg">
                  wire: Bearer sk_live_<Dim>••••</Dim>
                </span>
              ) : (
                <span className="text-fg">
                  wire: Bearer <Ghost>HYP_GHOST_STRIPE_…</Ghost>
                </span>
              )}
            </motion.p>
          </AnimatePresence>
        </div>

        <div
          className={`mt-3 border-t pt-2.5 font-mono text-[11.5px] transition-colors duration-300 ${
            pinned ? "border-violet-hi/30 text-violet-lit" : "border-amber/30 text-amber"
          }`}
          aria-live="polite"
        >
          {pinned ? "✓ real key swapped in, for this host only" : "× exfil blocked · attacker gets a placeholder"}
        </div>
      </div>
    </Pane>
  );
}
