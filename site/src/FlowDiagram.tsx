import { useEffect, useRef, useState, type ReactNode } from "react";
import { AnimatePresence, motion, useReducedMotion } from "motion/react";
import Scritto from "@scritto/react";
import { Mark } from "./Mark";
import {
  AMBER,
  Arrowheads,
  EASE_OUT,
  type Geo,
  ModeTabs,
  Pulse,
  TRACE,
  VIOLET,
  WireTick,
  trace,
  useAnchors,
  useInView,
  useSvgId,
} from "./circuit";

type Mode = "allow" | "freeze";
type Phase = "request" | "check" | "held" | "upstream" | "return" | "bounce" | "rest";
type Verdict = "approved" | "denied" | "timeout" | null;
type State = { mode: Mode; phase: Phase; verdict: Verdict; run: number };

const DURATION: Record<Exclude<Phase, "held">, number> = {
  request: 2100,
  check: 2100,
  upstream: 2300,
  return: 2500,
  bounce: 2100,
  rest: 2800,
};
/** How long a frozen call waits before the demo answers for you. Pinned by a click: the real timeout story. */
const HOLD_AUTO = 4200;
const HOLD_PINNED = 9000;

const SCENE = {
  allow: {
    method: "GET",
    url: "api.stripe.com/v1/charges",
    ghost: "HYP_GHOST_STRIPE_SECRET_KEY",
    cmd: "curl api.stripe.com/v1/charges",
    env: "STRIPE_SECRET_KEY",
    target: 1,
  },
  freeze: {
    method: "DELETE",
    url: "api.github.com/repos/acme/prod",
    ghost: "HYP_GHOST_GITHUB_TOKEN",
    cmd: "gh repo delete acme/prod --yes",
    env: "GH_TOKEN",
    target: 0,
  },
} as const;

const TARGETS = [
  { key: "gh", name: "GitHub", host: "api.github.com" },
  { key: "stripe", name: "Stripe", host: "api.stripe.com" },
  { key: "pg", name: "Postgres · AWS", host: "pg wire · SigV4" },
] as const;

const ANCHORS = ["agent", "proxy", "vault", "gh", "stripe", "pg"] as const;

/** A static frame for reduced motion: the whole story at once, no timers. */
const still = (mode: Mode): Phase => (mode === "allow" ? "rest" : "held");

function caption(s: State): { step: number; text: string } {
  if (s.mode === "allow") {
    switch (s.phase) {
      case "request":
        return { step: 1, text: "Claude calls Stripe holding only a placeholder key." };
      case "check":
        return { step: 2, text: "Policy allows the read. Hyperion pulls the real key from your local vault." };
      case "upstream":
        return { step: 3, text: "The real key is swapped in on the wire, for api.stripe.com and nothing else." };
      default:
        return { step: 4, text: "The reply is scrubbed on the way back. The agent was only handed the placeholder." };
    }
  }
  switch (s.phase) {
    case "request":
      return { step: 1, text: "Claude tries to delete a production repo." };
    case "held":
      return { step: 2, text: "Frozen mid-flight. Nothing leaves until you answer: approve or deny." };
    case "upstream":
      return { step: 3, text: "You approved. The real token goes to GitHub, and only GitHub." };
    case "bounce":
      return { step: 3, text: "Denied. The call bounces back to the agent as a 403." };
    default:
      if (s.verdict === "approved") return { step: 4, text: "Deleted because you said so. The reply is scrubbed on the way back." };
      if (s.verdict === "timeout") return { step: 4, text: "No answer, so it failed closed: a 403, and zero bytes sent upstream." };
      return { step: 4, text: "The agent got a 403 and stopped. GitHub never saw the request." };
  }
}

/** Everything the picture shows, derived from one state. */
function derive(s: State) {
  const freeze = s.mode === "freeze";
  const after = s.phase !== "request";
  const approved = s.verdict === "approved";
  const refused = s.verdict === "denied" || s.verdict === "timeout";
  const released = !freeze || approved;
  const upstream = released && (s.phase === "upstream" || s.phase === "return" || s.phase === "rest");
  const returned = released && (s.phase === "return" || s.phase === "rest");
  const amber = freeze && after && !approved;
  return { freeze, after, approved, refused, released, upstream, returned, amber };
}
type View = ReturnType<typeof derive> & { s: State; hold: number };

/**
 * The centerpiece: one request's whole trip through Hyperion, drawn as a live circuit.
 * Auto-cycles a host-pinned swap and a mid-flight freeze. Click a mode to pin it; while frozen, approve or deny.
 */
export function FlowDiagram() {
  const reduced = useReducedMotion() ?? false;
  const frameRef = useRef<HTMLDivElement>(null);
  const inView = useInView(frameRef, 0.2);
  const [pinned, setPinned] = useState(false);
  const [s, setS] = useState<State>({ mode: "allow", phase: "request", verdict: null, run: 0 });
  const autoDeny = useRef(true);

  // Reduced motion: hold a complete still frame of the current mode.
  useEffect(() => {
    if (reduced) setS((p) => ({ ...p, phase: still(p.mode), verdict: null }));
  }, [reduced]);

  // The timeline. One timer per phase, paused off screen.
  useEffect(() => {
    if (reduced || !inView) return;
    if (s.phase === "held") {
      const t = window.setTimeout(() => {
        if (pinned) return decide("timeout");
        decide(autoDeny.current ? "denied" : "approved");
        autoDeny.current = !autoDeny.current;
      }, pinned ? HOLD_PINNED : HOLD_AUTO);
      return () => window.clearTimeout(t);
    }
    const t = window.setTimeout(() => {
      setS((p) => {
        switch (p.phase) {
          case "request":
            return { ...p, phase: p.mode === "allow" ? "check" : "held" };
          case "check":
            return { ...p, phase: "upstream" };
          case "upstream":
            return { ...p, phase: "return" };
          case "return":
          case "bounce":
            return { ...p, phase: "rest" };
          default: {
            const mode: Mode = pinned ? p.mode : p.mode === "allow" ? "freeze" : "allow";
            return { mode, phase: "request", verdict: null, run: p.run + 1 };
          }
        }
      });
    }, DURATION[s.phase]);
    return () => window.clearTimeout(t);
    // decide only reads setS; the timer restarts when the phase does.
  }, [s.phase, s.run, inView, reduced, pinned]);

  function decide(verdict: Exclude<Verdict, null>) {
    setS((p) => {
      if (p.phase !== "held") return p;
      if (reduced) return { ...p, verdict, phase: "rest" };
      return { ...p, verdict, phase: verdict === "approved" ? "upstream" : "bounce" };
    });
  }

  function pick(mode: Mode) {
    setPinned(true);
    setS((p) => ({ mode, phase: reduced ? still(mode) : "request", verdict: null, run: p.run + 1 }));
  }

  function replay() {
    setS((p) => ({ ...p, phase: reduced ? still(p.mode) : "request", verdict: null, run: p.run + 1 }));
  }

  const v: View = { ...derive(s), s, hold: pinned ? HOLD_PINNED : HOLD_AUTO };
  const scene = SCENE[s.mode];
  const cap = caption(s);

  return (
    <figure
      ref={frameRef}
      aria-label="How a request travels through Hyperion"
      data-phase={s.phase}
      className="relative border border-border bg-surface"
    >
      {/* Top bar: mode pills + the live request on the wire */}
      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3 border-b border-border px-4 py-3 sm:px-6">
        <ModeTabs<Mode>
          label="Request type"
          value={s.mode}
          onChange={pick}
          options={[
            { id: "allow", label: "safe read · swap" },
            { id: "freeze", label: "risky write · freeze", tone: "amber" },
          ]}
        />
        <div className="flex min-w-0 flex-1 items-center gap-2.5 font-mono text-[11.5px] sm:justify-end">
          <span className="relative flex h-1.5 w-1.5 shrink-0" aria-hidden="true">
            {!reduced && (
              <span
                className={`absolute inset-0 animate-ping opacity-60 ${v.amber ? "bg-amber" : "bg-violet-lit"}`}
              />
            )}
            <span className={`relative h-1.5 w-1.5 ${v.amber ? "bg-amber" : "bg-violet-lit"}`} />
          </span>
          <span className="shrink-0 whitespace-nowrap text-muted">on the wire</span>
          <span className="min-w-0 truncate text-soft">
            <span className={v.freeze ? "text-amber" : "text-violet-lit"}>{scene.method}</span> {scene.url}
            <span className="hidden text-muted xl:inline"> · Bearer </span>
            <span className="hidden text-violet-hi xl:inline">{scene.ghost}</span>
          </span>
        </div>
      </div>

      <div className="px-4 py-6 sm:px-6 sm:py-8 lg:px-7 lg:pt-10 lg:pb-6">
        <Circuit v={v} reduced={reduced} onDecide={decide} />
        <Stack v={v} reduced={reduced} onDecide={decide} />
      </div>

      {/* Caption strip: the plain-language version of what the circuit is doing */}
      <figcaption className="flex items-center gap-4 border-t border-border px-4 py-3.5 sm:px-6">
        <span className="shrink-0 font-mono text-[11px] tracking-[0.08em] text-muted tabular-nums">
          <Scritto value={`0${cap.step}`} trend={1} respectMotionPreference /> / 04
        </span>
        <span className="h-3 w-px shrink-0 bg-border-strong" aria-hidden="true" />
        <span className="relative min-h-[1.5em] min-w-0 flex-1 text-[14px] leading-[1.5] text-soft">
          <AnimatePresence mode="wait" initial={false}>
            <motion.span
              key={cap.text}
              className="block"
              initial={reduced ? false : { opacity: 0, y: 4 }}
              animate={{ opacity: 1, y: 0 }}
              exit={reduced ? { opacity: 1 } : { opacity: 0, y: -4 }}
              transition={{ duration: 0.22, ease: EASE_OUT }}
            >
              {cap.text}
            </motion.span>
          </AnimatePresence>
        </span>
        {s.phase === "rest" && (reduced ? s.mode === "freeze" : pinned) && (
          <button type="button" onClick={replay} className="btn-quiet shrink-0 px-2.5 py-1 text-[11.5px]">
            ↻ replay
          </button>
        )}
      </figcaption>
    </figure>
  );
}

/* ───────────────────────── desktop: routed circuit ───────────────────────── */

function Circuit({ v, reduced, onDecide }: { v: View; reduced: boolean; onDecide: (d: "approved" | "denied") => void }) {
  const { boxRef, register, geo } = useAnchors(ANCHORS);
  const id = useSvgId();
  const { s } = v;
  const target = SCENE[s.mode].target;

  return (
    <div
      ref={boxRef}
      className="relative hidden lg:grid lg:grid-cols-[minmax(11.5rem,1fr)_minmax(9.5rem,0.8fr)_minmax(14.5rem,1.1fr)_minmax(9.5rem,0.8fr)_minmax(11rem,0.95fr)] lg:pb-[60px]"
    >
      {geo && <Traces geo={geo} v={v} reduced={reduced} id={id} target={target} />}

      <div ref={register.agent} className="relative z-10 col-start-1 row-start-1 self-center">
        <AgentNode v={v} />
      </div>
      <div ref={register.proxy} className="relative z-10 col-start-3 row-start-1 self-center">
        <ProxyNode v={v} />
      </div>
      <div className="relative z-10 col-start-5 row-start-1 grid gap-3 self-center">
        {TARGETS.map((t, i) => (
          <div key={t.key} ref={register[t.key]}>
            <TargetNode v={v} index={i} target={target} />
          </div>
        ))}
      </div>
      <div ref={register.vault} className="relative z-10 col-start-3 row-start-2 mt-[60px]">
        <VaultNode v={v} reduced={reduced} onDecide={onDecide} />
      </div>
    </div>
  );
}

function Traces({
  geo,
  v,
  reduced,
  id,
  target,
}: {
  geo: Geo<(typeof ANCHORS)[number]>;
  v: View;
  reduced: boolean;
  id: string;
  target: number;
}) {
  const { r } = geo;
  const { s } = v;
  const A = r.agent;
  const P = r.proxy;
  const V = r.vault;
  const tg = [r.gh, r.stripe, r.pg] as const;
  const T = tg[target] ?? r.stripe;
  const y = P.cy;
  const plate = 6; // the proxy's offset back-plate
  const busX = r.gh.x - 22;
  const lane = Math.max(V.b, A.b, r.pg.b) + 30;

  const w1 = trace([
    [A.r, y],
    [P.x, y],
  ]);
  const riser = trace([
    [V.cx, V.y],
    [V.cx, P.b + plate + 1],
  ]);
  const trunk = trace([
    [P.r + plate, y],
    [busX, y],
  ]);
  const toTarget = trace([
    [P.r + plate, y],
    [busX, y],
    [busX, T.cy],
    [T.x, T.cy],
  ]);
  const ret = trace([
    [r.gh.cx, r.pg.b],
    [r.gh.cx, lane],
    [A.cx, lane],
    [A.cx, A.b],
  ]);

  const k = `${s.run}-${s.mode}`;
  const vaultLive = (!v.freeze && (s.phase === "check" || v.upstream)) || (v.approved && v.upstream);
  const motionOn = !reduced;

  return (
    <>
      <svg
        className="pointer-events-none absolute inset-0 overflow-visible"
        width={geo.w}
        height={geo.h}
        viewBox={`0 0 ${geo.w} ${geo.h}`}
        aria-hidden="true"
      >
        <Arrowheads id={id} />

        {/* Resting circuit: every trace, hairline */}
        <g fill="none" stroke={TRACE} strokeWidth={1} shapeRendering="crispEdges">
          <path d={w1.d} markerEnd={`url(#${id}-rest)`} />
          <path d={trunk.d} />
          <path d={`M${busX} ${r.gh.cy} V${r.pg.cy}`} />
          {tg.map((t, i) => (
            <path key={i} d={`M${busX} ${t.cy} H${t.x}`} markerEnd={`url(#${id}-rest)`} />
          ))}
          <path d={riser.d} strokeDasharray="3 4" markerEnd={`url(#${id}-rest)`} />
          <path d={ret.d} strokeDasharray="2 5" markerEnd={`url(#${id}-rest)`} />
          {/* bus junction dots */}
          {tg.map((t, i) => (
            <rect key={`j${i}`} x={busX - 1.5} y={t.cy - 1.5} width={3} height={3} fill={TRACE} stroke="none" />
          ))}
        </g>

        {/* Lit wires: what this request has actually touched */}
        <g fill="none" strokeWidth={1.25} shapeRendering="crispEdges">
          <motion.path
            d={w1.d}
            stroke={v.amber ? AMBER : VIOLET}
            markerEnd={`url(#${id}-${v.amber ? "amber" : "violet"})`}
            initial={false}
            animate={{ opacity: v.after ? 0.9 : 0 }}
            transition={{ duration: 0.3 }}
          />
          <motion.path
            d={riser.d}
            stroke={v.amber ? AMBER : VIOLET}
            strokeDasharray="3 4"
            markerEnd={`url(#${id}-${v.amber ? "amber" : "violet"})`}
            initial={false}
            animate={{ opacity: vaultLive || (v.amber && s.phase === "held") ? 0.9 : 0 }}
            transition={{ duration: 0.3 }}
          />
          <motion.path
            d={toTarget.d}
            stroke={VIOLET}
            markerEnd={`url(#${id}-violet)`}
            initial={false}
            animate={{ opacity: v.upstream ? 0.95 : 0 }}
            transition={{ duration: 0.35 }}
          />
          <motion.path
            d={trunk.d}
            stroke={AMBER}
            strokeDasharray="4 4"
            initial={false}
            animate={{ opacity: v.amber ? 0.7 : 0 }}
            transition={{ duration: 0.3 }}
          />
          <motion.path
            d={ret.d}
            stroke={VIOLET}
            strokeDasharray="2 5"
            markerEnd={`url(#${id}-violet)`}
            initial={false}
            animate={{ opacity: v.returned ? 0.85 : 0 }}
            transition={{ duration: 0.35 }}
          />
        </g>

        {/* Signal pulses */}
        {motionOn && s.phase === "request" && <Pulse key={`w1${k}`} d={w1.d} len={w1.len} duration={1.35} />}
        {motionOn && s.phase === "bounce" && (
          <Pulse key={`b${k}`} d={w1.d} len={w1.len} color={AMBER} duration={1.3} reverse />
        )}
        {motionOn && vaultLive && (s.phase === "check" || (v.approved && s.phase === "upstream")) && (
          <Pulse key={`v${k}`} d={riser.d} len={riser.len} duration={0.95} dash={16} />
        )}
        {motionOn && s.phase === "held" && (
          <Pulse key={`h${k}`} d={riser.d} len={riser.len} color={AMBER} duration={1.2} dash={14} reverse repeat />
        )}
        {motionOn && s.phase === "upstream" && (
          <Pulse key={`u${k}`} d={toTarget.d} len={toTarget.len} duration={1.35} delay={v.approved ? 0.45 : 0} />
        )}
        {motionOn && s.phase === "return" && (
          <Pulse key={`r${k}`} d={ret.d} len={ret.len} duration={1.75} dash={40} />
        )}
      </svg>

      {/* Ticks that sit on the wires */}
      <WireTick x={(A.r + P.x) / 2} y={y} tone={!v.after ? "rest" : v.amber ? "amber" : "violet"}>
        {!v.after ? "· checking policy" : v.freeze ? "■ freeze rule hit" : "✓ policy checked"}
      </WireTick>
      <WireTick
        x={(P.r + plate + busX) / 2}
        y={y}
        tone={v.upstream ? "violet" : v.amber ? "amber" : "rest"}
      >
        {v.upstream ? "✓ real key swapped" : v.amber ? "× 0 bytes sent" : "· pinned hosts only"}
      </WireTick>
      <WireTick
        x={P.cx}
        y={lane}
        tone={v.returned ? "violet" : "rest"}
        className={v.refused ? "opacity-50" : ""}
      >
        {v.returned ? (
          <>
            ✓ reply scrubbed <span className="text-muted">·</span> [REDACTED:HYP_GHOST_*]
          </>
        ) : v.refused ? (
          "— no reply: nothing was sent"
        ) : (
          "↩ replies are scrubbed on the way back"
        )}
      </WireTick>
      <div
        className={`pointer-events-none absolute z-20 -translate-y-1/2 font-mono text-[10.5px] whitespace-nowrap transition-colors duration-300 ${
          v.amber && s.phase === "held" ? "text-amber" : vaultLive ? "text-violet-lit" : "text-muted"
        }`}
        style={{ left: V.cx + 12, top: (P.b + plate + V.y) / 2 }}
        aria-hidden="true"
      >
        {v.amber && s.phase === "held" ? "↓ asks you" : "↑ real key · memory only"}
      </div>
    </>
  );
}

/* ───────────────────────── mobile: vertical stack ───────────────────────── */

function Stack({ v, reduced, onDecide }: { v: View; reduced: boolean; onDecide: (d: "approved" | "denied") => void }) {
  const { s } = v;
  const target = SCENE[s.mode].target;
  const k = `${s.run}-${s.mode}`;
  return (
    <div className="lg:hidden">
      <AgentNode v={v} />
      <VLink
        pulseKey={s.phase === "request" ? `a${k}` : s.phase === "bounce" ? `b${k}` : null}
        reverse={s.phase === "bounce"}
        color={v.amber ? AMBER : VIOLET}
        lit={v.after}
        reduced={reduced}
        tick={
          <WireTickInline tone={!v.after ? "rest" : v.amber ? "amber" : "violet"}>
            {!v.after ? "· checking policy" : v.freeze ? "■ freeze rule hit" : "✓ policy checked"}
          </WireTickInline>
        }
      />
      <ProxyNode v={v} />
      <VLink
        dashed
        short
        pulseKey={s.phase === "check" || (v.approved && s.phase === "upstream") ? `v${k}` : null}
        reverse
        color={v.amber ? AMBER : VIOLET}
        lit={(!v.freeze && v.after) || (v.amber && s.phase === "held") || v.approved}
        reduced={reduced}
      />
      <VaultNode v={v} reduced={reduced} onDecide={onDecide} />
      <VLink
        pulseKey={s.phase === "upstream" ? `u${k}` : null}
        color={VIOLET}
        lit={v.upstream}
        reduced={reduced}
        tick={
          <WireTickInline tone={v.upstream ? "violet" : v.amber ? "amber" : "rest"}>
            {v.upstream ? "✓ real key swapped" : v.amber ? "× 0 bytes sent" : "· pinned hosts only"}
          </WireTickInline>
        }
      />
      <div className="grid gap-2">
        {TARGETS.map((t, i) => (
          <TargetNode key={t.key} v={v} index={i} target={target} />
        ))}
      </div>
      <div className="mt-4 flex justify-center">
        <WireTickInline tone={v.returned ? "violet" : "rest"}>
          {v.returned ? "↩ reply scrubbed · [REDACTED:HYP_GHOST_*]" : v.refused ? "— no reply: nothing sent" : "↩ replies scrubbed on the way back"}
        </WireTickInline>
      </div>
    </div>
  );
}

function WireTickInline({ tone, children }: { tone: "violet" | "amber" | "rest"; children: ReactNode }) {
  const toneCls =
    tone === "violet"
      ? "border-violet-hi/60 text-violet-lit"
      : tone === "amber"
        ? "border-amber/60 text-amber"
        : "border-border-strong text-muted";
  return (
    <span
      className={`relative z-10 border bg-surface px-2 py-[3px] font-mono text-[10.5px] leading-none whitespace-nowrap transition-colors duration-300 ${toneCls}`}
    >
      {children}
    </span>
  );
}

function VLink({
  pulseKey,
  reverse = false,
  color,
  lit,
  dashed = false,
  short = false,
  reduced,
  tick,
}: {
  pulseKey: string | null;
  reverse?: boolean;
  color: string;
  lit: boolean;
  dashed?: boolean;
  short?: boolean;
  reduced: boolean;
  tick?: ReactNode;
}) {
  const h = short ? 28 : 52;
  return (
    <div className="relative flex items-center justify-center" style={{ height: h }} aria-hidden="true">
      <span
        className="absolute top-0 left-1/2 h-full w-0 border-l transition-colors duration-300"
        style={{ borderColor: lit ? color : TRACE, borderLeftStyle: dashed ? "dashed" : "solid" }}
      />
      {!reduced && pulseKey && (
        <motion.span
          key={pulseKey}
          className="absolute left-1/2 -ml-px w-[2px]"
          style={{ height: 14, background: color, boxShadow: `0 0 8px ${color}` }}
          initial={{ top: reverse ? h - 14 : 0, opacity: 0 }}
          animate={{ top: reverse ? 0 : h - 14, opacity: [0, 1, 1, 0] }}
          transition={{ duration: 0.75, ease: [0.45, 0, 0.25, 1] }}
        />
      )}
      {tick}
    </div>
  );
}

/* ───────────────────────── nodes ───────────────────────── */

function NodeHead({ left, right }: { left: ReactNode; right?: ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-2 border-b border-border px-3 py-2 font-mono text-[10.5px] tracking-[0.08em] text-muted uppercase">
      <span className="text-soft">{left}</span>
      {right}
    </div>
  );
}

function AgentNode({ v }: { v: View }) {
  const { s } = v;
  const scene = SCENE[s.mode];
  const done = s.phase === "rest";
  const result = !done
    ? s.phase === "return"
      ? { tone: "text-violet-lit", text: "← receiving…" }
      : s.phase === "bounce"
        ? { tone: "text-amber", text: "← bouncing back…" }
        : { tone: "text-muted", text: "… waiting on reply" }
    : v.refused
      ? { tone: "text-amber", text: s.verdict === "timeout" ? "← 403 · no answer, failed closed" : "← 403 · denied by you" }
      : { tone: "text-violet-lit", text: v.freeze ? "← 204 · approved by you" : "← 200 OK · scrubbed" };

  return (
    <div
      className={`border bg-bg transition-[border-color,box-shadow] duration-300 ${
        s.phase === "request"
          ? "border-violet-hi/60 shadow-[0_0_28px_rgb(155_126_255/0.12)]"
          : s.phase === "bounce"
            ? "border-amber/60 shadow-[0_0_28px_rgb(245_185_66/0.12)]"
            : "border-border-strong"
      }`}
    >
      <NodeHead left="agent" right={<span className="text-violet-hi normal-case tracking-normal">hyp --strict</span>} />
      <div className="px-3 py-3 font-mono text-[11.5px] leading-[1.65] [overflow-wrap:anywhere]">
        <p className="text-muted">claude code</p>
        <p className="text-fg">
          <span className="text-muted">$ </span>
          {scene.cmd}
        </p>
        <p className="mt-2 text-muted">
          {scene.env}=
          <br />
          <span className="text-violet-hi">{scene.ghost}</span>
        </p>
      </div>
      <div className={`border-t border-border px-3 py-2 font-mono text-[11px] transition-colors duration-300 ${result.tone}`}>
        {result.text}
      </div>
    </div>
  );
}

function ProxyNode({ v }: { v: View }) {
  const { s } = v;
  const badge = !v.after
    ? "LISTENING"
    : !v.freeze
      ? "ALLOW"
      : s.verdict === "approved"
        ? "RELEASED"
        : s.verdict === "timeout"
          ? "TIMED OUT"
          : s.verdict === "denied"
            ? "DENIED"
            : "FROZEN";
  const rows = [
    { k: "pin", text: "real key → its own host only", on: (!v.freeze && (s.phase === "check" || s.phase === "upstream")) || (v.approved && s.phase === "upstream") },
    { k: "freeze", text: "risky writes held for you", on: v.freeze && (s.phase === "held" || s.phase === "bounce") },
    { k: "scrub", text: "replies scrubbed of secrets", on: s.phase === "return" },
  ];
  return (
    <div className="relative">
      {/* back plate: gives the focal node physical lift */}
      <div
        aria-hidden="true"
        className={`absolute inset-0 translate-x-1.5 translate-y-1.5 border transition-colors duration-500 ${
          v.amber ? "border-amber/45 bg-amber/[0.06]" : "border-violet-hi/45 bg-violet/[0.08]"
        }`}
      />
      <motion.div
        className="relative border"
        initial={false}
        animate={{
          backgroundColor: v.amber ? AMBER : VIOLET,
          borderColor: v.amber ? AMBER : VIOLET,
          boxShadow: v.amber
            ? "0 0 0 1px rgb(245 185 66 / 0.25), 0 0 42px rgb(245 185 66 / 0.30)"
            : "0 0 0 1px rgb(155 126 255 / 0.25), 0 0 42px rgb(155 126 255 / 0.28)",
        }}
        transition={{ duration: 0.45, ease: EASE_OUT }}
      >
        <div className="flex items-center justify-between gap-3 border-b border-[#09090b]/15 px-3.5 py-2.5 text-[#09090b]">
          <span className="inline-flex items-center gap-2 font-mono text-[13px] font-semibold tracking-[-0.01em]">
            <Mark size={16} tone="dark" />
            Hyperion proxy
          </span>
          <span className="border border-[#09090b]/30 px-1.5 py-[2px] font-mono text-[9.5px] font-semibold tracking-[0.08em]">
            <Scritto value={badge} respectMotionPreference />
          </span>
        </div>
        <ul className="px-3.5 py-2.5 font-mono text-[11px] leading-[1.75] text-[#09090b]">
          {rows.map((r) => (
            <li
              key={r.k}
              className={`flex items-center gap-2 transition-opacity duration-300 ${r.on ? "opacity-100 font-semibold" : "opacity-60"}`}
            >
              <span className={`h-[5px] w-[5px] shrink-0 ${r.on ? "bg-[#09090b]" : "border border-[#09090b]/60"}`} />
              {r.text}
            </li>
          ))}
        </ul>
        <div className="border-t border-[#09090b]/15 px-3.5 py-1.5 font-mono text-[10px] text-[#09090b]/65">127.0.0.1 · your machine</div>
      </motion.div>
    </div>
  );
}

function VaultNode({
  v,
  reduced,
  onDecide,
}: {
  v: View;
  reduced: boolean;
  onDecide: (d: "approved" | "denied") => void;
}) {
  const { s } = v;
  const held = s.phase === "held";
  return (
    <div
      className={`border bg-bg transition-[border-color,box-shadow] duration-300 ${
        held ? "border-amber/70 shadow-[0_0_30px_rgb(245_185_66/0.14)]" : "border-border-strong"
      }`}
    >
      <NodeHead
        left={
          <span className="inline-flex items-center gap-2">
            <LockGlyph />
            local vault &amp; gate
          </span>
        }
        right={<span className="text-muted normal-case tracking-normal">~/.hyperion</span>}
      />
      <div className="px-3 py-2.5 font-mono text-[11px] leading-[1.6]">
        <p className="text-muted">
          <span className="text-soft">vault.enc</span> · encrypted at rest
        </p>
      </div>
      <div className="min-h-[86px] border-t border-border px-3 py-2.5 font-mono text-[11px] leading-[1.6]" aria-live="polite">
        {!v.freeze ? (
          <p className="text-muted">
            <span className="text-violet-lit">gate idle</span> · reads pass, no prompt
          </p>
        ) : held ? (
          <div>
            <p className="text-amber">
              ‖ held: <span className="text-fg">DELETE /repos/acme/prod</span>
            </p>
            <div className="mt-2 flex items-center gap-2">
              <button
                type="button"
                onClick={() => onDecide("approved")}
                className="cursor-pointer border border-border-strong px-2 py-[3px] text-soft transition-colors hover:border-violet-hi/70 hover:text-fg"
              >
                <span className="text-violet-lit">[a]</span> approve
              </button>
              <button
                type="button"
                onClick={() => onDecide("denied")}
                className="cursor-pointer border border-border-strong px-2 py-[3px] text-soft transition-colors hover:border-amber/70 hover:text-fg"
              >
                <span className="text-amber">[d]</span> deny
              </button>
            </div>
            {!reduced && (
              <div className="mt-2.5 h-[2px] w-full bg-border">
                <motion.div
                  key={`${s.run}`}
                  className="h-[2px] origin-left bg-amber"
                  initial={{ scaleX: 1 }}
                  animate={{ scaleX: 0 }}
                  transition={{ duration: v.hold / 1000, ease: "linear" }}
                />
              </div>
            )}
          </div>
        ) : s.phase === "request" ? (
          <p className="text-muted">gate armed · watching for risky writes</p>
        ) : v.approved ? (
          <p className="text-violet-lit">✓ approved by you · released</p>
        ) : (
          <p className="text-amber">
            × {s.verdict === "timeout" ? "no answer · denied (fails closed)" : "denied by you · agent gets a 403"}
          </p>
        )}
      </div>
    </div>
  );
}

function TargetNode({ v, index, target }: { v: View; index: number; target: number }) {
  const t = TARGETS[index];
  if (!t) return null;
  const mine = index === target;
  const hit = mine && v.upstream;
  const blocked = mine && v.amber;
  return (
    <div
      className={`border bg-bg px-3 py-2 font-mono transition-[border-color,box-shadow] duration-300 ${
        hit
          ? "border-violet-hi/80 shadow-[0_0_24px_rgb(155_126_255/0.16)]"
          : blocked
            ? "border-dashed border-amber/50"
            : "border-border-strong"
      }`}
    >
      <div className="flex items-center justify-between gap-2">
        <span className={`truncate text-[12.5px] ${blocked ? "text-muted" : "text-fg"}`}>{t.name}</span>
        <span
          className={`h-[6px] w-[6px] shrink-0 transition-colors duration-300 ${
            hit ? "bg-violet-lit shadow-[0_0_8px_#9b7eff]" : blocked ? "bg-amber" : "bg-faint"
          }`}
        />
      </div>
      <div
        className={`mt-0.5 truncate text-[10.5px] transition-colors duration-300 ${
          hit ? "text-violet-lit" : blocked ? "text-amber" : "text-muted"
        }`}
      >
        {hit ? (v.freeze ? "204 · real token, this host only" : "200 · real key, this host only") : blocked ? "never reached · 0 bytes" : t.host}
      </div>
    </div>
  );
}

function LockGlyph() {
  return (
    <svg width="9" height="11" viewBox="0 0 9 11" aria-hidden="true" className="shrink-0">
      <path d="M2 5V3.2a2.5 2.5 0 0 1 5 0V5" fill="none" stroke="currentColor" strokeWidth="1.2" />
      <rect x="0.5" y="5" width="8" height="5.5" fill="currentColor" />
    </svg>
  );
}
