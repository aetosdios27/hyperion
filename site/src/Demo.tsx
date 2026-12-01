import { Fragment, useEffect, useReducer, useRef } from "react";
import { AnimatePresence, motion, useReducedMotion } from "motion/react";
import NumberFlow from "@number-flow/react";
import { Button } from "@/components/ui/button";
import { Dither } from "./Dither";
import { Mark } from "./Mark";

// A line is a list of segments; a tone picks the segment's colour class.
type Tone = "dim" | "ok" | "deny" | "paused" | "ghost" | "strong";
type Segment = { readonly text: string; readonly tone?: Tone };
type Line = readonly Segment[];

const INTRO: readonly Line[] = [
  [{ text: "$ ", tone: "dim" }, { text: "hyperion run --preset stripe --env-file .env -- claude" }],
  [{ text: "  proxy 127.0.0.1:41207 · 2 placeholders · preset stripe", tone: "dim" }],
  [],
  [{ text: "> ", tone: "dim" }, { text: "refund the duplicate charge on order #4821" }],
  [{ text: "  $ echo $STRIPE_API_KEY", tone: "dim" }],
  [{ text: "  HYP_GHOST_STRIPE_API_KEY", tone: "ghost" }],
  [{ text: "  ✓ ", tone: "ok" }, { text: "GET  api.github.com/repos/acme/shop/issues/4821  " }, { text: "200", tone: "ok" }],
  [{ text: "  ‖ ", tone: "paused" }, { text: "POST api.stripe.com/v1/refunds  " }, { text: "paused", tone: "paused" }],
];

const OUTCOMES = {
  approved: [
    [{ text: "  ✓ ", tone: "ok" }, { text: "POST api.stripe.com/v1/refunds  " }, { text: "approved · 200", tone: "ok" }],
    [{ text: "  Refunded $49.00 on order #4821. The real key never left Hyperion." }],
  ],
  denied: [
    [{ text: "  ✗ ", tone: "deny" }, { text: "POST api.stripe.com/v1/refunds  " }, { text: "denied · 403", tone: "deny" }],
    [{ text: "  The agent got a 403 and stopped. Nothing reached Stripe." }],
  ],
  timedOut: [
    [{ text: "  ✗ ", tone: "deny" }, { text: "POST api.stripe.com/v1/refunds  " }, { text: "timed out · 403", tone: "deny" }],
    [{ text: "  No one answered, so Hyperion denied it. It fails closed." }],
  ],
} satisfies Record<string, readonly Line[]>;

const TONE: Record<Tone, string> = {
  dim: "text-muted",
  ok: "text-ok",
  deny: "text-deny",
  paused: "text-paused",
  ghost: "text-ghost",
  strong: "font-semibold",
};

type Outcome = keyof typeof OUTCOMES;
type Decision = Exclude<Outcome, "timedOut">;

// What Hyperion's pane says in each phase: its header status, and the held request's
// status in the feed.
const HELD: Segment = { text: "paused", tone: "paused" };
const VERDICT: Record<State["phase"], { status: Segment; held: Segment }> = {
  idle: { status: { text: "watching" }, held: HELD },
  intro: { status: { text: "watching" }, held: HELD },
  awaiting: { status: { text: "1 paused", tone: "paused" }, held: HELD },
  approved: { status: { text: "1 approved" }, held: { text: "approved", tone: "ok" } },
  denied: { status: { text: "1 denied" }, held: { text: "denied", tone: "deny" } },
  timedOut: { status: { text: "1 timed out" }, held: { text: "timed out", tone: "deny" } },
};

// The agent's requests as Hyperion's feed lists them. Each row appears with its terminal
// line; the held request takes its status from the phase.
const FEED: readonly { line: number; method: string; path: string; status?: Segment }[] = [
  { line: 6, method: "GET", path: "api.github.com/…/issues/4821", status: { text: "200", tone: "ok" } },
  { line: 7, method: "POST", path: "api.stripe.com/v1/refunds" },
];

type State =
  | { readonly phase: "idle" }
  | { readonly phase: "intro"; readonly shown: number }
  | { readonly phase: "awaiting"; readonly remaining: number }
  | { readonly phase: Outcome; readonly shown: number };

type Action =
  | { readonly type: "start" }
  | { readonly type: "reveal" }
  | { readonly type: "tick" }
  | { readonly type: "decide"; readonly outcome: Decision }
  | { readonly type: "replay" };

const TIMEOUT_S = 30;
const STAGGER_MS = 110;
const KEY_DECISION: Partial<Record<string, Decision>> = { a: "approved", d: "denied" };
const EASE_OUT = [0.23, 1, 0.32, 1] as const;

const isOutcome = (state: State): state is Extract<State, { phase: Outcome }> => state.phase in OUTCOMES;

function reducer(state: State, action: Action): State {
  switch (action.type) {
    case "start":
      return state.phase === "idle" ? { phase: "intro", shown: 0 } : state;
    case "reveal":
      if (state.phase === "intro") {
        return state.shown < INTRO.length
          ? { phase: "intro", shown: state.shown + 1 }
          : { phase: "awaiting", remaining: TIMEOUT_S };
      }
      if (isOutcome(state) && state.shown < OUTCOMES[state.phase].length) {
        return { phase: state.phase, shown: state.shown + 1 };
      }
      return state;
    case "tick":
      if (state.phase !== "awaiting") return state;
      return state.remaining > 0 ? { phase: "awaiting", remaining: state.remaining - 1 } : { phase: "timedOut", shown: 0 };
    case "decide":
      return state.phase === "awaiting" ? { phase: action.outcome, shown: 0 } : state;
    case "replay":
      return isOutcome(state) ? { phase: "intro", shown: 0 } : state;
  }
}

// The next timed step for a state, if any. Every timer the demo runs comes from here.
function nextStep(state: State, stagger: number): { delay: number; action: Action } | null {
  switch (state.phase) {
    case "idle":
      return null;
    case "intro":
      return { delay: stagger, action: { type: "reveal" } };
    case "awaiting":
      // Hold 0:00 just long enough to read before the request is denied.
      return { delay: state.remaining > 0 ? 1000 : 300, action: { type: "tick" } };
    default:
      return state.shown < OUTCOMES[state.phase].length ? { delay: stagger, action: { type: "reveal" } } : null;
  }
}

function isTyping(target: EventTarget | null): boolean {
  return target instanceof HTMLElement && (target.isContentEditable || target.matches("input, textarea, select"));
}

// On narrow screens a long path wraps after a slash, not in the middle of a number.
function breakAfterSlashes(text: string) {
  return text.split("/").map((part, i, parts) => (
    <Fragment key={i}>
      {part}
      {i < parts.length - 1 && (
        <>
          /<wbr />
        </>
      )}
    </Fragment>
  ));
}

const LINE = "min-h-[1.7em] -indent-[2ch] pl-[2ch] break-words whitespace-pre-wrap";

function Segments({ line }: { line: Line }) {
  return line.map((segment, i) => (
    <span key={i} className={segment.tone && TONE[segment.tone]}>
      {breakAfterSlashes(segment.text)}
    </span>
  ));
}

function TermLine({ line, rise }: { line: Line; rise: number }) {
  return (
    <motion.div
      initial={{ opacity: 0, y: rise }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.18, ease: EASE_OUT }}
      className={LINE}
    >
      <Segments line={line} />
    </motion.div>
  );
}

export function Demo() {
  const [state, dispatch] = useReducer(reducer, { phase: "idle" });
  const reduce = useReducedMotion() ?? false;
  const windowRef = useRef<HTMLDivElement>(null);
  const stagger = reduce ? 0 : STAGGER_MS;
  const rise = reduce ? 0 : 4;

  useEffect(() => {
    const el = windowRef.current;
    if (!el) return;
    const io = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          io.disconnect();
          dispatch({ type: "start" });
        }
      },
      { threshold: 0.4 },
    );
    io.observe(el);
    return () => io.disconnect();
  }, []);

  useEffect(() => {
    const step = nextStep(state, stagger);
    if (!step) return;
    const id = setTimeout(() => dispatch(step.action), step.delay);
    return () => clearTimeout(id);
  }, [state, stagger]);

  const awaiting = state.phase === "awaiting";
  useEffect(() => {
    if (!awaiting) return;
    function onKey(e: KeyboardEvent) {
      if (e.repeat || e.altKey || e.ctrlKey || e.metaKey || e.shiftKey || isTyping(e.target)) return;
      const outcome = KEY_DECISION[e.key.toLowerCase()];
      if (outcome) dispatch({ type: "decide", outcome });
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [awaiting]);

  const introShown = state.phase === "idle" ? 0 : state.phase === "intro" ? state.shown : INTRO.length;
  const outcome = isOutcome(state) ? { lines: OUTCOMES[state.phase].slice(0, state.shown), done: state.shown === OUTCOMES[state.phase].length } : null;
  const verdict = VERDICT[state.phase];

  return (
    <figure>
      <div className="px-4 sm:px-6">
        <div
          ref={windowRef}
          className="bg-window mx-auto max-w-[1200px] overflow-hidden rounded-[20px] border border-border shadow-(--window-shadow)"
        >
          <div className="grid h-10 grid-cols-[1fr_auto_1fr] items-center border-b border-border px-4">
            <span className="flex gap-1.5" aria-hidden="true">
              <i className="size-2.5 rounded-full bg-fg/12" />
              <i className="size-2.5 rounded-full bg-fg/12" />
              <i className="size-2.5 rounded-full bg-fg/12" />
            </span>
            <span className="font-mono text-xs whitespace-pre text-muted">acme · claude · hyperion run</span>
          </div>
          <div className="grid lg:grid-cols-[58%_42%]">
            <div
              role="group"
              aria-label="The agent's session"
              className="grid px-4 py-4 font-mono text-[13px] leading-[1.7] sm:px-5"
            >
              {/* Invisible copies of every finished session, stacked in one cell, hold the
                  terminal at its tallest state's height at any width. */}
              {Object.values(OUTCOMES).map((lines, i) => (
                <div key={i} aria-hidden="true" className="invisible col-start-1 row-start-1">
                  {[...INTRO, ...lines].map((line, j) => (
                    <div key={j} className={LINE}>
                      <Segments line={line} />
                    </div>
                  ))}
                </div>
              ))}
              <div className="col-start-1 row-start-1">
                <div>
                  {INTRO.slice(0, introShown).map((line, i) => (
                    <TermLine key={i} line={line} rise={rise} />
                  ))}
                </div>
                <div aria-live="polite">
                  {outcome?.lines.map((line, i) => (
                    <TermLine key={i} line={line} rise={rise} />
                  ))}
                </div>
              </div>
            </div>
            <div
              role="group"
              aria-label="Hyperion"
              className="relative h-[520px] overflow-hidden border-t border-border lg:h-[580px] lg:border-t-0 lg:border-l"
            >
              <Dither />
              <div className="relative flex h-11 items-center justify-between border-b border-border px-4 text-[13px] sm:px-5">
                <span className="flex items-center gap-2 font-medium">
                  <Mark size={14} />
                  hyperion
                </span>
                <span className={verdict.status.tone ? TONE[verdict.status.tone] : "text-muted"}>{verdict.status.text}</span>
              </div>
              <div className="relative px-4 sm:px-5">
                <AnimatePresence>
                  {state.phase === "awaiting" && (
                    <motion.div
                      key="card"
                      initial={{ opacity: 0, y: reduce ? 0 : 8 }}
                      animate={{ opacity: 1, y: 0, transition: { duration: 0.22, ease: EASE_OUT } }}
                      exit={{ opacity: 0, transition: { duration: 0.15, ease: EASE_OUT } }}
                      className="bg-code mt-4 rounded-xl border border-border px-4 pt-3 pb-4 font-mono text-[13px] leading-[1.7] sm:mt-5"
                    >
                      <div className="flex items-center justify-between">
                        <span className="text-paused">Request paused</span>
                        <NumberFlow
                          value={state.remaining}
                          prefix="0:"
                          format={{ minimumIntegerDigits: 2 }}
                          digits={{ 1: { max: 5 } }}
                          trend={-1}
                          transformTiming={{ duration: 250, easing: "cubic-bezier(0.23, 1, 0.32, 1)" }}
                          opacityTiming={{ duration: 150, easing: "cubic-bezier(0.23, 1, 0.32, 1)" }}
                          className="text-muted tabular-nums"
                        />
                      </div>
                      <div className="mt-1">POST api.stripe.com/v1/refunds</div>
                      <div className="whitespace-pre-wrap text-muted">amount=4900  charge=ch_3PxK…9fQ</div>
                      <div className="break-words text-ghost">STRIPE_API_KEY → HYP_GHOST_STRIPE_API_KEY</div>
                      <div className="mt-3 flex gap-2 font-sans">
                        <Button variant="outline" onClick={() => dispatch({ type: "decide", outcome: "approved" })}>
                          Approve <Keycap>A</Keycap>
                        </Button>
                        <Button variant="outline" onClick={() => dispatch({ type: "decide", outcome: "denied" })}>
                          Deny <Keycap>D</Keycap>
                        </Button>
                      </div>
                    </motion.div>
                  )}
                </AnimatePresence>
                <motion.ol
                  layout={reduce ? false : "position"}
                  transition={{ duration: 0.22, ease: EASE_OUT }}
                  aria-label="Requests"
                  className="mt-4 font-mono text-[12px] sm:mt-5"
                >
                  {FEED.filter((row) => introShown > row.line).map((row) => {
                    const status = row.status ?? verdict.held;
                    return (
                      <motion.li
                        key={row.path}
                        initial={{ opacity: 0, y: rise }}
                        animate={{ opacity: 1, y: 0 }}
                        transition={{ duration: 0.18, ease: EASE_OUT }}
                        className="flex h-8 items-center gap-3 border-b border-border"
                      >
                        <span className="w-[4ch] text-muted">{row.method}</span>
                        <span className="min-w-0 flex-1 truncate">{row.path}</span>
                        <span className={status.tone && TONE[status.tone]}>{status.text}</span>
                      </motion.li>
                    );
                  })}
                </motion.ol>
              </div>
            </div>
          </div>
        </div>
      </div>
      <figcaption className="wrap mt-3 flex min-h-9 flex-wrap items-center gap-x-4 text-[13px] text-muted">
        Press A to approve or D to deny. Everything here runs in your browser.
        {outcome?.done && (
          <motion.span initial={{ opacity: 0 }} animate={{ opacity: 1 }} transition={{ duration: 0.18, ease: EASE_OUT }}>
            <Button variant="text" className="px-0 text-[13px]" onClick={() => dispatch({ type: "replay" })}>
              Replay
            </Button>
          </motion.span>
        )}
      </figcaption>
    </figure>
  );
}

function Keycap({ children }: { children: string }) {
  return (
    <kbd className="inline-grid size-[18px] place-items-center rounded-[4px] border border-border text-[11px] leading-none text-muted">
      {children}
    </kbd>
  );
}
