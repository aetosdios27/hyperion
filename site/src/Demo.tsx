import { Fragment, useEffect, useReducer, useRef } from "react";
import { AnimatePresence, motion, useReducedMotion } from "motion/react";
import NumberFlow from "@number-flow/react";
import { Button } from "@/components/ui/button";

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

function TermLine({ line, rise }: { line: Line; rise: number }) {
  return (
    <motion.div
      initial={{ opacity: 0, y: rise }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.18, ease: EASE_OUT }}
      className="min-h-[1.7em] -indent-[2ch] pl-[2ch] break-words whitespace-pre-wrap"
    >
      {line.map((segment, i) => (
        <span key={i} className={segment.tone && TONE[segment.tone]}>
          {breakAfterSlashes(segment.text)}
        </span>
      ))}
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

  return (
    <figure>
      <div ref={windowRef} className="overflow-hidden rounded-xl bg-bg shadow-(--window-shadow)">
        <div className="grid h-10 grid-cols-[1fr_auto_1fr] items-center border-b border-border px-4">
          <span className="flex gap-1.5" aria-hidden="true">
            <i className="size-2.5 rounded-full bg-fg/12" />
            <i className="size-2.5 rounded-full bg-fg/12" />
            <i className="size-2.5 rounded-full bg-fg/12" />
          </span>
          <span className="font-mono text-xs whitespace-pre text-muted">~/acme  hyperion run</span>
        </div>
        <div className="relative min-h-[524px] px-4 py-4 font-mono text-[13px] leading-[1.7] sm:min-h-[412px] sm:px-5">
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
          <AnimatePresence>
            {state.phase === "awaiting" && (
              <motion.div
                key="drawer"
                initial={{ opacity: 0, y: reduce ? 0 : 8 }}
                animate={{ opacity: 1, y: 0, transition: { duration: 0.22, ease: EASE_OUT } }}
                exit={{ opacity: 0, transition: { duration: 0.15, ease: EASE_OUT } }}
                className="bg-raised absolute inset-x-0 bottom-0 border-t border-border px-4 pt-3 pb-4 sm:px-5"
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
        </div>
      </div>
      <figcaption className="mt-2 flex h-9 items-center gap-4 text-[13px] text-muted">
        Press A to approve or D to deny.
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
