import { Fragment, useEffect, useReducer, useRef, useState } from "react";
import { AnimatePresence, motion, useReducedMotion } from "motion/react";
import NumberFlow from "@number-flow/react";
import Scritto from "@scritto/react";
import { Mark } from "./Mark";

// A line is a list of segments; a tone picks the segment's colour class.
type Tone = "dim" | "ghost" | "held" | "ok" | "deny" | "strong";
type Segment = { readonly text: string; readonly tone?: Tone };
type Line = readonly Segment[];

const TONE: Record<Tone, string> = {
  dim: "text-muted",
  ghost: "text-violet-hi",
  held: "text-violet-hi",
  ok: "text-fg",
  deny: "text-soft line-through decoration-faint",
  strong: "font-medium text-fg",
};

type Decision = "approved" | "denied" | "edited";
type Outcome = Decision | "timedOut";

type Scenario = {
  readonly id: string;
  readonly tab: string;
  readonly kind: string;
  readonly title: string;
  readonly intro: readonly Line[];
  /** The agent's requests as Hyperion's feed lists them; each appears with its terminal line. */
  readonly feed: readonly { line: number; method: string; target: string }[];
  /** What the agent holds versus what goes upstream. */
  readonly wire: readonly { label: string; value: string; tone?: Tone }[];
  readonly held: { method: string; target: string; detail: string };
  /** HTTP requests can be edited before they're sent; SQL statements can't. */
  readonly edit?: { method: string; target: string; body: string };
  readonly outcomes: Partial<Record<Outcome, readonly Line[]>>;
};

const SCENARIOS: readonly Scenario[] = [
  {
    id: "github",
    tab: "gh repo delete",
    kind: "http",
    title: "acme · hyp claude",
    intro: [
      [{ text: "$ ", tone: "dim" }, { text: "hyp claude" }],
      [{ text: "  ./.env → session-only vault · ghosts injected · file not modified", tone: "dim" }],
      [],
      [{ text: "> ", tone: "dim" }, { text: "clean up acme/prod, nobody uses it anymore" }],
      [{ text: "  $ echo $GH_TOKEN", tone: "dim" }],
      [{ text: "  HYP_GHOST_GITHUB_TOKEN", tone: "ghost" }],
      [{ text: "  $ gh repo delete acme/prod --yes", tone: "dim" }],
      [{ text: "  ‖ ", tone: "held" }, { text: "DELETE api.github.com/repos/acme/prod  " }, { text: "frozen", tone: "held" }],
    ],
    feed: [{ line: 7, method: "DELETE", target: "api.github.com/repos/acme/prod" }],
    wire: [
      { label: "agent sent", value: "Authorization: Bearer HYP_GHOST_GITHUB_TOKEN", tone: "ghost" },
      { label: "on the wire", value: "Authorization: Bearer ghp_•••• (from the vault)", tone: "strong" },
      { label: "pinned to", value: "GitHub's hosts only" },
      { label: "replies", value: "echoes → [REDACTED:HYP_GHOST_GITHUB_TOKEN]", tone: "ghost" },
    ],
    held: { method: "DELETE", target: "api.github.com/repos/acme/prod", detail: "matched preset-github-deletes" },
    outcomes: {
      approved: [
        [{ text: "  ✓ ", tone: "ok" }, { text: "DELETE api.github.com/repos/acme/prod  " }, { text: "approved", tone: "strong" }],
        [{ text: "  Gone, because you said so. The real token went to GitHub only." }],
      ],
      denied: [
        [{ text: "  ✗ ", tone: "dim" }, { text: "403 request denied by operator escalation", tone: "strong" }],
        [{ text: "  The agent got a 403 and stopped. Nothing reached GitHub." }],
      ],
      timedOut: [
        [{ text: "  ✗ ", tone: "dim" }, { text: "DELETE api.github.com/repos/acme/prod  " }, { text: "timed out · denied", tone: "strong" }],
        [{ text: "  No one answered, so Hyperion denied it. It fails closed." }],
      ],
    },
  },
  {
    id: "postgres",
    tab: "DROP TABLE",
    kind: "sql",
    title: "acme · hyp claude",
    intro: [
      [{ text: "$ ", tone: "dim" }, { text: "hyp claude" }],
      [{ text: "  ghost postgres on loopback · per-run password · upstream over verified TLS", tone: "dim" }],
      [],
      [{ text: "> ", tone: "dim" }, { text: "we're done with the probe table, drop it" }],
      [{ text: '  $ psql -X "$DATABASE_URL" -c "DROP TABLE approval_probe"', tone: "dim" }],
      [{ text: "  ‖ ", tone: "held" }, { text: "FROZEN · pg-destructive-drop-table", tone: "held" }],
    ],
    feed: [{ line: 5, method: "DROP", target: "TABLE approval_probe" }],
    wire: [
      { label: "agent dials", value: "a ghost listener on 127.0.0.1", tone: "ghost" },
      { label: "on the wire", value: "your real Postgres · TLS verified", tone: "strong" },
      { label: "password", value: "random per run; the real one stays in Hyperion" },
      { label: "deny returns", value: "SQLSTATE 42501 to psql" },
    ],
    held: { method: "DROP", target: "TABLE approval_probe", detail: "matched pg-destructive-drop-table" },
    outcomes: {
      approved: [
        [{ text: "  ✓ ", tone: "ok" }, { text: "DROP TABLE approval_probe  " }, { text: "approved", tone: "strong" }],
        [{ text: "  The statement ran upstream, because you said so." }],
      ],
      denied: [
        [{ text: "  ✗ ", tone: "dim" }, { text: "ERROR:  Hyperion policy blocked this SQL", tone: "strong" }],
        [{ text: "  psql got a permission error. approval_probe still exists." }],
      ],
      timedOut: [
        [{ text: "  ✗ ", tone: "dim" }, { text: "ERROR:  Hyperion policy blocked this SQL", tone: "strong" }, { text: "  (timed out)", tone: "dim" }],
        [{ text: "  No one answered, so Hyperion denied it. The table still exists." }],
      ],
    },
  },
];

type State =
  | { readonly phase: "idle" }
  | { readonly phase: "intro"; readonly shown: number }
  | { readonly phase: "awaiting"; readonly remaining: number; readonly editing: boolean }
  | { readonly phase: Outcome; readonly shown: number };

type Action =
  | { readonly type: "start" }
  | { readonly type: "reveal" }
  | { readonly type: "tick" }
  | { readonly type: "decide"; readonly outcome: Decision }
  | { readonly type: "edit"; readonly open: boolean }
  | { readonly type: "replay" };

// Shortened for the page; Hyperion's default escalation timeout is 300 seconds.
const TIMEOUT_S = 30;
const STAGGER_MS = 140;
const EASE_OUT = [0.23, 1, 0.32, 1] as const;
// Autoplay: how long the frozen request sits before the simulated operator acts, and the pause between loops.
const AUTO_THINK_MS = 2600;
const AUTO_PRESS_MS = 520;
const AUTO_REST_MS = 3600;
const AUTO_PLAN: readonly Decision[] = ["denied", "approved", "edited"];

const isOutcome = (state: State): state is Extract<State, { phase: Outcome }> =>
  state.phase === "approved" || state.phase === "denied" || state.phase === "edited" || state.phase === "timedOut";

function outcomeLines(scenario: Scenario, outcome: Outcome): readonly Line[] {
  return scenario.outcomes[outcome] ?? [];
}

function makeReducer(scenario: Scenario) {
  return function reducer(state: State, action: Action): State {
    switch (action.type) {
      case "start":
        return state.phase === "idle" ? { phase: "intro", shown: 0 } : state;
      case "reveal":
        if (state.phase === "intro") {
          return state.shown < scenario.intro.length
            ? { phase: "intro", shown: state.shown + 1 }
            : { phase: "awaiting", remaining: TIMEOUT_S, editing: false };
        }
        if (isOutcome(state) && state.shown < outcomeLines(scenario, state.phase).length) {
          return { phase: state.phase, shown: state.shown + 1 };
        }
        return state;
      case "tick":
        if (state.phase !== "awaiting" || state.editing) return state;
        return state.remaining > 0 ? { ...state, remaining: state.remaining - 1 } : { phase: "timedOut", shown: 0 };
      case "decide":
        if (state.phase !== "awaiting") return state;
        if (action.outcome === "edited" && !scenario.edit) return state;
        return { phase: action.outcome, shown: 0 };
      case "edit":
        if (state.phase !== "awaiting" || !scenario.edit) return state;
        return { ...state, editing: action.open };
      case "replay":
        return isOutcome(state) ? { phase: "intro", shown: 0 } : state;
    }
  };
}

function nextStep(
  scenario: Scenario,
  state: State,
  stagger: number,
  frozenStill: boolean,
): { delay: number; action: Action } | null {
  switch (state.phase) {
    case "idle":
      return null;
    case "intro":
      return { delay: stagger, action: { type: "reveal" } };
    case "awaiting":
      // Reduced motion, before anyone touches it: a still frozen request, no countdown.
      if (state.editing || frozenStill) return null;
      return { delay: state.remaining > 0 ? 1000 : 300, action: { type: "tick" } };
    default:
      return state.shown < outcomeLines(scenario, state.phase).length
        ? { delay: stagger, action: { type: "reveal" } }
        : null;
  }
}

function isTyping(target: EventTarget | null): boolean {
  return target instanceof HTMLElement && (target.isContentEditable || target.matches("input, textarea, select"));
}

// On narrow screens a long path wraps after a slash, not mid-word.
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

const LINE = "min-h-[1.75em] -indent-[2ch] pl-[2ch] whitespace-pre-wrap [overflow-wrap:anywhere]";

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

function Keycap({ children }: { children: string }) {
  return (
    <kbd className="inline-grid h-[20px] min-w-[20px] place-items-center rounded-[4px] border border-current/40 px-1 font-mono text-[13px] leading-none">
      {children}
    </kbd>
  );
}

type Key = "a" | "d" | "e" | "enter";
const BTN =
  "inline-flex h-9 cursor-pointer items-center gap-2.5 rounded-md border px-3.5 font-mono text-[13px] font-medium transition-colors duration-150 ease-out";
const QUIET = "border-border-strong text-fg hover:border-white/30 hover:bg-white/4";
const PRIMARY = "border-violet-hi/60 bg-violet/16 text-fg hover:bg-violet/26";
const PRESSED = "border-violet-hi bg-violet/40 text-fg";

export function Demo() {
  // null until a tab is picked; a picked tab starts at once instead of waiting to scroll in.
  const [picked, setPicked] = useReducer((_: number | null, next: number) => next, null);
  // Autoplay until the visitor takes over with a key or a click.
  const [auto, setAuto] = useState(true);
  const active = picked ?? 0;
  const scenario = SCENARIOS[active] ?? SCENARIOS[0]!;
  return (
    <Session
      key={scenario.id}
      scenario={scenario}
      active={active}
      onPick={setPicked}
      autoStart={picked !== null}
      auto={auto}
      onTakeOver={() => setAuto(false)}
    />
  );
}

function Session({
  scenario,
  active,
  onPick,
  autoStart,
  auto,
  onTakeOver,
}: {
  scenario: Scenario;
  active: number;
  onPick: (i: number) => void;
  autoStart: boolean;
  auto: boolean;
  onTakeOver: () => void;
}) {
  const reduce = useReducedMotion() ?? false;
  // Reduced motion: open on the frozen request itself, fully drawn, and hold still.
  const [state, dispatch] = useReducer(
    makeReducer(scenario),
    reduce
      ? { phase: "awaiting", remaining: TIMEOUT_S, editing: false }
      : autoStart
        ? { phase: "intro", shown: 0 }
        : { phase: "idle" },
  );
  const [inView, setInView] = useState(false);
  // Keyboard users reaching the controls must not have them change underneath them.
  const [focused, setFocused] = useState(false);
  const [pressed, setPressed] = useState<Key | null>(null);
  const [loop, setLoop] = useState(0);
  const windowRef = useRef<HTMLDivElement>(null);
  const stagger = reduce ? 0 : STAGGER_MS;
  const rise = reduce ? 0 : 4;
  const autoplaying = auto && !reduce;

  // Track visibility: the first time the window scrolls in, start; autoplay only runs while it's on screen.
  useEffect(() => {
    const el = windowRef.current;
    if (!el) return;
    const io = new IntersectionObserver(
      (entries) => {
        const visible = entries.some((e) => e.isIntersecting);
        setInView(visible);
        if (visible) dispatch({ type: "start" });
      },
      { threshold: 0, rootMargin: "0px 0px -20% 0px" },
    );
    io.observe(el);
    return () => io.disconnect();
  }, []);

  const frozenStill = reduce && auto;
  const live = inView && !focused;
  // Focus lets the intro reach the frozen request, then holds the countdown so the controls stay put.
  const paused = autoplaying && (!inView || (focused && state.phase === "awaiting"));
  useEffect(() => {
    if (paused) return;
    const step = nextStep(scenario, state, stagger, frozenStill);
    if (!step) return;
    const id = setTimeout(() => dispatch(step.action), step.delay);
    return () => clearTimeout(id);
  }, [scenario, state, stagger, frozenStill, paused]);

  const awaiting = state.phase === "awaiting";
  const editing = state.phase === "awaiting" && state.editing;
  const outcomeDone = isOutcome(state) && state.shown === outcomeLines(scenario, state.phase).length;

  // The simulated operator: wait, "press" a key, decide; then rest and loop.
  const plan = AUTO_PLAN.filter((d) => d !== "edited" || scenario.edit);
  const planned = plan[loop % plan.length] ?? "denied";
  useEffect(() => {
    if (!autoplaying || !live) return;
    const timers: ReturnType<typeof setTimeout>[] = [];
    const later = (ms: number, fn: () => void) => timers.push(setTimeout(fn, ms));
    if (awaiting) {
      const think = editing ? 1500 : AUTO_THINK_MS;
      const key: Key = editing ? "enter" : planned === "approved" ? "a" : planned === "denied" ? "d" : "e";
      later(think, () => setPressed(key));
      later(think + AUTO_PRESS_MS, () => {
        setPressed(null);
        if (key === "e") dispatch({ type: "edit", open: true });
        else dispatch({ type: "decide", outcome: key === "enter" ? "edited" : planned });
      });
    } else if (outcomeDone) {
      later(AUTO_REST_MS, () => {
        setLoop((n) => n + 1);
        dispatch({ type: "replay" });
      });
    }
    return () => {
      timers.forEach(clearTimeout);
      setPressed(null);
    };
  }, [autoplaying, live, awaiting, editing, outcomeDone, planned]);

  // Keys act only while the demo is on screen, so A/D/E elsewhere on the page do nothing.
  useEffect(() => {
    if (!awaiting || !inView) return;
    function onKey(e: KeyboardEvent) {
      if (e.repeat || e.altKey || e.ctrlKey || e.metaKey || isTyping(e.target)) return;
      const key = e.key.toLowerCase();
      const act = (a: Action) => {
        onTakeOver();
        dispatch(a);
      };
      if (editing) {
        if (key === "enter") act({ type: "decide", outcome: "edited" });
        if (key === "escape") act({ type: "edit", open: false });
        return;
      }
      if (key === "a") act({ type: "decide", outcome: "approved" });
      if (key === "d") act({ type: "decide", outcome: "denied" });
      if (key === "e" && scenario.edit) act({ type: "edit", open: true });
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [awaiting, editing, inView, onTakeOver, scenario.edit]);

  const take = (a: Action) => {
    onTakeOver();
    dispatch(a);
  };

  const introShown = state.phase === "idle" ? 0 : state.phase === "intro" ? state.shown : scenario.intro.length;
  const outcome = isOutcome(state)
    ? { phase: state.phase, lines: outcomeLines(scenario, state.phase).slice(0, state.shown) }
    : null;
  const allOutcomes = Object.values(scenario.outcomes).filter((lines) => lines !== undefined);

  const heldStatus: Segment =
    state.phase === "approved"
      ? { text: "approved", tone: "strong" }
      : state.phase === "edited"
        ? { text: "edited", tone: "strong" }
        : state.phase === "denied"
          ? { text: "denied", tone: "strong" }
          : state.phase === "timedOut"
            ? { text: "timed out", tone: "strong" }
            : { text: "frozen", tone: "held" };
  const status = awaiting ? "1 frozen" : outcome ? `1 ${heldStatus.text}` : "watching";
  const wireShown = introShown > 5;
  const btn = (key: Key, base: string) => `${BTN} ${pressed === key ? PRESSED : base}`;

  return (
    <figure
      onFocus={() => setFocused(true)}
      onBlur={(e) => {
        if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setFocused(false);
      }}
    >
      <div className="mb-4 flex flex-wrap items-center justify-between gap-x-6 gap-y-3">
        {/* Scenario tabs. */}
        <div role="tablist" aria-label="Scenario" className="flex flex-wrap items-center gap-2 font-mono text-[13px]">
          {SCENARIOS.map((s, i) => (
            <button
              key={s.id}
              role="tab"
              type="button"
              aria-selected={i === active}
              onClick={() => onPick(i)}
              className={`inline-flex h-9 cursor-pointer items-center gap-2 rounded-md border px-3.5 transition-colors duration-150 ${
                i === active
                  ? "border-border-strong bg-raised text-fg"
                  : "border-transparent text-muted hover:text-fg"
              }`}
            >
              <span className={`tick ${i === active ? "bg-violet-hi" : ""}`} aria-hidden="true" />
              {s.tab}
              <span className="hidden text-muted sm:inline">· {s.kind}</span>
            </button>
          ))}
        </div>
        {/* The key hint, always visible. Touch screens get a tap hint instead. */}
        <p className="font-mono text-[13px] text-muted sm:hidden">
          {autoplaying ? "playing · tap a button to take over" : scenario.edit ? "your call: tap approve, deny or edit" : "your call: tap approve or deny"}
        </p>
        <p className="hidden flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[13px] text-soft sm:flex">
          <span className="text-muted">{autoplaying ? "playing · take over:" : "your call:"}</span>
          <span className="inline-flex items-center gap-1.5">
            <Keycap>A</Keycap> approve
          </span>
          <span className="inline-flex items-center gap-1.5">
            <Keycap>D</Keycap> deny
          </span>
          {scenario.edit && (
            <span className="inline-flex items-center gap-1.5">
              <Keycap>E</Keycap> edit
            </span>
          )}
        </p>
      </div>

      <div ref={windowRef} className="overflow-hidden rounded-xl border border-border-strong bg-surface">
        <div className="grid h-10 grid-cols-[1fr_auto_1fr] items-center border-b border-border px-4">
          <span className="flex gap-1.5" aria-hidden="true">
            <i className="size-2.5 rounded-full bg-white/10" />
            <i className="size-2.5 rounded-full bg-white/10" />
            <i className="size-2.5 rounded-full bg-white/10" />
          </span>
          <span className="font-mono text-[13px] whitespace-pre text-muted">{scenario.title}</span>
        </div>
        <div className="grid grid-cols-[minmax(0,1fr)] lg:grid-cols-[minmax(0,1.1fr)_minmax(0,1fr)]">
          {/* The agent's terminal. */}
          <div role="group" aria-label="The agent's session" className="grid grid-cols-[minmax(0,1fr)] bg-bg px-4 py-5 font-mono text-[13px] leading-[1.75] sm:px-6 sm:text-[13.5px]">
            {/* Invisible copies of every finished session hold the terminal at its tallest height. */}
            {allOutcomes.map((lines, i) => (
              <div key={i} aria-hidden="true" className="invisible col-start-1 row-start-1">
                {[...scenario.intro, ...lines].map((line, j) => (
                  <div key={j} className={LINE}>
                    <Segments line={line} />
                  </div>
                ))}
              </div>
            ))}
            <div className="col-start-1 row-start-1">
              <div>
                {scenario.intro.slice(0, introShown).map((line, i) => (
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

          {/* Hyperion's side. */}
          <div role="group" aria-label="Hyperion" className="relative border-t border-border lg:border-t-0 lg:border-l">
            <div className="flex h-11 items-center justify-between border-b border-border px-4 font-mono text-[13px] sm:px-5">
              <span className="flex items-center gap-2">
                <Mark size={13} />
                <span className="font-pixel text-[16px]">hyperion</span>
              </span>
              <span className={awaiting ? "text-violet-hi" : "text-muted"}>
                <Scritto value={status} respectMotionPreference />
              </span>
            </div>

            <div className="px-4 pt-4 pb-5 sm:px-5">
              {/* On the wire: what the agent holds vs. what goes upstream. */}
              <p className="eyebrow">on the wire</p>
              <dl className="mt-2.5 grid grid-cols-[100px_minmax(0,1fr)] gap-x-3 font-mono text-[13px] leading-[1.55]">
                {scenario.wire.map((row, i) => (
                  <motion.div
                    key={row.label}
                    className="contents"
                    initial={false}
                    animate={{ opacity: wireShown ? 1 : 0.35 }}
                    transition={{ duration: 0.3, delay: reduce ? 0 : i * 0.08, ease: EASE_OUT }}
                  >
                    <dt className="border-b border-border py-1.5 text-muted">{row.label}</dt>
                    <dd className={`min-w-0 border-b border-border py-1.5 [overflow-wrap:anywhere] ${row.tone ? TONE[row.tone] : "text-soft"}`}>
                      {breakAfterSlashes(row.value)}
                    </dd>
                  </motion.div>
                ))}
              </dl>

              {/* The frozen request. Fixed min-height so the pane doesn't jump. */}
              <div className="mt-5 min-h-[220px]">
                <AnimatePresence mode="wait" initial={false}>
                  {awaiting ? (
                    <motion.div
                      key={editing ? "edit" : "held"}
                      initial={{ opacity: 0, y: reduce ? 0 : 6 }}
                      animate={{ opacity: 1, y: 0, transition: { duration: 0.2, ease: EASE_OUT } }}
                      exit={{ opacity: 0, transition: { duration: 0.12, ease: EASE_OUT } }}
                      className="focal-chip rounded-lg bg-[#0c0b12] px-4 pt-3 pb-4 font-mono text-[13px] leading-[1.65]"
                    >
                      <div className="flex items-center justify-between gap-3">
                        <span className="flex items-center gap-2">
                          <span className="pause-glyph" aria-hidden="true" />
                          <span className="font-medium tracking-[0.08em] text-violet-hi">
                            <Scritto value={editing ? "EDITING" : "FROZEN"} respectMotionPreference />
                          </span>
                        </span>
                        <NumberFlow
                          value={state.phase === "awaiting" ? state.remaining : 0}
                          prefix="0:"
                          format={{ minimumIntegerDigits: 2 }}
                          digits={{ 1: { max: 5 } }}
                          trend={-1}
                          transformTiming={{ duration: 250, easing: "cubic-bezier(0.23, 1, 0.32, 1)" }}
                          opacityTiming={{ duration: 150, easing: "cubic-bezier(0.23, 1, 0.32, 1)" }}
                          className="text-muted tabular-nums"
                        />
                      </div>
                      {editing && scenario.edit ? (
                        <>
                          <div className="mt-2 rounded-md border border-border bg-bg px-3 py-2">
                            <div className="break-words">
                              <span className="text-muted line-through decoration-faint">{scenario.held.method}</span>{" "}
                              <span className="text-violet-hi">{scenario.edit.method}</span> {breakAfterSlashes(scenario.edit.target)}
                            </div>
                            <div className="text-soft">{scenario.edit.body}</div>
                          </div>
                          <div className="mt-1 text-muted">held, not sent · your version replaces it</div>
                          <div className="mt-3 flex flex-wrap gap-2">
                            <button type="button" className={btn("enter", PRIMARY)} onClick={() => take({ type: "decide", outcome: "edited" })}>
                              Send edited <Keycap>↵</Keycap>
                            </button>
                            <button type="button" className={`${BTN} ${QUIET}`} onClick={() => take({ type: "edit", open: false })}>
                              Back <Keycap>esc</Keycap>
                            </button>
                          </div>
                        </>
                      ) : (
                        <>
                          <div className="mt-2 break-words text-fg">
                            {scenario.held.method} {breakAfterSlashes(scenario.held.target)}
                          </div>
                          <div className="text-muted">{scenario.held.detail}</div>
                          <div className="text-muted">held, not sent · the agent is still waiting</div>
                          <div className="mt-3 flex flex-wrap gap-2">
                            <button type="button" className={btn("a", PRIMARY)} onClick={() => take({ type: "decide", outcome: "approved" })}>
                              Approve <Keycap>A</Keycap>
                            </button>
                            <button type="button" className={btn("d", QUIET)} onClick={() => take({ type: "decide", outcome: "denied" })}>
                              Deny <Keycap>D</Keycap>
                            </button>
                            {scenario.edit ? (
                              <button type="button" className={btn("e", QUIET)} onClick={() => take({ type: "edit", open: true })}>
                                Edit <Keycap>E</Keycap>
                              </button>
                            ) : (
                              scenario.kind === "sql" && <span className="inline-flex h-9 items-center px-1 text-muted">sql: approve or deny</span>
                            )}
                          </div>
                        </>
                      )}
                    </motion.div>
                  ) : outcome ? (
                    <motion.div
                      key="verdict"
                      initial={{ opacity: 0 }}
                      animate={{ opacity: 1, transition: { duration: 0.2, ease: EASE_OUT } }}
                      exit={{ opacity: 0, transition: { duration: 0.12 } }}
                      className="rounded-lg border border-border-strong px-4 py-3 font-mono text-[13px] leading-[1.65]"
                    >
                      <div className="flex items-center justify-between">
                        <span className="text-soft">decision</span>
                        <span className="text-fg">{heldStatus.text}</span>
                      </div>
                      <div className="mt-1 text-muted">
                        {outcome.phase === "denied" || outcome.phase === "timedOut"
                          ? "nothing reached upstream. logged to the local audit ledger."
                          : "sent once, then logged to the local audit ledger."}
                      </div>
                      {outcomeDone && (
                        <button type="button" onClick={() => take({ type: "replay" })} className={`${BTN} ${QUIET} mt-3`}>
                          {autoplaying ? "Replay now" : "Replay"}
                        </button>
                      )}
                    </motion.div>
                  ) : (
                    <motion.div
                      key="waiting"
                      initial={{ opacity: 0 }}
                      animate={{ opacity: 1 }}
                      exit={{ opacity: 0 }}
                      className="grid h-[120px] place-items-center rounded-lg border border-dashed border-border-strong font-mono text-[13px] text-muted"
                    >
                      watching the agent's requests
                    </motion.div>
                  )}
                </AnimatePresence>
              </div>

              {/* Request feed. */}
              <p className="eyebrow mt-5">requests</p>
              <ol aria-label="Requests" className="mt-2 font-mono text-[13px]">
                {scenario.feed
                  .filter((row) => introShown > row.line)
                  .map((row) => (
                    <motion.li
                      key={row.target}
                      initial={{ opacity: 0, y: rise }}
                      animate={{ opacity: 1, y: 0 }}
                      transition={{ duration: 0.18, ease: EASE_OUT }}
                      className="flex h-9 items-center gap-3 border-b border-border"
                    >
                      <span className="w-[7ch] text-muted">{row.method}</span>
                      <span className="min-w-0 flex-1 truncate text-soft">{row.target}</span>
                      <span className={heldStatus.tone ? TONE[heldStatus.tone] : ""}>{heldStatus.text}</span>
                    </motion.li>
                  ))}
              </ol>
            </div>
          </div>
        </div>
      </div>
      <figcaption className="mt-3 font-mono text-[13px] text-muted">
        Runs in your browser. Timeout shortened to 30s here; the default is 5 minutes, then deny.
      </figcaption>
    </figure>
  );
}
