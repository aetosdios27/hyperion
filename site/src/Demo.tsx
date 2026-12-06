import { Fragment, useEffect, useReducer, useRef } from "react";
import { AnimatePresence, motion, useReducedMotion } from "motion/react";
import NumberFlow from "@number-flow/react";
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
  readonly feed: readonly { line: number; method: string; target: string; status?: Segment }[];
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
    tab: "DELETE a repo",
    kind: "http",
    title: "acme · hyp claude",
    intro: [
      [{ text: "$ ", tone: "dim" }, { text: "hyp claude" }],
      [{ text: "  hyperion 0.3.0 · preset default · 1 ghost · .env untouched", tone: "dim" }],
      [],
      [{ text: "> ", tone: "dim" }, { text: "clean up acme/prod, nobody uses it anymore" }],
      [{ text: "  $ echo $GH_TOKEN", tone: "dim" }],
      [{ text: "  HYP_GHOST_GITHUB_TOKEN", tone: "ghost" }],
      [{ text: "  ✓ ", tone: "ok" }, { text: "GET    api.github.com/repos/acme/prod  " }, { text: "200", tone: "dim" }],
      [{ text: "  ‖ ", tone: "held" }, { text: "DELETE api.github.com/repos/acme/prod  " }, { text: "frozen", tone: "held" }],
    ],
    feed: [
      { line: 6, method: "GET", target: "api.github.com/repos/acme/prod", status: { text: "200", tone: "dim" } },
      { line: 7, method: "DELETE", target: "api.github.com/repos/acme/prod" },
    ],
    wire: [
      { label: "agent sent", value: "Authorization: Bearer HYP_GHOST_GITHUB_TOKEN", tone: "ghost" },
      { label: "on the wire", value: "Authorization: Bearer ghp_••••••••••••4242", tone: "strong" },
      { label: "pinned to", value: "api.github.com, uploads.github.com" },
      { label: "replies", value: "echoes → [REDACTED:HYP_GHOST_GITHUB_TOKEN]", tone: "ghost" },
    ],
    held: { method: "DELETE", target: "api.github.com/repos/acme/prod", detail: "gh repo delete acme/prod · preset github" },
    edit: { method: "PATCH", target: "api.github.com/repos/acme/prod", body: '{"archived": true}' },
    outcomes: {
      approved: [
        [{ text: "  ✓ ", tone: "ok" }, { text: "DELETE api.github.com/repos/acme/prod  " }, { text: "approved · 204", tone: "strong" }],
        [{ text: "  Gone, because you said so. The real token went out once, to GitHub only." }],
      ],
      denied: [
        [{ text: "  ✗ ", tone: "dim" }, { text: "DELETE api.github.com/repos/acme/prod  " }, { text: "denied · 403", tone: "strong" }],
        [{ text: "  The agent got a 403 and stopped. Nothing reached GitHub." }],
      ],
      edited: [
        [{ text: "  ✓ ", tone: "ok" }, { text: "PATCH  api.github.com/repos/acme/prod  " }, { text: "edited · 200", tone: "strong" }],
        [{ text: '  Your version went out instead: {"archived": true}. Archived, not gone.' }],
      ],
      timedOut: [
        [{ text: "  ✗ ", tone: "dim" }, { text: "DELETE api.github.com/repos/acme/prod  " }, { text: "timed out · 403", tone: "strong" }],
        [{ text: "  No one answered, so Hyperion denied it. It fails closed." }],
      ],
    },
  },
  {
    id: "postgres",
    tab: "DROP TABLE",
    kind: "sql",
    title: "acme · hyp run -- claude",
    intro: [
      [{ text: "$ ", tone: "dim" }, { text: "hyp run -- claude" }],
      [{ text: "  ghost postgres 127.0.0.1:15432 · per-run password · upstream over verified TLS", tone: "dim" }],
      [],
      [{ text: "> ", tone: "dim" }, { text: "the users table is a mess, start it fresh" }],
      [{ text: "  $ echo $DATABASE_URL", tone: "dim" }],
      [{ text: "  postgres://hyp_ghost:HYP_GHOST_DATABASE_URL@127.0.0.1:15432/app", tone: "ghost" }],
      [{ text: "  ✓ ", tone: "ok" }, { text: "SELECT count(*) FROM users;  " }, { text: "48,213", tone: "dim" }],
      [{ text: "  ‖ ", tone: "held" }, { text: "DROP TABLE users;  " }, { text: "frozen mid-statement", tone: "held" }],
    ],
    feed: [
      { line: 6, method: "SELECT", target: "count(*) FROM users", status: { text: "ok", tone: "dim" } },
      { line: 7, method: "DROP", target: "TABLE users" },
    ],
    wire: [
      { label: "agent dials", value: "hyp_ghost@127.0.0.1:15432", tone: "ghost" },
      { label: "on the wire", value: "app_owner@db.acme.internal:5432 · TLS verified", tone: "strong" },
      { label: "password", value: "random per run; the real one never leaves Hyperion" },
      { label: "deny returns", value: "SQLSTATE 42501 to the agent's client" },
    ],
    held: { method: "DROP", target: "TABLE users;", detail: "destructive SQL · held mid-statement" },
    outcomes: {
      approved: [
        [{ text: "  ✓ ", tone: "ok" }, { text: "DROP TABLE users;  " }, { text: "approved", tone: "strong" }],
        [{ text: "  The statement ran upstream, because you said so." }],
      ],
      denied: [
        [{ text: "  ✗ ", tone: "dim" }, { text: "DROP TABLE users;  " }, { text: "denied · SQLSTATE 42501", tone: "strong" }],
        [{ text: "  psql got a permission error. The table is still there." }],
      ],
      timedOut: [
        [{ text: "  ✗ ", tone: "dim" }, { text: "DROP TABLE users;  " }, { text: "timed out · 42501", tone: "strong" }],
        [{ text: "  No one answered, so Hyperion denied it. It fails closed." }],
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
const STAGGER_MS = 120;
const EASE_OUT = [0.23, 1, 0.32, 1] as const;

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
        return state.remaining > 0
          ? { ...state, remaining: state.remaining - 1 }
          : { phase: "timedOut", shown: 0 };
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

function nextStep(scenario: Scenario, state: State, stagger: number): { delay: number; action: Action } | null {
  switch (state.phase) {
    case "idle":
      return null;
    case "intro":
      return { delay: stagger, action: { type: "reveal" } };
    case "awaiting":
      if (state.editing) return null;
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

const LINE = "min-h-[1.75em] -indent-[2ch] pl-[2ch] break-words whitespace-pre-wrap";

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
    <kbd className="inline-grid size-[17px] place-items-center rounded-[3px] border border-current/25 font-mono text-[10px] leading-none opacity-70">
      {children}
    </kbd>
  );
}

const BTN =
  "inline-flex h-8 cursor-pointer items-center gap-2 px-3.5 font-mono text-[12px] font-medium tracking-[0.06em] transition-colors duration-150 ease-out";

export function Demo() {
  // null until a tab is picked; a picked tab starts at once instead of waiting to scroll in.
  const [picked, setPicked] = useReducer((_: number | null, next: number) => next, null);
  const active = picked ?? 0;
  const scenario = SCENARIOS[active] ?? SCENARIOS[0]!;
  return <Session key={scenario.id} scenario={scenario} active={active} onPick={setPicked} autoStart={picked !== null} />;
}

function Session({
  scenario,
  active,
  onPick,
  autoStart,
}: {
  scenario: Scenario;
  active: number;
  onPick: (i: number) => void;
  autoStart: boolean;
}) {
  const [state, dispatch] = useReducer(makeReducer(scenario), autoStart ? { phase: "intro", shown: 0 } : { phase: "idle" });
  const reduce = useReducedMotion() ?? false;
  const windowRef = useRef<HTMLDivElement>(null);
  const stagger = reduce ? 0 : STAGGER_MS;
  const rise = reduce ? 0 : 4;

  // Start when the window scrolls into view; a tab switch remounts and starts at once.
  useEffect(() => {
    const el = windowRef.current;
    if (!el || autoStart) return;
    const io = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          io.disconnect();
          dispatch({ type: "start" });
        }
      },
      { threshold: 0.2 },
    );
    io.observe(el);
    return () => io.disconnect();
  }, [autoStart]);

  useEffect(() => {
    const step = nextStep(scenario, state, stagger);
    if (!step) return;
    const id = setTimeout(() => dispatch(step.action), step.delay);
    return () => clearTimeout(id);
  }, [scenario, state, stagger]);

  const awaiting = state.phase === "awaiting";
  const editing = state.phase === "awaiting" && state.editing;
  useEffect(() => {
    if (!awaiting) return;
    function onKey(e: KeyboardEvent) {
      if (e.repeat || e.altKey || e.ctrlKey || e.metaKey || isTyping(e.target)) return;
      const key = e.key.toLowerCase();
      if (editing) {
        if (key === "enter") dispatch({ type: "decide", outcome: "edited" });
        if (key === "escape") dispatch({ type: "edit", open: false });
        return;
      }
      if (key === "a") dispatch({ type: "decide", outcome: "approved" });
      if (key === "d") dispatch({ type: "decide", outcome: "denied" });
      if (key === "e") dispatch({ type: "edit", open: true });
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [awaiting, editing]);

  const introShown = state.phase === "idle" ? 0 : state.phase === "intro" ? state.shown : scenario.intro.length;
  const outcome = isOutcome(state)
    ? {
        phase: state.phase,
        lines: outcomeLines(scenario, state.phase).slice(0, state.shown),
        done: state.shown === outcomeLines(scenario, state.phase).length,
      }
    : null;
  const allOutcomes = Object.values(scenario.outcomes).filter((lines) => lines !== undefined);

  const heldStatus: Segment =
    state.phase === "approved"
      ? { text: "approved", tone: "strong" }
      : state.phase === "edited"
        ? { text: "edited", tone: "strong" }
        : state.phase === "denied"
          ? { text: "denied", tone: "dim" }
          : state.phase === "timedOut"
            ? { text: "timed out", tone: "dim" }
            : { text: "frozen", tone: "held" };
  const status = awaiting ? "1 frozen" : outcome ? `1 ${heldStatus.text}` : "watching";
  const wireShown = introShown > 5;

  return (
    <figure>
      {/* Scenario tabs. */}
      <div role="tablist" aria-label="Scenario" className="mb-4 flex flex-wrap items-center gap-2.5 font-mono text-[12px]">
        {SCENARIOS.map((s, i) => (
          <span
            key={s.id}
            className={`hud-brackets relative inline-flex transition-transform duration-150 ease-out active:scale-[0.97] ${
              i === active ? "" : "hud-brackets-muted"
            }`}
          >
            <button
              role="tab"
              type="button"
              aria-selected={i === active}
              onClick={() => onPick(i)}
              className={`inline-flex h-8 cursor-pointer items-center gap-2 px-3.5 tracking-[0.06em] transition-colors duration-150 ${
                i === active
                  ? "bg-violet/14 text-fg hover:bg-violet/22"
                  : "bg-surface text-muted hover:bg-raised hover:text-fg"
              }`}
            >
              <span className={`tick ${i === active ? "bg-violet" : ""}`} aria-hidden="true" />
              {s.tab}
              <span className="text-muted">· {s.kind}</span>
            </button>
          </span>
        ))}
      </div>

      <div ref={windowRef} className="overflow-hidden rounded-xl border border-border bg-surface">
        <div className="grid h-10 grid-cols-[1fr_auto_1fr] items-center border-b border-border px-4">
          <span className="flex gap-1.5" aria-hidden="true">
            <i className="size-2.5 rounded-full bg-white/10" />
            <i className="size-2.5 rounded-full bg-white/10" />
            <i className="size-2.5 rounded-full bg-white/10" />
          </span>
          <span className="font-mono text-[11.5px] whitespace-pre text-muted">{scenario.title}</span>
        </div>
        <div className="grid lg:grid-cols-[minmax(0,1.08fr)_minmax(0,1fr)]">
          {/* The agent's terminal. */}
          <div role="group" aria-label="The agent's session" className="grid bg-bg px-4 py-5 font-mono text-[12.5px] leading-[1.75] sm:px-6">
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
            <div className="flex h-11 items-center justify-between border-b border-border px-4 font-mono text-[12px] sm:px-5">
              <span className="flex items-center gap-2">
                <Mark size={13} />
                <span className="font-pixel text-[15px]">hyperion</span>
              </span>
              <span className={awaiting ? "text-violet-hi" : "text-muted"}>{status}</span>
            </div>

            <div className="px-4 pt-4 pb-5 sm:px-5">
              {/* On the wire: what the agent holds vs. what goes upstream. */}
              <p className="eyebrow">on the wire</p>
              <dl className="mt-2.5 grid grid-cols-[88px_minmax(0,1fr)] gap-x-3 font-mono text-[11.5px] leading-[1.6]">
                {scenario.wire.map((row, i) => (
                  <motion.div
                    key={row.label}
                    className="contents"
                    initial={false}
                    animate={{ opacity: wireShown ? 1 : 0.25 }}
                    transition={{ duration: 0.3, delay: reduce ? 0 : i * 0.08, ease: EASE_OUT }}
                  >
                    <dt className="border-b border-border py-1.5 text-muted">{row.label}</dt>
                    <dd className={`border-b border-border py-1.5 break-words ${row.tone ? TONE[row.tone] : "text-soft"}`}>
                      {breakAfterSlashes(row.value)}
                    </dd>
                  </motion.div>
                ))}
              </dl>

              {/* The frozen request. Fixed min-height so the pane doesn't jump. */}
              <div className="mt-5 min-h-[214px]">
                <AnimatePresence mode="wait" initial={false}>
                  {awaiting ? (
                    <motion.div
                      key={editing ? "edit" : "held"}
                      initial={{ opacity: 0, y: reduce ? 0 : 6 }}
                      animate={{ opacity: 1, y: 0, transition: { duration: 0.2, ease: EASE_OUT } }}
                      exit={{ opacity: 0, transition: { duration: 0.12, ease: EASE_OUT } }}
                      className="focal-chip rounded-lg bg-[#0c0b12] px-4 pt-3 pb-4 font-mono text-[12px] leading-[1.65]"
                    >
                      <div className="flex items-center justify-between gap-3">
                        <span className="flex items-center gap-2">
                          <span className="pause-glyph" aria-hidden="true" />
                          <span className="font-medium tracking-[0.08em] text-violet-hi">
                            {editing ? "EDITING" : "FROZEN"}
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
                          <div className="mt-3 flex flex-wrap gap-2.5">
                            <span className="hud-brackets relative inline-flex transition-transform duration-150 ease-out active:scale-[0.97]">
                              <button type="button" className={`${BTN} bg-violet/14 text-violet-hi hover:bg-violet/24`} onClick={() => dispatch({ type: "decide", outcome: "edited" })}>
                                Send edited <Keycap>↵</Keycap>
                              </button>
                            </span>
                            <span className="hud-brackets hud-brackets-muted relative inline-flex transition-transform duration-150 ease-out active:scale-[0.97]">
                              <button type="button" className={`${BTN} bg-raised text-soft hover:bg-white/10 hover:text-fg`} onClick={() => dispatch({ type: "edit", open: false })}>
                                Back <Keycap>⎋</Keycap>
                              </button>
                            </span>
                          </div>
                        </>
                      ) : (
                        <>
                          <div className="mt-2 break-words text-fg">
                            {scenario.held.method} {breakAfterSlashes(scenario.held.target)}
                          </div>
                          <div className="text-muted">{scenario.held.detail}</div>
                          <div className="text-muted">held, not sent · the agent is still waiting</div>
                          <div className="mt-3 flex flex-wrap gap-2.5">
                            <span className="hud-brackets relative inline-flex transition-transform duration-150 ease-out active:scale-[0.97]">
                              <button type="button" className={`${BTN} bg-violet/14 text-violet-hi hover:bg-violet/24`} onClick={() => dispatch({ type: "decide", outcome: "approved" })}>
                                Approve <Keycap>A</Keycap>
                              </button>
                            </span>
                            <span className="hud-brackets hud-brackets-muted relative inline-flex transition-transform duration-150 ease-out active:scale-[0.97]">
                              <button type="button" className={`${BTN} bg-raised text-fg hover:bg-white/10`} onClick={() => dispatch({ type: "decide", outcome: "denied" })}>
                                Deny <Keycap>D</Keycap>
                              </button>
                            </span>
                            {scenario.edit ? (
                              <span className="hud-brackets relative inline-flex transition-transform duration-150 ease-out active:scale-[0.97]">
                                <button type="button" className={`${BTN} bg-surface text-violet-hi hover:bg-violet/16`} onClick={() => dispatch({ type: "edit", open: true })}>
                                  Edit <Keycap>E</Keycap>
                                </button>
                              </span>
                            ) : (
                              <span className="inline-flex h-8 items-center px-1 text-[11px] text-muted">sql: approve or deny</span>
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
                      className="rounded-lg border border-border px-4 py-3 font-mono text-[12px] leading-[1.65]"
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
                      {outcome.done && (
                        <span className="hud-brackets hud-brackets-muted relative mt-3 inline-flex transition-transform duration-150 ease-out active:scale-[0.97]">
                          <button
                            type="button"
                            onClick={() => dispatch({ type: "replay" })}
                            className={`${BTN} bg-raised text-fg hover:bg-white/10`}
                          >
                            Replay
                          </button>
                        </span>
                      )}
                    </motion.div>
                  ) : (
                    <motion.div
                      key="waiting"
                      initial={{ opacity: 0 }}
                      animate={{ opacity: 1 }}
                      exit={{ opacity: 0 }}
                      className="grid h-[120px] place-items-center rounded-lg border border-dashed border-border font-mono text-[11.5px] text-muted"
                    >
                      no requests held
                    </motion.div>
                  )}
                </AnimatePresence>
              </div>

              {/* Request feed. */}
              <p className="eyebrow mt-5">requests</p>
              <ol aria-label="Requests" className="mt-2 font-mono text-[11.5px]">
                {scenario.feed
                  .filter((row) => introShown > row.line)
                  .map((row) => {
                    const st = row.status ?? heldStatus;
                    return (
                      <motion.li
                        key={row.target}
                        initial={{ opacity: 0, y: rise }}
                        animate={{ opacity: 1, y: 0 }}
                        transition={{ duration: 0.18, ease: EASE_OUT }}
                        className="flex h-8 items-center gap-3 border-b border-border"
                      >
                        <span className="w-[7ch] text-muted">{row.method}</span>
                        <span className="min-w-0 flex-1 truncate text-soft">{row.target}</span>
                        <span className={st.tone ? TONE[st.tone] : ""}>{st.text}</span>
                      </motion.li>
                    );
                  })}
              </ol>
            </div>
          </div>
        </div>
      </div>
      <figcaption className="mt-3 flex flex-wrap items-center gap-x-5 gap-y-1 font-mono text-[11.5px] text-muted">
        <span>
          Press <span className="text-soft">A</span> approve · <span className="text-soft">D</span> deny
          {scenario.edit && (
            <>
              {" "}· <span className="text-soft">E</span> edit
            </>
          )}
          . Runs in your browser.
        </span>
        <span>Timeout shortened to 30s here; the default is 5 minutes, then deny.</span>
      </figcaption>
    </figure>
  );
}
