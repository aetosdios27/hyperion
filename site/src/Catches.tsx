import { useEffect, useRef, useState, type ReactNode } from "react";
import { motion, useReducedMotion } from "motion/react";
import { Section } from "./Section";

// Every excerpt below is verified output. Do not add lines that weren't observed.
type Row = { k: "cmd" | "out" | "held" | "note"; text: ReactNode };

const CASES: readonly { tag: string; badge: string; title: string; body: string; rows: readonly Row[] }[] = [
  {
    tag: "prompt injection",
    badge: "SCRUBBED",
    title: "Stolen API key.",
    body: "Prompt injection tries to curl your key to an attacker? It only gets a fake placeholder. Even if the real API echoes your key back, Hyperion scrubs it before the agent sees a byte.",
    rows: [
      { k: "note", text: "# unpinned host" },
      { k: "out", text: "Bearer HYP_GHOST_LOCAL_API_KEY" },
      { k: "note", text: "# echoed by real API" },
      { k: "held", text: "X-Echo: [REDACTED:HYP_GHOST_LOCAL_API_KEY]" },
    ],
  },
  {
    tag: "destructive sql",
    badge: "FROZEN",
    title: "DROP TABLE.",
    body: "Paused before Postgres executes it. Walk away and it fails closed — psql gets a permission error and your data survives.",
    rows: [
      { k: "cmd", text: '$ psql -c "DROP TABLE approval_probe"' },
      { k: "held", text: "FROZEN · pg-destructive-drop-table" },
      { k: "note", text: "# timeout → fail closed" },
      { k: "out", text: "ERROR: Hyperion policy blocked SQL (denied)" },
    ],
  },
  {
    tag: "repo delete",
    badge: "403 DENIED",
    title: "DELETE acme/prod.",
    body: "Caught in flight and frozen in your terminal. Hit deny and the agent gets a 403 — GitHub never sees the request.",
    rows: [
      { k: "out", text: "DELETE api.github.com/repos/acme/prod" },
      { k: "held", text: "matched preset-github-deletes · frozen" },
      { k: "note", text: "# operator denies" },
      { k: "out", text: "403 request denied by operator escalation" },
    ],
  },
];

const TONE: Record<Row["k"], string> = {
  cmd: "text-soft",
  out: "text-fg",
  held: "text-violet-hi",
  note: "text-muted",
};

export function Catches() {
  const reduced = useReducedMotion();
  const listRef = useRef<HTMLOListElement>(null);
  const [runId, setRunId] = useState(0);
  const [seen, setSeen] = useState(false);

  useEffect(() => {
    const el = listRef.current;
    if (!el || seen) return;
    const io = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          setSeen(true);
          io.disconnect();
        }
      },
      { threshold: 0.2 },
    );
    io.observe(el);
    return () => io.disconnect();
  }, [seen]);

  return (
    <Section
      id="catches"
      label="on the wire"
      layout="stack"
      title="Three ways agents burn you. All stopped."
      lede={<p>Real terminal output from three failure modes Hyperion stops out of the box.</p>}
    >
      <ol
        ref={listRef}
        className="mt-14 grid gap-px border border-border bg-border lg:grid-cols-3 lg:grid-rows-[auto_1fr]"
      >
        {CASES.map((c, i) => (
          <li
            key={c.tag}
            className="group grid min-w-0 grid-rows-[auto_1fr] bg-surface lg:row-span-2 lg:grid-rows-subgrid"
          >
            <div className="px-6 pt-6 pb-7">
              <div className="flex items-center justify-between gap-2">
                <p className="eyebrow">{c.tag}</p>
                <span className="border border-violet-hi/35 bg-violet/12 px-2 py-0.5 font-mono text-[10px] font-medium tracking-[0.06em] text-violet-hi">
                  {c.badge}
                </span>
              </div>
              <h3 className="mt-3 text-[21px] leading-[1.2] font-semibold tracking-[-0.02em]">{c.title}</h3>
              <p className="mt-2.5 text-[15px] leading-[1.6] text-muted">{c.body}</p>
            </div>
            <div className="relative border-t border-border bg-bg px-6 py-5">
              <pre className="overflow-x-auto font-mono text-[12px] leading-[1.85]">
                {c.rows.map((r, j) => (
                  <motion.span
                    key={`${runId}-${j}`}
                    initial={reduced ? false : { opacity: 0, x: -6 }}
                    animate={seen || reduced ? { opacity: 1, x: 0 } : { opacity: 0, x: -6 }}
                    transition={
                      reduced
                        ? { duration: 0 }
                        : { duration: 0.28, delay: i * 0.14 + j * 0.12, ease: [0.23, 1, 0.32, 1] }
                    }
                    className={`block whitespace-pre ${TONE[r.k]}`}
                  >
                    {r.text}
                  </motion.span>
                ))}
              </pre>
              <button
                type="button"
                onClick={() => {
                  setSeen(true);
                  setRunId((n) => n + 1);
                }}
                aria-label={`Replay ${c.title} trace`}
                className="absolute right-3 bottom-3 cursor-pointer border border-border bg-surface px-2 py-0.5 font-mono text-[10.5px] text-muted opacity-0 transition-opacity hover:border-border-strong hover:text-fg group-hover:opacity-100 focus-visible:opacity-100"
              >
                replay ↻
              </button>
            </div>
          </li>
        ))}
      </ol>
    </Section>
  );
}
