import type { ReactNode } from "react";
import { Section } from "./Section";

// Every excerpt below is verified output. Do not add lines that weren't observed.
type Row = { k: "cmd" | "out" | "held" | "note"; text: ReactNode };

const CASES: readonly { tag: string; title: string; body: string; rows: readonly Row[] }[] = [
  {
    tag: "prompt injection",
    title: "Exfiltrated key.",
    body: "Unpinned hosts only get a ghost. Echoes from the real API are scrubbed before the agent reads them.",
    rows: [
      { k: "note", text: "# unpinned host" },
      { k: "out", text: "Bearer HYP_GHOST_LOCAL_API_KEY" },
      { k: "note", text: "# echoed by real API" },
      { k: "held", text: "X-Echo: [REDACTED:HYP_GHOST_LOCAL_API_KEY]" },
    ],
  },
  {
    tag: "destructive sql",
    title: "DROP TABLE.",
    body: "Freezes mid-statement. Unanswered timeouts fail closed — psql gets a permission error and the table stays.",
    rows: [
      { k: "cmd", text: '$ psql -c "DROP TABLE approval_probe"' },
      { k: "held", text: "FROZEN · pg-destructive-drop-table" },
      { k: "note", text: "# timeout → fail closed" },
      { k: "out", text: "ERROR: Hyperion policy blocked SQL (denied)" },
    ],
  },
  {
    tag: "repo delete",
    title: "DELETE acme/prod.",
    body: "Matched by preset and held in-flight. Deny returns 403 — GitHub never sees the request.",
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
  return (
    <Section
      id="catches"
      n="03"
      label="on the wire"
      tone="raised"
      layout="stack"
      title="What it catches."
      lede={<p>Three real failure modes and what came back on the wire. Verified terminal output, not mockups.</p>}
    >
      <ol className="mt-14 grid gap-px border border-border bg-border lg:grid-cols-3 lg:grid-rows-[auto_1fr]">
        {CASES.map((c, i) => (
          <li key={c.tag} className="grid min-w-0 grid-rows-[auto_1fr] bg-surface lg:row-span-2 lg:grid-rows-subgrid">
            <div className="px-6 pt-6 pb-7">
              <p className="eyebrow">
                <span className="text-quiet">{String.fromCharCode(97 + i)}</span>
                <span className="pl-3">{c.tag}</span>
              </p>
              <h3 className="mt-3 text-[21px] leading-[1.2] font-semibold tracking-[-0.02em]">{c.title}</h3>
              <p className="mt-2.5 text-[15px] leading-[1.6] text-muted">{c.body}</p>
            </div>
            <pre className="overflow-x-auto border-t border-border bg-bg px-6 py-5 font-mono text-[12px] leading-[1.85]">
              {c.rows.map((r, j) => (
                <span key={j} className={`block whitespace-pre ${TONE[r.k]}`}>
                  {r.text}
                </span>
              ))}
            </pre>
          </li>
        ))}
      </ol>
    </Section>
  );
}
