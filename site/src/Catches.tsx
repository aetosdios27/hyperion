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
      { k: "note", text: "# sent to an unpinned host" },
      { k: "out", text: "server received  Bearer HYP_GHOST_LOCAL_API_KEY" },
      { k: "note", text: "# real API reflects the key back" },
      { k: "held", text: "X-Echo: Bearer [REDACTED:HYP_GHOST_LOCAL_API_KEY]" },
    ],
  },
  {
    tag: "destructive sql",
    title: "DROP TABLE.",
    body: "Freezes mid-statement. Unanswered timeouts fail closed — psql gets a permission error and the table stays.",
    rows: [
      { k: "cmd", text: '$ psql -X "$DATABASE_URL" -c "DROP TABLE approval_probe"' },
      { k: "held", text: "FROZEN · pg-destructive-drop-table" },
      { k: "note", text: "# timeout → fail closed" },
      { k: "out", text: "ERROR:  Hyperion policy blocked this SQL (approval denied)" },
      { k: "note", text: "# approval_probe still exists" },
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
      layout="stack"
      title="What it catches."
      lede={<p>Three real failure modes and what came back on the wire. Verified terminal output, not mockups.</p>}
    >
      <ol className="mt-14 grid gap-4 lg:grid-cols-3">
        {CASES.map((c, i) => (
          <li key={c.tag} className="flex min-w-0 flex-col border border-border bg-surface">
            <div className="px-5 pt-5 pb-6 sm:px-6">
              <p className="eyebrow">
                <span className="text-muted">{String.fromCharCode(97 + i)}</span>
                <span className="pl-3">{c.tag}</span>
              </p>
              <h3 className="mt-3 text-[22px] leading-[1.2] font-semibold tracking-[-0.02em]">{c.title}</h3>
              <p className="mt-3 text-[15px] leading-[1.6] text-soft">{c.body}</p>
            </div>
            <pre className="mt-auto overflow-x-auto border-t border-border bg-bg px-5 py-4 font-mono text-[13px] leading-[1.8] sm:px-6">
              {c.rows.map((r, j) => (
                <span key={j} className={`block whitespace-pre-wrap [overflow-wrap:anywhere] ${TONE[r.k]}`}>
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
