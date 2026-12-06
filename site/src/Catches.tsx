import type { ReactNode } from "react";
import { Section } from "./Section";

// Every excerpt below is verified output. Do not add lines that weren't observed.
type Row = { k: "cmd" | "out" | "held" | "note"; text: ReactNode };

const CASES: readonly { tag: string; title: string; body: string; rows: readonly Row[] }[] = [
  {
    tag: "prompt injection",
    title: "The agent is told to send its key to a server.",
    body: "It does. A server the key isn't pinned to only ever gets a ghost. And when a real API echoes the key back, the reply is scrubbed before the agent reads it.",
    rows: [
      { k: "note", text: "# sent to a host the key isn't pinned to" },
      { k: "out", text: "server received  Bearer HYP_GHOST_LOCAL_API_KEY" },
      { k: "note", text: "# the real API reflects the key back" },
      { k: "held", text: "X-Echo: Bearer [REDACTED:HYP_GHOST_LOCAL_API_KEY]" },
    ],
  },
  {
    tag: "destructive sql",
    title: "DROP TABLE, with nobody awake.",
    body: "The statement freezes mid-flight. Nobody answers, so it fails closed: psql gets a permission error and the table is still there.",
    rows: [
      { k: "cmd", text: '$ psql -X "$DATABASE_URL" -c "DROP TABLE approval_probe"' },
      { k: "held", text: "FROZEN · pg-destructive-drop-table" },
      { k: "note", text: "# no answer before the timeout" },
      { k: "out", text: "ERROR:  Hyperion policy blocked this SQL (approval denied)" },
      { k: "note", text: "# approval_probe still exists" },
    ],
  },
  {
    tag: "repo delete",
    title: "Clean up acme/prod.",
    body: "The DELETE matches a preset and waits for you. You deny it; the agent gets a 403 and GitHub never sees the request.",
    rows: [
      { k: "out", text: "DELETE api.github.com/repos/acme/prod" },
      { k: "held", text: "matched preset-github-deletes · frozen" },
      { k: "note", text: "# you deny it" },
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
      label="at 3 am"
      layout="stack"
      title="What it catches at 3 AM."
      lede={
        <p>
          Three things an unattended agent does, and what came back on the wire. These are real terminal excerpts, not
          mockups.
        </p>
      }
    >
      <ol className="mt-14 grid gap-4 lg:grid-cols-3">
        {CASES.map((c, i) => (
          <li key={c.tag} className="flex min-w-0 flex-col rounded-xl border border-border bg-surface">
            <div className="px-5 pt-5 pb-6 sm:px-6">
              <p className="eyebrow">
                <span className="text-muted">{String.fromCharCode(97 + i)}</span>
                <span className="pl-3">{c.tag}</span>
              </p>
              <h3 className="mt-3 text-[22px] leading-[1.2] font-semibold tracking-[-0.02em]">{c.title}</h3>
              <p className="mt-3 text-[16px] leading-[1.6] text-soft">{c.body}</p>
            </div>
            <pre className="mt-auto overflow-x-auto rounded-b-xl border-t border-border bg-bg px-5 py-4 font-mono text-[13px] leading-[1.8] sm:px-6">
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
