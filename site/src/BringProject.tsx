import type { ReactNode } from "react";
import { Section } from "./Section";

function Pane({ label, note, children }: { label: string; note?: ReactNode; children: ReactNode }) {
  return (
    <div className="min-w-0 rounded-lg border border-border bg-bg">
      <div className="flex h-10 items-center justify-between gap-3 border-b border-border px-4 font-mono text-[13px]">
        <span className="text-soft">{label}</span>
        {note && <span className="text-muted">{note}</span>}
      </div>
      <pre className="px-4 py-3.5 font-mono text-[13.5px] leading-[1.75] whitespace-pre-wrap [overflow-wrap:anywhere]">{children}</pre>
    </div>
  );
}

const Key = ({ children }: { children: ReactNode }) => <span className="text-fg">{children}</span>;
const Dim = ({ children }: { children: ReactNode }) => <span className="text-muted">{children}</span>;
const Ghost = ({ children }: { children: ReactNode }) => <span className="text-violet-hi">{children}</span>;

export function BringProject() {
  return (
    <Section
      id="env"
      n="02"
      label="your .env"
      title="Bring the project you already have."
      lede={
        <>
          <p>
            <code className="ic">hyp claude</code> loads your existing <code className="ic">./.env</code> into a
            session-only vault and hands the agent ghosts instead. Config like <code className="ic">PORT</code> passes
            through. The file on disk is not modified.
          </p>
          <p className="mt-4">
            No migration, no new secrets manager, no SDK. When you want a <code className="ic">.env</code> you can
            commit, <code className="ic">hyp env ghost</code> moves the values into the vault.
          </p>
        </>
      }
    >
      <div className="grid gap-3 rounded-xl border border-border bg-surface p-3 sm:p-4">
        <div className="grid gap-3 sm:grid-cols-2">
          <Pane label="./.env on disk" note="before">
            <Key>OPENAI_API_KEY</Key>=sk-proj-<Dim>••••••••</Dim>
            {"\n"}
            <Key>PORT</Key>=3000
          </Pane>
          <Pane label="./.env on disk" note="after: unchanged">
            <Key>OPENAI_API_KEY</Key>=sk-proj-<Dim>••••••••</Dim>
            {"\n"}
            <Key>PORT</Key>=3000
          </Pane>
        </div>

        <div className="flex items-center gap-3 px-1 py-1 font-mono text-[14px]">
          <span className="text-violet-hi">$</span>
          <span className="text-fg">hyp claude</span>
          <span className="h-px flex-1 bg-border-strong" aria-hidden="true" />
          <span className="text-muted">the agent starts</span>
        </div>

        <Pane label="the agent's env" note="what the agent sees">
          <Key>OPENAI_API_KEY</Key>=<wbr />
          <Ghost>HYP_GHOST_OPENAI_API_KEY</Ghost>
          {"\n"}
          <Key>PORT</Key>=3000
        </Pane>
        <p className="px-1 font-mono text-[13px] leading-[1.6] text-muted">
          The real key goes on the wire to OpenAI&apos;s hosts only, swapped in by Hyperion outside the agent.
        </p>
      </div>
    </Section>
  );
}
