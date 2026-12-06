import { Section } from "./Section";

type Cell = { readonly ok: boolean; readonly text: string };

const ROWS: readonly {
  name: string;
  sub?: string;
  keyOut: Cell;
  holds: Cell;
  stock: Cell;
  highlight?: true;
}[] = [
  {
    name: "Secret managers",
    sub: "doppler run · op run",
    keyOut: { ok: false, text: "no — real key in env" },
    holds: { ok: false, text: "no" },
    stock: { ok: true, text: "yes" },
  },
  {
    name: "Short-lived tokens",
    keyOut: { ok: false, text: "no — real key in window" },
    holds: { ok: false, text: "no" },
    stock: { ok: false, text: "where supported" },
  },
  {
    name: "Sandboxes & brokers",
    keyOut: { ok: true, text: "yes" },
    holds: { ok: false, text: "deny, approve retry" },
    stock: { ok: false, text: "varies" },
  },
  {
    name: "Hyperion",
    keyOut: { ok: true, text: "yes — HYP_GHOST_*" },
    holds: { ok: true, text: "yes — HTTP + SQL in-flight" },
    stock: { ok: true, text: "yes" },
    highlight: true,
  },
];

function Status({ cell, highlight }: { cell: Cell; highlight?: boolean | undefined }) {
  return (
    <span className={`inline-flex items-center gap-2.5 font-mono text-[13px] ${highlight ? "text-fg" : "text-muted"}`}>
      <span
        className={`tick ${cell.ok ? "bg-violet-hi" : "bg-faint"}`}
        aria-hidden="true"
      />
      <span>{cell.text}</span>
    </span>
  );
}

export function Solved() {
  return (
    <Section
      id="solved"
      n="05"
      label="the obvious question"
      rule={false}
      layout="stack"
      title={
        <>
          Hiding the key is <span className="pix">half</span> the job.
        </>
      }
      lede={
        <p>
          A proxy that swaps your real token will swap it straight into{" "}
          <code className="ic">DELETE /repos/acme/prod</code>. Hyperion holds that exact request until you decide.
        </p>
      }
    >
      <div className="mt-14 border-t border-border">
        <div className="hidden grid-cols-[minmax(0,1.25fr)_minmax(0,1.15fr)_minmax(0,1.25fr)_minmax(0,0.85fr)] gap-6 border-b border-border py-3.5 font-mono text-[11px] tracking-[0.12em] text-muted uppercase md:grid">
          <span>approach</span>
          <span>key out of agent?</span>
          <span>holds exact request?</span>
          <span>stock tools?</span>
        </div>

        <ul className="divide-y divide-border border-b border-border">
          {ROWS.map((row) => (
            <li
              key={row.name}
              className={`grid gap-4 py-5 md:grid-cols-[minmax(0,1.25fr)_minmax(0,1.15fr)_minmax(0,1.25fr)_minmax(0,0.85fr)] md:items-center md:gap-6 ${
                row.highlight ? "bg-violet-wash/60 px-4 shadow-[inset_2px_0_0_var(--violet-hi)] md:-mx-4 md:px-4" : ""
              }`}
            >
              <div>
                <span
                  className={`block text-[17px] font-semibold tracking-[-0.015em] ${
                    row.highlight ? "text-violet-hi" : "text-fg"
                  }`}
                >
                  {row.name}
                </span>
                {row.sub && <span className="mt-0.5 block font-mono text-[12px] text-muted">{row.sub}</span>}
              </div>

              <div className="flex flex-col gap-1">
                <span className="font-mono text-[10px] tracking-[0.12em] text-faint uppercase md:hidden">
                  key out of agent?
                </span>
                <Status cell={row.keyOut} highlight={row.highlight} />
              </div>

              <div className="flex flex-col gap-1">
                <span className="font-mono text-[10px] tracking-[0.12em] text-faint uppercase md:hidden">
                  holds exact request?
                </span>
                <Status cell={row.holds} highlight={row.highlight} />
              </div>

              <div className="flex flex-col gap-1">
                <span className="font-mono text-[10px] tracking-[0.12em] text-faint uppercase md:hidden">
                  stock tools?
                </span>
                <Status cell={row.stock} highlight={row.highlight} />
              </div>
            </li>
          ))}
        </ul>
      </div>

      <p className="mt-6 font-mono text-[12px] leading-[1.7] text-muted">
        closest prior art: sluice (holds single requests, matched by host) · infisical agent vault (brokers http and
        psql, approves on retry).
      </p>
    </Section>
  );
}
