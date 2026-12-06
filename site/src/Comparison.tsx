import { SECURITY_URL } from "./links";
import { Section } from "./Section";

// "yes" draws a violet tick; anything else a gray one.
type Cell = { yes?: true; text: string };
type Row = { said: string; out: Cell; holds: Cell; stock: Cell; us?: true };

const COLUMNS = ["What the replies said", "Real key out of the agent?", "Holds the exact request for you?", "Stock gh, curl, psql on your machine?"] as const;

const ROWS: readonly Row[] = [
  {
    said: "“just use Doppler / 1Password / Vault”",
    out: { text: "no. doppler run and op run put it in the env" },
    holds: { text: "no" },
    stock: { yes: true, text: "yes" },
  },
  {
    said: "“short-lived, scoped tokens”",
    out: { text: "no. a real key, for its lifetime" },
    holds: { text: "no" },
    stock: { text: "where the provider issues them" },
  },
  {
    said: "“run it in a sandbox”",
    out: { yes: true, text: "yes, in sandboxes that substitute keys" },
    holds: { text: "rules block it; approval covers a later retry" },
    stock: { text: "inside the sandbox" },
  },
  {
    said: "“put a credential broker in front”",
    out: { yes: true, text: "yes" },
    holds: { text: "policy hook; deny, then approve the retry" },
    stock: { yes: true, text: "yes" },
  },
  {
    said: "“route it through a Lambda”",
    out: { yes: true, text: "yes" },
    holds: { text: "whatever you build" },
    stock: { text: "new endpoints per API" },
  },
  {
    said: "hyperion",
    us: true,
    out: { yes: true, text: "yes. the agent gets HYP_GHOST_*" },
    holds: { yes: true, text: "yes. the original waits. http: approve, deny, edit. sql: approve, deny" },
    stock: { yes: true, text: "yes" },
  },
];

function Mark({ cell }: { cell: Cell }) {
  return (
    <span className="flex gap-2.5">
      <span className={`tick mt-[0.45em] ${cell.yes ? "bg-violet" : ""}`} aria-hidden="true" />
      <span>{cell.text}</span>
    </span>
  );
}

export function Comparison() {
  return (
    <Section
      id="compare"
      n="02"
      label="“this is already solved”"
      title={
        <>
          Hiding the key is <span className="pix">half</span> the job.
        </>
      }
      lede={
        <p>
          A proxy that swaps in your real token will swap it straight into{" "}
          <code className="ic">DELETE /repos/acme/prod</code>. Hyperion holds that exact request, unsent, until you
          decide.
        </p>
      }
    >
      {/* Desktop: the table. */}
      <table className="mt-16 hidden w-full border-collapse text-left md:table">
        <colgroup>
          <col className="w-[30%]" />
          <col className="w-[22%]" />
          <col className="w-[28%]" />
          <col className="w-[20%]" />
        </colgroup>
        <thead>
          <tr className="border-b border-border">
            {COLUMNS.map((c) => (
              <th key={c} scope="col" className="eyebrow px-4 pt-2 pb-5 align-bottom font-normal">
                {c}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {ROWS.map((row) => (
            <tr key={row.said} className={`border-b border-border align-top ${row.us ? "bg-violet-wash" : ""}`}>
              <th
                scope="row"
                className={`px-4 py-6 text-[16px] ${row.us ? "font-semibold text-fg shadow-[inset_2px_0_0_var(--violet)]" : "font-normal text-fg/90"}`}
              >
                {row.said}
              </th>
              {[row.out, row.holds, row.stock].map((cell, i) => (
                <td key={i} className={`px-4 py-6 font-mono text-[12.5px] leading-[1.6] ${row.us ? "text-fg" : "text-soft"}`}>
                  <Mark cell={cell} />
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>

      {/* Phones: one card per reply. */}
      <ul className="mt-12 grid gap-3 md:hidden">
        {ROWS.map((row) => (
          <li
            key={row.said}
            className={`rounded-lg border px-4 py-4 ${row.us ? "border-violet/50 bg-violet-wash" : "border-border"}`}
          >
            <p className={`text-[16px] ${row.us ? "font-semibold" : ""}`}>{row.said}</p>
            <dl className="mt-3 grid gap-2.5 font-mono text-[12px] leading-[1.55]">
              {[row.out, row.holds, row.stock].map((cell, i) => (
                <div key={i}>
                  <dt className="eyebrow text-[10px]">{COLUMNS[i + 1]}</dt>
                  <dd className={`mt-1 ${row.us ? "text-fg" : "text-soft"}`}>
                    <Mark cell={cell} />
                  </dd>
                </div>
              ))}
            </dl>
          </li>
        ))}
      </ul>

      <p className="mt-6 max-w-[1100px] font-mono text-[11.5px] leading-[1.7] text-muted">
        closest prior art, worth a look: sluice (holds single requests, matched by host) · infisical agent vault (brokers
        http and psql, approves on retry). what neither does: hold the original request matched by method and path, and
        hold a single postgres statement.
      </p>

      {/* The best reply we got, and the honest answer. */}
      <div className="mt-28 grid items-center gap-10 border-t border-border pt-16 lg:grid-cols-[1.15fr_1fr] lg:gap-20">
        <blockquote className="text-[clamp(28px,3.4vw,42px)] leading-[1.12] font-semibold tracking-[-0.035em]">
          “If it runs as the same user as the agent, the agent can just go get the keys.”
        </blockquote>
        <div className="font-mono text-[12.5px] leading-[1.75] text-soft">
          <p>
            the best reply we got. it's right. in default mode the agent's env holds only ghosts, but a process running
            as you can still read the vault. that's a speed bump.
          </p>
          <p className="mt-3">
            <span className="text-violet-hi">hyp run --strict</span> makes it a wall, on{" "}
            <span className="text-fg">linux</span> (namespaces, landlock, seccomp) and{" "}
            <span className="text-fg">macos</span> (deny-by-default seatbelt, live-tested in ci): the vault, loaded .env
            files and credential paths are invisible, and the only route out is hyperion. windows fails closed.{" "}
            <span className="text-violet-hi">hyp docker run</span> keeps every key on the host, outside the container.
          </p>
          <a href={SECURITY_URL} className="link mt-4 inline-block text-muted">
            read the threat model →
          </a>
        </div>
      </div>
    </Section>
  );
}
