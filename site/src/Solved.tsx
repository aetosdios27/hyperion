import { Section } from "./Section";

const ANSWERS = [
  {
    q: "Secret managers",
    eg: "doppler run, op run",
    a: "They put the real key in the agent's environment. Anything the agent can read, it can send.",
  },
  {
    q: "Sandboxes and credential brokers",
    eg: "",
    a: "They hide the key. But their approval covers a later retry, not the original request the agent made.",
  },
  {
    q: "Short-lived tokens",
    eg: "",
    a: "Still real keys for their lifetime. A DELETE in that window goes through.",
  },
] as const;

export function Solved() {
  return (
    <Section
      id="solved"
      n="05"
      label="the obvious question"
      title="Isn't this already solved?"
      lede={
        <p>
          Hiding the key is half the job. A proxy that swaps in your real token will swap it straight into{" "}
          <code className="ic">DELETE /repos/acme/prod</code>.
        </p>
      }
    >
      <dl className="border-t border-border">
        {ANSWERS.map((x) => (
          <div key={x.q} className="grid gap-2 border-b border-border py-6 sm:grid-cols-[minmax(0,0.8fr)_minmax(0,1.2fr)] sm:gap-8">
            <dt>
              <span className="block text-[19px] font-semibold tracking-[-0.015em]">{x.q}</span>
              {x.eg && <span className="mt-1 block font-mono text-[13px] text-muted">{x.eg}</span>}
            </dt>
            <dd className="text-[16px] leading-[1.6] text-soft">{x.a}</dd>
          </div>
        ))}
        <div className="grid gap-2 py-6 shadow-[inset_2px_0_0_var(--violet-hi)] sm:grid-cols-[minmax(0,0.8fr)_minmax(0,1.2fr)] sm:gap-8">
          <dt className="pl-4 text-[19px] font-semibold tracking-[-0.015em] text-violet-hi">Hyperion</dt>
          <dd className="pl-4 text-[16px] leading-[1.6] text-fg sm:pl-0">
            Holds the original request, matched by method and path, plus single Postgres statements. You approve or
            deny the request itself, or edit an HTTP request's headers and body before it goes.
          </dd>
        </div>
      </dl>
      <p className="mt-6 font-mono text-[13px] leading-[1.7] text-muted">
        closest prior art: sluice (holds single requests, matched by host) · infisical agent vault (brokers http and
        psql, approves on retry).
      </p>
    </Section>
  );
}
