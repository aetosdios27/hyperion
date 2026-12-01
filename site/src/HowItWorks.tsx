const DIAGRAM = `agent            sees HYP_GHOST_* placeholders only
  │
  ▼
hyperion         policy  →  allow · deny · freeze
  │              vault   →  real key, injected in memory
  │              ledger  →  every decision, no secret values
  ▼
api.stripe.com   receives the real key`;

export function HowItWorks() {
  return (
    <section aria-labelledby="how">
      <h2 id="how">How it works</h2>
      <div className="space-y-3">
        <p>
          Run your agent through <code>hyperion run</code>. Hyperion starts a proxy on your machine and points the
          agent at it.
        </p>
        <p>
          The agent's environment holds placeholders like <code>HYP_GHOST_STRIPE_API_KEY</code>. When a request
          leaves, Hyperion swaps in the real key, and only for the host that key belongs to.
        </p>
        <p>
          Each request is checked against your policy. Requests that match a freeze rule wait until you approve,
          edit or deny them. You answer in an inline drawer in your terminal, a tmux popup, a native prompt in your
          editor over MCP, or a one-time link on your phone.
        </p>
        <p>Responses are scrubbed on the way back, so a key that an API echoes never reaches the agent.</p>
      </div>
      <pre className="mt-6 overflow-x-auto text-[12.5px] leading-[1.3] text-muted">{DIAGRAM}</pre>
    </section>
  );
}
