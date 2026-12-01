const GUARANTEES = [
  [
    "Agents never hold real keys.",
    "Child processes only receive placeholders. Real values stay in memory, are zeroed when dropped, and never appear in logs or the audit ledger.",
  ],
  [
    "Keys only go to their own hosts.",
    "A Stripe key is only ever sent to api.stripe.com. A custom key pauses the first time it heads to a new host, until you pin that host.",
  ],
  [
    "It fails closed.",
    "Policy errors, unknown placeholders, oversized bodies, opaque tunnels and approvals that time out are all denied.",
  ],
  ["Streams are scrubbed too.", "Keys are removed from chunked and server-sent event responses, raw or percent-encoded."],
  [
    "Every decision is recorded.",
    "A local SQLite ledger records each request, the placeholder names it used, and who approved it.",
  ],
] as const;

export function Guarantees() {
  return (
    <section aria-labelledby="guarantees">
      <h2 id="guarantees">Guarantees</h2>
      <dl className="space-y-3">
        {GUARANTEES.map(([term, description]) => (
          <div key={term}>
            <dt className="font-medium">{term}</dt>
            <dd className="text-pretty text-muted">{description}</dd>
          </div>
        ))}
      </dl>
    </section>
  );
}
