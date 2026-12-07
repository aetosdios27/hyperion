import type { ReactNode } from "react";
import { Section } from "./Section";

function Pane({ label, note, children }: { label: string; note?: ReactNode; children: ReactNode }) {
  return (
    <div className="min-w-0 border border-border bg-bg">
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
      label="your .env"
      title="Keep your .env. Change nothing."
      lede={
        <>
          <p>
            Your agent needs <code className="ic">./.env</code> to run tests, not to steal your keys.{" "}
            <code className="ic">hyp claude</code> loads your secrets into an in-memory vault and hands the agent safe
            placeholders instead. Non-secrets like <code className="ic">PORT</code> pass right through, and your file on
            disk is untouched.
          </p>
          <p className="mt-4">
            Want a <code className="ic">.env</code> you can safely commit to git? Run{" "}
            <code className="ic">hyp env ghost</code> to replace every raw key with a placeholder.
          </p>
        </>
      }
    >
      <div className="grid gap-3 border border-border bg-surface p-3 sm:p-4">
        <Pane label="./.env" note="your app's keys · untouched">
          <Key>STRIPE_SECRET_KEY</Key>=sk_live_<Dim>••••••••</Dim>
          {"\n"}
          <Key>GITHUB_TOKEN</Key>=ghp_<Dim>••••••••</Dim>
          {"\n"}
          <Key>PORT</Key>=3000
        </Pane>

        <div className="flex items-center gap-3 px-1 py-1 font-mono text-[14px]">
          <span className="text-violet-hi">$</span>
          <span className="text-fg">hyp run -- claude</span>
          <span className="h-px flex-1 bg-border-strong" aria-hidden="true" />
          <span className="text-muted">or: hyp claude</span>
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <Pane label="claude's env" note="what the agent holds">
            <Key>STRIPE_SECRET_KEY</Key>=<wbr />
            <Ghost>HYP_GHOST_STRIPE_SECRET_KEY</Ghost>
            {"\n"}
            <Key>GITHUB_TOKEN</Key>=<wbr />
            <Ghost>HYP_GHOST_GITHUB_TOKEN</Ghost>
            {"\n"}
            <Key>PORT</Key>=3000
          </Pane>
          <Pane label="on the wire" note="swapped by Hyperion">
            <Dim>→ api.stripe.com</Dim>
            {"\n"}
            <Key>Bearer</Key> sk_live_<Dim>••••••••</Dim>
            {"\n"}
            <Dim>→ api.github.com</Dim>
            {"\n"}
            <Key>Bearer</Key> ghp_<Dim>••••••••</Dim>
          </Pane>
        </div>
        <p className="px-1 font-mono text-[13px] leading-[1.6] text-muted">
          Your Stripe key only ever leaves for <span className="text-soft">api.stripe.com</span>. Sent anywhere else, it
          stays a useless placeholder.
        </p>
      </div>
    </Section>
  );
}
