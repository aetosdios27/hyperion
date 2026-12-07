import { useEffect, useState } from "react";
import { motion, useReducedMotion } from "motion/react";
import { Mark } from "./Mark";

type Mode = "allow" | "freeze";

const MODES: Record<
  Mode,
  {
    label: string;
    req: string;
    step1: string;
    step2: string;
    vaultNote: string;
    targetIndex: number;
    badge: string;
  }
> = {
  allow: {
    label: "Read call · auto-swapped",
    req: "GET /v1/charges  Bearer HYP_GHOST_STRIPE",
    step1: "policy: allow",
    step2: "real key pinned to api.stripe.com",
    vaultNote: "resolved in memory · zeroized",
    targetIndex: 1,
    badge: "200 OK · reply scrubbed",
  },
  freeze: {
    label: "Destructive call · frozen mid-flight",
    req: "DELETE /repos/acme/prod  Bearer HYP_GHOST_GH",
    step1: "policy: freeze",
    step2: "held unsent until you press [a] or [d]",
    vaultNote: "terminal drawer waiting on you",
    targetIndex: 0,
    badge: "FROZEN · 0 bytes sent",
  },
};

/**
 * Live animated wire-flow diagram: shows the entire Hyperion loop in 2 seconds.
 * Cycles automatically between a host-pinned swap and a mid-flight freeze, or click to inspect either.
 */
export function FlowDiagram() {
  const reduced = useReducedMotion();
  const [mode, setMode] = useState<Mode>("allow");
  const [step, setStep] = useState(0); // 0: agent->proxy, 1: proxy<->vault, 2: proxy->upstream / frozen
  const [pinned, setPinned] = useState(false);

  useEffect(() => {
    if (reduced) {
      setStep(2);
      return;
    }
    const id = window.setInterval(() => {
      setStep((prev) => {
        if (prev < 2) return prev + 1;
        if (!pinned) setMode((m) => (m === "allow" ? "freeze" : "allow"));
        return 0;
      });
    }, 1500);
    return () => window.clearInterval(id);
  }, [pinned, reduced]);

  const active = MODES[mode];
  const isFreeze = mode === "freeze";

  return (
    <div
      aria-label="Live Hyperion wire architecture diagram"
      className="border border-border bg-surface p-5 sm:p-7"
    >
      {/* Top control strip: lets visitors toggle between safe swap and mid-flight freeze */}
      <div className="mb-6 flex flex-wrap items-center justify-between gap-3 border-b border-border pb-4">
        <div className="flex flex-wrap items-center gap-2 font-mono text-[11.5px]">
          {(["allow", "freeze"] as const).map((m) => {
            const on = mode === m;
            return (
              <button
                key={m}
                type="button"
                onClick={() => {
                  setMode(m);
                  setStep(0);
                  setPinned(true);
                }}
                className={`cursor-pointer border px-2.5 py-1 transition-colors ${
                  on
                    ? m === "freeze"
                      ? "border-[#f5b942]/70 bg-[#f5b942]/14 text-[#f5b942]"
                      : "border-violet-hi/70 bg-violet/16 text-fg"
                    : "border-border bg-bg text-muted hover:text-soft"
                }`}
              >
                {m === "allow" ? "● safe read (swap)" : "● risky write (freeze)"}
              </button>
            );
          })}
        </div>
        <span className="truncate font-mono text-[11.5px] text-soft">
          <span className={isFreeze ? "text-[#f5b942]" : "text-violet-hi"}>$ </span>
          {active.req}
        </span>
      </div>

      {/* Main 3-stage horizontal architecture */}
      <div className="grid items-center gap-6 lg:grid-cols-[minmax(0,1fr)_auto_minmax(0,1.2fr)_auto_minmax(0,0.95fr)] lg:gap-0">
        {/* 1. Sandboxed Agent */}
        <div
          className={`border bg-bg p-4 transition-colors duration-300 ${
            step === 0 ? "border-violet-hi/70 shadow-[0_0_24px_rgb(139_102_255/0.14)]" : "border-border-strong"
          }`}
        >
          <div className="flex items-center justify-between gap-2 border-b border-border pb-2.5 font-mono text-[11px] tracking-[0.06em] text-muted uppercase">
            <span className="text-fg">Sandboxed Agent</span>
            <span className="text-violet-hi">hyp --strict</span>
          </div>
          <p className="mt-3 font-mono text-[12px] leading-[1.6] text-soft">
            <span className="text-muted">env: </span>
            <span className="text-violet-hi">HYP_GHOST_*</span>
          </p>
          <p className="mt-1 font-mono text-[11.5px] text-muted">Claude Code · Codex · curl · psql</p>
        </div>

        {/* Wire 1: Agent -> Proxy with animated packet */}
        <div className="hidden flex-col items-center px-3 lg:flex" aria-hidden="true">
          <span className="mb-1.5 inline-flex items-center gap-1.5 font-mono text-[11px] text-soft">
            <span className="inline-block h-2 w-2 bg-violet-hi" />
            fake key
          </span>
          <div className="relative h-px w-24 bg-border-strong">
            {!reduced && step === 0 && (
              <motion.span
                key={`w1-${mode}`}
                initial={{ left: 0, opacity: 0.4 }}
                animate={{ left: "calc(100% - 8px)", opacity: 1 }}
                transition={{ duration: 0.9, ease: "easeInOut" }}
                className="absolute -top-[3px] h-[7px] w-[7px] bg-violet-hi shadow-[0_0_10px_#9b7eff]"
              />
            )}
            <span className="absolute -right-px -top-[3px] h-0 w-0 border-y-[3.5px] border-l-[5px] border-y-transparent border-l-border-strong" />
          </div>
          <span
            className={`mt-1.5 font-mono text-[10.5px] transition-colors ${
              step >= 1 ? (isFreeze ? "text-[#f5b942]" : "text-violet-hi") : "text-muted"
            }`}
          >
            {step >= 1 ? `✓ ${active.step1}` : "checking policy…"}
          </span>
        </div>

        {/* 2. Center: Hyperion Proxy (electric violet highlight) + Local Vault below */}
        <div className="flex flex-col items-stretch">
          <div
            className={`border px-4 py-3.5 text-[#09090b] transition-all duration-300 ${
              isFreeze && step >= 1
                ? "border-[#f5b942] bg-[#f5b942] shadow-[0_0_28px_rgb(245_185_66/0.28)]"
                : "border-[#9b7eff] bg-[#9b7eff] shadow-[0_0_28px_rgb(155_126_255/0.24)]"
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-2 font-mono text-[13px] font-semibold tracking-[-0.01em]">
                <Mark size={16} tone="dark" />
                Hyperion Proxy
              </span>
              <span className="border border-[#09090b]/25 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase">
                {isFreeze && step >= 1 ? "FROZEN" : "127.0.0.1"}
              </span>
            </div>
            <div className="mt-2.5 flex flex-wrap gap-x-3 gap-y-1 font-mono text-[11px] font-medium text-[#09090b]/80">
              <span>✓ host-pinned swap</span>
              <span>✓ freeze risky writes</span>
              <span>✓ scrub replies</span>
            </div>
          </div>

          {/* Vertical connector to Local Vault + Human Gate */}
          <div className="relative mx-auto flex h-7 w-px items-center justify-center" aria-hidden="true">
            <span className="h-full w-px border-l border-dashed border-violet-hi/60" />
            {!reduced && step === 1 && (
              <motion.span
                key={`v1-${mode}`}
                initial={{ top: "100%", opacity: 0.5 }}
                animate={{ top: "0%", opacity: 1 }}
                transition={{ duration: 0.7, ease: "easeInOut" }}
                className={`absolute -left-[3px] h-[7px] w-[7px] ${
                  isFreeze
                    ? "bg-[#f5b942] shadow-[0_0_10px_#f5b942]"
                    : "bg-violet-hi shadow-[0_0_10px_#9b7eff]"
                }`}
              />
            )}
          </div>

          <div
            className={`border bg-bg px-3.5 py-2.5 font-mono text-[11.5px] transition-colors duration-300 ${
              step === 1
                ? isFreeze
                  ? "border-[#f5b942]/80 shadow-[0_0_20px_rgb(245_185_66/0.16)]"
                  : "border-violet-hi/80 shadow-[0_0_20px_rgb(155_126_255/0.16)]"
                : "border-border-strong"
            }`}
          >
            <div className="flex items-center justify-between gap-2 text-fg">
              <span>Local Vault + Terminal Gate</span>
              <span className={isFreeze ? "text-[#f5b942]" : "text-violet-hi"}>
                {isFreeze ? "[a] approve · [d] deny" : "~/.hyperion"}
              </span>
            </div>
            <p className="mt-1 text-[11px] text-muted">{active.vaultNote}</p>
          </div>
        </div>

        {/* Wire 2: Proxy -> Upstream */}
        <div className="hidden flex-col items-center px-3 lg:flex" aria-hidden="true">
          <span
            className={`mb-1.5 inline-flex items-center gap-1.5 font-mono text-[11px] ${
              isFreeze ? "text-[#f5b942]" : "text-fg"
            }`}
          >
            <span className={`inline-block h-2 w-2 ${isFreeze ? "bg-[#f5b942]" : "bg-[#9b7eff]"}`} />
            {isFreeze ? "blocked" : "real key"}
          </span>
          <div
            className={`relative h-px w-24 ${
              isFreeze ? "border-t border-dashed border-[#f5b942]/50" : "bg-violet-hi/60"
            }`}
          >
            {!reduced && step === 2 && !isFreeze && (
              <motion.span
                key="w2-allow"
                initial={{ left: 0, opacity: 0.4 }}
                animate={{ left: "calc(100% - 8px)", opacity: 1 }}
                transition={{ duration: 0.85, ease: "easeInOut" }}
                className="absolute -top-[3px] h-[7px] w-[7px] bg-[#9b7eff] shadow-[0_0_10px_#9b7eff]"
              />
            )}
            {isFreeze ? (
              <span className="absolute left-1/2 -top-[8px] -translate-x-1/2 bg-surface px-1 font-mono text-[11px] font-bold text-[#f5b942]">
                ×
              </span>
            ) : (
              <span className="absolute -right-px -top-[3px] h-0 w-0 border-y-[3.5px] border-l-[5px] border-y-transparent border-l-violet-hi" />
            )}
          </div>
          <span className="mt-1.5 font-mono text-[10.5px] text-muted">
            {step === 2 ? active.badge : "waiting…"}
          </span>
        </div>

        {/* 3. Upstream targets */}
        <div className="grid gap-2 font-mono text-[12px]">
          {[
            ["GitHub", "api.github.com"],
            ["Stripe", "api.stripe.com"],
            ["Postgres · AWS", "verified TLS"],
          ].map(([name, host], idx) => {
            const hit = step === 2 && idx === active.targetIndex;
            return (
              <div
                key={name}
                className={`flex items-center justify-between gap-3 border bg-bg px-3.5 py-2.5 transition-colors duration-300 ${
                  hit
                    ? isFreeze
                      ? "border-[#f5b942]/60 text-muted"
                      : "border-violet-hi/80 shadow-[0_0_18px_rgb(155_126_255/0.16)]"
                    : "border-border-strong"
                }`}
              >
                <span className={`font-medium ${hit && isFreeze ? "text-muted line-through" : "text-fg"}`}>{name}</span>
                <span className={`text-[11px] ${hit ? (isFreeze ? "text-[#f5b942]" : "text-violet-hi") : "text-muted"}`}>
                  {hit ? (isFreeze ? "never reached" : "200 OK") : host}
                </span>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
