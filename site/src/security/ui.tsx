import { useEffect, useState, type ReactNode } from "react";
import type { Cell } from "./content";

/** Section opener: numbered mono eyebrow, plain Geist headline, optional lede. */
export function SectionHead({
  id,
  n,
  label,
  title,
  children,
}: {
  id: string;
  n: string;
  label: string;
  title: ReactNode;
  children?: ReactNode;
}) {
  return (
    <header>
      <p className="font-mono text-[13px] leading-[1.5] tracking-[0.06em] text-soft uppercase">
        <span className="text-violet-hi">{n}</span>
        <span className="pl-3">{label}</span>
      </p>
      <h2
        id={`${id}-title`}
        className="mt-4 max-w-[820px] text-[30px] leading-[1.08] tracking-[-0.035em] sm:text-[40px]"
      >
        {title}
      </h2>
      {children && (
        <div className="mt-5 max-w-[720px] space-y-4 text-[16px] leading-[1.65] text-soft sm:text-[17px]">
          {children}
        </div>
      )}
    </header>
  );
}

/** Inline code inside prose. */
export function C({ children }: { children: ReactNode }) {
  return <code className="font-mono text-[0.9em] text-fg">{children}</code>;
}

const TICK: Record<Cell["v"], string> = {
  stopped: "bg-violet",
  partial: "bg-violet/45",
  // Hollow square: "not stopped" reads by shape as well as colour.
  not: "bg-transparent ring-1 ring-inset ring-soft",
};

/** A threat-model verdict: square marker, mono label, optional sans detail. */
export function Verdict({ cell }: { cell: Cell }) {
  return (
    <div>
      <span
        className={`flex items-center gap-2.5 font-mono text-[13px] leading-[1.5] ${
          cell.v === "not" ? "text-soft" : "text-fg"
        }`}
      >
        <span className={`tick ${TICK[cell.v]}`} aria-hidden="true" />
        {cell.label}
      </span>
      {cell.detail && <p className="mt-1 pl-[17px] text-[14px] leading-[1.5] text-soft">{cell.detail}</p>}
    </div>
  );
}

/** A copyable shell command. No toast: the button label is the feedback. */
export function Command({ cmd }: { cmd: string }) {
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const id = setTimeout(() => setCopied(false), 1600);
    return () => clearTimeout(id);
  }, [copied]);

  async function copy() {
    try {
      await navigator.clipboard.writeText(cmd);
      setCopied(true);
    } catch {
      // No clipboard access; the command stays selectable by hand.
    }
  }

  return (
    <div className="flex items-stretch border border-border-strong bg-surface">
      <pre className="min-w-0 flex-1 overflow-x-auto px-4 py-3.5 font-mono text-[13.5px] leading-[1.6] whitespace-pre-wrap [overflow-wrap:anywhere] text-fg sm:whitespace-pre">
        <code>
          <span className="pr-2 text-soft select-none" aria-hidden="true">
            $
          </span>
          {cmd}
        </code>
      </pre>
      <button
        type="button"
        onClick={copy}
        aria-label={`Copy command: ${cmd}`}
        className="w-[76px] shrink-0 border-l border-border font-mono text-[13px] text-soft transition-colors duration-150 hover:bg-raised hover:text-fg"
      >
        <span aria-live="polite">{copied ? "copied" : "copy"}</span>
      </button>
    </div>
  );
}

/** Track which section is in view, for the sidebar contents. */
export function useActiveSection(ids: readonly string[]) {
  const [active, setActive] = useState<string>(ids[0] ?? "");
  useEffect(() => {
    const els = ids.map((id) => document.getElementById(id)).filter((el): el is HTMLElement => el !== null);
    const io = new IntersectionObserver(
      (entries) => {
        for (const e of entries) if (e.isIntersecting) setActive(e.target.id);
      },
      { rootMargin: "-20% 0px -70% 0px" },
    );
    els.forEach((el) => io.observe(el));
    return () => io.disconnect();
  }, [ids]);
  return active;
}

/** True once the page has scrolled past the top. */
export function useScrolled() {
  const [scrolled, setScrolled] = useState(false);
  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 8);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);
  return scrolled;
}
