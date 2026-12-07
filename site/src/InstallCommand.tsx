import { Fragment, useEffect, useId, useRef, useState, type KeyboardEvent } from "react";
import { motion, useReducedMotion } from "motion/react";
import Scritto from "@scritto/react";
import { toast } from "sonner";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { ClaudeGlyph, CurlGlyph, OpenAIGlyph, OpenCodeGlyph, PostgresGlyph } from "./TargetGlyphs";

const REVERT_MS = 1600;

export function useCopy(text: string) {
  const [copiedAt, setCopiedAt] = useState<number | null>(null);
  const ref = useRef<HTMLElement>(null);

  useEffect(() => {
    if (copiedAt === null) return;
    const id = setTimeout(() => setCopiedAt(null), REVERT_MS);
    return () => clearTimeout(id);
  }, [copiedAt]);

  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      // No clipboard access: select the command so it can be copied by hand.
      if (ref.current) window.getSelection()?.selectAllChildren(ref.current);
      return;
    }
    setCopiedAt(Date.now());
    toast("Copied to clipboard");
  }

  return { copied: copiedAt !== null, copy, ref };
}

const ICON = "col-start-1 row-start-1 transition-[opacity,scale,filter] duration-200 ease-out motion-reduce:transition-none";

export function CopyGlyph({ copied }: { copied: boolean }) {
  return (
    <span className="grid" aria-hidden="true">
      <svg
        viewBox="0 0 16 16"
        width={15}
        height={15}
        fill="none"
        stroke="currentColor"
        strokeWidth={1.4}
        strokeLinejoin="round"
        className={`${ICON} ${copied ? "scale-50 opacity-0 blur-[3px]" : ""}`}
      >
        <rect x="5.5" y="5.5" width="8" height="8" rx="1.5" />
        <path d="M10.5 3.5v-.25A.75.75 0 0 0 9.75 2.5h-6.5a.75.75 0 0 0-.75.75v6.5c0 .41.34.75.75.75h.25" />
      </svg>
      <svg
        viewBox="0 0 16 16"
        width={15}
        height={15}
        fill="none"
        stroke="var(--violet-hi)"
        strokeWidth={1.7}
        strokeLinecap="round"
        strokeLinejoin="round"
        className={`${ICON} ${copied ? "" : "scale-50 opacity-0 blur-[3px]"}`}
      >
        <path d="M3.5 8.5l3 3 6-7" />
      </svg>
    </span>
  );
}

const HERO_TARGETS = [
  { id: "claude", name: "Claude Code", cmd: "hyp claude", Glyph: ClaudeGlyph },
  { id: "codex", name: "Codex", cmd: "hyp codex", Glyph: OpenAIGlyph },
  { id: "opencode", name: "OpenCode", cmd: "hyp opencode", Glyph: OpenCodeGlyph },
  { id: "curl", name: "curl", cmd: "hyp curl api.stripe.com/v1/charges", Glyph: CurlGlyph },
  { id: "psql", name: "psql", cmd: "hyp psql $DATABASE_URL", Glyph: PostgresGlyph },
] as const;

type HeroTargetId = (typeof HERO_TARGETS)[number]["id"];

/**
 * The hero command instrument: one reticle-framed unit. A rail of monochrome target marks on top
 * (a violet cell with an LED tick slides to the active one), the live command below it morphing
 * with Scritto, and a fixed-size copy cell, so nothing reflows when the target or copy state changes.
 */
export function CopyPill() {
  const [target, setTarget] = useState<HeroTargetId>("claude");
  const index = HERO_TARGETS.findIndex((t) => t.id === target);
  const active = HERO_TARGETS[index] ?? HERO_TARGETS[0];
  const { copied, copy, ref } = useCopy(active.cmd);
  const reduce = useReducedMotion();
  const tabs = useRef<(HTMLButtonElement | null)[]>([]);
  const panelId = useId();

  function onKeyDown(e: KeyboardEvent<HTMLDivElement>) {
    const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
    let next = step === undefined ? -1 : (index + step + HERO_TARGETS.length) % HERO_TARGETS.length;
    if (e.key === "Home") next = 0;
    if (e.key === "End") next = HERO_TARGETS.length - 1;
    const t = HERO_TARGETS[next];
    if (!t) return;
    e.preventDefault();
    setTarget(t.id);
    tabs.current[next]?.focus();
  }

  return (
    <div className="reticle w-full max-w-[460px] border border-border-strong bg-surface">
      <div className="flex h-11 items-stretch justify-between border-b border-border">
        <div
          role="tablist"
          aria-label="Run with"
          onKeyDown={onKeyDown}
          className="flex items-stretch"
        >
          {HERO_TARGETS.map((t, i) => {
            const on = t.id === target;
            return (
              <Tooltip key={t.id}>
                <TooltipTrigger asChild>
                  <button
                    ref={(el) => {
                      tabs.current[i] = el;
                    }}
                    type="button"
                    role="tab"
                    aria-selected={on}
                    aria-controls={panelId}
                    aria-label={t.name}
                    tabIndex={on ? 0 : -1}
                    onClick={() => setTarget(t.id)}
                    className={`relative grid w-11 cursor-pointer place-items-center transition-colors duration-150 focus-visible:z-10 focus-visible:outline-offset-[-3px] sm:w-12 ${
                      on ? "text-fg" : "text-muted hover:bg-white/[0.03] hover:text-soft"
                    }`}
                  >
                    {on && (
                      <motion.span
                        layoutId="hero-target"
                        aria-hidden="true"
                        transition={reduce ? { duration: 0 } : { type: "spring", duration: 0.38, bounce: 0.12 }}
                        className="absolute inset-0 bg-violet/16"
                      >
                        <span className="absolute inset-x-0 -bottom-px h-[2px] bg-violet-hi shadow-[0_0_10px_var(--violet-hi)]" />
                      </motion.span>
                    )}
                    <span className="relative">
                      <t.Glyph size={16} />
                    </span>
                  </button>
                </TooltipTrigger>
                <TooltipContent side="top">{t.name}</TooltipContent>
              </Tooltip>
            );
          })}
        </div>
        <span
          aria-hidden="true"
          className="flex min-w-0 items-center gap-2 overflow-hidden pr-3.5 pl-2 font-mono text-[11px] tracking-[0.08em] whitespace-nowrap text-muted uppercase"
        >
          <span className="size-[5px] shrink-0 bg-violet-hi shadow-[0_0_6px_var(--violet-hi)]" />
          <Scritto value={active.name} respectMotionPreference />
        </span>
      </div>

      <div
        id={panelId}
        role="tabpanel"
        aria-label={active.name}
        className="flex h-[52px] items-stretch bg-violet/[0.07]"
      >
        <div className="flex min-w-0 flex-1 items-center gap-2.5 overflow-hidden pr-2 pl-3.5 font-mono text-[13px] font-medium text-fg sm:pl-4 sm:text-[14px]">
          <span className="shrink-0 text-violet-hi select-none" aria-hidden="true">
            $
          </span>
          <code ref={ref} title={active.cmd} className="truncate whitespace-nowrap">
            <Scritto value={active.cmd} respectMotionPreference />
          </code>
        </div>
        <button
          type="button"
          onClick={copy}
          aria-label={copied ? "Copied" : `Copy ${active.cmd}`}
          className={`group grid w-12 shrink-0 cursor-pointer place-items-center border-l border-border transition-colors duration-150 ${
            copied ? "bg-violet/22 text-violet-hi" : "text-soft hover:bg-violet/14 hover:text-fg"
          }`}
        >
          <span className="transition-transform duration-100 ease-out group-active:scale-[0.86] motion-reduce:transition-none">
            <CopyGlyph copied={copied} />
          </span>
          <span className="sr-only" aria-live="polite">
            {copied ? "Copied" : ""}
          </span>
        </button>
      </div>
    </div>
  );
}

// Long URLs wrap after a slash, never mid-word. (<wbr> adds nothing to a copied selection.)
function breakAfterSlashes(text: string) {
  return text.split("/").map((part, i, parts) => (
    <Fragment key={i}>
      {part}
      {i < parts.length - 1 && (
        <>
          /<wbr />
        </>
      )}
    </Fragment>
  ));
}

/** A command row with a quiet copy button. Long commands wrap, so the whole thing is readable and selectable. */
export function InstallCommand({ command, comment }: { command: string; comment?: string }) {
  const { copied, copy, ref } = useCopy(command);
  return (
    <div className="flex items-start gap-3 border border-border bg-surface py-1.5 pr-1.5 pl-4 font-mono text-[13.5px] leading-[1.6]">
      <span aria-hidden="true" className="pt-[7px] text-violet-hi select-none">
        $
      </span>
      <div className="min-w-0 flex-1 py-[7px]">
        <code ref={ref} className="block break-words whitespace-pre-wrap [overflow-wrap:anywhere]">
          {breakAfterSlashes(command)}
        </code>
        {comment && <span className="mt-0.5 block text-muted select-none"># {comment}</span>}
      </div>
      <Tooltip>
        <TooltipTrigger asChild>
          <button
            type="button"
            onClick={copy}
            aria-label={`Copy ${command}`}
            className="grid size-9 shrink-0 cursor-pointer place-items-center rounded-md text-muted transition-colors duration-150 hover:bg-white/6 hover:text-fg"
          >
            <CopyGlyph copied={copied} />
          </button>
        </TooltipTrigger>
        <TooltipContent>Copy</TooltipContent>
      </Tooltip>
      <span className="sr-only" aria-live="polite">
        {copied ? "Copied" : ""}
      </span>
    </div>
  );
}
