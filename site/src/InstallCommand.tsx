import { Fragment, useEffect, useRef, useState } from "react";
import Scritto from "@scritto/react";
import { toast } from "sonner";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";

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
  { id: "claude", label: "claude", cmd: "hyp claude" },
  { id: "codex", label: "codex", cmd: "hyp codex" },
  { id: "opencode", label: "opencode", cmd: "hyp opencode" },
  { id: "curl", label: "curl", cmd: "hyp curl api.stripe.com/v1/charges" },
  { id: "psql", label: "psql", cmd: "hyp psql $DATABASE_URL" },
] as const;

type HeroTargetId = (typeof HERO_TARGETS)[number]["id"];

/**
 * Kiban-style tabbed hero command bar: all supported agents/CLIs visible at a glance,
 * clicking any tab morphs the command with Scritto, and the copy icon copies cleanly with zero width jump.
 */
export function CopyPill() {
  const [target, setTarget] = useState<HeroTargetId>("claude");
  const active = HERO_TARGETS.find((t) => t.id === target) ?? HERO_TARGETS[0];
  const { copied, copy, ref } = useCopy(active.cmd);

  return (
    <div className="w-full max-w-[460px]">
      <div className="flex items-center justify-between gap-2 border border-b-0 border-border-strong bg-surface/80 px-1.5 py-1">
        <div role="tablist" aria-label="Choose agent or CLI" className="flex flex-wrap items-center gap-0.5">
          {HERO_TARGETS.map((t) => {
            const on = t.id === target;
            return (
              <button
                key={t.id}
                type="button"
                role="tab"
                aria-selected={on}
                onClick={() => setTarget(t.id)}
                className={`cursor-pointer px-2.5 py-1 font-mono text-[11.5px] transition-colors ${
                  on
                    ? "bg-violet/20 text-fg shadow-[inset_0_-1.5px_0_var(--violet-hi)]"
                    : "text-muted hover:text-soft"
                }`}
              >
                {t.label}
              </button>
            );
          })}
        </div>
        <span className="hidden pr-2 font-mono text-[11px] text-muted sm:inline">zero config</span>
      </div>

      <div className="hud flex h-12 items-center justify-between gap-3 bg-violet/12 pr-2 pl-4 font-mono text-[14px] font-medium text-fg">
        <div className="flex min-w-0 items-center gap-2.5 overflow-hidden">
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
          className="inline-flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center border border-transparent text-violet-hi/85 transition-colors hover:border-violet-hi/40 hover:bg-violet/16 hover:text-violet-hi"
        >
          <CopyGlyph copied={copied} />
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
