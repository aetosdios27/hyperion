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

/** The hero's primary 1-line install copy CTA: HUD-bracketed button. */
export function CopyPill({ command }: { command: string }) {
  const { copied, copy, ref } = useCopy(command);
  return (
    <button
      type="button"
      onClick={copy}
      aria-label={`Copy ${command}`}
      className="hud group inline-flex h-12 max-w-full cursor-pointer items-center gap-3 bg-violet/12 pr-4 pl-4 font-mono text-[13px] font-medium tracking-[0.01em] text-fg hover:bg-violet/20 sm:pr-4 sm:pl-5 sm:text-[13.5px]"
    >
      <span className="shrink-0 text-violet-hi select-none" aria-hidden="true">
        $
      </span>
      <span className="grid min-w-0 items-center text-left">
        <code
          ref={ref}
          className={`col-start-1 row-start-1 truncate whitespace-nowrap transition-[opacity,filter,transform] duration-200 ease-out motion-reduce:transition-none ${
            copied ? "scale-[0.98] opacity-0 blur-[4px]" : "scale-100 opacity-100 blur-0"
          }`}
        >
          {command}
        </code>
        <span
          aria-hidden={!copied}
          className={`col-start-1 row-start-1 whitespace-nowrap text-violet-hi transition-[opacity,filter,transform] duration-200 ease-out motion-reduce:transition-none ${
            copied ? "scale-100 opacity-100 blur-0" : "pointer-events-none scale-[0.98] opacity-0 blur-[4px]"
          }`}
        >
          <Scritto value={copied ? "copied" : "copy"} respectMotionPreference />
        </span>
      </span>
      <span className="shrink-0 text-violet-hi/80 transition-colors group-hover:text-violet-hi">
        <CopyGlyph copied={copied} />
      </span>
      <span className="sr-only" aria-live="polite">
        {copied ? "Copied" : ""}
      </span>
    </button>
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
