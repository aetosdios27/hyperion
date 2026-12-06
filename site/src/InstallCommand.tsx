import { useEffect, useRef, useState } from "react";
import { toast } from "sonner";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";

const REVERT_MS = 1600;

function useCopy(text: string) {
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

function CopyGlyph({ copied }: { copied: boolean }) {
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

/** The hero's compact `$ hyp claude` button: HUD-bracketed copy action. */
export function CopyPill({ command }: { command: string }) {
  const { copied, copy, ref } = useCopy(command);
  return (
    <span className="hud-brackets relative inline-flex transition-transform duration-150 ease-out active:scale-[0.97]">
      <button
        type="button"
        onClick={copy}
        aria-label={`Copy ${command}`}
        className="group inline-flex h-12 cursor-pointer items-center gap-3.5 bg-violet/10 pr-4 pl-5 font-mono text-[14px] font-medium tracking-[0.05em] text-fg transition-colors duration-150 ease-out hover:bg-violet/18"
      >
        <span className="text-violet-hi select-none" aria-hidden="true">
          $
        </span>
        <code ref={ref}>{command}</code>
        <span className="text-violet-hi/80 transition-colors group-hover:text-violet-hi">
          <CopyGlyph copied={copied} />
        </span>
        <span className="sr-only" aria-live="polite">
          {copied ? "Copied" : ""}
        </span>
      </button>
    </span>
  );
}

/** A full-width command row with a copy button; long commands scroll and fade. */
export function InstallCommand({ command, comment }: { command: string; comment?: string }) {
  const { copied, copy, ref } = useCopy(command);
  return (
    <div className="flex min-h-12 items-center gap-3 rounded-lg border border-border bg-surface pr-1.5 pl-4 font-mono text-[13px]">
      <span aria-hidden="true" className="text-violet-hi select-none">
        $
      </span>
      <div className="min-w-0 flex-1 overflow-x-auto py-3 whitespace-nowrap [mask-image:linear-gradient(to_right,#000_calc(100%-32px),transparent)] [scrollbar-width:none]">
        <code ref={ref}>{command}</code>
        {comment && <span className="pr-8 pl-3 text-muted select-none"># {comment}</span>}
      </div>
      <Tooltip>
        <TooltipTrigger asChild>
          <span className="hud-brackets hud-brackets-muted relative inline-flex shrink-0 transition-transform duration-150 ease-out active:scale-[0.96]">
            <button
              type="button"
              onClick={copy}
              aria-label={`Copy ${command}`}
              className="relative grid size-9 cursor-pointer place-items-center bg-raised text-soft transition-colors duration-150 hover:bg-white/8 hover:text-fg"
            >
              <CopyGlyph copied={copied} />
            </button>
          </span>
        </TooltipTrigger>
        <TooltipContent>Copy</TooltipContent>
      </Tooltip>
      <span className="sr-only" aria-live="polite">
        {copied ? "Copied" : ""}
      </span>
    </div>
  );
}
