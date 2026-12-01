import { useEffect, useRef, useState } from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";

const COMMAND = "curl -fsSL https://raw.githubusercontent.com/aetosdios27/hyperion/main/scripts/install.sh | sh";
const REVERT_MS = 1600;

const ICON =
  "col-start-1 row-start-1 transition-[opacity,scale,filter] duration-200 ease-out motion-reduce:scale-100 motion-reduce:blur-none";
const SHOWN = "opacity-100 scale-100 blur-none";
const HIDDEN = "opacity-0 scale-50 blur-[4px]";

export function InstallCommand() {
  // When the last copy happened; each copy restarts the revert timer.
  const [copiedAt, setCopiedAt] = useState<number | null>(null);
  const codeRef = useRef<HTMLElement>(null);
  const copied = copiedAt !== null;

  useEffect(() => {
    if (copiedAt === null) return;
    const id = setTimeout(() => setCopiedAt(null), REVERT_MS);
    return () => clearTimeout(id);
  }, [copiedAt]);

  async function copy() {
    try {
      await navigator.clipboard.writeText(COMMAND);
    } catch {
      // No clipboard access: select the command so it can be copied by hand.
      if (codeRef.current) window.getSelection()?.selectAllChildren(codeRef.current);
      return;
    }
    setCopiedAt(Date.now());
    toast("Copied to clipboard");
  }

  return (
    <div className="bg-raised flex h-11 items-center gap-3 rounded-lg border border-border pr-1.5 pl-3.5 font-mono text-[13px]">
      <span aria-hidden="true" className="text-muted select-none">
        $
      </span>
      {/* The command is wider than the column; the fade says it keeps going. */}
      <code
        ref={codeRef}
        className="min-w-0 flex-1 overflow-x-auto whitespace-nowrap [mask-image:linear-gradient(to_right,#000_calc(100%-40px),transparent)] [scrollbar-width:none]"
      >
        {COMMAND}
      </code>
      <Tooltip>
        <TooltipTrigger asChild>
          <Button variant="ghost" size="icon" aria-label="Copy install command" onClick={copy}>
            <span className="grid" aria-hidden="true">
              <svg
                viewBox="0 0 16 16"
                width={16}
                height={16}
                fill="none"
                stroke="currentColor"
                strokeWidth={1.4}
                strokeLinejoin="round"
                className={`${ICON} ${copied ? HIDDEN : SHOWN}`}
              >
                <rect x="5.5" y="5.5" width="8" height="8" rx="1.5" />
                <path d="M10.5 3.5v-.25A.75.75 0 0 0 9.75 2.5h-6.5a.75.75 0 0 0-.75.75v6.5c0 .41.34.75.75.75h.25" />
              </svg>
              <svg
                viewBox="0 0 16 16"
                width={16}
                height={16}
                fill="none"
                stroke="currentColor"
                strokeWidth={1.6}
                strokeLinecap="round"
                strokeLinejoin="round"
                className={`${ICON} ${copied ? SHOWN : HIDDEN}`}
              >
                <path d="M3.5 8.5l3 3 6-7" />
              </svg>
            </span>
          </Button>
        </TooltipTrigger>
        <TooltipContent>Copy</TooltipContent>
      </Tooltip>
      <span className="sr-only" aria-live="polite">
        {copied ? "Copied" : ""}
      </span>
    </div>
  );
}
