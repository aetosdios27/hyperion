import { Fragment, useEffect, useId, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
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

/** Fades a horizontally scrolling line at whichever edge still hides text. */
export function useEdgeFade<T extends HTMLElement>(key: string) {
  const ref = useRef<T>(null);
  const [edges, setEdges] = useState({ start: false, end: false });

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    el.scrollLeft = 0;
    const update = () => {
      const max = el.scrollWidth - el.clientWidth;
      setEdges({ start: el.scrollLeft > 1, end: max - el.scrollLeft > 1 });
    };
    update();
    // Watch the content too: a Scritto morph changes the line's width after the key changes.
    const ro = new ResizeObserver(update);
    ro.observe(el);
    if (el.firstElementChild) ro.observe(el.firstElementChild);
    el.addEventListener("scroll", update, { passive: true });
    return () => {
      ro.disconnect();
      el.removeEventListener("scroll", update);
    };
  }, [key]);

  const fade = 32;
  const mask =
    edges.start || edges.end
      ? `linear-gradient(to right, ${edges.start ? `transparent, #000 ${fade}px` : "#000"}, ${
          edges.end ? `#000 calc(100% - ${fade}px), transparent` : "#000"
        })`
      : undefined;
  return { ref, style: mask ? { maskImage: mask, WebkitMaskImage: mask } : undefined };
}

const INSTALL_METHODS = [
  { id: "curl", name: "Install script (macOS / Linux)", cmd: "curl -fsSL https://runhyperion.dev/install.sh | sh" },
  { id: "brew", name: "Homebrew", cmd: "brew install aetosdios27/tap/hyperion" },
  { id: "win", name: "Windows (PowerShell)", cmd: "irm https://runhyperion.dev/install.ps1 | iex" },
] as const;

const HERO_TARGETS = [
  { id: "claude", name: "Claude Code", cmd: "hyp claude", Glyph: ClaudeGlyph },
  { id: "codex", name: "Codex", cmd: "hyp codex", Glyph: OpenAIGlyph },
  { id: "opencode", name: "OpenCode", cmd: "hyp opencode", Glyph: OpenCodeGlyph },
  { id: "curl", name: "curl", cmd: "hyp curl api.stripe.com/v1/charges", Glyph: CurlGlyph },
  { id: "psql", name: "psql", cmd: `hyp sh -c 'exec psql "$DATABASE_URL"'`, Glyph: PostgresGlyph },
] as const;

/** Arrow / Home / End move through a tablist and take focus with them. */
function rovingKeys(e: KeyboardEvent, index: number, count: number, go: (next: number) => void) {
  const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
  let next = step === undefined ? -1 : (index + step + count) % count;
  if (e.key === "Home") next = 0;
  if (e.key === "End") next = count - 1;
  if (next < 0) return;
  e.preventDefault();
  go(next);
}

const SPRING = { type: "spring", duration: 0.38, bounce: 0.12 } as const;

/** The sliding violet cell under the active tab; its bottom edge lights the seam into the command row. */
function ActiveCell({ id }: { id: string }) {
  const reduce = useReducedMotion();
  return (
    <motion.span
      layoutId={id}
      aria-hidden="true"
      transition={reduce ? { duration: 0 } : SPRING}
      className="absolute inset-0 bg-violet/16"
    >
      <span className="absolute inset-x-0 -bottom-px h-[2px] bg-violet-hi shadow-[0_0_10px_var(--violet-hi)]" />
    </motion.span>
  );
}

/**
 * "01 INSTALL" → "01 COPIED". The label sits alone on the left of its strip and the tabs are pinned
 * right, so the morph can change its length without moving anything else.
 */
function StepLabel({ n, children }: { n: string; children: ReactNode }) {
  return (
    <span className="flex min-w-0 items-center gap-2.5 overflow-hidden pl-3.5 font-mono text-[11px] tracking-[0.08em] whitespace-nowrap text-soft uppercase sm:pl-4">
      <span className="text-violet-hi tabular-nums">{n}</span>
      {children}
    </span>
  );
}

/** One copyable line: violet `$`, the command (scrolls sideways with edge fades if it can't fit), a fixed copy cell. */
function CommandLine({ id, label, cmd, copy }: { id: string; label: string; cmd: string; copy: ReturnType<typeof useCopy> }) {
  const fade = useEdgeFade<HTMLDivElement>(cmd);
  return (
    <div id={id} role="tabpanel" aria-label={label} className="flex h-12 items-stretch bg-violet/[0.07]">
      <span aria-hidden="true" className="flex shrink-0 items-center pl-3.5 font-mono text-[13px] text-violet-hi select-none sm:pl-4 sm:text-[13.5px]">
        $
      </span>
      <div
        ref={fade.ref}
        style={fade.style}
        className="flex min-w-0 flex-1 items-center [scrollbar-width:none] overflow-x-auto pr-3 pl-2.5 font-mono text-[13px] font-medium whitespace-nowrap text-fg sm:text-[13.5px] [&::-webkit-scrollbar]:hidden"
      >
        {/* max-content width: Scritto lets multi-word values wrap, so the line has to be given room to stay one line. */}
        <code ref={copy.ref} title={cmd} className="w-max shrink-0 whitespace-nowrap">
          <Scritto value={cmd} respectMotionPreference />
        </code>
      </div>
      <button
        type="button"
        onClick={copy.copy}
        aria-label={copy.copied ? "Copied" : `Copy ${cmd}`}
        className={`group grid w-11 shrink-0 cursor-pointer place-items-center border-l border-border transition-colors duration-150 sm:w-12 ${
          copy.copied ? "bg-violet/22 text-violet-hi" : "text-soft hover:bg-violet/14 hover:text-fg"
        }`}
      >
        <span className="transition-transform duration-100 ease-out group-active:scale-[0.86] motion-reduce:transition-none">
          <CopyGlyph copied={copy.copied} />
        </span>
        <span className="sr-only" aria-live="polite">
          {copy.copied ? "Copied" : ""}
        </span>
      </button>
    </div>
  );
}

/**
 * The hero command instrument: one reticle-framed unit holding the whole first run, in order.
 *   01 install — install script or Homebrew, as a quiet text switch
 *   02 run     — a rail of monochrome target marks, the live command morphing with Scritto
 * Each step is a 36px control strip over a 48px command line with a fixed-size copy cell; commands
 * never wrap (they scroll sideways behind an edge fade), so switching or copying never reflows anything.
 */
export function HeroCommands() {
  const [methodIndex, setMethodIndex] = useState(0);
  const [targetIndex, setTargetIndex] = useState(0);
  const method = INSTALL_METHODS[methodIndex] ?? INSTALL_METHODS[0];
  const target = HERO_TARGETS[targetIndex] ?? HERO_TARGETS[0];
  const installCopy = useCopy(method.cmd);
  const runCopy = useCopy(target.cmd);
  const methodTabs = useRef<(HTMLButtonElement | null)[]>([]);
  const targetTabs = useRef<(HTMLButtonElement | null)[]>([]);
  const installPanel = useId();
  const runPanel = useId();

  const strip = "flex h-9 items-stretch justify-between gap-3 border-b border-border";
  const tab = "relative grid cursor-pointer place-items-center transition-colors duration-150 focus-visible:z-10 focus-visible:outline-offset-[-3px]";
  const idle = "text-muted hover:bg-white/[0.03] hover:text-soft";

  return (
    <div className="reticle w-full max-w-[520px] border border-border-strong bg-surface">
      <div className={strip}>
        <StepLabel n="01">
          <Scritto value={installCopy.copied ? "copied" : "install"} respectMotionPreference />
        </StepLabel>
        <div
          role="tablist"
          aria-label="Install with"
          onKeyDown={(e) =>
            rovingKeys(e, methodIndex, INSTALL_METHODS.length, (i) => {
              setMethodIndex(i);
              methodTabs.current[i]?.focus();
            })
          }
          className="flex items-stretch"
        >
          {INSTALL_METHODS.map((m, i) => {
            const on = i === methodIndex;
            return (
              <button
                key={m.id}
                ref={(el) => {
                  methodTabs.current[i] = el;
                }}
                type="button"
                role="tab"
                aria-selected={on}
                aria-controls={installPanel}
                aria-label={m.name}
                tabIndex={on ? 0 : -1}
                onClick={() => setMethodIndex(i)}
                className={`${tab} w-11 font-mono text-[12px] sm:w-12 ${on ? "text-fg" : idle}`}
              >
                {on && <ActiveCell id="hero-method" />}
                <span className="relative">{m.id}</span>
              </button>
            );
          })}
        </div>
      </div>
      {/* The seam between the two steps is the instrument's one strong rule. */}
      <div className="border-b border-border-strong">
        <CommandLine id={installPanel} label={method.name} cmd={method.cmd} copy={installCopy} />
      </div>

      <div className={strip}>
        <StepLabel n="02">
          {/* Phones only have room for the verb; the target's name rides along from sm up. */}
          <Scritto className="sm:hidden" value={runCopy.copied ? "copied" : "run"} respectMotionPreference />
          <Scritto
            className="hidden sm:inline"
            value={runCopy.copied ? "copied" : `run · ${target.name}`}
            respectMotionPreference
          />
        </StepLabel>
        <div
          role="tablist"
          aria-label="Run with"
          onKeyDown={(e) =>
            rovingKeys(e, targetIndex, HERO_TARGETS.length, (i) => {
              setTargetIndex(i);
              targetTabs.current[i]?.focus();
            })
          }
          className="flex items-stretch"
        >
          {HERO_TARGETS.map((t, i) => {
            const on = i === targetIndex;
            return (
              <Tooltip key={t.id}>
                <TooltipTrigger asChild>
                  <button
                    ref={(el) => {
                      targetTabs.current[i] = el;
                    }}
                    type="button"
                    role="tab"
                    aria-selected={on}
                    aria-controls={runPanel}
                    aria-label={t.name}
                    tabIndex={on ? 0 : -1}
                    onClick={() => setTargetIndex(i)}
                    className={`${tab} w-11 sm:w-12 ${on ? "text-fg" : idle}`}
                  >
                    {on && <ActiveCell id="hero-target" />}
                    <span className="relative">
                      <t.Glyph size={15} />
                    </span>
                  </button>
                </TooltipTrigger>
                <TooltipContent side="top">{t.name}</TooltipContent>
              </Tooltip>
            );
          })}
        </div>
      </div>
      <CommandLine id={runPanel} label={target.name} cmd={target.cmd} copy={runCopy} />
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
