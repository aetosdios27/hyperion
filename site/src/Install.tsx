import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { CopyGlyph, useCopy } from "./InstallCommand";
import { RELEASE_URL, SECURITY_PAGE, VERSION } from "./links";

type Command = { command: string; note?: string };

const METHODS = [
  {
    id: "unix",
    label: "macOS / Linux",
    commands: [
      {
        command: "curl -fsSL https://raw.githubusercontent.com/aetosdios27/hyperion/main/scripts/install.sh | sh",
        note: "checks SHA-256, and SLSA provenance when gh is installed",
      },
    ],
  },
  { id: "brew", label: "Homebrew", commands: [{ command: "brew install aetosdios27/tap/hyperion" }] },
  {
    id: "windows",
    label: "Windows",
    commands: [
      {
        command: "irm https://raw.githubusercontent.com/aetosdios27/hyperion/main/scripts/install.ps1 | iex",
        note: "PowerShell",
      },
    ],
  },
  {
    id: "cargo",
    label: "Cargo",
    commands: [
      { command: "git clone https://github.com/aetosdios27/hyperion && cd hyperion" },
      { command: "cargo install --path crates/hyperion-cli", note: "Rust 1.89+, installs hyperion and hyp" },
    ],
  },
] as const satisfies readonly { id: string; label: string; commands: readonly Command[] }[];

type MethodId = (typeof METHODS)[number]["id"];

const FIRST_RUN: readonly { command: string; display?: string; what: string }[] = [
  { command: "hyp claude", what: "Run any agent or dev server on Ghost Credentials." },
  { command: "hyp --strict claude", what: "Add the kernel wall: Landlock on Linux, Seatbelt on macOS." },
  { command: "hyp env ghost", what: "Move .env secrets to the vault, commit the placeholders." },
  {
    command: "hyp --push vercel env add GEMINI_API_KEY production",
    display: "hyp --push vercel env add …",
    what: "Approve each real secret before it leaves for a cloud.",
  },
  { command: "hyp uninstall --dry-run", what: "See exactly what removal touches, before it does." },
];

/** Fades a horizontally scrolling line at whichever edge still hides text. */
function useEdgeFade<T extends HTMLElement>() {
  const ref = useRef<T>(null);
  const [edges, setEdges] = useState({ start: false, end: false });

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const update = () => {
      const max = el.scrollWidth - el.clientWidth;
      setEdges({ start: el.scrollLeft > 1, end: max - el.scrollLeft > 1 });
    };
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    el.addEventListener("scroll", update, { passive: true });
    return () => {
      ro.disconnect();
      el.removeEventListener("scroll", update);
    };
  }, []);

  const fade = 28;
  const mask =
    edges.start || edges.end
      ? `linear-gradient(to right, ${edges.start ? `transparent, #000 ${fade}px` : "#000"}, ${
          edges.end ? `#000 calc(100% - ${fade}px), transparent` : "#000"
        })`
      : undefined;
  return { ref, style: mask ? { maskImage: mask, WebkitMaskImage: mask } : undefined };
}

function CopyCell({ command, copy, copied }: { command: string; copy: () => void; copied: boolean }) {
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <button
          type="button"
          onClick={copy}
          aria-label={`Copy ${command}`}
          className="grid w-12 shrink-0 cursor-pointer place-items-center self-stretch border-l border-border text-muted transition-colors duration-150 hover:bg-raised hover:text-fg"
        >
          <CopyGlyph copied={copied} />
        </button>
      </TooltipTrigger>
      <TooltipContent>Copy</TooltipContent>
    </Tooltip>
  );
}

function InstallLine({ command, note }: Command) {
  const { copied, copy, ref } = useCopy(command);
  const fade = useEdgeFade<HTMLDivElement>();
  return (
    <div className="flex">
      <div
        ref={fade.ref}
        style={fade.style}
        className="min-w-0 flex-1 [scrollbar-width:none] overflow-x-auto px-5 py-[15px] font-mono text-[12px] leading-[1.6] whitespace-pre [&::-webkit-scrollbar]:hidden"
      >
        <span aria-hidden="true" className="pr-3 text-violet-hi select-none">
          $
        </span>
        <code ref={ref} className="text-fg">
          {command}
        </code>
        {note && <span className="block pl-[calc(1ch+0.75rem)] text-muted select-none"># {note}</span>}
      </div>
      <CopyCell command={command} copy={copy} copied={copied} />
      <span className="sr-only" aria-live="polite">
        {copied ? "Copied" : ""}
      </span>
    </div>
  );
}

function FirstRunRow({ command, display, what }: (typeof FIRST_RUN)[number]) {
  const { copied, copy, ref } = useCopy(command);
  return (
    <li className="flex transition-colors duration-150 hover:bg-raised/60">
      <div className="grid min-w-0 flex-1 gap-1 px-5 py-3.5 sm:grid-cols-[13.5rem_minmax(0,1fr)] sm:items-baseline sm:gap-6">
        <p className="truncate font-mono text-[12px] leading-[1.6] text-fg">
          <span aria-hidden="true" className="pr-3 text-violet-hi select-none">
            $
          </span>
          <code ref={ref} title={display ? command : undefined}>
            {display ?? command}
          </code>
        </p>
        <p className="pl-[calc(1ch+0.75rem)] text-[14px] leading-[1.5] text-muted sm:pl-0">{what}</p>
      </div>
      <CopyCell command={command} copy={copy} copied={copied} />
      <span className="sr-only" aria-live="polite">
        {copied ? "Copied" : ""}
      </span>
    </li>
  );
}

export function Install() {
  const [method, setMethod] = useState<MethodId>("unix");
  const active = METHODS.find((m) => m.id === method) ?? METHODS[0];
  const tabs = useRef<(HTMLButtonElement | null)[]>([]);

  function onTabKey(e: KeyboardEvent, i: number) {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
    if (step === undefined && e.key !== "Home" && e.key !== "End") return;
    e.preventDefault();
    const next =
      e.key === "Home" ? 0 : e.key === "End" ? METHODS.length - 1 : (i + (step ?? 0) + METHODS.length) % METHODS.length;
    const target = METHODS[next];
    if (!target) return;
    setMethod(target.id);
    tabs.current[next]?.focus();
  }

  const metaLink = "group flex items-center justify-between py-3.5 text-soft transition-colors duration-150 hover:text-fg";

  return (
    <section id="install" aria-labelledby="install-title" className="border-t border-border">
      <div className="wrap py-20 sm:py-28">
        <div className="grid gap-y-10 lg:grid-cols-12 lg:gap-x-12 lg:gap-y-5 xl:gap-x-16">
          {/* Left column. `contents` on mobile so the meta links can drop below the frame. */}
          <div className="contents lg:col-span-4 lg:row-start-1 lg:flex lg:flex-col">
            <div>
              <p className="eyebrow">
                <span className="text-muted">08</span>
                <span className="pl-3">install</span>
              </p>
              <h2 id="install-title" className="mt-5">
                One binary.
                <br />
                Nothing <span className="pix">else.</span>
              </h2>
              <p className="mt-6 max-w-[400px] text-[17px] leading-[1.6] text-soft sm:text-[18px]">
                No account, no OAuth app, no <code className="ic">.env</code> rewrite. Free and open source under
                Apache-2.0.
              </p>
            </div>
            <ul className="order-last divide-y divide-border border-y border-border font-mono text-[13px] lg:order-none lg:mt-auto">
              <li>
                <a href={RELEASE_URL} target="_blank" rel="noreferrer" className={metaLink}>
                  {VERSION} release notes
                  <span aria-hidden="true" className="text-muted transition-colors duration-150 group-hover:text-violet-hi">
                    ↗
                  </span>
                </a>
              </li>
              <li>
                <a href={`${SECURITY_PAGE}/#verify`} className={metaLink}>
                  Verify SLSA provenance
                  <span aria-hidden="true" className="text-muted transition-colors duration-150 group-hover:text-violet-hi">
                    →
                  </span>
                </a>
              </li>
            </ul>
          </div>

          {/* One frame, two bands: install, then first run. */}
          <div className="min-w-0 border border-border bg-surface lg:col-span-8 lg:row-start-1">
            <div
              role="tablist"
              aria-label="Install method"
              className="grid grid-cols-2 gap-px border-b border-border bg-border font-mono text-[13px] sm:grid-cols-4"
            >
              {METHODS.map((m, i) => {
                const selected = m.id === method;
                return (
                  <button
                    key={m.id}
                    ref={(el) => {
                      tabs.current[i] = el;
                    }}
                    id={`install-tab-${m.id}`}
                    role="tab"
                    type="button"
                    aria-selected={selected}
                    aria-controls="install-panel"
                    tabIndex={selected ? 0 : -1}
                    onClick={() => setMethod(m.id)}
                    onKeyDown={(e) => onTabKey(e, i)}
                    className={`relative h-11 cursor-pointer px-4 transition-colors duration-150 ${
                      selected ? "bg-raised text-fg" : "bg-surface text-muted hover:bg-raised hover:text-fg"
                    }`}
                  >
                    {selected && <span aria-hidden="true" className="absolute inset-x-0 -top-px h-[2px] bg-violet" />}
                    {m.label}
                  </button>
                );
              })}
            </div>

            <div
              id="install-panel"
              role="tabpanel"
              aria-labelledby={`install-tab-${active.id}`}
              className="divide-y divide-border bg-bg"
            >
              {active.commands.map((c: Command) => (
                <InstallLine key={c.command} command={c.command} {...(c.note ? { note: c.note } : {})} />
              ))}
            </div>

            <div className="flex items-stretch border-y border-border">
              <p className="flex-1 px-5 py-2.5 font-mono text-[11px] tracking-[0.14em] text-muted uppercase">First run</p>
              <span aria-hidden="true" className="w-12 border-l border-border" />
            </div>
            <ul className="divide-y divide-border">
              {FIRST_RUN.map((c) => (
                <FirstRunRow key={c.command} {...c} />
              ))}
            </ul>
          </div>

          <p className="text-[14px] leading-[1.6] text-muted lg:col-span-8 lg:col-start-5 lg:row-start-2">
            CA trust is per process, never system-wide. Don&apos;t add <code className="ic">~/.hyperion/ca.pem</code> to
            your OS trust store.
          </p>
        </div>
      </div>
    </section>
  );
}
