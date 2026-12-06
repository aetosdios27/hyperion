import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import Scritto from "@scritto/react";
import { useCopy } from "./InstallCommand";
import { RELEASE_URL, REPO_URL, SECURITY_PAGE, VERSION } from "./links";

const METHODS = [
  {
    id: "unix",
    label: "macOS / Linux",
    command: "curl -fsSL https://raw.githubusercontent.com/aetosdios27/hyperion/main/scripts/install.sh | sh",
    note: "verifies SHA-256 and SLSA provenance",
  },
  { id: "brew", label: "Homebrew", command: "brew install aetosdios27/tap/hyperion", note: "tap formula" },
  {
    id: "windows",
    label: "Windows",
    command: "irm https://raw.githubusercontent.com/aetosdios27/hyperion/main/scripts/install.ps1 | iex",
    note: "PowerShell",
  },
  {
    id: "cargo",
    label: "Cargo",
    command:
      "git clone https://github.com/aetosdios27/hyperion && cd hyperion && cargo install --path crates/hyperion-cli",
    note: "Rust 1.89+",
  },
] as const;

type MethodId = (typeof METHODS)[number]["id"];

/** Fades a horizontally scrolling line at whichever edge still hides text. */
function useEdgeFade<T extends HTMLElement>(key: string) {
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
    const ro = new ResizeObserver(update);
    ro.observe(el);
    el.addEventListener("scroll", update, { passive: true });
    return () => {
      ro.disconnect();
      el.removeEventListener("scroll", update);
    };
  }, [key]);

  const fade = 40;
  const mask =
    edges.start || edges.end
      ? `linear-gradient(to right, ${edges.start ? `transparent, #000 ${fade}px` : "#000"}, ${
          edges.end ? `#000 calc(100% - ${fade}px), transparent` : "#000"
        })`
      : undefined;
  return { ref, style: mask ? { maskImage: mask, WebkitMaskImage: mask } : undefined };
}

function CommandBar({ command }: { command: string }) {
  const { copied, copy, ref } = useCopy(command);
  const fade = useEdgeFade<HTMLDivElement>(command);
  return (
    <div className="relative flex min-h-[64px] items-center border border-border-strong bg-surface pr-2.5 sm:pr-3">
      {/* A violet hairline catching light on the top edge. */}
      <span
        aria-hidden="true"
        className="pointer-events-none absolute inset-x-0 -top-px h-px bg-gradient-to-r from-transparent via-violet-hi/70 to-transparent"
      />
      <span aria-hidden="true" className="pl-4 font-mono text-[14px] text-violet-hi select-none sm:pl-6">
        $
      </span>
      <div
        ref={fade.ref}
        style={fade.style}
        className="min-w-0 flex-1 [scrollbar-width:none] overflow-x-auto py-5 pr-3 pl-2.5 font-mono sm:pr-4 sm:pl-3 text-[14px] leading-none whitespace-pre [&::-webkit-scrollbar]:hidden"
      >
        <code ref={ref} className="text-fg">
          <Scritto value={command} respectMotionPreference />
        </code>
      </div>
      <button
        type="button"
        onClick={copy}
        aria-label={copied ? "Copied" : `Copy ${command}`}
        className="hud inline-flex h-10 w-[84px] shrink-0 cursor-pointer items-center justify-center gap-2 bg-violet/14 font-mono text-[13px] font-medium text-fg hover:bg-violet/24 sm:w-[104px]"
      >
        <Scritto value={copied ? "Copied ✓" : "Copy"} respectMotionPreference />
      </button>
      <span className="sr-only" aria-live="polite">
        {copied ? "Copied" : ""}
      </span>
    </div>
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

  const quiet = "group inline-flex items-center gap-1.5 text-soft transition-colors duration-150 hover:text-fg";
  const arrow = "text-muted transition-colors duration-150 group-hover:text-violet-hi";

  return (
    <section id="install" aria-labelledby="install-title" className="border-t border-border">
      <div className="wrap">
        {/* Rails line up with the footer's hairline grid below. */}
        <div className="border-x border-border px-4 py-24 text-center sm:px-10 sm:py-32">
          <p className="eyebrow">
            <span className="text-muted">08</span>
            <span className="px-2 text-faint">·</span>
            <span>install</span>
          </p>
          <h2 id="install-title" className="mt-6 text-[clamp(48px,7vw,96px)] leading-[0.95]">
            One binary.
            <br />
            Nothing <span className="pix">else.</span>
          </h2>
          <p className="mx-auto mt-7 max-w-[540px] text-[17px] leading-[1.6] text-soft sm:text-[19px]">
            No account, no OAuth app, no <code className="ic">.env</code> rewrite. Apache-2.0.
          </p>

          <div className="mx-auto mt-14 max-w-[760px] text-left sm:mt-16">
            <div className="mb-3 flex items-end justify-between gap-4">
              <p className="hidden truncate pb-2 font-mono text-[12px] text-muted sm:block" aria-live="polite">
                <span className="text-faint"># </span>
                <Scritto value={active.note} respectMotionPreference />
              </p>
              <div
                role="tablist"
                aria-label="Install method"
                className="flex w-full justify-between font-mono text-[12px] sm:w-auto sm:justify-end sm:gap-1 sm:text-[13px]"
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
                      className={`relative cursor-pointer px-1.5 pb-2 whitespace-nowrap transition-colors duration-150 sm:px-3 ${
                        selected ? "text-fg" : "text-muted hover:text-soft"
                      }`}
                    >
                      {m.label}
                      <span
                        aria-hidden="true"
                        className={`absolute inset-x-1.5 bottom-0 h-[2px] bg-violet-hi transition-opacity duration-200 sm:inset-x-3 ${
                          selected ? "opacity-100" : "opacity-0"
                        }`}
                      />
                    </button>
                  );
                })}
              </div>
            </div>

            <div id="install-panel" role="tabpanel" aria-labelledby={`install-tab-${active.id}`}>
              <CommandBar command={active.command} />
            </div>

            <p className="mt-4 text-center font-mono text-[12px] leading-[1.8] text-muted sm:text-[12.5px]">
              Then run <code className="text-fg">hyp claude</code> or <code className="text-fg">hyp --strict claude</code>
              <span className="hidden sm:inline">
                <span className="px-2.5 text-faint">·</span>
              </span>
              <br className="sm:hidden" />
              CA trust is per-process, never system-wide.
            </p>
          </div>

          <nav
            aria-label="Release"
            className="mt-14 flex flex-col items-center justify-center gap-y-3.5 font-mono text-[13px] sm:mt-16 sm:flex-row sm:gap-x-6"
          >
            <a href={RELEASE_URL} target="_blank" rel="noreferrer" className={quiet}>
              {VERSION} release notes <span aria-hidden="true" className={arrow}>↗</span>
            </a>
            <span aria-hidden="true" className="hidden text-faint sm:inline">·</span>
            <a href={`${SECURITY_PAGE}/#verify`} className={quiet}>
              Verify SLSA provenance <span aria-hidden="true" className={arrow}>→</span>
            </a>
            <span aria-hidden="true" className="hidden text-faint sm:inline">·</span>
            <a href={REPO_URL} target="_blank" rel="noreferrer" className={quiet}>
              GitHub <span aria-hidden="true" className={arrow}>↗</span>
            </a>
          </nav>
        </div>
      </div>
    </section>
  );
}
