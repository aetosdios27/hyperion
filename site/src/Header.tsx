import { useEffect, useState } from "react";
import { DOCS_URL, RELEASE_URL, REPO_URL, SECURITY_PAGE, VERSION } from "./links";
import { Mark } from "./Mark";

type NavItem = {
  label: string;
  href: string;
  /** Home-page section this link points at, for the scroll-spy marker. */
  section?: string;
  external?: boolean;
};

/** Sections the scroll-spy watches, in page order. */
const SPY_SECTIONS = ["how", "catches", "teams"];

function useActiveSection(enabled: boolean) {
  const [active, setActive] = useState<string | null>(null);
  useEffect(() => {
    if (!enabled) return;
    const els = SPY_SECTIONS.map((id) => document.getElementById(id)).filter((el): el is HTMLElement => !!el);
    if (!els.length) return;
    const visible = new Set<string>();
    // A thin band just under the header: whichever watched section crosses it is "where you are".
    const io = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          if (e.isIntersecting) visible.add(e.target.id);
          else visible.delete(e.target.id);
        }
        setActive(SPY_SECTIONS.find((id) => visible.has(id)) ?? null);
      },
      { rootMargin: "-88px 0px -70% 0px" },
    );
    for (const el of els) io.observe(el);
    return () => io.disconnect();
  }, [enabled]);
  return active;
}

export function Header({ page = "home" }: { page?: "home" | "security" }) {
  const isSecurity = page === "security";
  const prefix = isSecurity ? "/" : "";
  const nav: NavItem[] = [
    { label: "how it works", href: `${prefix}#how`, section: "how" },
    { label: "catches", href: `${prefix}#catches`, section: "catches" },
    { label: "security", href: SECURITY_PAGE },
    { label: "docs", href: DOCS_URL, external: true },
    { label: "teams", href: `${prefix}#teams`, section: "teams" },
  ];

  const [scrolled, setScrolled] = useState(false);
  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 8);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  const section = useActiveSection(!isSecurity);

  return (
    <header
      className={`sticky top-0 z-50 border-b transition-[background-color,border-color] duration-200 ease-out ${
        scrolled ? "glass border-border" : "border-transparent"
      }`}
    >
      {/* Status hairline: a faint rail with one violet pulse sweeping across it. */}
      <div aria-hidden="true" className="scan-rail" />
      <div className="wrap grid h-[72px] grid-cols-[1fr_auto] items-center gap-x-4 lg:grid-cols-[1fr_auto_1fr]">
        <div className="flex min-w-0 items-center gap-5 justify-self-start">
          <a href={isSecurity ? "/" : "#top"} className="flex items-center gap-2.5" aria-label="Hyperion home">
            <Mark size={18} />
            <span className="font-pixel text-[22px] leading-none tracking-[-0.01em]">hyperion</span>
          </a>
          {/* Telemetry: the real release this page ships, linked to its notes. */}
          <a
            href={RELEASE_URL}
            target="_blank"
            rel="noopener noreferrer"
            aria-label={`Hyperion ${VERSION} release notes`}
            className="group hidden h-8 flex-col justify-center gap-[5px] border-l border-border pl-4 font-mono text-[10.5px] leading-none tracking-[0.08em] uppercase xl:flex"
          >
            <span className="flex items-center gap-1.5 text-soft transition-colors duration-150 group-hover:text-fg">
              <span aria-hidden="true" className="live-dot" />
              {VERSION} live
            </span>
            <span className="text-muted">apache-2.0 · 1 binary</span>
          </a>
        </div>

        <nav aria-label="Primary" className="hidden items-center font-mono text-[13px] lg:flex">
          {nav.map((item) => {
            const current = isSecurity ? item.href === SECURITY_PAGE : !!item.section && item.section === section;
            return (
              <a
                key={item.label}
                href={item.href}
                {...(item.external ? { target: "_blank", rel: "noopener noreferrer" } : {})}
                aria-current={current ? (item.section ? "location" : "page") : undefined}
                data-current={current || undefined}
                className="nav-spot flex h-9 items-center gap-2 px-3 xl:px-3.5"
              >
                <span aria-hidden="true" className="nav-pip" />
                {item.label}
                {item.external && (
                  <span aria-hidden="true" className="-ml-1 text-[10px] text-quiet">
                    ↗
                  </span>
                )}
              </a>
            );
          })}
        </nav>

        <div className="flex items-center gap-2 justify-self-end sm:gap-3">
          <a
            href={REPO_URL}
            target="_blank"
            rel="noopener noreferrer"
            aria-label="Star Hyperion on GitHub"
            className="ghost-star group inline-flex h-9 items-center gap-2 px-3 font-mono text-[13px] text-soft"
          >
            <svg
              viewBox="0 0 16 16"
              width="13"
              height="13"
              fill="currentColor"
              aria-hidden="true"
              className="text-amber transition-transform duration-200 ease-out group-hover:rotate-[72deg]"
            >
              <path d="M8 .25a.75.75 0 0 1 .673.418l1.882 3.815 4.21.612a.75.75 0 0 1 .416 1.279l-3.046 2.97.719 4.192a.75.75 0 0 1-1.088.791L8 12.347l-3.766 1.98a.75.75 0 0 1-1.088-.79l.72-4.194L.818 6.374a.75.75 0 0 1 .416-1.28l4.21-.611L7.327.668A.75.75 0 0 1 8 .25Z" />
            </svg>
            <span>star</span>
          </a>
          <a
            href={`${prefix}#install`}
            className="hud install-cta group inline-flex h-10 items-center gap-3 border border-violet/45 bg-violet/10 pr-[5px] pl-4 font-mono text-[13px] font-medium text-fg"
          >
            install
            <span
              aria-hidden="true"
              className="grid size-7 place-items-center bg-violet text-[13px] transition-transform duration-200 ease-out group-hover:translate-x-0.5"
            >
              →
            </span>
          </a>
        </div>
      </div>
    </header>
  );
}
