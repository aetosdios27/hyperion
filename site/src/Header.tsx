import { useEffect, useState } from "react";
import { REPO_URL, SECURITY_PAGE } from "./links";
import { Mark } from "./Mark";

export function Header({ page = "home" }: { page?: "home" | "security" }) {
  const isSecurity = page === "security";
  const prefix = isSecurity ? "/" : "";
  const nav = [
    ["how it works", `${prefix}#how`, false],
    ["catches", `${prefix}#catches`, false],
    ["security", SECURITY_PAGE, isSecurity],
    ["teams", `${prefix}#teams`, false],
  ] as const;

  const [scrolled, setScrolled] = useState(false);
  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 8);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  return (
    <header
      className={`sticky top-0 z-50 border-b transition-[background-color,border-color] duration-200 ease-out ${
        scrolled ? "glass border-border" : "border-transparent"
      }`}
    >
      <div className="wrap grid h-16 grid-cols-[1fr_auto] items-center md:grid-cols-[1fr_auto_1fr]">
        <a href={isSecurity ? "/" : "#top"} className="flex items-center gap-2.5 justify-self-start" aria-label="Hyperion home">
          <Mark size={18} />
          <span className="font-pixel text-[22px] leading-none tracking-[-0.01em]">hyperion</span>
        </a>
        {/* Shared segmented nav across / and /security. */}
        <nav
          aria-label="Primary"
          className="hidden items-center border border-border bg-surface font-mono text-[13px] text-soft md:flex"
        >
          {nav.map(([label, href, active], i) => (
            <a
              key={label}
              href={href}
              aria-current={active ? "page" : undefined}
              className={`px-3.5 py-[7px] transition-colors duration-150 ${
                active ? "bg-raised text-fg" : "hover:bg-raised hover:text-fg"
              } ${i > 0 ? "border-l border-border" : ""}`}
            >
              {label}
            </a>
          ))}
        </nav>
        <div className="flex items-center gap-2 justify-self-end">
          <a
            href={REPO_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="group hidden h-9 items-center gap-2 border border-border-strong bg-surface px-3.5 font-mono text-[12.5px] tracking-[0.01em] text-fg shadow-[inset_0_1px_0_rgb(255_255_255/0.07)] transition-[border-color,background-color,box-shadow] duration-150 hover:border-violet-hi/60 hover:bg-raised hover:shadow-[inset_0_1px_0_rgb(155_126_255/0.28)] sm:inline-flex"
          >
            <svg
              viewBox="0 0 16 16"
              width="13"
              height="13"
              fill="currentColor"
              aria-hidden="true"
              className="text-violet-hi transition-transform duration-200 group-hover:scale-110"
            >
              <path d="M8 .25a.75.75 0 0 1 .673.418l1.882 3.815 4.21.612a.75.75 0 0 1 .416 1.279l-3.046 2.97.719 4.192a.75.75 0 0 1-1.088.791L8 12.347l-3.766 1.98a.75.75 0 0 1-1.088-.79l.72-4.194L.818 6.374a.75.75 0 0 1 .416-1.28l4.21-.611L7.327.668A.75.75 0 0 1 8 .25Z" />
            </svg>
            <span>star the repo</span>
          </a>
          <a
            href={`${prefix}#install`}
            className="hud inline-flex h-9 items-center gap-2 bg-violet/14 px-3.5 font-mono text-[13px] font-medium text-fg transition-colors hover:bg-violet/24"
          >
            install <span aria-hidden="true">→</span>
          </a>
        </div>
      </div>
    </header>
  );
}
