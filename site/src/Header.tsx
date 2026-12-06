import { useEffect, useState } from "react";
import { DOCS_URL, REPO_URL } from "./links";
import { Mark } from "./Mark";

const NAV = [
  ["how it works", "#how"],
  ["we tried to break it", "#break"],
  ["docs", DOCS_URL],
  ["github", REPO_URL],
] as const;

export function Header() {
  // Transparent over the hero art; an obsidian bar with a hairline once the page scrolls.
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
        <a href="#top" className="flex items-center gap-2.5 justify-self-start" aria-label="Hyperion home">
          <Mark size={18} />
          <span className="font-pixel text-[21px] leading-none tracking-[-0.01em]">hyperion</span>
        </a>
        <nav aria-label="Primary" className="hidden items-center gap-8 font-mono text-[12.5px] text-soft md:flex">
          {NAV.map(([label, href]) => (
            <a key={label} href={href} className="transition-colors duration-150 hover:text-fg">
              {label}
            </a>
          ))}
        </nav>
        <span className="hud-brackets relative inline-flex justify-self-end transition-transform duration-150 ease-out active:scale-[0.97]">
          <a
            href="#install"
            className="inline-flex h-9 items-center justify-center bg-violet/12 px-5 font-mono text-[12.5px] font-medium tracking-[0.08em] text-violet-hi transition-colors duration-150 ease-out hover:bg-violet/22"
          >
            Install
          </a>
        </span>
      </div>
    </header>
  );
}
