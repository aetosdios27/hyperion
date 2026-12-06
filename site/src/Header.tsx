import { useEffect, useState } from "react";
import { REPO_URL, SECURITY_PAGE } from "./links";
import { Mark } from "./Mark";

const NAV = [
  ["how it works", "#how"],
  ["security", SECURITY_PAGE],
  ["teams", "#teams"],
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
          <span className="font-pixel text-[22px] leading-none tracking-[-0.01em]">hyperion</span>
        </a>
        <nav aria-label="Primary" className="hidden items-center gap-8 font-mono text-[13px] text-soft md:flex">
          {NAV.map(([label, href]) => (
            <a key={label} href={href} className="transition-colors duration-150 hover:text-fg">
              {label}
            </a>
          ))}
        </nav>
        <a href="#install" className="btn-quiet h-8 justify-self-end px-3 text-fg">
          Install
        </a>
      </div>
    </header>
  );
}
