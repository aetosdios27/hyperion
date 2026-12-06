import { REPO_URL, SECURITY_PAGE, SECURITY_URL, VERSION } from "./links";
import { Mark } from "./Mark";

const LINKS = [
  ["github", REPO_URL],
  ["releases", `${REPO_URL}/releases`],
  ["security", SECURITY_PAGE],
  ["report a vulnerability", SECURITY_URL],
  ["brand", `${REPO_URL}/tree/main/assets/brand`],
  ["llms.txt", "/llms.txt"],
] as const;

export function Footer() {
  return (
    <footer className="border-t border-border">
      <div className="wrap flex flex-col gap-6 py-10 sm:flex-row sm:items-center sm:justify-between">
        <span className="flex items-center gap-2.5">
          <Mark size={16} />
          <span className="font-pixel text-[18px] leading-none">hyperion</span>
          <span className="pl-2 font-mono text-[13px] text-muted">
            {VERSION} ·{" "}
            <a href={`${REPO_URL}/blob/main/LICENSE`} className="hover:text-fg">
              apache-2.0
            </a>
          </span>
        </span>
        <nav aria-label="Footer" className="flex flex-wrap gap-x-6 gap-y-2 font-mono text-[13px] text-muted">
          {LINKS.map(([label, href]) => (
            <a key={label} href={href} className="transition-colors hover:text-fg">
              {label}
            </a>
          ))}
        </nav>
      </div>
    </footer>
  );
}
