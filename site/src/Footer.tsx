import { REPO_URL } from "./links";
import { Mark } from "./Mark";

const LINKS = [
  ["GitHub", REPO_URL],
  ["Releases", `${REPO_URL}/releases`],
  ["Security", `${REPO_URL}/blob/main/SECURITY.md`],
  ["Brand", `${REPO_URL}/tree/main/assets/brand`],
] as const;

export function Footer() {
  return (
    <footer className="mt-[72px] flex flex-wrap items-center justify-between gap-x-6 border-t border-border py-4 text-[13px] text-muted">
      <span className="flex h-9 items-center gap-2">
        <Mark size={14} />
        Hyperion · Apache-2.0
      </span>
      <nav aria-label="Footer" className="flex gap-4">
        {LINKS.map(([label, href]) => (
          <a key={label} href={href} className="inline-flex h-9 items-center">
            {label}
          </a>
        ))}
      </nav>
    </footer>
  );
}
