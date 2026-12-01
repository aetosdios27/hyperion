import { REPO_URL } from "./links";

const LINKS = [
  ["GitHub", REPO_URL],
  ["Releases", `${REPO_URL}/releases`],
  ["Security", `${REPO_URL}/blob/main/SECURITY.md`],
  ["Brand", `${REPO_URL}/tree/main/assets/brand`],
  ["llms.txt", "./llms.txt"],
  ["Apache-2.0", `${REPO_URL}/blob/main/LICENSE`],
] as const;

export function Footer() {
  return (
    <footer className="wrap mt-24 pb-10 sm:mt-32">
      <nav aria-label="Footer" className="flex flex-wrap justify-center gap-x-6 text-[13px] text-muted">
        {LINKS.map(([label, href]) => (
          <a key={label} href={href} className="inline-flex h-9 items-center">
            {label}
          </a>
        ))}
      </nav>
    </footer>
  );
}
