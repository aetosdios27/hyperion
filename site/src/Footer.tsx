import { DOCS_URL, RED_TEAM_PR, RELEASE_URL, REPO_URL, SECURITY_PAGE, SECURITY_URL, VERSION } from "./links";
import { Mark } from "./Mark";
import { WORDMARK_BASELINE, WORDMARK_BODY, WORDMARK_DOT, WORDMARK_VIEWBOX } from "./wordmark";

const COLUMNS = [
  {
    title: "Product",
    links: [
      ["How it works", "/#how"],
      ["Your .env", "/#env"],
      ["What it catches", "/#catches"],
      ["Works with", "/#works-with"],
      ["Install", "/#install"],
      ["For teams", "/#teams"],
    ],
  },
  {
    title: "Security",
    links: [
      ["Threat model", `${SECURITY_PAGE}/#threats`],
      ["Red-team findings", RED_TEAM_PR],
      ["Verify a release", `${SECURITY_PAGE}/#verify`],
      ["Report a vulnerability", SECURITY_URL],
    ],
  },
  {
    title: "Resources",
    links: [
      ["GitHub", REPO_URL],
      ["Docs", DOCS_URL],
      ["Release notes", RELEASE_URL],
      ["llms.txt", "/llms.txt"],
      ["Brand", `${REPO_URL}/tree/main/assets/brand`],
    ],
  },
] as const;

// Mobile: Product | Resources side by side, Security (the long labels) spans the row below.
// sm+: three across in source order.
const CELL = [
  "",
  "order-last col-span-2 border-t border-border sm:order-none sm:col-span-1 sm:border-t-0 sm:border-l",
  "border-l border-border",
] as const;

const external = (href: string) => href.startsWith("http");

// Baseline as a fraction of the wordmark's ink box: the gradient fades to near-nothing at the
// baseline so the descenders of y and p dissolve into the floor.
const BASELINE = WORDMARK_BASELINE / Number(WORDMARK_VIEWBOX.split(" ")[3]);

export function Footer() {
  return (
    <footer className="border-t border-border bg-bg">
      {/* Top band: one hairline grid, four cells, no void. */}
      <div className="border-b border-border">
        <div className="wrap">
          <div className="grid border-x border-border xl:grid-cols-12">
            <div className="flex flex-col gap-10 p-6 sm:p-8 lg:p-10 xl:col-span-5">
              <a href="#top" className="inline-flex w-fit" aria-label="Hyperion, back to top">
                <Mark size={24} />
              </a>
              <div className="mt-auto">
                <p className="max-w-[380px] text-[15px] leading-[1.6] text-soft">
                  Ghost credentials, mid-flight request freezes and OS sandboxing for AI agents. One Rust binary.
                </p>
                <p className="mt-4 font-mono text-[12px] tracking-[0.02em] text-muted">Apache-2.0 · open source</p>
              </div>
            </div>

            <nav
              aria-label="Footer"
              className="grid grid-cols-2 border-t border-border sm:grid-cols-3 xl:col-span-7 xl:border-t-0 xl:border-l"
            >
              {COLUMNS.map((col, i) => (
                <div key={col.title} className={`p-6 sm:p-8 lg:p-10 xl:px-8 ${CELL[i]}`}>
                  <p className="font-mono text-[11px] tracking-[0.14em] text-muted uppercase">{col.title}</p>
                  <ul className="mt-5 grid gap-y-3">
                    {col.links.map(([label, href]) => (
                      <li key={label}>
                        <a
                          href={href}
                          {...(external(href) ? { target: "_blank", rel: "noreferrer" } : {})}
                          className="group text-[14px] leading-[1.4] text-soft transition-colors duration-150 hover:text-fg"
                        >
                          {label}
                          {external(href) && (
                            <span className="font-mono text-[11px] text-muted transition-colors duration-150 group-hover:text-violet-hi">
                              {"\u00a0↗"}
                            </span>
                          )}
                        </a>
                      </li>
                    ))}
                  </ul>
                </div>
              ))}
            </nav>
          </div>
        </div>
      </div>

      {/* Wordmark band: Geist Pixel outlines in an SVG, so it spans the rails at every width. */}
      <div className="wrap">
        <div className="border-x border-border px-[clamp(8px,1.25vw,16px)] pt-[clamp(40px,5.5vw,80px)] pb-[clamp(20px,2.6vw,36px)]">
          <svg viewBox={WORDMARK_VIEWBOX} className="block h-auto w-full" role="img" aria-label="hyperion">
            <defs>
              <linearGradient id="footer-wordmark" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0" stopColor="#fff" stopOpacity="0.3" />
                <stop offset={BASELINE * 0.5} stopColor="#fff" stopOpacity="0.15" />
                <stop offset={BASELINE} stopColor="#fff" stopOpacity="0.04" />
                <stop offset="1" stopColor="#fff" stopOpacity="0.01" />
              </linearGradient>
            </defs>
            <path d={WORDMARK_BODY} fill="url(#footer-wordmark)" />
            <path d={WORDMARK_DOT} fill="var(--violet)" />
          </svg>
        </div>
      </div>

      {/* Closing bar. */}
      <div className="border-t border-border">
        <div className="wrap">
          <div className="flex flex-col gap-2 border-x border-border px-6 py-5 font-mono text-[12px] text-muted sm:flex-row sm:items-center sm:justify-between sm:px-8 lg:px-10">
            <span>
              © 2026 Hyperion ·{" "}
              <a href={`${REPO_URL}/blob/main/LICENSE`} className="transition-colors duration-150 hover:text-fg">
                Apache-2.0
              </a>{" "}
              · {VERSION}
            </span>
            <a href="#top" className="transition-colors duration-150 hover:text-fg">
              back to top ↑
            </a>
          </div>
        </div>
      </div>
    </footer>
  );
}
