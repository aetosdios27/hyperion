import { DOCS_URL, RED_TEAM_PR, RELEASE_URL, REPO_URL, SECURITY_PAGE, SECURITY_URL, VERSION } from "./links";
import { Mark } from "./Mark";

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

const external = (href: string) => href.startsWith("http");

export function Footer() {
  return (
    <footer className="border-t border-border bg-bg">
      <div className="wrap pt-16 pb-8 sm:pt-20 sm:pb-10">
        <div className="grid gap-12 lg:grid-cols-12 lg:gap-10">
          <div className="lg:col-span-5">
            <a href="/" className="inline-flex items-center gap-2.5" aria-label="Hyperion home">
              <Mark size={18} />
              <span className="font-pixel text-[22px] leading-none tracking-[-0.01em] text-fg">hyperion</span>
            </a>
            <p className="mt-4 max-w-[340px] text-[14px] leading-[1.6] text-muted">
              Local Ghost Credentials, mid-flight request freezes, and OS sandboxing for AI agents. Single Rust binary.
            </p>
          </div>

          <nav
            aria-label="Footer"
            className="grid grid-cols-2 gap-x-8 gap-y-10 sm:grid-cols-3 lg:col-span-6 lg:col-start-7"
          >
            {COLUMNS.map((col) => (
              <div key={col.title}>
                <p className="font-mono text-[11px] tracking-[0.14em] text-faint uppercase">{col.title}</p>
                <ul className="mt-4 space-y-2.5">
                  {col.links.map(([label, href]) => (
                    <li key={label}>
                      <a
                        href={href}
                        {...(external(href) ? { target: "_blank", rel: "noreferrer" } : {})}
                        className="group inline-flex items-center text-[14px] text-soft transition-colors hover:text-fg"
                      >
                        <span>{label}</span>
                        {external(href) && (
                          <span className="ml-1 font-mono text-[11px] text-faint transition-colors group-hover:text-violet-hi">
                            ↗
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

        <div className="mt-14 flex flex-col gap-3 border-t border-border pt-6 font-mono text-[12px] text-muted sm:flex-row sm:items-center sm:justify-between">
          <span>
            © 2026 Hyperion ·{" "}
            <a href={`${REPO_URL}/blob/main/LICENSE`} className="transition-colors hover:text-fg">
              Apache-2.0
            </a>{" "}
            · {VERSION}
          </span>
          <a href="#top" className="transition-colors hover:text-fg">
            back to top ↑
          </a>
        </div>
      </div>

      <div aria-hidden="true" className="pointer-events-none overflow-hidden select-none">
        <p className="wrap font-pixel translate-y-[16%] bg-gradient-to-b from-white/[0.09] via-white/[0.04] to-transparent bg-clip-text text-center text-[clamp(64px,16.5vw,236px)] leading-[0.82] font-normal tracking-[-0.02em] text-transparent">
          hyperion
        </p>
      </div>
    </footer>
  );
}
