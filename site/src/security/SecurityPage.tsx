import { Mark } from "../Mark";
import { REPO_URL, SECURITY_MD_URL, TIERS, TOC, VERSION } from "./content";
import { Limits, RedTeam, Report, Ships, Threats, Verify } from "./sections";
import { useActiveSection, useScrolled } from "./ui";

const IDS = TOC.map(([id]) => id);

function SiteHeader() {
  const scrolled = useScrolled();
  return (
    <header
      className={`sticky top-0 z-50 border-b transition-[background-color,border-color] duration-200 ease-out ${
        scrolled ? "glass border-border" : "border-transparent"
      }`}
    >
      <div className="wrap flex h-16 items-center justify-between gap-6">
        <span className="flex items-center gap-3">
          <a href="/" className="flex items-center gap-2.5" aria-label="Hyperion home">
            <Mark size={18} />
            <span className="font-pixel text-[21px] leading-none tracking-[-0.01em]">hyperion</span>
          </a>
          <span className="font-mono text-[13px] text-soft" aria-hidden="true">
            /
          </span>
          <span className="font-mono text-[13px] text-fg">security</span>
        </span>
        <nav aria-label="Primary" className="flex items-center gap-6 font-mono text-[13px] text-soft sm:gap-8">
          <a href="/" className="hidden transition-colors duration-150 hover:text-fg sm:inline">
            home
          </a>
          <a href={SECURITY_MD_URL} className="hidden transition-colors duration-150 hover:text-fg sm:inline">
            SECURITY.md
          </a>
          <a href={REPO_URL} className="transition-colors duration-150 hover:text-fg">
            github
          </a>
        </nav>
      </div>
    </header>
  );
}

function Intro() {
  return (
    <section aria-labelledby="intro-title" className="wrap pt-14 pb-12 sm:pt-24 sm:pb-16">
      <p className="font-mono text-[13px] tracking-[0.06em] text-soft uppercase">
        security · {VERSION}
      </p>
      <h1
        id="intro-title"
        className="mt-5 max-w-[900px] text-[clamp(38px,6vw,68px)] leading-[1.02] tracking-[-0.045em]"
      >
        What Hyperion protects, and against whom.
      </h1>
      <div className="mt-7 max-w-[760px] space-y-4 text-[17px] leading-[1.6] text-soft sm:text-[19px]">
        <p>
          Hyperion is a local Rust proxy between an AI coding agent and the network. The agent only ever holds
          placeholder keys (<code className="ic">HYP_GHOST_*</code>). The real key is swapped onto the wire on the way
          out, pinned to the host it belongs to, and scrubbed from the reply to any request it was swapped into. Requests your policy names freeze until
          a human approves them.
        </p>
        <p>
          It defends against prompt injection that steers the agent into a destructive write, keys leaking into the
          agent's context, logs or commits, and untrusted scripts or dependencies reading the environment. In default
          mode the agent can still read files your user can read; <code className="ic">hyp run --strict</code> closes
          that gap on Linux and macOS. Root, or a same-user process that can ptrace Hyperion, is out of scope in every
          mode.
        </p>
      </div>

      <ul className="mt-14 grid gap-px border-y border-border bg-border md:grid-cols-3">
        {TIERS.map((t) => (
          <li key={t.cmd} className="bg-bg py-6 md:px-6 md:first:pl-0 md:last:pr-0">
            <p className="font-mono text-[14px] text-fg">{t.cmd}</p>
            <p className="mt-0.5 font-mono text-[13px] text-violet-hi">{t.where}</p>
            <p className="mt-3 text-[15px] leading-[1.6] text-soft">{t.body}</p>
          </li>
        ))}
      </ul>
    </section>
  );
}

function Contents({ active }: { active: string }) {
  return (
    <nav aria-label="On this page" className="sticky top-24 hidden lg:block">
      <p className="font-mono text-[13px] tracking-[0.06em] text-soft uppercase">On this page</p>
      <ol className="mt-4 border-l border-border">
        {TOC.map(([id, label], i) => {
          const on = id === active;
          return (
            <li key={id}>
              <a
                href={`#${id}`}
                aria-current={on ? "location" : undefined}
                className={`-ml-px flex gap-3 border-l py-1.5 pl-4 text-[14px] leading-[1.45] transition-colors duration-150 ${
                  on ? "border-violet text-fg" : "border-transparent text-soft hover:text-fg"
                }`}
              >
                <span className="font-mono text-[13px] text-soft">{String(i + 1).padStart(2, "0")}</span>
                {label}
              </a>
            </li>
          );
        })}
      </ol>
    </nav>
  );
}

function SiteFooter() {
  const links = [
    ["home", "/"],
    ["github", REPO_URL],
    ["releases", `${REPO_URL}/releases`],
    ["SECURITY.md", SECURITY_MD_URL],
  ] as const;
  return (
    <footer className="border-t border-border">
      <div className="wrap flex flex-col gap-6 py-10 sm:flex-row sm:items-center sm:justify-between">
        <span className="flex items-center gap-2.5">
          <Mark size={16} />
          <span className="font-pixel text-[18px] leading-none">hyperion</span>
          <span className="pl-2 font-mono text-[13px] text-soft">
            {VERSION} ·{" "}
            <a href={`${REPO_URL}/blob/main/LICENSE`} className="hover:text-fg">
              apache-2.0
            </a>
          </span>
        </span>
        <nav aria-label="Footer" className="flex flex-wrap gap-x-6 gap-y-2 font-mono text-[13px] text-soft">
          {links.map(([label, href]) => (
            <a key={label} href={href} className="transition-colors hover:text-fg">
              {label}
            </a>
          ))}
        </nav>
      </div>
    </footer>
  );
}

export function SecurityPage() {
  const active = useActiveSection(IDS);
  return (
    <>
      <SiteHeader />
      <main>
        <Intro />
        <div className="wrap grid gap-16 lg:grid-cols-[200px_minmax(0,1fr)] xl:gap-24">
          <aside className="hidden lg:block">
            <Contents active={active} />
          </aside>
          <div className="min-w-0 [&>section]:border-t [&>section]:border-border [&>section]:py-16 sm:[&>section]:py-20 [&>section:first-child]:border-t-0 [&>section:first-child]:pt-4 sm:[&>section:first-child]:pt-6">
            <Threats />
            <Ships />
            <RedTeam />
            <Limits />
            <Verify />
            <Report />
          </div>
        </div>
      </main>
      <SiteFooter />
    </>
  );
}
