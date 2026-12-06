import { useState } from "react";
import { InstallCommand } from "./InstallCommand";
import { RELEASE_URL, VERSION } from "./links";

const METHODS = [
  {
    id: "unix",
    label: "macOS / Linux",
    commands: [{ command: "curl -fsSL https://raw.githubusercontent.com/aetosdios27/hyperion/main/scripts/install.sh | sh" }],
  },
  { id: "brew", label: "Homebrew", commands: [{ command: "brew install aetosdios27/tap/hyperion" }] },
  {
    id: "windows",
    label: "Windows",
    commands: [
      { command: "irm https://raw.githubusercontent.com/aetosdios27/hyperion/main/scripts/install.ps1 | iex", comment: "PowerShell" },
    ],
  },
  {
    id: "cargo",
    label: "Cargo",
    commands: [
      { command: "git clone https://github.com/aetosdios27/hyperion && cd hyperion" },
      { command: "cargo install --path crates/hyperion-cli", comment: "Rust 1.88+, installs hyperion and hyp" },
    ],
  },
] as const;

const THEN = [
  { command: "hyp claude", comment: "same as hyp run -- claude" },
  { command: "hyp run --strict -- claude", comment: "linux + macos: the agent can't route around it" },
  { command: "hyp env ghost", comment: "move secrets to the vault, keep a .env you can commit" },
  { command: "hyp doctor --deep", comment: "CA trust, swap + scrub, SSE, per runtime" },
  { command: "hyp uninstall --dry-run", comment: "see exactly what would be removed" },
] as const;

export function Install() {
  const [method, setMethod] = useState<(typeof METHODS)[number]["id"]>("unix");
  const active = METHODS.find((m) => m.id === method) ?? METHODS[0];

  return (
    <section id="install" aria-labelledby="install-title" className="border-t border-border">
      <div className="wrap py-20 sm:py-28">
        <div className="grid gap-12 lg:grid-cols-12 lg:gap-16">
          <div className="lg:col-span-5">
            <p className="eyebrow">
              <span className="text-muted">08</span>
              <span className="pl-3">install</span>
            </p>
            <h2 id="install-title" className="mt-5">
              One binary. Then <code className="font-mono font-semibold tracking-[-0.05em]">hyp claude</code>.
            </h2>
            <p className="mt-6 max-w-[460px] text-[17px] leading-[1.6] text-soft sm:text-[18px]">
              No account, no OAuth app, no <code className="ic">.env</code> rewrite. Free and open source under
              Apache-2.0.
            </p>
            <p className="mt-6 font-mono text-[13px]">
              <a href={RELEASE_URL} className="link text-soft">
                {VERSION} release notes →
              </a>
            </p>
          </div>

          <div className="min-w-0 lg:col-span-7">
            <div role="tablist" aria-label="Install method" className="flex flex-wrap gap-1.5 font-mono text-[13px]">
              {METHODS.map((m) => (
                <button
                  key={m.id}
                  role="tab"
                  type="button"
                  aria-selected={m.id === method}
                  onClick={() => setMethod(m.id)}
                  className={`inline-flex h-9 cursor-pointer items-center rounded-md border px-3.5 transition-colors duration-150 ${
                    m.id === method ? "border-border-strong bg-raised text-fg" : "border-transparent text-muted hover:text-fg"
                  }`}
                >
                  {m.label}
                </button>
              ))}
            </div>
            <div className="mt-3 grid grid-cols-[minmax(0,1fr)] gap-2">
              {active.commands.map((c) => (
                <InstallCommand key={c.command} command={c.command} {...("comment" in c ? { comment: c.comment } : {})} />
              ))}
            </div>

            <p className="eyebrow mt-10">then</p>
            <div className="mt-3 grid grid-cols-[minmax(0,1fr)] gap-2">
              {THEN.map((c) => (
                <InstallCommand key={c.command} command={c.command} comment={c.comment} />
              ))}
            </div>
            <p className="mt-5 text-[15px] leading-[1.6] text-soft">
              CA trust is per process, never system-wide. Don&apos;t add <code className="ic">~/.hyperion/ca.pem</code> to
              your OS trust store.
            </p>
          </div>
        </div>
      </div>
    </section>
  );
}
