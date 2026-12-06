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
    commands: [{ command: "irm https://raw.githubusercontent.com/aetosdios27/hyperion/main/scripts/install.ps1 | iex", comment: "PowerShell" }],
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

export function Closing() {
  const [method, setMethod] = useState<(typeof METHODS)[number]["id"]>("unix");
  const active = METHODS.find((m) => m.id === method) ?? METHODS[0];

  return (
    <section id="install" aria-labelledby="install-title" className="border-t border-border">
      <div className="wrap py-24 sm:py-32">
        <p className="eyebrow">
          <span className="text-soft">05</span>
          <span className="pl-4">install</span>
        </p>
        <div className="mt-6 grid gap-14 lg:grid-cols-[minmax(0,0.9fr)_minmax(0,1.1fr)] lg:gap-20">
          <div>
            <h2 id="install-title" className="text-[clamp(64px,8.6vw,124px)] leading-[0.86]">
              <span className="block tracking-[-0.06em]">Let it</span>
              <span className="pix block">run.</span>
            </h2>
            <p className="mt-8 max-w-[420px] text-[17px] text-soft">
              One binary. No account, no OAuth app, no <code className="ic">.env</code> rewrite. Free and open source
              under Apache-2.0.
            </p>
            <p className="mt-6 font-mono text-[12px] text-muted">
              <a href={RELEASE_URL} className="link text-soft">
                {VERSION} release notes →
              </a>
            </p>
          </div>

          <div className="min-w-0">
            <div role="tablist" aria-label="Install method" className="flex flex-wrap gap-2 font-mono text-[12px]">
              {METHODS.map((m) => (
                <span
                  key={m.id}
                  className={`hud-brackets relative inline-flex transition-transform duration-150 ease-out active:scale-[0.97] ${
                    m.id === method ? "" : "hud-brackets-muted"
                  }`}
                >
                  <button
                    role="tab"
                    type="button"
                    aria-selected={m.id === method}
                    onClick={() => setMethod(m.id)}
                    className={`inline-flex h-8 cursor-pointer items-center px-3.5 tracking-[0.06em] transition-colors duration-150 ${
                      m.id === method
                        ? "bg-violet/14 text-violet-hi hover:bg-violet/22"
                        : "bg-surface text-muted hover:bg-raised hover:text-fg"
                    }`}
                  >
                    {m.label}
                  </button>
                </span>
              ))}
            </div>
            <div className="mt-4 grid grid-cols-[minmax(0,1fr)] gap-2">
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
            <p className="mt-5 font-mono text-[11.5px] leading-[1.7] text-muted">
              CA trust is per process, never system-wide. Don't add ~/.hyperion/ca.pem to your OS trust store.
            </p>
          </div>
        </div>
      </div>
    </section>
  );
}
