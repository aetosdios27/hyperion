import { KeyArt } from "./KeyArt";
import { CopyPill } from "./InstallCommand";
import { VERSION } from "./links";

// Two groups that each stay on one line, so a wrap never strands "· v0.3.0".
const META = [
  ["apache-2.0", "one binary", VERSION],
  ["linux", "macos", "windows"],
] as const;

export function Hero() {
  return (
    // Pulled up under the transparent header so the mosaic runs to the top of the page.
    <section id="top" className="relative -mt-16 overflow-hidden">
      <div className="wrap relative z-10 grid lg:min-h-[820px] lg:grid-cols-2">
        <div className="flex min-w-0 flex-col pt-[104px] lg:pt-[176px] lg:pb-14">
          <p className="eyebrow text-soft">
            <span className="whitespace-nowrap">For Claude Code, Codex,</span>{" "}
            <span className="whitespace-nowrap">gh, curl &amp; psql.</span>{" "}
            <span className="whitespace-nowrap text-violet-hi">Zero config.</span>
          </p>
          <h1 className="mt-7 text-[clamp(80px,11.2vw,164px)] leading-[0.86] lg:mt-9">
            <span className="block tracking-[-0.035em] [word-spacing:0.06em]">Let it</span>
            <span className="pix block">run.</span>
          </h1>
          <p className="mt-8 max-w-[460px] text-[17px] leading-[1.55] text-soft lg:mt-10">
            Give your agent <strong className="font-semibold text-fg">fake keys</strong>. Hyperion swaps in the real
            ones outside the agent — and <strong className="font-semibold text-fg">freezes</strong>{" "}
            <code className="ic">DELETE</code>, <code className="ic">DROP TABLE</code>, or any risky call mid-flight
            until you approve it.
          </p>
          <div className="mt-8 flex flex-col items-start gap-3.5 lg:mt-9">
            <CopyPill command="curl -fsSL https://runhyperion.dev/install.sh | sh" />
            <p className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[13px] text-soft">
              <span>
                then run <code className="ic text-fg">hyp claude</code>
              </span>
              <span aria-hidden="true" className="text-faint">
                ·
              </span>
              <a href="#env" className="transition-colors hover:text-fg">
                works with your existing .env →
              </a>
            </p>
          </div>
          <p className="order-last mt-6 flex flex-wrap gap-x-2 gap-y-1 font-mono text-[13px] text-muted lg:order-none lg:mt-auto lg:pt-20">
            {META.map((group, g) => (
              <span key={g} className="whitespace-nowrap">
                {g > 0 && (
                  <span aria-hidden="true" className="hidden pr-2 text-faint sm:inline">
                    ·
                  </span>
                )}
                {group.map((item, i) => (
                  <span key={item}>
                    {i > 0 && (
                      <span aria-hidden="true" className="px-2 text-faint">
                        ·
                      </span>
                    )}
                    {item}
                  </span>
                ))}
              </span>
            ))}
          </p>
          {/* Phones: a cropped band of the mosaic right under the CTA, FROZEN chip on top. */}
          <div className="relative -mx-4 mt-8 h-[300px] sm:-mx-[4vw] lg:hidden">
            <KeyArt compact />
          </div>
        </div>
      </div>
      {/* Desktop: the right half, edge to edge, edges fading into the page. */}
      <div className="absolute top-0 right-0 bottom-0 hidden w-[51%] lg:block">
        <KeyArt />
      </div>
    </section>
  );
}
