import { HeroArt } from "./Dither";
import { CopyPill } from "./InstallCommand";
import { VERSION } from "./links";

const FOOT = ["apache-2.0", "one binary", "linux", "macos", "windows", VERSION];

export function Hero() {
  return (
    // Pulled up under the transparent header so the mosaic runs to the top of the page.
    <section id="top" className="relative -mt-16 border-b border-border">
      <div className="wrap relative z-10 grid lg:min-h-[820px] lg:grid-cols-2">
        <div className="flex min-w-0 flex-col pt-[124px] pb-12 lg:pt-[176px] lg:pb-14">
          <p className="eyebrow">
            Works with Claude Code, Codex, gh, curl and psql. <span className="text-violet-hi">Unmodified.</span>
          </p>
          <h1 className="mt-9 text-[clamp(84px,11.2vw,164px)] leading-[0.86]">
            <span className="block tracking-[-0.06em]">Let it</span>
            <span className="pix block">run.</span>
          </h1>
          <p className="mt-10 max-w-[440px] text-[17px] leading-[1.55] text-soft">
            Your agent calls real APIs holding <strong className="font-semibold text-fg">fake keys</strong>. The real
            ones go on the wire outside the agent. Repo deletes, <code className="ic">DROP TABLE</code>, anything your
            policy names <strong className="font-semibold text-fg">freezes mid-flight</strong> until you approve it.
          </p>
          <div className="mt-9 flex flex-wrap items-center gap-x-6 gap-y-4">
            <CopyPill command="hyp claude" />
            <a href="#how" className="font-mono text-[12.5px] text-muted transition-colors hover:text-fg">
              no .env changes →
            </a>
          </div>
          <p className="mt-14 flex flex-wrap gap-y-1 font-mono text-[11.5px] text-muted lg:mt-auto lg:pt-20">
            {FOOT.map((item, i) => (
              <span key={item} className="whitespace-nowrap">
                {i > 0 && <span className="px-2 text-faint">·</span>}
                {item}
              </span>
            ))}
          </p>
        </div>
      </div>
      {/* Desktop: the right half, edge to edge. Phones: a band under the type. */}
      <div className="relative h-[440px] w-full lg:absolute lg:top-0 lg:right-0 lg:bottom-0 lg:h-auto lg:w-[51%]">
        <HeroArt />
      </div>
    </section>
  );
}
