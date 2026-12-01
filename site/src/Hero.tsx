import { Button } from "@/components/ui/button";
import { InstallCommand } from "./InstallCommand";
import { DOCS_URL, REPO_URL } from "./links";
import { Star } from "./Star";

export function Hero() {
  return (
    <section>
      <h1 className="font-pixel text-[39.47px] leading-[1.1] min-[520px]:text-[52.63px]">Hyperion</h1>
      <p className="mt-4 text-[17px] text-muted">
        A local proxy for AI agents. Your agents only ever see placeholder API keys. Hyperion swaps in the real
        key on the way out, and holds risky requests until you approve them.
      </p>
      <div className="mt-8">
        <InstallCommand />
      </div>
      <p className="mt-3 text-[13px] text-muted">
        Linux and macOS. Then run <code>hyperion init</code> and <code>hyperion run -- claude</code>.
      </p>
      <div className="mt-7 flex flex-wrap items-center gap-x-6 gap-y-2">
        <Button asChild>
          <a href={REPO_URL} className="no-underline">
            <Star size={14} />
            Star on GitHub
          </a>
        </Button>
        <a href={DOCS_URL} className="inline-flex h-9 items-center text-sm">
          Read the docs
          <span aria-hidden="true" className="ml-[0.3em] inline-block">
            →
          </span>
        </a>
      </div>
    </section>
  );
}
