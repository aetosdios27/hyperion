import { Button } from "@/components/ui/button";
import { InstallCommand } from "./InstallCommand";
import { REPO_URL } from "./links";
import { Star } from "./Star";

export function StarButton({ className }: { className?: string }) {
  return (
    <Button asChild className={className}>
      <a href={REPO_URL} className="no-underline">
        <Star size={14} />
        Star on GitHub
      </a>
    </Button>
  );
}

export function Hero() {
  return (
    <section className="wrap pt-16 sm:pt-24">
      <h1>
        <span className="block">Agents get placeholders.</span>
        <span className="block">You keep the keys.</span>
      </h1>
      <p className="mt-6 max-w-[560px] text-[17px] text-muted">
        Hyperion is a local proxy for AI agents. It swaps the real API key in on the way out, and holds risky requests
        until you approve them.
      </p>
      <div className="mt-8 flex max-w-[640px] flex-col items-start gap-3 sm:flex-row sm:items-center">
        <div className="w-full min-w-0 sm:flex-1">
          <InstallCommand />
        </div>
        <StarButton className="h-11 px-4" />
      </div>
    </section>
  );
}
