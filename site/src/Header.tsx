import { useEffect, useState } from "react";
import NumberFlow from "@number-flow/react";
import { Button } from "@/components/ui/button";
import { DOCS_URL, REPO_URL } from "./links";
import { Mark } from "./Mark";
import { Star } from "./Star";

const STARS_API = "https://api.github.com/repos/aetosdios27/hyperion";
const CACHE_KEY = "hyperion-stars";
const CACHE_MS = 10 * 60 * 1000;
// A tiny count is anti-social-proof, so it only shows from here up.
const MIN_STARS = 10;

function readCache(): number | null {
  try {
    const cached: unknown = JSON.parse(sessionStorage.getItem(CACHE_KEY) ?? "null");
    if (
      typeof cached === "object" &&
      cached !== null &&
      "n" in cached &&
      "at" in cached &&
      typeof cached.n === "number" &&
      typeof cached.at === "number" &&
      Date.now() - cached.at < CACHE_MS
    ) {
      return cached.n;
    }
  } catch {}
  return null;
}

function useStars(): number | null {
  const [stars, setStars] = useState(readCache);

  useEffect(() => {
    if (stars !== null) return;
    const controller = new AbortController();
    fetch(STARS_API, { headers: { Accept: "application/vnd.github+json" }, signal: controller.signal })
      .then((res) => (res.ok ? res.json() : null))
      .then((body: unknown) => {
        if (typeof body !== "object" || body === null || !("stargazers_count" in body)) return;
        const n = body.stargazers_count;
        if (typeof n !== "number") return;
        setStars(n);
        try {
          sessionStorage.setItem(CACHE_KEY, JSON.stringify({ n, at: Date.now() }));
        } catch {}
      })
      .catch(() => {});
    return () => controller.abort();
  }, [stars]);

  return stars;
}

export function Header() {
  const stars = useStars();

  return (
    <header className="wrap flex h-16 items-center justify-between">
      <span className="flex items-center gap-2.5">
        <Mark size={18} />
        <span className="font-pixel text-[26.32px] leading-none">hyperion</span>
      </span>
      <nav aria-label="Primary" className="flex items-center gap-3 text-sm text-muted sm:gap-5">
        <a href={DOCS_URL} className="inline-flex h-9 items-center">
          Docs
        </a>
        <a href={REPO_URL} className="inline-flex h-9 items-center gap-1.5">
          GitHub
          {/* Phones have room for the links but not the count. */}
          {stars !== null && stars >= MIN_STARS && (
            <span className="hidden items-center gap-1 tabular-nums sm:inline-flex">
              <Star size={12} />
              <NumberFlow value={stars} format={{ notation: "compact", maximumFractionDigits: 1 }} />
            </span>
          )}
        </a>
        <Button asChild className="px-3">
          <a href="#install" className="no-underline">
            Install
          </a>
        </Button>
      </nav>
    </header>
  );
}
