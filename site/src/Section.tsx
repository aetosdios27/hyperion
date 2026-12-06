import type { ReactNode } from "react";

const TONES = {
  base: "",
  grid: "dot-grid",
  raised: "bg-elevated shadow-[inset_0_1px_0_rgb(255_255_255/0.03)]",
} as const;

/**
 * A numbered page section. `split` puts the heading in a left column and the content on the right;
 * `stack` puts a two-column heading (title left, lede right) above full-width content.
 */
export function Section({
  id,
  n,
  label,
  title,
  lede,
  layout = "split",
  rule = true,
  tone = "base",
  children,
}: {
  id: string;
  n: string;
  label: string;
  title: ReactNode;
  lede?: ReactNode;
  layout?: "split" | "stack";
  /** A hairline above the section. Off for the first section, which follows the hero art. */
  rule?: boolean;
  /** The section's ground. Alternating grounds pace the page: obsidian, dot grid, elevated. */
  tone?: "base" | "grid" | "raised";
  children: ReactNode;
}) {
  const eyebrow = (
    <p className="eyebrow">
      <span className="text-quiet">{n}</span>
      <span className="pl-3">{label}</span>
    </p>
  );
  const heading = (
    <h2 id={`${id}-title`} className="mt-5">
      {title}
    </h2>
  );
  const ledeBlock = lede && <div className="text-[17px] leading-[1.6] text-soft sm:text-[18px]">{lede}</div>;

  return (
    <section
      id={id}
      aria-labelledby={`${id}-title`}
      className={`${rule ? "border-t border-border" : ""} ${TONES[tone]}`}
    >
      <div className="wrap py-20 sm:py-24">
        {layout === "split" ? (
          <div className="grid gap-12 lg:grid-cols-12 lg:gap-16">
            <div className="lg:col-span-5">
              {eyebrow}
              {heading}
              {ledeBlock && <div className="mt-6 max-w-[520px]">{ledeBlock}</div>}
            </div>
            <div className="min-w-0 lg:col-span-7">{children}</div>
          </div>
        ) : (
          <>
            <div className="grid gap-6 lg:grid-cols-12 lg:items-end lg:gap-16">
              <div className="lg:col-span-6">
                {eyebrow}
                {heading}
              </div>
              {ledeBlock && <div className="max-w-[560px] lg:col-span-6 lg:pb-1.5">{ledeBlock}</div>}
            </div>
            {children}
          </>
        )}
      </div>
    </section>
  );
}
