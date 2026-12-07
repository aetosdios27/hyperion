import type { ReactNode } from "react";

/**
 * A page section. `split` puts the heading in a left column and the content on the right;
 * `stack` puts a two-column heading (title left, lede right) above full-width content.
 */
export function Section({
  id,
  label,
  title,
  lede,
  layout = "split",
  rule = true,
  children,
}: {
  id: string;
  label: string;
  title: ReactNode;
  lede?: ReactNode;
  layout?: "split" | "stack";
  /** A hairline above the section. Off only right after a full-bleed colored band. */
  rule?: boolean;
  children: ReactNode;
}) {
  const eyebrow = <p className="eyebrow">{label}</p>;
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
      className={rule ? "border-t border-border" : undefined}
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
