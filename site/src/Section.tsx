import type { ReactNode } from "react";

/** A numbered page section: mono eyebrow, Geist Bold headline, optional lede. */
export function Section({
  id,
  n,
  label,
  title,
  lede,
  children,
}: {
  id: string;
  n: string;
  label: string;
  title: ReactNode;
  lede?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section id={id} aria-labelledby={`${id}-title`} className="wrap py-24 sm:py-32">
      <p className="eyebrow">
        <span className="text-soft">{n}</span>
        <span className="pl-4">{label}</span>
      </p>
      <h2 id={`${id}-title`} className="mt-6 max-w-[1000px]">
        {title}
      </h2>
      {lede && <div className="mt-6 max-w-[720px] text-[17px] leading-[1.6] text-soft sm:text-[19px]">{lede}</div>}
      {children}
    </section>
  );
}
