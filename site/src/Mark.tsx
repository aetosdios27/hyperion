// Hyperion Eye-H mark: two concave gate pillars with a watcher aperture at the center.
const LEFT_PILLAR = "M2 2 H9.5 C5.1 6.2 5.1 17.8 9.5 22 H2 Z";
const RIGHT_PILLAR = "M22 2 H14.5 C18.9 6.2 18.9 17.8 14.5 22 H22 Z";
const EYE_LENS = "M6.2 12 C8.4 8.7 15.6 8.7 17.8 12 C15.6 15.3 8.4 15.3 6.2 12 Z";

export function Mark({ size, tone = "default" }: { size: number; tone?: "default" | "dark" }) {
  const pillar = tone === "dark" ? "#09090b" : "var(--fg)";
  const eye = tone === "dark" ? "#09090b" : "var(--violet-hi)";
  return (
    <svg viewBox="0 0 24 24" width={size} height={size} fill="none" aria-hidden="true" className="shrink-0">
      <path d={LEFT_PILLAR} fill={pillar} />
      <path d={RIGHT_PILLAR} fill={pillar} />
      <path d={EYE_LENS} fill={eye} />
    </svg>
  );
}
