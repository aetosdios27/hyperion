// Hyperion Eye-H mark: two concave gate pillars with a watcher aperture at the center.
// Paths are shared with site/src/Mark.tsx.
const LEFT_PILLAR = 'M2 2 H9.5 C5.1 6.2 5.1 17.8 9.5 22 H2 Z';
const RIGHT_PILLAR = 'M22 2 H14.5 C18.9 6.2 18.9 17.8 14.5 22 H22 Z';
const EYE_LENS = 'M6.2 12 C8.4 8.7 15.6 8.7 17.8 12 C15.6 15.3 8.4 15.3 6.2 12 Z';

export function Mark({ size = 20 }: { size?: number }) {
  return (
    <svg viewBox="0 0 24 24" width={size} height={size} fill="none" aria-hidden="true" className="shrink-0">
      <path d={LEFT_PILLAR} fill="currentColor" />
      <path d={RIGHT_PILLAR} fill="currentColor" />
      <path d={EYE_LENS} fill="var(--hyp-eye)" />
    </svg>
  );
}

export function Wordmark() {
  return (
    <span className="inline-flex items-center gap-2.5">
      <Mark size={20} />
      <span className="font-mono text-[15px] font-bold tracking-[-0.02em] text-fd-foreground">hyperion</span>
      <span className="hyp-eyebrow hidden border border-fd-border px-1.5 py-px sm:inline">docs</span>
    </span>
  );
}
