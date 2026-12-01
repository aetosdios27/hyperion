// The 3x3 dot-grid H: centres on a 5/12/19 grid of 24, radius 2.35. The top and
// bottom centre dots are the muted off-dots.
const DOTS = [5, 12, 19].flatMap((cy) => [5, 12, 19].map((cx) => ({ cx, cy, off: cx === 12 && cy !== 12 })));

export function Mark({ size }: { size: number }) {
  return (
    <svg viewBox="0 0 24 24" width={size} height={size} aria-hidden="true" className="shrink-0">
      {DOTS.map(({ cx, cy, off }) => (
        <circle key={`${cx}-${cy}`} cx={cx} cy={cy} r={2.35} fill={off ? "var(--off)" : "var(--fg)"} />
      ))}
    </svg>
  );
}
