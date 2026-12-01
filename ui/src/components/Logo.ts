import type { Html } from "@effect/ui/html";

export interface HyperionLogoProps {
  readonly size?: number;
  readonly paused?: boolean;
}

const DOT_POSITIONS = [5, 12, 19] as const;

const ACTIVE_INK = "#ECEAE4";
const OFF_GRAPHITE = "#4A4D55";
const PAUSED_AMBER = "#F59E0B";

/**
 * 3x3 dot-grid `H` mark (`●·● / ●●● / ●·●`).
 * Left column, right column, and center dot form the `H`.
 * Top-center and bottom-center are muted graphite off-dots.
 * When `paused` is true (waiting on human decision), the center dot
 * shifts to amber with a subtle pulse.
 */
export function HyperionLogo<M>(h: Html.H<M>, props: HyperionLogoProps = {}) {
  const size = props.size ?? 20;
  const paused = props.paused ?? false;

  const circles = [];
  for (let row = 0; row < 3; row++) {
    const cy = DOT_POSITIONS[row];
    if (cy === undefined) continue;
    for (let col = 0; col < 3; col++) {
      const cx = DOT_POSITIONS[col];
      if (cx === undefined) continue;

      const isOffDot = col === 1 && (row === 0 || row === 2);
      const isCenterDot = col === 1 && row === 1;

      const fill = isOffDot
        ? OFF_GRAPHITE
        : isCenterDot && paused
          ? PAUSED_AMBER
          : ACTIVE_INK;

      const circle = h.circle
        .attrs({
          cx: String(cx),
          cy: String(cy),
          r: "2.35",
          fill,
        });

      circles.push(
        isCenterDot && paused
          ? circle.class("hyp-dot-pulse")
          : circle
      );
    }
  }

  return h.svg
    .attrs({
      viewBox: "0 0 24 24",
      width: String(size),
      height: String(size),
      fill: "none",
      xmlns: "http://www.w3.org/2000/svg",
      "aria-hidden": "true",
    })
    .class("shrink-0")
    .children(...circles);
}
