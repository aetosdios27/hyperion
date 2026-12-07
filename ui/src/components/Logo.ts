import type { Html } from "@effect/ui/html";

export interface HyperionLogoProps {
  readonly size?: number;
  readonly paused?: boolean;
}

const ACTIVE_INK = "#FAFAFA";
const EYE_VIOLET = "#9B7EFF";
const PAUSED_AMBER = "#F59E0B";

const LEFT_PILLAR = "M2 2 H9.5 C5.1 6.2 5.1 17.8 9.5 22 H2 Z";
const RIGHT_PILLAR = "M22 2 H14.5 C18.9 6.2 18.9 17.8 14.5 22 H22 Z";
const EYE_LENS = "M6.2 12 C8.4 8.7 15.6 8.7 17.8 12 C15.6 15.3 8.4 15.3 6.2 12 Z";

/**
 * Hyperion Eye-H mark: two concave gate pillars with a watcher aperture at the center.
 * When `paused` is true (waiting on human decision), the center aperture shifts to
 * amber with a subtle pulse.
 */
export function HyperionLogo<M>(h: Html.H<M>, props: HyperionLogoProps = {}) {
  const size = props.size ?? 20;
  const paused = props.paused ?? false;

  const eye = h.path.attrs({
    d: EYE_LENS,
    fill: paused ? PAUSED_AMBER : EYE_VIOLET,
  });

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
    .children(
      h.path.attrs({ d: LEFT_PILLAR, fill: ACTIVE_INK }),
      h.path.attrs({ d: RIGHT_PILLAR, fill: ACTIVE_INK }),
      paused ? eye.class("hyp-dot-pulse") : eye,
    );
}
