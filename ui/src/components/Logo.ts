import type { Html } from "@effect/ui/html";

export interface HyperionLogoProps {
  readonly size?: number;
  readonly paused?: boolean;
}

const ACTIVE_INK = "#FAFAFA";
const EYE_VIOLET = "#8B66FF";
const FROZEN_RED = "#FF4D5A";

const LEFT_PILLAR = "M2 2 H9.5 C5.1 6.2 5.1 17.8 9.5 22 H2 Z";
const RIGHT_PILLAR = "M22 2 H14.5 C18.9 6.2 18.9 17.8 14.5 22 H22 Z";
const EYE_LENS = "M6.2 12 C8.4 8.7 15.6 8.7 17.8 12 C15.6 15.3 8.4 15.3 6.2 12 Z";

/**
 * Hyperion Eye-H mark: two concave gate pillars with a watcher aperture at the center.
 * When `paused` is true (a request is frozen on a human decision), the aperture turns crimson.
 * It never animates.
 */
export function HyperionLogo<M>(h: Html.H<M>, props: HyperionLogoProps = {}) {
  const size = props.size ?? 20;
  const paused = props.paused ?? false;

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
      h.path.attrs({ d: EYE_LENS, fill: paused ? FROZEN_RED : EYE_VIOLET })
    );
}

// Geist Pixel Square outlines for "hyperion" (OFL), cropped to the ink box. Same paths as
// site/src/wordmark.ts, so the dashboard wordmark is the site's without loading the pixel font.
const WORDMARK_VIEWBOX = "0 0 3990 874";
const WORDMARK_BODY =
  "M0 722V0H76V266H114V304H76V722ZM342 722V304H304V266H114V228H152V190H342V228H380V266H418V722ZM646 646V532H608V418H570V304H532V190H608V304H646V418H684V532H722V646H798V532H836V418H874V304H912V190H988V304H950V418H912V532H874V646H836V722H798V798H760V836H722V874H570V798H722V722H684V646ZM1178 646V874H1102V190H1178V266H1216V342H1178V570H1216V646ZM1216 684V646H1406V608H1444V570H1482V342H1444V304H1406V266H1216V228H1254V190H1444V228H1482V266H1520V304H1558V608H1520V646H1482V684H1444V722H1254V684ZM1672 646V570H1634V342H1672V266H1710V228H1748V190H1976V228H2014V266H2052V342H2090V494H1710V570H1748V608H1786V646H1976V608H2014V570H2090V646H2052V684H1976V722H1748V684H1710V646ZM1710 342V418H2014V342H1976V304H1938V266H1786V304H1748V342ZM2204 722V646H2280V266H2204V190H2356V266H2394V304H2356V646H2470V722ZM2394 266V228H2432V190H2546V266ZM2622 722V646H2736V266H2622V190H2812V646H2926V722ZM3040 646V570H3002V342H3040V266H3078V228H3116V190H3344V228H3382V266H3420V342H3458V570H3420V646H3382V684H3344V722H3116V684H3078V646ZM3306 646V608H3344V570H3382V342H3344V304H3306V266H3154V304H3116V342H3078V570H3116V608H3154V646ZM3914 722V304H3876V266H3686V228H3724V190H3914V228H3952V266H3990V722ZM3572 722V190H3648V266H3686V304H3648V722Z";
const WORDMARK_DOT = "M2736 114V0H2812V114Z";

/** The "hyperion" pixel wordmark, `height` px tall (the x-height band of 22px Geist Pixel ≈ 16px). */
export function HyperionWordmark<M>(h: Html.H<M>, height = 16) {
  const width = Math.round((3990 / 874) * height);
  return h.svg
    .attrs({
      viewBox: WORDMARK_VIEWBOX,
      width: String(width),
      height: String(height),
      fill: ACTIVE_INK,
      xmlns: "http://www.w3.org/2000/svg",
      role: "img",
      "aria-label": "hyperion",
    })
    .class("shrink-0")
    .children(h.path.attrs({ d: WORDMARK_BODY }), h.path.attrs({ d: WORDMARK_DOT }));
}
