// Shared primitives for the site's circuit diagrams: measured anchors, orthogonal traces, signal pulses, mode tabs.
import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState, type ReactNode, type RefObject } from "react";
import { motion, useReducedMotion } from "motion/react";

export const INK = "#09090b";
export const VIOLET = "#9b7eff";
export const AMBER = "#f5b942";
/** A resting trace: visible on AMOLED black, quieter than any text. */
export const TRACE = "rgb(255 255 255 / 0.17)";
export const EASE_OUT = [0.23, 1, 0.32, 1] as const;

export type Rect = { x: number; y: number; w: number; h: number; r: number; b: number; cx: number; cy: number };
export type Pt = readonly [number, number];
export type Geo<K extends string> = { w: number; h: number; r: Record<K, Rect> };

/** True while the element is on screen. Loops pause when it isn't. */
export function useInView(ref: RefObject<Element | null>, threshold = 0.25): boolean {
  const [inView, setInView] = useState(false);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const io = new IntersectionObserver((entries) => setInView(entries.some((e) => e.isIntersecting)), { threshold });
    io.observe(el);
    return () => io.disconnect();
  }, [ref, threshold]);
  return inView;
}

/**
 * Measures registered nodes relative to a container, so SVG traces can be routed between real HTML boxes.
 * Re-measures on resize and once web fonts settle.
 */
export function useAnchors<K extends string>(keys: readonly K[]) {
  const boxRef = useRef<HTMLDivElement>(null);
  const nodes = useRef<Partial<Record<K, HTMLElement | null>>>({});
  const [geo, setGeo] = useState<Geo<K> | null>(null);

  const register = useMemo(() => {
    const out = {} as Record<K, (el: HTMLElement | null) => void>;
    for (const k of keys) out[k] = (el) => void (nodes.current[k] = el);
    return out;
    // keys is a module constant at every call site.
  }, []);

  const measure = useCallback(() => {
    const box = boxRef.current;
    if (!box) return;
    const b = box.getBoundingClientRect();
    if (b.width === 0) return setGeo(null);
    const r = {} as Record<K, Rect>;
    for (const k of keys) {
      const el = nodes.current[k];
      if (!el) return;
      const e = el.getBoundingClientRect();
      const x = e.left - b.left;
      const y = e.top - b.top;
      r[k] = { x, y, w: e.width, h: e.height, r: x + e.width, b: y + e.height, cx: x + e.width / 2, cy: y + e.height / 2 };
    }
    setGeo({ w: b.width, h: b.height, r });
  }, []);

  useLayoutEffect(() => {
    measure();
    const ro = new ResizeObserver(measure);
    if (boxRef.current) ro.observe(boxRef.current);
    for (const k of keys) {
      const el = nodes.current[k];
      if (el) ro.observe(el);
    }
    void document.fonts?.ready.then(measure);
    return () => ro.disconnect();
  }, [measure]);

  return { boxRef, register, geo };
}

/** An orthogonal polyline: its `d` and its true length (for pixel-exact dash pulses). */
export function trace(points: readonly Pt[]): { d: string; len: number } {
  let d = "";
  let len = 0;
  points.forEach(([x, y], i) => {
    d += `${i === 0 ? "M" : "L"}${x.toFixed(1)} ${y.toFixed(1)}`;
    const prev = points[i - 1];
    if (prev) len += Math.abs(x - prev[0]) + Math.abs(y - prev[1]);
  });
  return { d, len };
}

/** SVG ids must be plain: React's useId contains characters url(#…) can't take. */
export function useSvgId(): string {
  return `c${useId().replace(/[^a-zA-Z0-9]/g, "")}`;
}

/** Arrowhead markers, one per color. Reference as `url(#${id}-${tone})`. */
export function Arrowheads({ id }: { id: string }) {
  const tones = { rest: "rgb(255 255 255 / 0.32)", violet: VIOLET, amber: AMBER } as const;
  return (
    <defs>
      {Object.entries(tones).map(([k, c]) => (
        <marker
          key={k}
          id={`${id}-${k}`}
          viewBox="0 0 8 8"
          refX="7.5"
          refY="4"
          markerWidth="7"
          markerHeight="7"
          markerUnits="userSpaceOnUse"
          orient="auto"
        >
          <path d="M0 0.6 L7.5 4 L0 7.4 Z" fill={c} />
        </marker>
      ))}
    </defs>
  );
}

/**
 * A luminous packet that travels a trace once per mount. Remount (change `key`) to fire it again.
 * `reverse` runs it end → start (a bounce).
 */
export function Pulse({
  d,
  len,
  color = VIOLET,
  duration = 1,
  delay = 0,
  dash = 26,
  reverse = false,
  repeat = false,
}: {
  d: string;
  len: number;
  color?: string;
  duration?: number;
  delay?: number;
  dash?: number;
  reverse?: boolean;
  repeat?: boolean;
}) {
  const from = reverse ? -len : dash;
  const to = reverse ? dash : -len;
  const transition = {
    duration,
    delay,
    ease: [0.45, 0, 0.25, 1] as const,
    ...(repeat ? { repeat: Infinity, repeatDelay: 0.35 } : {}),
  };
  return (
    <g style={{ filter: `drop-shadow(0 0 5px ${color})` }}>
      <motion.path
        d={d}
        fill="none"
        stroke={color}
        strokeWidth={2}
        strokeLinecap="square"
        strokeDasharray={`${dash} ${len + dash * 2}`}
        initial={{ strokeDashoffset: from, opacity: 0 }}
        animate={{ strokeDashoffset: to, opacity: [0, 1, 1, 0] }}
        transition={{ strokeDashoffset: transition, opacity: { ...transition, times: [0, 0.12, 0.85, 1] } }}
      />
    </g>
  );
}

/** A label sitting directly on a trace: it masks the hairline under it with the panel color. */
export function WireTick({
  x,
  y,
  tone,
  children,
  className = "",
}: {
  x: number;
  y: number;
  tone: "violet" | "amber" | "rest";
  children: ReactNode;
  className?: string;
}) {
  const toneCls =
    tone === "violet"
      ? "border-violet-hi/60 text-violet-lit"
      : tone === "amber"
        ? "border-amber/60 text-amber"
        : "border-border-strong text-muted";
  return (
    <div
      className={`pointer-events-none absolute z-20 -translate-x-1/2 -translate-y-1/2 border bg-surface px-2 py-[3px] font-mono text-[10.5px] leading-none whitespace-nowrap transition-colors duration-300 ${toneCls} ${className}`}
      style={{ left: x, top: y }}
    >
      {children}
    </div>
  );
}

/** Segmented mode control with a sliding indicator. Square, hairline, one accent per option. */
export function ModeTabs<T extends string>({
  value,
  onChange,
  options,
  label,
}: {
  value: T;
  onChange: (v: T) => void;
  options: readonly { id: T; label: string; short?: string; tone?: "violet" | "amber" }[];
  label: string;
}) {
  const layoutId = useId();
  const reduced = useReducedMotion();
  return (
    <div role="tablist" aria-label={label} className="relative inline-flex max-w-full border border-border bg-bg p-[3px]">
      {options.map((o) => {
        const on = o.id === value;
        const amber = o.tone === "amber";
        return (
          <button
            key={o.id}
            type="button"
            role="tab"
            aria-selected={on}
            onClick={() => onChange(o.id)}
            className={`relative cursor-pointer px-3 py-[5px] font-mono text-[11.5px] whitespace-nowrap transition-colors duration-200 ${
              on ? (amber ? "text-amber" : "text-fg") : "text-muted hover:text-soft"
            }`}
          >
            {on && (
              <motion.span
                layoutId={layoutId}
                aria-hidden="true"
                className={`absolute inset-0 border ${amber ? "border-amber/60 bg-amber/[0.09]" : "border-violet-hi/70 bg-violet/[0.16]"}`}
                transition={reduced ? { duration: 0 } : { type: "spring", stiffness: 520, damping: 42 }}
              />
            )}
            {o.short ? (
              <>
                <span className="relative sm:hidden">{o.short}</span>
                <span className="relative hidden sm:inline">{o.label}</span>
              </>
            ) : (
              <span className="relative">{o.label}</span>
            )}
          </button>
        );
      })}
    </div>
  );
}
