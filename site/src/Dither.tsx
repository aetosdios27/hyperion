import { useEffect, useRef } from "react";
import { useReducedMotion } from "motion/react";

// The hero art: the README banner's dithered pixel mosaic (13px squares on a 16px pitch,
// value noise + 4x4 Bayer into a 7-step gray ramp), with one violet focal pixel for the
// frozen request. Cells drift a ramp step now and then and brighten under the pointer.
// The two callout cards are DOM; the mosaic keeps their footprint, connectors and the
// reticle clear of cells.

const CELL = 16;
const SIZE = 13;
const RET = 10; // reticle padding around the focal cell's 3x3 neighbourhood
const FRAME_MS = 1000 / 24;
const POINTER_R = 96;
const VIOLET = "#8b6bff";
const WIRE = "#52525b";
const RAMP = ["#1c1c20", "#29292e", "#3b3b42", "#55555d", "#76767f", "#9c9ca5", "#c6c6ce"] as const;
const BAYER = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5].map((v) => (v + 0.5) / 16);

const hash = (x: number, y: number) => {
  let h = (x * 374761393 + y * 668265263) ^ 0x5bd1e995;
  h = Math.imul(h ^ (h >>> 13), 1274126177);
  return ((h ^ (h >>> 16)) >>> 0) / 4294967296;
};
const smooth = (t: number) => t * t * (3 - 2 * t);
const noise = (x: number, y: number) => {
  const xi = Math.floor(x);
  const yi = Math.floor(y);
  const xf = smooth(x - xi);
  const yf = smooth(y - yi);
  const a = hash(xi, yi);
  const b = hash(xi + 1, yi);
  const c = hash(xi, yi + 1);
  const d = hash(xi + 1, yi + 1);
  return a + (b - a) * xf + (c - a) * yf + (a - b - c + d) * xf * yf;
};
const fbm = (x: number, y: number) =>
  0.55 * noise(x, y) + 0.3 * noise(x * 2.1 + 7, y * 2.1 + 3) + 0.15 * noise(x * 4.3 + 1, y * 4.3 + 9);
const clamp01 = (v: number) => Math.min(1, Math.max(0, v));

type Box = { x: number; y: number; w: number; h: number };
// A lit cell: its base value, Bayer threshold and drift phase. Stragglers have a fixed shade.
type Cell = { x: number; y: number; base: number; d: number; phase: number; fixed: number };

function relBox(el: HTMLElement | null, origin: DOMRect): Box | null {
  if (!el) return null;
  const r = el.getBoundingClientRect();
  return { x: r.left - origin.left, y: r.top - origin.top, w: r.width, h: r.height };
}

/** `compact`: the phone band under the hero CTA, a cropped mosaic with the FROZEN chip near its top. */
export function HeroArt({ compact = false }: { compact?: boolean }) {
  const boxRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const chipRef = useRef<HTMLDivElement>(null);
  const ghostRef = useRef<HTMLDivElement>(null);
  const reduce = useReducedMotion() ?? false;

  useEffect(() => {
    const box = boxRef.current;
    const canvas = canvasRef.current;
    const ctx = canvas?.getContext("2d");
    if (!box || !canvas || !ctx) return;

    let dpr = 1;
    let W = 0;
    let H = 0;
    let cells: Cell[] = [];
    let focal = { x: 0, y: 0 };
    let chip: Box | null = null;
    let ghost: Box | null = null;
    let anchor = { x: 0, y: 0 };
    const pointer = { x: -1e4, y: -1e4, energy: 0 };

    function layout() {
      if (!box || !canvas || !ctx) return;
      const origin = box.getBoundingClientRect();
      W = origin.width;
      H = origin.height;
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(W * dpr);
      canvas.height = Math.round(H * dpr);
      chip = relBox(chipRef.current, origin);
      ghost = relBox(ghostRef.current, origin);

      // The focal cell sits under the chip, far enough down for a visible connector.
      const fc = chip ? Math.round((chip.x + Math.min(150, chip.w * 0.42)) / CELL) : Math.round((W * 0.3) / CELL);
      const fr = chip ? Math.ceil((chip.y + chip.h + 30 + CELL + RET) / CELL) : Math.round((H * 0.35) / CELL);
      focal = { x: fc * CELL, y: fr * CELL };

      // The ghost card's connector runs right, then up into the mosaic.
      if (ghost) {
        const ac = Math.round((ghost.x + ghost.w + (compact ? 24 : 96)) / CELL);
        const ar = Math.floor((ghost.y - 28) / CELL);
        anchor = { x: ac * CELL, y: ar * CELL };
      }

      const keepOut: Box[] = [];
      const lineX = focal.x + SIZE / 2;
      const retTop = focal.y - CELL - RET;
      keepOut.push({ x: focal.x - CELL - RET, y: retTop, w: SIZE + 2 * CELL + 2 * RET, h: SIZE + 2 * CELL + 2 * RET });
      if (chip) {
        keepOut.push({ x: chip.x - 10, y: chip.y - 10, w: chip.w + 20, h: chip.h + 20 });
        keepOut.push({ x: lineX - 5, y: chip.y + chip.h, w: 10, h: retTop - chip.y - chip.h });
      }
      if (ghost) {
        const midY = ghost.y + ghost.h / 2;
        const lx = anchor.x + SIZE / 2;
        keepOut.push({ x: ghost.x - 10, y: ghost.y - 10, w: ghost.w + 20, h: ghost.h + 20 });
        keepOut.push({ x: ghost.x + ghost.w, y: midY - 5, w: lx - ghost.x - ghost.w + 5, h: 10 });
        keepOut.push({ x: lx - 5, y: anchor.y + SIZE, w: 10, h: midY - anchor.y - SIZE + 5 });
        keepOut.push({ x: anchor.x - 3, y: anchor.y - 3, w: SIZE + 6, h: SIZE + 6 });
      }
      const blocked = (x: number, y: number) =>
        keepOut.some((k) => x + SIZE > k.x && x < k.x + k.w && y + SIZE > k.y && y < k.y + k.h);

      // Blob: an elliptical falloff right of centre, broken up by fbm, fading toward the type.
      const bx = W * (compact ? 0.62 : 0.6);
      const by = H * (compact ? 0.58 : 0.55);
      const rx = W * (compact ? 0.78 : 0.64);
      const ry = H * (compact ? 0.78 : 0.56);
      const fadeSpan = W * (compact ? 0.22 : 0.3);
      // A long dithered fade at the bottom, so the art dissolves instead of ending on a hard row.
      const bottomFade = H * (compact ? 0.3 : 0.26);

      let seed = 0x9e3779b9;
      const rand = () => (seed = (seed * 1664525 + 1013904223) >>> 0) / 4294967296;

      const next: Cell[] = [];
      const cols = Math.ceil(W / CELL) + 1;
      const rows = Math.ceil(H / CELL) + 1;
      for (let r = 0; r < rows; r++) {
        for (let c = 0; c < cols; c++) {
          const x = c * CELL;
          const y = r * CELL;
          const scatter = rand();
          if (x + SIZE > W || y + SIZE > H) continue;
          if (blocked(x, y)) continue;
          if (x === focal.x && y === focal.y) continue;

          const cx = (x - bx) / rx;
          const cy = (y - by) / ry;
          const radial = Math.max(0, 1 - Math.sqrt(cx * cx + cy * cy));
          const n = fbm(x / 120, y / 120);
          let v = radial * 1.35 * (0.25 + 1.15 * n) - 0.1;
          // Holes and channels so the core reads as a mosaic, not a disc.
          if (noise(x / 40 + 40, y / 40 + 11) > 0.68 && radial > 0.2) v *= 0.12;
          if (Math.abs(noise(x / 80 + 3, y / 80 + 17) - 0.5) < 0.035) v *= 0.3;
          const leftFade = clamp01(x / fadeSpan);
          v *= leftFade * leftFade;
          const bottom = clamp01((H - y - SIZE) / bottomFade);
          v *= bottom * bottom * Math.min(1, (y + 60) / 140);

          const d = BAYER[(r & 3) * 4 + (c & 3)] ?? 0.5;
          // The ghost card's anchor is drawn on its own, always lit.
          if (ghost !== null && x === anchor.x && y === anchor.y) continue;
          if (v < 0.06 + d * 0.16) {
            // Sparse dark stragglers at the edges (not on the phone band, where they read as broken).
            if (!compact && scatter > 0.94 && radial > 0.02 && leftFade > 0.15 && bottom > 0.5) {
              next.push({ x, y, base: 0, d, phase: 0, fixed: scatter > 0.98 ? 1 : 0 });
            } else if (v > -0.02) {
              // Just under the threshold: may drift into view.
              next.push({ x, y, base: v, d, phase: scatter * Math.PI * 2, fixed: -1 });
            }
            continue;
          }
          next.push({ x, y, base: v, d, phase: scatter * Math.PI * 2, fixed: -1 });
        }
      }
      cells = next;
    }

    const paths = RAMP.map(() => new Path2D());

    function frame(now: number) {
      if (!ctx) return;
      const t = now / 1000;
      pointer.energy *= 0.94;
      const drift = reduce ? 0 : 0.055;
      const twoR2 = 2 * POINTER_R * POINTER_R;

      for (let i = 0; i < paths.length; i++) paths[i] = new Path2D();
      for (const cell of cells) {
        let idx: number;
        if (cell.fixed >= 0) {
          idx = cell.fixed;
        } else {
          let v = cell.base + drift * Math.sin(t * 0.55 + cell.phase);
          if (pointer.energy > 0.02) {
            const dx = cell.x + SIZE / 2 - pointer.x;
            const dy = cell.y + SIZE / 2 - pointer.y;
            const g = Math.exp(-(dx * dx + dy * dy) / twoR2) * pointer.energy;
            if (g > 0.02 && cell.base > -0.02) v += g * 0.32;
          }
          if (v < 0.06 + cell.d * 0.16) continue;
          idx = Math.floor(clamp01(v * 1.18 + (cell.d - 0.5) * 0.2) * 0.9999 * RAMP.length);
        }
        paths[idx]?.rect(cell.x, cell.y, SIZE, SIZE);
      }

      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, W, H);
      RAMP.forEach((color, i) => {
        const p = paths[i];
        if (!p) return;
        ctx.fillStyle = color;
        ctx.fill(p);
      });

      // Connector from the chip down to the reticle.
      ctx.lineWidth = 1;
      const lx = Math.round(focal.x + SIZE / 2) + 0.5;
      const bxr = focal.x - CELL - RET + 0.5;
      const byr = focal.y - CELL - RET + 0.5;
      const bs = SIZE + 2 * CELL + 2 * RET - 1;
      if (chip) {
        ctx.strokeStyle = VIOLET;
        ctx.globalAlpha = 0.85;
        ctx.beginPath();
        ctx.moveTo(lx, chip.y + chip.h);
        ctx.lineTo(lx, byr);
        ctx.stroke();
        ctx.globalAlpha = 1;
        ctx.fillStyle = VIOLET;
        ctx.beginPath();
        ctx.arc(lx, chip.y + chip.h, 2.5, 0, Math.PI * 2);
        ctx.fill();
      }

      // Dashed selection reticle with corner ticks.
      ctx.strokeStyle = VIOLET;
      ctx.setLineDash([3, 3]);
      ctx.globalAlpha = 0.9;
      ctx.strokeRect(bxr, byr, bs, bs);
      ctx.setLineDash([]);
      ctx.globalAlpha = 1;
      ctx.lineWidth = 1.5;
      for (const [ox, oy, sx, sy] of [
        [bxr, byr, 1, 1],
        [bxr + bs, byr, -1, 1],
        [bxr, byr + bs, 1, -1],
        [bxr + bs, byr + bs, -1, -1],
      ] as const) {
        ctx.beginPath();
        ctx.moveTo(ox + 7 * sx, oy);
        ctx.lineTo(ox, oy);
        ctx.lineTo(ox, oy + 7 * sy);
        ctx.stroke();
      }

      // The focal pixel: the held request, breathing.
      const pulse = reduce ? 1 : 0.75 + 0.25 * Math.sin(t * 2.1);
      ctx.fillStyle = VIOLET;
      ctx.shadowColor = VIOLET;
      ctx.shadowBlur = 14 + 10 * pulse;
      ctx.fillRect(focal.x, focal.y, SIZE, SIZE);
      ctx.fillRect(focal.x, focal.y, SIZE, SIZE);
      ctx.shadowBlur = 0;

      // The ghost card's elbow connector, ending on a lit cell with a hairline outline.
      if (ghost) {
        const midY = Math.round(ghost.y + ghost.h / 2) + 0.5;
        const ax = Math.round(anchor.x + SIZE / 2) + 0.5;
        ctx.strokeStyle = WIRE;
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(ghost.x + ghost.w, midY);
        ctx.lineTo(ax, midY);
        ctx.lineTo(ax, anchor.y + SIZE);
        ctx.stroke();
        ctx.fillStyle = RAMP[6];
        ctx.fillRect(anchor.x, anchor.y, SIZE, SIZE);
        ctx.strokeStyle = RAMP[4];
        ctx.strokeRect(anchor.x - 2.5, anchor.y - 2.5, SIZE + 5, SIZE + 5);
      }
    }

    // Runs only while on screen and the tab is visible.
    let onScreen = false;
    let raf = 0;
    let last = 0;
    function loop(now: number) {
      raf = requestAnimationFrame(loop);
      if (now - last < FRAME_MS) return;
      last = now;
      frame(now);
    }
    function sync() {
      const run = !reduce && onScreen && !document.hidden;
      if (run && !raf) raf = requestAnimationFrame(loop);
      if (!run && raf) {
        cancelAnimationFrame(raf);
        raf = 0;
      }
    }
    const redraw = () => {
      layout();
      frame(performance.now());
    };

    redraw();
    const io = new IntersectionObserver((entries) => {
      onScreen = entries.some((e) => e.isIntersecting);
      sync();
    });
    io.observe(box);
    const ro = new ResizeObserver(redraw);
    ro.observe(box);
    document.addEventListener("visibilitychange", sync);
    // The card sizes depend on Geist Mono; re-measure once it has loaded.
    let alive = true;
    document.fonts.ready.then(() => {
      if (alive) redraw();
    });

    // The whole hero brightens the art under the pointer.
    const scope = box.closest("section") ?? box;
    const onPointer = (e: PointerEvent) => {
      const r = box.getBoundingClientRect();
      pointer.x = e.clientX - r.left;
      pointer.y = e.clientY - r.top;
      pointer.energy = Math.min(1, pointer.energy + 0.3);
    };
    if (!reduce) scope.addEventListener("pointermove", onPointer as EventListener, { passive: true });

    return () => {
      alive = false;
      cancelAnimationFrame(raf);
      io.disconnect();
      ro.disconnect();
      document.removeEventListener("visibilitychange", sync);
      scope.removeEventListener("pointermove", onPointer as EventListener);
    };
  }, [reduce, compact]);

  // Fade every edge of the art into the page; the phone band fades on all four sides.
  const mask = compact
    ? "linear-gradient(to bottom, transparent, #000 14%, #000 72%, transparent), linear-gradient(to right, transparent, #000 10%, #000 90%, transparent)"
    : "linear-gradient(to bottom, transparent, #000 9%, #000 76%, transparent 98%), linear-gradient(to right, #000 92%, transparent)";

  return (
    <div ref={boxRef} className="relative h-full w-full select-none">
      <canvas
        ref={canvasRef}
        aria-hidden="true"
        className="absolute inset-0 block h-full w-full"
        style={{ maskImage: mask, WebkitMaskImage: mask, maskComposite: "intersect", WebkitMaskComposite: "source-in" }}
      />
      <div
        ref={chipRef}
        className={`glass focal-chip absolute rounded-md px-3.5 py-2.5 font-mono text-[13px] leading-[1.5] whitespace-nowrap ${
          compact ? "top-3 left-4" : "top-[23%] left-0"
        }`}
      >
        <div className="flex items-center gap-2.5">
          <span className="pause-glyph" aria-hidden="true" />
          <span className="font-medium tracking-[0.08em] text-violet-hi">FROZEN</span>
          {!compact && <span>DELETE api.github.com/repos/acme/prod</span>}
        </div>
        {compact && <div className="mt-0.5">DELETE api.github.com/repos/acme/prod</div>}
        <div className={`mt-0.5 text-muted ${compact ? "" : "pl-[23px]"}`}>held, not sent · approve / deny</div>
      </div>
      <div
        ref={ghostRef}
        className={`glass absolute rounded-md border border-border-strong px-3 py-2 font-mono text-[13px] leading-[1.5] whitespace-nowrap ${
          compact ? "bottom-5 left-4" : "top-[76%] -left-5"
        }`}
      >
        <div>
          GH_TOKEN=<span className="text-violet-hi">HYP_GHOST_GITHUB_TOKEN</span>
        </div>
        <div className="text-muted">what the agent sees</div>
      </div>
    </div>
  );
}
