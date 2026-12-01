import { useEffect, useRef } from "react";
import { useReducedMotion } from "motion/react";

// A slow interference field, ordered-dithered (4x4 Bayer) into a glyph ramp, with the
// brand mark emerging on the right. Pre-rendered glyph atlases keep it to one drawImage
// per cell.
const RAMP = [" ", ".", "·", ":", "-", "=", "+", "*", "#", "%"];
const BAYER = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5].map((v) => (v + 0.5) / 16);
const CW = 10;
const CH = 15;
const FRAME_MS = 1000 / 30;
const COLUMN = 640;
const WIDE = 720;
// Below this size the mark has too few cells to read as the mark.
const MIN_MARK = 150;
const POINTER_RADIUS = 150;

// The 3x3 H on the brand grid; the top and bottom centre dots are dimmer off-dots.
const DOTS = [0, 1, 2].flatMap((r) => [0, 1, 2].map((c) => ({ c, r, off: c === 1 && r !== 1 })));

type Atlases = { field: HTMLCanvasElement; mark: HTMLCanvasElement };

export function Dither() {
  const ref = useRef<HTMLCanvasElement>(null);
  const reduce = useReducedMotion() ?? false;

  useEffect(() => {
    const canvas = ref.current;
    const ctx = canvas?.getContext("2d");
    if (!canvas || !ctx) return;

    let dpr = 1;
    let width = 0;
    let height = 0;
    let cols = 0;
    let rows = 0;
    let atlases: Atlases | null = null;
    const pointer = { x: -1e4, y: -1e4, energy: 0 };

    function makeAtlas(color: string, alphaFor: (i: number) => number): HTMLCanvasElement {
      const atlas = document.createElement("canvas");
      atlas.width = Math.ceil(CW * RAMP.length * dpr);
      atlas.height = Math.ceil(CH * dpr);
      const g = atlas.getContext("2d");
      if (!g) return atlas;
      g.scale(dpr, dpr);
      g.font = '500 12px "Geist Mono", ui-monospace, monospace';
      g.textAlign = "center";
      g.textBaseline = "middle";
      g.fillStyle = color;
      RAMP.forEach((ch, i) => {
        g.globalAlpha = alphaFor(i);
        g.fillText(ch, i * CW + CW / 2, CH / 2 + 0.5);
      });
      return atlas;
    }

    function buildAtlases() {
      const style = getComputedStyle(document.documentElement);
      const light = style.colorScheme === "light";
      const t = (i: number) => i / RAMP.length;
      // Narrow screens have no left fade, so the text sits on the field: keep it fainter.
      const field = width < WIDE ? 0.55 : 1;
      atlases = {
        field: makeAtlas(
          style.getPropertyValue("--muted").trim(),
          (i) => field * ((light ? 0.1 : 0.08) + t(i) * (light ? 0.34 : 0.28)),
        ),
        mark: makeAtlas(style.getPropertyValue("--fg").trim(), (i) => 0.18 + t(i) * 0.5),
      };
    }

    function resize() {
      if (!canvas) return;
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      const rect = canvas.getBoundingClientRect();
      width = rect.width;
      height = rect.height;
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      cols = Math.ceil(width / CW);
      rows = Math.ceil(height / CH);
      buildAtlases();
    }

    function frame(now: number) {
      if (!canvas || !ctx || !atlases) return;
      const time = now / 1000;

      // The mark sits in the gutter right of the text column, and only where it fits.
      const gutter = (width - Math.min(width, COLUMN)) / 2;
      const size = Math.min(height * 0.62, gutter * 1.1);
      const showMark = width >= WIDE && size >= MIN_MARK;
      const cx = width - gutter / 2;
      const cy = height * 0.45;
      const unit = size / 24;
      const radius = 2.35 * unit * 1.25;

      pointer.energy *= 0.96;

      ctx.setTransform(1, 0, 0, 1, 0, 0);
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      const sw = CW * dpr;
      const sh = CH * dpr;

      for (let row = 0; row < rows; row++) {
        const py = row * CH + CH / 2;
        for (let col = 0; col < cols; col++) {
          const px = col * CW + CW / 2;

          // Interference field, contrast-shaped into drifting clouds.
          let f =
            0.5 +
            0.22 * Math.sin(px * 0.0055 + time * 0.32) +
            0.2 * Math.sin(py * 0.0075 - time * 0.24 + Math.sin(px * 0.0031 + time * 0.18) * 2.2) +
            0.12 * Math.sin((px + py) * 0.004 + time * 0.5);
          f = Math.min(1, Math.max(0, (f - 0.42) / 0.5));
          let v = f * f * (3 - 2 * f) * 0.72;
          let atlas = atlases.field;

          // The pointer gently raises the field's brightness nearby.
          if (pointer.energy > 0.02) {
            const dx = px - pointer.x;
            const dy = py - pointer.y;
            const g = Math.exp(-(dx * dx + dy * dy) / (2 * POINTER_RADIUS * POINTER_RADIUS)) * pointer.energy;
            if (g > 0.08) v = Math.min(1, v + g * 0.5);
          }

          if (showMark) {
            let m = 0;
            for (let i = 0; i < DOTS.length; i++) {
              const d = DOTS[i];
              if (!d) continue;
              const dx = px - (cx + (d.c - 1) * 7 * unit);
              const dy = py - (cy + (d.r - 1) * 7 * unit);
              const dist = Math.sqrt(dx * dx + dy * dy);
              if (dist < radius) {
                const edge = 1 - dist / radius;
                const breathe = 0.85 + 0.15 * Math.sin(time * 0.9 + i * 0.7);
                const level = (d.off ? 0.42 : 1) * breathe * Math.min(1, edge * 2.4);
                if (level > m) m = level;
              }
            }
            if (m > v) {
              v = m;
              atlas = atlases.mark;
            }
          }

          let idx = Math.floor(v * (RAMP.length - 1) + (BAYER[(row & 3) * 4 + (col & 3)] ?? 0));
          if (idx <= 0) continue;
          if (idx >= RAMP.length) idx = RAMP.length - 1;
          ctx.drawImage(atlas, idx * sw, 0, sw, sh, col * sw, row * sh, sw, sh);
        }
      }
    }

    // Runs only while the canvas is on screen and the tab is visible.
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
    const redraw = () => frame(performance.now());

    resize();
    redraw();

    const io = new IntersectionObserver((entries) => {
      onScreen = entries.some((e) => e.isIntersecting);
      sync();
    });
    io.observe(canvas);
    const ro = new ResizeObserver(() => {
      resize();
      redraw();
    });
    ro.observe(canvas);
    const scheme = window.matchMedia("(prefers-color-scheme: dark)");
    const onScheme = () => {
      buildAtlases();
      redraw();
    };
    scheme.addEventListener("change", onScheme);
    document.addEventListener("visibilitychange", sync);
    const onPointer = (e: PointerEvent) => {
      const rect = canvas.getBoundingClientRect();
      pointer.x = e.clientX - rect.left;
      pointer.y = e.clientY - rect.top;
      pointer.energy = Math.min(1, pointer.energy + 0.35);
    };
    if (!reduce) window.addEventListener("pointermove", onPointer, { passive: true });
    // Glyphs drawn before Geist Mono loads use the fallback face; redraw once it has.
    let alive = true;
    document.fonts.ready.then(() => {
      if (alive) onScheme();
    });

    return () => {
      alive = false;
      cancelAnimationFrame(raf);
      io.disconnect();
      ro.disconnect();
      scheme.removeEventListener("change", onScheme);
      document.removeEventListener("visibilitychange", sync);
      window.removeEventListener("pointermove", onPointer);
    };
  }, [reduce]);

  return (
    <canvas
      ref={ref}
      aria-hidden="true"
      className="masthead pointer-events-none absolute inset-x-0 top-0 -z-10 block w-full"
    />
  );
}
