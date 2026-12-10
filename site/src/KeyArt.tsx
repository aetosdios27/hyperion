import { useEffect, useRef } from "react";
import { usePrefersReducedMotion } from "./usePrefersReducedMotion";

// The hero object: a key, raymarched as a signed-distance field and printed through the
// house square-cell grid with a 4x4 Bayer dither. The bow and shaft are the real key, solid,
// lit, staying in the vault. Toward the bit it comes apart into drifting violet cells: the
// ghost, which is all the agent ever holds. Two mono leaders label the halves.

const FRAME_MS = 1000 / 20;
const RAMP = ["#1c1c20", "#2b2b31", "#3e3e46", "#5a5a63", "#7d7d87", "#a3a3ad", "#cacad2", "#efefea"] as const;
const GHOST = ["#2a2140", "#3b2c66", "#53399a", "#6a3cff", "#8b6bff"] as const;
const BAYER = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5].map((v) => (v + 0.5) / 16);
const MONO = '500 12px "Geist Mono", ui-monospace, monospace';

type V3 = [number, number, number];

const hash = (x: number, y: number) => {
  let h = (x * 374761393 + y * 668265263) ^ 0x5bd1e995;
  h = Math.imul(h ^ (h >>> 13), 1274126177);
  return ((h ^ (h >>> 16)) >>> 0) / 4294967296;
};
const smooth = (a: number, b: number, x: number) => {
  const t = Math.min(1, Math.max(0, (x - a) / (b - a)));
  return t * t * (3 - 2 * t);
};

// --- the key, in object space: bow on the left, bit on the right, x in roughly [-1.9, 1.4].
function sdBox(px: number, py: number, pz: number, cx: number, cy: number, hx: number, hy: number, hz: number) {
  const qx = Math.abs(px - cx) - hx;
  const qy = Math.abs(py - cy) - hy;
  const qz = Math.abs(pz) - hz;
  const ox = Math.max(qx, 0);
  const oy = Math.max(qy, 0);
  const oz = Math.max(qz, 0);
  return Math.sqrt(ox * ox + oy * oy + oz * oz) + Math.min(Math.max(qx, qy, qz), 0);
}
function sdKey(x: number, y: number, z: number) {
  // Bow: a torus in the XY plane, with a thick ring.
  const bx = x + 1.25;
  const ring = Math.sqrt(bx * bx + y * y) - 0.5;
  let d = Math.sqrt(ring * ring + z * z) - 0.15;
  // Collar where the bow meets the shaft.
  d = Math.min(d, sdBox(x, y, z, -0.62, 0, 0.07, 0.2, 0.12));
  // Shaft: a capsule along x.
  const sx = Math.min(Math.max(x, -0.6), 1.3);
  const dx = x - sx;
  d = Math.min(d, Math.sqrt(dx * dx + y * y + z * z) - 0.1);
  // Bit: three teeth of different depths under the tip.
  d = Math.min(d, sdBox(x, y, z, 0.86, -0.27, 0.08, 0.2, 0.055));
  d = Math.min(d, sdBox(x, y, z, 1.04, -0.21, 0.06, 0.14, 0.055));
  d = Math.min(d, sdBox(x, y, z, 1.2, -0.3, 0.07, 0.23, 0.055));
  return d;
}

function rotation(yaw: number, pitch: number, roll: number) {
  const [cy, sy, cp, sp, cr, sr] = [Math.cos(yaw), Math.sin(yaw), Math.cos(pitch), Math.sin(pitch), Math.cos(roll), Math.sin(roll)];
  // R = Rz(roll) * Rx(pitch) * Ry(yaw); rows of the matrix.
  return [
    [cr * cy + sr * sp * sy, -sr * cp, -cr * sy + sr * sp * cy],
    [sr * cy - cr * sp * sy, cr * cp, -sr * sy - cr * sp * cy],
    [cp * sy, sp, cp * cy],
  ] as const;
}
type M3 = ReturnType<typeof rotation>;
// World -> object is the transpose.
const toObj = (m: M3, v: V3): V3 => [
  m[0][0] * v[0] + m[1][0] * v[1] + m[2][0] * v[2],
  m[0][1] * v[0] + m[1][1] * v[1] + m[2][1] * v[2],
  m[0][2] * v[0] + m[1][2] * v[1] + m[2][2] * v[2],
];
const toWorld = (m: M3, v: V3): V3 => [
  m[0][0] * v[0] + m[0][1] * v[1] + m[0][2] * v[2],
  m[1][0] * v[0] + m[1][1] * v[1] + m[1][2] * v[2],
  m[2][0] * v[0] + m[2][1] * v[1] + m[2][2] * v[2],
];

const LIGHT: V3 = (() => {
  const l: V3 = [-0.45, 0.65, -0.62];
  const n = Math.hypot(...l);
  return [l[0] / n, l[1] / n, l[2] / n];
})();

export function KeyArt({ compact = false }: { compact?: boolean }) {
  const boxRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const reduce = usePrefersReducedMotion();

  useEffect(() => {
    const box = boxRef.current;
    const canvas = canvasRef.current;
    const ctx = canvas?.getContext("2d");
    if (!box || !canvas || !ctx) return;

    let W = 0;
    let H = 0;
    let pitch = 10;
    let size = 8;
    let scale = 1;
    let cx = 0;
    let cy = 0;
    let raf = 0;
    let last = 0;
    let visible = false;
    const pointer = { x: 0, y: 0, tx: 0, ty: 0 };

    function layout() {
      if (!box || !canvas || !ctx) return;
      W = box.clientWidth;
      H = box.clientHeight;
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(W * dpr);
      canvas.height = Math.round(H * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      pitch = compact ? 7 : W > 640 ? 9 : 8;
      size = pitch - 1;
      // The key's ~3.3 units span most of the box width.
      scale = Math.min(W * (compact ? 0.82 : 0.86), H * 1.3) / 3.3;
      cx = W * (compact ? 0.5 : 0.52);
      cy = H * (compact ? 0.5 : 0.47);
    }

    function render(t: number) {
      if (!ctx) return;
      ctx.clearRect(0, 0, W, H);
      const swing = reduce ? 0 : Math.sin(t * 0.00035) * 0.22;
      pointer.x += (pointer.tx - pointer.x) * 0.06;
      pointer.y += (pointer.ty - pointer.y) * 0.06;
      const m = rotation(-0.3 + swing + pointer.x * 0.25, 0.42 + pointer.y * 0.15, -0.38);
      const dir = toObj(m, [0, 0, 1]);
      const cols = Math.ceil(W / pitch);
      const rows = Math.ceil(H / pitch);
      const drift = reduce ? 0 : t * 0.001;

      const ghosts: [number, number, number][] = [];
      for (let gy = 0; gy < rows; gy++) {
        for (let gx = 0; gx < cols; gx++) {
          const sx = (gx * pitch + pitch / 2 - cx) / scale;
          const sy = -(gy * pitch + pitch / 2 - cy) / scale;
          let o = toObj(m, [sx, sy, -4]);
          // Cheap bound: skip rays that miss the key's bounding sphere.
          let travel = 0;
          let hit = false;
          for (let i = 0; i < 48; i++) {
            const d = sdKey(o[0], o[1], o[2]);
            if (d < 0.004) {
              hit = true;
              break;
            }
            travel += d;
            if (travel > 8) break;
            o = [o[0] + dir[0] * d, o[1] + dir[1] * d, o[2] + dir[2] * d];
          }
          if (!hit) continue;

          // Normal by central differences, lit in world space.
          const e = 0.01;
          const n0 = sdKey(o[0] + e, o[1], o[2]) - sdKey(o[0] - e, o[1], o[2]);
          const n1 = sdKey(o[0], o[1] + e, o[2]) - sdKey(o[0], o[1] - e, o[2]);
          const n2 = sdKey(o[0], o[1], o[2] + e) - sdKey(o[0], o[1], o[2] - e);
          const nl = Math.hypot(n0, n1, n2) || 1;
          const nw = toWorld(m, [n0 / nl, n1 / nl, n2 / nl]);
          const lam = Math.max(0, nw[0] * LIGHT[0] + nw[1] * LIGHT[1] + nw[2] * LIGHT[2]);
          const rim = Math.pow(1 - Math.abs(nw[2]), 2.2);
          let v = 0.16 + lam * 0.78 + rim * 0.22;

          // Dissolve toward the bit: those cells leave the key and drift as the ghost.
          const g = smooth(0.55, 1.45, o[0]);
          const h = hash(gx, gy);
          const th = BAYER[(gy & 3) * 4 + (gx & 3)] ?? 0.5;
          if (g > 0 && h < g * 0.85) {
            ghosts.push([gx, gy, h]);
            continue;
          }
          v = Math.min(0.999, Math.max(0, v * (1 - g * 0.35)));
          const s = v * (RAMP.length - 1);
          const lo = Math.floor(s);
          ctx.fillStyle = RAMP[Math.min(RAMP.length - 1, s - lo > th ? lo + 1 : lo)] ?? RAMP[0];
          ctx.fillRect(gx * pitch, gy * pitch, size, size);
        }
      }

      // The ghost: displaced to the right and up, snapped back to the grid, fading as it goes.
      for (const [gx, gy, h] of ghosts) {
        const phase = (h * 7.3 + drift * (0.4 + h)) % 1;
        const reach = (compact ? 80 : 190) * (0.2 + h) * (0.3 + phase);
        const nx = Math.round((gx * pitch + reach) / pitch);
        const ny = Math.round((gy * pitch - reach * 0.35 + Math.sin(h * 40 + drift) * 6) / pitch);
        const fade = 1 - phase;
        const idx = Math.min(GHOST.length - 1, Math.floor(fade * fade * GHOST.length + h * 0.8));
        ctx.fillStyle = GHOST[Math.max(0, idx)] ?? GHOST[0];
        ctx.fillRect(nx * pitch, ny * pitch, size, size);
      }

      if (!compact) labels(m);
    }

    function project(m: M3, p: V3) {
      const w = toWorld(m, p);
      return { x: cx + w[0] * scale, y: cy - w[1] * scale };
    }

    function labels(m: M3) {
      if (!ctx) return;
      ctx.font = MONO;
      ctx.textBaseline = "middle";
      const bow = project(m, [-1.25, 0.52, 0]);
      const tip = project(m, [1.3, -0.1, 0]);
      const leader = (from: { x: number; y: number }, toY: number, toX: number, head: string, sub: string, color: string) => {
        ctx.strokeStyle = "#3e3e46";
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.moveTo(Math.round(from.x) + 0.5, Math.round(from.y) + 0.5);
        ctx.lineTo(Math.round(from.x) + 0.5, Math.round(toY) + 0.5);
        ctx.lineTo(Math.round(toX) + 0.5, Math.round(toY) + 0.5);
        ctx.stroke();
        ctx.fillStyle = color;
        ctx.fillRect(Math.round(from.x) - 2, Math.round(from.y) - 2, 5, 5);
        // Text sits past the end of the horizontal run, on whichever side it points.
        const left = toX < from.x;
        ctx.textAlign = left ? "right" : "left";
        const tx = left ? toX - 10 : toX + 10;
        ctx.fillText(head, tx, toY - 8);
        ctx.fillStyle = "#85858f";
        ctx.fillText(sub, tx, toY + 9);
        ctx.textAlign = "left";
      };
      const top = Math.max(40, Math.min(bow.y, H * 0.3) - 80);
      leader(bow, top, bow.x + 60, "real key", "vault, then the wire. not the agent env.", "#efefea");
      const low = Math.min(H - 60, tip.y + 150);
      leader(tip, low, tip.x - 40, "HYP_GHOST_GITHUB_TOKEN", "what the agent is handed", "#8b6bff");
    }

    function loop(t: number) {
      raf = 0;
      if (!visible) return;
      if (t - last >= FRAME_MS) {
        last = t;
        render(t);
      }
      if (!reduce) raf = requestAnimationFrame(loop);
    }
    const kick = () => {
      if (!raf && visible) raf = requestAnimationFrame(loop);
    };

    const onMove = (e: PointerEvent) => {
      const r = box.getBoundingClientRect();
      pointer.tx = Math.max(-1, Math.min(1, (e.clientX - r.left - r.width / 2) / (r.width / 2)));
      pointer.ty = Math.max(-1, Math.min(1, (e.clientY - r.top - r.height / 2) / (r.height / 2)));
    };
    const io = new IntersectionObserver(([entry]) => {
      visible = entry?.isIntersecting ?? false;
      kick();
    });
    const ro = new ResizeObserver(() => {
      layout();
      render(performance.now());
    });
    layout();
    io.observe(box);
    ro.observe(box);
    if (!reduce) window.addEventListener("pointermove", onMove, { passive: true });
    void document.fonts?.ready.then(() => render(performance.now()));

    return () => {
      cancelAnimationFrame(raf);
      io.disconnect();
      ro.disconnect();
      window.removeEventListener("pointermove", onMove);
    };
  }, [compact, reduce]);

  return (
    <div ref={boxRef} className="absolute inset-0" aria-hidden="true">
      <canvas ref={canvasRef} className="block size-full" />
    </div>
  );
}
