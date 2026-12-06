import { useEffect, useRef } from "react";
import { usePrefersReducedMotion } from "./usePrefersReducedMotion";
import { DOCS_URL, RED_TEAM_PR, RELEASE_URL, REPO_URL, SECURITY_PAGE, SECURITY_URL, VERSION } from "./links";
import { Mark } from "./Mark";

const COLUMNS = [
  {
    title: "Product",
    links: [
      ["How it works", "#how"],
      ["Your .env", "#env"],
      ["What it catches", "#catches"],
      ["Works with", "#works-with"],
      ["Install", "#install"],
      ["For teams", "#teams"],
    ],
  },
  {
    title: "Security",
    links: [
      ["Threat model", `${SECURITY_PAGE}/#threats`],
      ["Red-team findings", RED_TEAM_PR],
      ["Verify a release", `${SECURITY_PAGE}/#verify`],
      ["Report a vulnerability", SECURITY_URL],
    ],
  },
  {
    title: "Resources",
    links: [
      ["GitHub", REPO_URL],
      ["Docs", DOCS_URL],
      ["Release notes", RELEASE_URL],
      ["llms.txt", "/llms.txt"],
      ["Brand", `${REPO_URL}/tree/main/assets/brand`],
    ],
  },
] as const;

const external = (href: string) => href.startsWith("http");

export function Footer() {
  return (
    <footer className="relative overflow-hidden border-t border-border bg-bg">
      <div className="wrap pt-20 sm:pt-28">
        <div className="grid gap-16 lg:grid-cols-12 lg:gap-10">
          <div className="lg:col-span-5">
            <p className="eyebrow text-muted">
              <span className="tick mr-3 bg-violet-hi" aria-hidden="true" />
              hyperion
            </p>
            <p className="mt-6 text-[clamp(40px,4.6vw,64px)] leading-[0.95] font-bold tracking-[-0.045em] text-fg">
              Keep the keys.
              <br />
              <span className="font-pixel font-normal tracking-[-0.02em] text-violet-hi">Let it run.</span>
            </p>
            <p className="mt-10 inline-flex items-center gap-2.5 border border-border px-3.5 py-1.5 font-mono text-[12px] text-soft">
              <span className="relative flex size-2" aria-hidden="true">
                <span className="absolute inset-0 animate-ping bg-violet-hi opacity-60 motion-reduce:hidden" />
                <span className="relative size-2 bg-violet-hi" />
              </span>
              runs on your machine · no servers to go down
            </p>
          </div>

          <nav aria-label="Footer" className="grid grid-cols-2 gap-x-8 gap-y-12 sm:grid-cols-3 lg:col-span-6 lg:col-start-7">
            {COLUMNS.map((col) => (
              <div key={col.title}>
                <p className="font-mono text-[11px] tracking-[0.14em] text-faint uppercase">{col.title}</p>
                <ul className="mt-5 space-y-2.5">
                  {col.links.map(([label, href]) => (
                    <li key={label}>
                      <a
                        href={href}
                        {...(external(href) ? { target: "_blank", rel: "noreferrer" } : {})}
                        className="group text-[14px] text-soft transition-colors hover:text-fg"
                      >
                        <span className="relative">
                          {label}
                          <span className="absolute -bottom-0.5 left-0 h-px w-full origin-left scale-x-0 bg-violet-hi transition-transform duration-300 ease-out group-hover:scale-x-100" />
                        </span>
                        {external(href) && (
                          <span className="ml-1.5 inline-block font-mono text-[11px] text-faint transition-[color,translate] duration-300 group-hover:translate-x-0.5 group-hover:-translate-y-0.5 group-hover:text-violet-hi">
                            ↗
                          </span>
                        )}
                      </a>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </nav>
        </div>

        <div className="mt-20 flex flex-col gap-4 border-t border-border py-6 font-mono text-[12px] text-muted sm:flex-row sm:items-center sm:justify-between">
          <span className="flex items-center gap-3">
            <Mark size={14} />
            <span>
              © 2026 Hyperion ·{" "}
              <a href={`${REPO_URL}/blob/main/LICENSE`} className="transition-colors hover:text-fg">
                Apache-2.0
              </a>{" "}
              · {VERSION}
            </span>
          </span>
          <span className="flex items-center gap-2">
            <span className="size-1.5 animate-pulse bg-violet-hi" aria-hidden="true" />
            the violet pixel is a request waiting for you
          </span>
          <a href="#top" className="transition-colors hover:text-fg">
            back to top ↑
          </a>
        </div>
      </div>

      <Wordmark />
    </footer>
  );
}

// ---------------------------------------------------------------------------
// The sign-off: "hyperion" set in Geist Pixel, resampled onto the hero's square
// cell grid, edge to edge, cropped at the baseline so the p's descender bleeds off.
// The tittle of the i is the frozen request: the one violet cell.

const RAMP = ["#1c1c20", "#29292e", "#3b3b42", "#55555d", "#76767f", "#9c9ca5", "#c6c6ce", "#ededea"] as const;
const BAYER = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5].map((v) => (v + 0.5) / 16);
const VIOLET = "#8b6bff";
const WORD = "hyperion";
const FRAME_MS = 1000 / 30;

type Cell = { cx: number; cy: number; gx: number; gy: number; v: number; violet: boolean };

function Wordmark() {
  const boxRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const reduce = usePrefersReducedMotion();

  useEffect(() => {
    const box = boxRef.current;
    const canvas = canvasRef.current;
    const ctx = canvas?.getContext("2d");
    if (!box || !canvas || !ctx) return;

    let cells: Cell[] = [];
    let pitch = 10;
    let rows = 0;
    let cols = 0;
    let size = 8;
    let raf = 0;
    let last = 0;
    let visible = false;
    let disposed = false;
    const pointer = { x: -1e4, y: -1e4, energy: 0 };

    async function build() {
      try {
        await document.fonts.load(`400 200px "Geist Pixel"`);
      } catch {
        // Fall back to whatever face loaded; the grid still reads as the word.
      }
      if (disposed || !box || !canvas || !ctx) return;
      const W = box.clientWidth;
      pitch = Math.max(5, Math.round(W / 170));
      size = pitch - 1;

      // Measure the word at a reference size, then scale it to span the width.
      const probe = document.createElement("canvas").getContext("2d");
      if (!probe) return;
      probe.font = `400 200px "Geist Pixel", monospace`;
      const m = probe.measureText(WORD);
      const fontPx = (200 * (W - pitch * 2)) / m.width;
      probe.font = `400 ${fontPx}px "Geist Pixel", monospace`;
      const mm = probe.measureText(WORD);
      const ascent = Math.ceil(mm.actualBoundingBoxAscent);
      const preI = probe.measureText("hyper").width;
      const iW = probe.measureText("i").width;

      cols = Math.floor(W / pitch);
      // Cropped at the baseline plus a sliver of descender.
      rows = Math.ceil((ascent + fontPx * 0.06) / pitch);
      const H = rows * pitch;

      const off = document.createElement("canvas");
      off.width = cols * pitch;
      off.height = H;
      const o = off.getContext("2d", { willReadFrequently: true });
      if (!o) return;
      o.font = `400 ${fontPx}px "Geist Pixel", monospace`;
      o.fillStyle = "#fff";
      o.textBaseline = "alphabetic";
      const x0 = (cols * pitch - mm.width) / 2;
      o.fillText(WORD, x0, ascent);
      const data = o.getImageData(0, 0, off.width, off.height).data;

      const lit: Cell[] = [];
      for (let gy = 0; gy < rows; gy++) {
        for (let gx = 0; gx < cols; gx++) {
          const px = Math.floor(gx * pitch + pitch / 2);
          const py = Math.floor(gy * pitch + pitch / 2);
          if ((data[(py * off.width + px) * 4 + 3] ?? 0) < 128) continue;
          // Bright at the cap line, dissolving toward the crop.
          const v = 1 - 0.5 * (gy / rows) ** 2.2;
          lit.push({ cx: gx * pitch, cy: gy * pitch, gx, gy, v, violet: false });
        }
      }
      // The i's tittle: the lit cells in the i's column band above its stem's gap.
      const iCells = lit.filter((c) => c.cx >= x0 + preI - pitch && c.cx <= x0 + preI + iW);
      if (iCells.length) {
        const top = Math.min(...iCells.map((c) => c.gy));
        let gap = top;
        const ys = new Set(iCells.map((c) => c.gy));
        while (ys.has(gap)) gap++;
        for (const c of iCells) if (c.gy < gap) c.violet = true;
      }
      cells = lit;

      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(W * dpr);
      canvas.height = Math.round(H * dpr);
      canvas.style.height = `${H}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      draw(0);
    }

    function draw(t: number) {
      if (!canvas || !ctx) return;
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      ctx.fillStyle = "#0f0f12";
      for (let gy = 0; gy < rows; gy++) for (let gx = 0; gx < cols; gx++) ctx.fillRect(gx * pitch, gy * pitch, size, size);
      const r = pitch * 11;
      const pulse = 0.55 + 0.45 * Math.sin(t / 420);
      for (const c of cells) {
        if (c.violet) {
          ctx.globalAlpha = reduce ? 1 : 0.55 + 0.45 * pulse;
          ctx.fillStyle = VIOLET;
          ctx.fillRect(c.cx, c.cy, size, size);
          ctx.globalAlpha = 1;
          continue;
        }
        const v = c.v;
        const th = BAYER[(c.gy % 4) * 4 + (c.gx % 4)] ?? 0.5;
        if (pointer.energy > 0) {
          // Under the pointer, cells flip to the frozen violet, dithered by distance.
          const dx = c.cx - pointer.x;
          const dy = c.cy - pointer.y;
          const d2 = dx * dx + dy * dy;
          if (d2 < r * r && (1 - Math.sqrt(d2) / r) * 1.4 * pointer.energy > th) {
            ctx.fillStyle = VIOLET;
            ctx.fillRect(c.cx, c.cy, size, size);
            continue;
          }
        }
        const scaled = Math.min(0.999, Math.max(0, v)) * (RAMP.length - 1);
        const lo = Math.floor(scaled);
        const step = scaled - lo > th ? lo + 1 : lo;
        ctx.fillStyle = RAMP[Math.min(RAMP.length - 1, step)] ?? VIOLET;
        ctx.fillRect(c.cx, c.cy, size, size);
      }
    }

    function loop(t: number) {
      raf = 0;
      if (!visible || reduce) return;
      if (t - last >= FRAME_MS) {
        last = t;
        pointer.energy = Math.max(0, pointer.energy - 0.02);
        draw(t);
      }
      raf = requestAnimationFrame(loop);
    }
    const kick = () => {
      if (!raf && visible && !reduce) raf = requestAnimationFrame(loop);
    };

    const onMove = (e: PointerEvent) => {
      const rect = canvas.getBoundingClientRect();
      pointer.x = e.clientX - rect.left;
      pointer.y = e.clientY - rect.top;
      pointer.energy = 1;
      kick();
    };
    const io = new IntersectionObserver(([entry]) => {
      visible = entry?.isIntersecting ?? false;
      kick();
    });
    io.observe(box);
    const footer = box.parentElement ?? box;
    footer.addEventListener("pointermove", onMove);

    let resizeTimer: ReturnType<typeof setTimeout> | undefined;
    let lastW = box.clientWidth;
    const ro = new ResizeObserver(() => {
      if (box.clientWidth === lastW) return;
      lastW = box.clientWidth;
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => void build(), 120);
    });
    ro.observe(box);
    void build();

    return () => {
      disposed = true;
      cancelAnimationFrame(raf);
      clearTimeout(resizeTimer);
      io.disconnect();
      ro.disconnect();
      footer.removeEventListener("pointermove", onMove);
    };
  }, [reduce]);

  return (
    <div ref={boxRef} className="relative w-full select-none" aria-hidden="true">
      <canvas ref={canvasRef} className="block w-full" />
    </div>
  );
}
