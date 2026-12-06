import { InstallCommand } from "./InstallCommand";
import { StarButton } from "./Hero";

// The 3x3 dot-grid H as pixel art: each dot is an 8x8 disc with its corners clipped, on a
// 32-pixel grid, so at 96px every art pixel is three screen pixels.
const DISC = [2, 1, 0, 0, 0, 0, 1, 2];
const DOTS = [0, 12, 24].flatMap((y) => [0, 12, 24].map((x) => ({ x, y, off: x === 12 && y !== 12 })));
const discPath = (x: number, y: number) =>
  DISC.map((inset, row) => `M${x + inset} ${y + row}h${8 - 2 * inset}v1h${-(8 - 2 * inset)}z`).join("");

function PixelMark() {
  return (
    <svg viewBox="0 0 32 32" width={96} height={96} aria-hidden="true" shapeRendering="crispEdges">
      {DOTS.map(({ x, y, off }) => (
        <path key={`${x}-${y}`} d={discPath(x, y)} fill={off ? "var(--off)" : "var(--fg)"} />
      ))}
    </svg>
  );
}

export function Closing() {
  return (
    <section id="install" aria-labelledby="get" className="wrap flex flex-col items-center text-center">
      <PixelMark />
      <h2 id="get" className="mt-8">
        Get Hyperion
      </h2>
      <p className="mt-4 text-[17px] text-muted">Free and open source, for Linux, macOS and Windows.</p>
      <div className="mt-8 w-full max-w-[640px] text-left">
        <InstallCommand />
      </div>
      <StarButton className="mt-4" />
    </section>
  );
}
