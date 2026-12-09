import { useId, useRef, useState, type ComponentType, type KeyboardEvent } from "react";
import Scritto from "@scritto/react";
import { DOCS_URL } from "./links";
import { Mark } from "./Mark";
import {
  AwsGlyph,
  ClaudeGlyph,
  DockerGlyph,
  GeminiGlyph,
  GitHubGlyph,
  OpenAIGlyph,
  OpenCodeGlyph,
  PostgresGlyph,
  RedisGlyph,
  StripeGlyph,
  TailscaleGlyph,
  VercelGlyph,
} from "./TargetGlyphs";

type Pt = readonly [number, number];

type Target = {
  id: string;
  name: string;
  /** Short name for the route line in the readout header. */
  short: string;
  kind: "agent" | "upstream";
  /** What goes on the wire: the command, or the host Hyperion pins. */
  wire: string;
  /** What Hyperion does to it. Kept under ~30 chars so the readout never wraps at 390px. */
  guard: string;
  /** The protocol Hyperion speaks to it. */
  proto: string;
  Glyph: ComponentType<{ size?: number }>;
  /** Grid slot, 0-indexed: column, row. */
  at: Pt;
  /** The trace from the tile to the Hyperion node (agents) or from the node to the tile (upstreams), in grid cells. */
  trace: readonly Pt[];
  /** Optical size relative to the base mark, so a heavy block and a thin star read the same weight. */
  scale?: number;
  /** Optical vertical nudge, in % of the mark (a triangle's centroid sits below its box center). */
  dy?: number;
};

const COLS = 6;
const ROWS = 4;

// The grid is drawn in cell units: x 0..6, y 0..4. Tiles sit inset 9% in their slot, so a tile's
// edges are at c + 0.09 and c + 0.91. Row 1 is the bus: the Hyperion node spans x 2.1..3.9, with an
// inbound lane at y 1.4 (agents in) and an outbound lane at y 1.6 (upstreams out). Traces ride the
// blueprint's own grid lines, so the wiring never crosses a tile.
const T = 0.09;
const NODE = { x0: 2.1, x1: 3.9, y0: 1.22, y1: 1.78 } as const;
const LANE_IN = 1.4;
const LANE_OUT = 1.6;

const TARGETS = [
  // Agents, row 0: drop into the inbound lane.
  { id: "claude", name: "Claude Code", short: "claude", kind: "agent", wire: "hyp claude", guard: "HYP_GHOST_* + freeze", proto: "https", Glyph: ClaudeGlyph, at: [1, 0], trace: [[1.5, 1 - T], [1.5, LANE_IN], [NODE.x0, LANE_IN]] },
  { id: "codex", name: "Codex", short: "codex", kind: "agent", wire: "hyp codex", guard: "api.openai.com pinned", proto: "https", Glyph: OpenAIGlyph, at: [2, 0], trace: [[2.5, 1 - T], [2.5, NODE.y0]] },
  { id: "gemini", name: "Gemini", short: "gemini", kind: "agent", wire: "hyp gemini", guard: "?key= scrubbed, host pinned", proto: "https", Glyph: GeminiGlyph, at: [3, 0], trace: [[3.5, 1 - T], [3.5, NODE.y0]], scale: 1.06 },
  { id: "opencode", name: "OpenCode", short: "opencode", kind: "agent", wire: "hyp opencode", guard: "HYP_GHOST_* + freeze", proto: "https", Glyph: OpenCodeGlyph, at: [4, 0], trace: [[4.5, 1 - T], [4.5, LANE_IN], [NODE.x1, LANE_IN]], scale: 0.94 },
  // HTTPS APIs, row 2: straight off the outbound lane.
  { id: "github", name: "GitHub", short: "github", kind: "upstream", wire: "hyp gh pr list", guard: "DELETE · merges · refs freeze", proto: "https", Glyph: GitHubGlyph, at: [1, 2], trace: [[NODE.x0, LANE_OUT], [1.5, LANE_OUT], [1.5, 2 + T]] },
  { id: "stripe", name: "Stripe", short: "stripe", kind: "upstream", wire: "hyp curl api.stripe.com", guard: "charges & refunds freeze", proto: "https", Glyph: StripeGlyph, at: [2, 2], trace: [[2.5, NODE.y1], [2.5, 2 + T]], scale: 0.92 },
  { id: "aws", name: "AWS", short: "aws", kind: "upstream", wire: "hyp run --aws", guard: "SigV4 re-sign · iam:* freeze", proto: "sigv4", Glyph: AwsGlyph, at: [3, 2], trace: [[3.5, NODE.y1], [3.5, 2 + T]], scale: 1.14, dy: 4 },
  { id: "vercel", name: "Vercel", short: "vercel", kind: "upstream", wire: "hyp --push vercel deploy", guard: "api.vercel.com writes freeze", proto: "https", Glyph: VercelGlyph, at: [4, 2], trace: [[NODE.x1, LANE_OUT], [4.5, LANE_OUT], [4.5, 2 + T]], scale: 0.9, dy: -5 },
  // Wire protocols and infra, row 3: down the gutters between the row-2 tiles.
  { id: "postgres", name: "PostgreSQL", short: "postgres", kind: "upstream", wire: `hyp sh -c 'exec psql "$DATABASE_URL"'`, guard: "DROP / TRUNCATE freeze", proto: "pg wire", Glyph: PostgresGlyph, at: [1, 3], trace: [[NODE.x0, LANE_OUT], [1, LANE_OUT], [1, 3.5], [1 + T, 3.5]], scale: 1.04 },
  { id: "redis", name: "Redis", short: "redis", kind: "upstream", wire: `hyp sh -c 'exec redis-cli -u "$REDIS_URL"'`, guard: "FLUSHALL / EVAL freeze", proto: "resp", Glyph: RedisGlyph, at: [2, 3], trace: [[NODE.x0, LANE_OUT], [2, LANE_OUT], [2, 3.5], [2 + T, 3.5]] },
  { id: "tailscale", name: "Tailscale", short: "tailscale", kind: "upstream", wire: "hyp gateway --tailscale", guard: "listens on 100.64.0.0/10 only", proto: "tailnet", Glyph: TailscaleGlyph, at: [3, 3], trace: [[NODE.x1, LANE_OUT], [4, LANE_OUT], [4, 3.5], [4 - T, 3.5]], scale: 0.9 },
  { id: "docker", name: "Docker", short: "docker", kind: "upstream", wire: "hyp docker run", guard: "ghost env · no host creds", proto: "sandbox", Glyph: DockerGlyph, at: [4, 3], trace: [[NODE.x1, LANE_OUT], [5, LANE_OUT], [5, 3.5], [5 - T, 3.5]], scale: 1.12, dy: 2 },
] as const satisfies readonly Target[];

const TIERS = ["agent", "hyp", "https", "infra"] as const;

/** Base mark size as a share of the tile, before the per-brand optical scale. */
const MARK = 38;

/** Orthogonal polyline to an SVG path with PCB-style 45° chamfers at every bend. */
function chamfered(points: readonly Pt[], r = 0.08) {
  const [first, ...rest] = points;
  if (!first) return "";
  let d = `M${first[0]} ${first[1]}`;
  let prev: Pt = first;
  rest.forEach((p, i) => {
    const next = rest[i + 1];
    if (!next) {
      d += `L${p[0]} ${p[1]}`;
      return;
    }
    const inLen = Math.hypot(p[0] - prev[0], p[1] - prev[1]);
    const outLen = Math.hypot(next[0] - p[0], next[1] - p[1]);
    const c = Math.min(r, inLen / 2, outLen / 2);
    const ax = p[0] - ((p[0] - prev[0]) / inLen) * c;
    const ay = p[1] - ((p[1] - prev[1]) / inLen) * c;
    const bx = p[0] + ((next[0] - p[0]) / outLen) * c;
    const by = p[1] + ((next[1] - p[1]) / outLen) * c;
    d += `L${ax} ${ay}L${bx} ${by}`;
    prev = p;
  });
  return d;
}

const PATHS: Record<string, string> = Object.fromEntries(TARGETS.map((t) => [t.id, chamfered(t.trace)]));

/**
 * Works with: a live topology, not a logo wall. A blueprint grid where the twelve targets are wired
 * through one node: agents on top, Hyperion on the bus, the stack below. Point at an agent and an
 * upstream and the route between them lights; a packet runs it, stops at Hyperion to be checked,
 * and only then goes on. The readout on the right reads that route off the wire.
 */
export function WorksWith() {
  const [agentId, setAgentId] = useState<string>("claude");
  const [upstreamId, setUpstreamId] = useState<string>("stripe");
  const [focusId, setFocusId] = useState<string>("claude");
  const tiles = useRef<(HTMLButtonElement | null)[]>([]);
  const panelId = useId();

  const index = Math.max(0, TARGETS.findIndex((t) => t.id === focusId));
  const focus: Target = TARGETS[index] ?? TARGETS[0];
  const agent: Target = TARGETS.find((t) => t.id === agentId) ?? TARGETS[0];
  const upstream: Target = TARGETS.find((t) => t.id === upstreamId) ?? TARGETS[5];

  function pick(t: Target) {
    setFocusId(t.id);
    if (t.kind === "agent") setAgentId(t.id);
    else setUpstreamId(t.id);
  }

  function onKeyDown(e: KeyboardEvent<HTMLDivElement>) {
    const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
    let next = step === undefined ? -1 : (index + step + TARGETS.length) % TARGETS.length;
    if (e.key === "Home") next = 0;
    if (e.key === "End") next = TARGETS.length - 1;
    const t = TARGETS[next];
    if (!t) return;
    e.preventDefault();
    pick(t);
    tiles.current[next]?.focus();
  }

  const taken = new Set<string>(TARGETS.map((t) => `${t.at[0]},${t.at[1]}`));
  const empty = Array.from({ length: COLS * ROWS }, (_, i) => [i % COLS, Math.floor(i / COLS)] as const).filter(
    ([c, r]) => r !== 1 && !taken.has(`${c},${r}`),
  );
  const route = `${agent.id}-${upstream.id}`;

  return (
    <section id="works-with" aria-labelledby="works-with-title" className="border-t border-border">
      <div className="wrap py-20 sm:py-24">
        <div className="reticle grid border border-border-strong bg-bg [grid-template-areas:'copy'_'tiles'_'readout'] lg:grid-cols-2 lg:grid-rows-[1fr_auto] lg:[grid-template-areas:'tiles_copy'_'tiles_readout']">
          {/* Copy */}
          <div className="px-5 pt-8 pb-9 [grid-area:copy] sm:px-8 sm:pt-10 lg:px-12 lg:pt-12">
            <p className="eyebrow">works with</p>
            <h2 id="works-with-title" className="mt-5">
              Runs in front of
              <br />
              <span className="text-violet-hi">your stack.</span>
            </h2>
            <p className="mt-6 max-w-[460px] text-[17px] leading-[1.6] text-soft sm:text-[18px]">
              No SDKs, no wrappers, no config rewrites. Any agent, CLI or script, over HTTPS, PostgreSQL, Redis or
              SSH.
            </p>
            <a
              href={DOCS_URL}
              className="group mt-7 inline-flex items-center gap-2 font-mono text-[13px] text-fg transition-colors duration-150 hover:text-violet-lit"
            >
              Explore docs
              <span
                aria-hidden="true"
                className="transition-transform duration-200 ease-out group-hover:translate-x-0.5 motion-reduce:transition-none"
              >
                →
              </span>
            </a>
          </div>

          {/* Blueprint topology */}
          <div className="ww-field border-y border-border p-4 [grid-area:tiles] sm:p-8 lg:flex lg:flex-col lg:justify-center lg:border-y-0 lg:border-r lg:p-12">
            <div className="grid grid-cols-[14px_1fr] gap-x-2 sm:grid-cols-[18px_1fr] sm:gap-x-3">
              {/* Tier axis: what each row of the grid is. */}
              <div aria-hidden="true" className="grid grid-rows-4 font-mono text-[9.5px] leading-none tracking-[0.12em] uppercase">
                {TIERS.map((tier) => (
                  <span
                    key={tier}
                    className={`grid rotate-180 place-items-center [writing-mode:vertical-rl] ${tier === "hyp" ? "text-violet-hi" : "text-quiet"}`}
                  >
                    {tier}
                  </span>
                ))}
              </div>

              <div
                role="tablist"
                aria-label="Supported agents, tools and protocols"
                onKeyDown={onKeyDown}
                className="ww-grid relative grid grid-cols-6 grid-rows-4"
              >
                {empty.map(([c, r]) => (
                  <span
                    key={`${c},${r}`}
                    aria-hidden="true"
                    className="ww-slot ww-empty"
                    style={{ gridColumn: c + 1, gridRow: r + 1 }}
                  />
                ))}
                {/* The bus row: slots without registration crosses, so the lanes read as one channel. */}
                {Array.from({ length: COLS }, (_, c) => (
                  <span key={`bus-${c}`} aria-hidden="true" className="ww-slot" style={{ gridColumn: c + 1, gridRow: 2 }} />
                ))}

                {/* Wiring */}
                <svg
                  aria-hidden="true"
                  viewBox={`0 0 ${COLS} ${ROWS}`}
                  className="pointer-events-none absolute inset-0 z-[1] size-full overflow-visible"
                >
                  <g className="ww-rail">
                    <path d={`M0 ${LANE_IN}H${NODE.x0}M${NODE.x1} ${LANE_IN}H${COLS}`} />
                    <path d={`M0 ${LANE_OUT}H${NODE.x0}M${NODE.x1} ${LANE_OUT}H${COLS}`} />
                  </g>
                  <g className="ww-trace">
                    {TARGETS.map((t) => (
                      <path key={t.id} d={PATHS[t.id]} />
                    ))}
                  </g>
                  <g key={route} className="ww-lit">
                    <path d={PATHS[agent.id]} />
                    <path d={PATHS[upstream.id]} />
                    <path className="ww-packet ww-packet-in" pathLength={1} d={PATHS[agent.id]} />
                    <path className="ww-packet ww-packet-out" pathLength={1} d={PATHS[upstream.id]} />
                  </g>
                </svg>

                {/* The Hyperion node, seated on the bus. */}
                <div
                  key={`node-${route}`}
                  aria-hidden="true"
                  className="ww-node absolute z-[2]"
                  style={{
                    left: `${(NODE.x0 / COLS) * 100}%`,
                    top: `${(NODE.y0 / ROWS) * 100}%`,
                    width: `${((NODE.x1 - NODE.x0) / COLS) * 100}%`,
                    height: `${((NODE.y1 - NODE.y0) / ROWS) * 100}%`,
                  }}
                >
                  <span className="ww-node-plate" />
                  <span className="ww-node-face">
                    <Mark size={14} tone="dark" />
                    <span className="font-mono text-[11px] font-semibold tracking-[-0.01em] sm:text-[12px]">hyp</span>
                    <span className="ww-node-led" />
                  </span>
                </div>

                {TARGETS.map((t: Target, i) => {
                  const lit = t.id === agent.id || t.id === upstream.id;
                  const scale = t.scale ?? 1;
                  return (
                    <button
                      key={t.id}
                      ref={(el) => {
                        tiles.current[i] = el;
                      }}
                      type="button"
                      role="tab"
                      aria-selected={t.id === focus.id}
                      aria-controls={panelId}
                      aria-label={t.name}
                      tabIndex={t.id === focus.id ? 0 : -1}
                      data-on={lit || undefined}
                      onPointerEnter={() => pick(t)}
                      onFocus={() => pick(t)}
                      onClick={() => pick(t)}
                      className="ww-slot ww-tile"
                      style={{ gridColumn: t.at[0] + 1, gridRow: t.at[1] + 1 }}
                    >
                      <span className="ww-face">
                        <span
                          className="block aspect-square [&>svg]:size-full"
                          style={{
                            width: `${MARK * scale}%`,
                            transform: t.dy ? `translateY(${t.dy}%)` : undefined,
                          }}
                        >
                          <t.Glyph />
                        </span>
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>

          {/* Wire readout */}
          <div
            id={panelId}
            role="tabpanel"
            aria-label={`${focus.name} on the wire`}
            className="self-end border-border [grid-area:readout] lg:border-t"
          >
            <div className="flex h-10 items-center justify-between gap-4 border-b border-border px-5 font-mono text-[11px] tracking-[0.08em] text-muted uppercase sm:px-8 lg:px-12">
              <span className="flex min-w-0 items-center gap-2.5 whitespace-nowrap">
                <span className="live-dot" aria-hidden="true" />
                <span className="truncate">
                  <Scritto value={agent.short} respectMotionPreference />
                  <span className="text-quiet"> → </span>
                  <span className="text-violet-hi">hyp</span>
                  <span className="text-quiet"> → </span>
                  <Scritto value={upstream.short} respectMotionPreference />
                </span>
              </span>
              <span className="shrink-0 text-quiet" aria-hidden="true">
                <Scritto value={upstream.proto} respectMotionPreference />
              </span>
            </div>
            <dl className="grid grid-cols-[64px_minmax(0,1fr)] gap-y-2.5 bg-violet/[0.05] px-5 py-5 font-mono text-[12.5px] leading-[1.5] sm:grid-cols-[76px_minmax(0,1fr)] sm:px-8 sm:text-[13px] lg:px-12">
              <dt className="text-quiet uppercase">target</dt>
              <dd className="truncate text-fg">
                <Scritto value={focus.name} respectMotionPreference />
              </dd>
              <dt className="text-quiet uppercase">wire</dt>
              <dd className="truncate text-soft" title={focus.wire}>
                <span className="text-violet-hi select-none" aria-hidden="true">
                  ${" "}
                </span>
                <Scritto value={focus.wire} respectMotionPreference />
              </dd>
              <dt className="text-quiet uppercase">guard</dt>
              <dd className="truncate text-soft" title={focus.guard}>
                <Scritto value={focus.guard} respectMotionPreference />
              </dd>
            </dl>
          </div>
        </div>

        <p className="mt-5 font-mono text-[12px] leading-[1.6] text-muted">
          Plus Slack, Cloudflare, Fly.io, SendGrid and any custom API: pin a host in{" "}
          <span className="text-soft">hyperion.toml</span>, or approve it the first time your agent calls it.{" "}
          <span className="text-muted/80">Logos are trademarks of their owners.</span>
        </p>
      </div>
    </section>
  );
}
