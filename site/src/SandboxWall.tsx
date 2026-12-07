import { useEffect, useRef, useState } from "react";
import { motion, useReducedMotion } from "motion/react";
import Scritto from "@scritto/react";
import { AMBER, Arrowheads, EASE_OUT, ModeTabs, Pulse, TRACE, VIOLET, trace, useAnchors, useInView, useSvgId } from "./circuit";

type Isolation = "default" | "strict";

const SURFACES = [
  { target: "~/.hyperion & .env", open: "readable by same user", shut: "hidden · Landlock / Seatbelt" },
  { target: "~/.ssh & ~/.aws", open: "readable by same user", shut: "hidden from the agent" },
  { target: "Direct TCP sockets", open: "can bypass HTTP_PROXY", shut: "blocked · lo only, via Hyperion" },
  { target: ".git/config & hooks", open: "writable by the agent", shut: "read-only · macOS Seatbelt" },
] as const;

const ANCHORS = ["agent", "proxy", "wall", "c0", "c1", "c2", "c3"] as const;
const RED = "#ff4d5a";

/**
 * The --strict boundary as a floor plan: the agent's process on one side, your secrets on the other,
 * and the kernel wall between them that only exists when you ask for it.
 */
export function SandboxWall() {
  const reduced = useReducedMotion() ?? false;
  const [mode, setMode] = useState<Isolation>("strict");
  const strict = mode === "strict";
  const { boxRef, register, geo } = useAnchors(ANCHORS);
  const frameRef = useRef<HTMLDivElement>(null);
  const inView = useInView(frameRef, 0.3);
  const [run, setRun] = useState(0);
  const id = useSvgId();

  // Re-fire the probes every few seconds while visible: the agent keeps trying.
  useEffect(() => {
    if (reduced || !inView) return;
    setRun((r) => r + 1);
    const t = window.setInterval(() => setRun((r) => r + 1), 2800);
    return () => window.clearInterval(t);
  }, [reduced, inView, mode]);

  const cards = geo ? [geo.r.c0, geo.r.c1, geo.r.c2, geo.r.c3] : [];

  return (
    <div ref={frameRef} className="border border-border bg-surface">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-3 py-3 sm:px-4">
        <ModeTabs<Isolation>
          label="Isolation mode"
          value={mode}
          onChange={setMode}
          options={[
            { id: "default", label: "default · $ hyp claude", short: "$ hyp claude", tone: "amber" },
            { id: "strict", label: "--strict · $ hyp -S claude", short: "$ hyp -S claude" },
          ]}
        />
        <span
          className={`inline-flex items-center gap-2 border px-2 py-[3px] font-mono text-[10.5px] tracking-[0.08em] uppercase transition-colors duration-300 ${
            strict ? "border-[#ff4d5a]/55 text-[#ff4d5a]" : "border-amber/50 text-amber"
          }`}
        >
          <span className={`h-[6px] w-[6px] ${strict ? "bg-[#ff4d5a]" : "bg-amber"}`} aria-hidden="true" />
          <Scritto value={strict ? "kernel wall active" : "cooperative proxy only"} respectMotionPreference />
        </span>
      </div>

      <div
        ref={boxRef}
        className="relative grid gap-4 p-4 sm:grid-cols-[minmax(0,0.95fr)_56px_minmax(0,1.25fr)] sm:gap-0 sm:p-5"
      >
        {/* Probe traces: every place the agent reaches for */}
        {geo && geo.w >= 560 && (
          <svg
            className="pointer-events-none absolute inset-0 hidden overflow-visible sm:block"
            width={geo.w}
            height={geo.h}
            aria-hidden="true"
          >
            <Arrowheads id={id} />
            {(() => {
              const A = geo.r.agent;
              const P = geo.r.proxy;
              const W = geo.r.wall;
              const fx = A.r + Math.max(14, (W.x - A.r) * 0.45);
              const egress = trace([
                [A.cx, A.b],
                [A.cx, P.y],
              ]);
              return (
                <>
                  {/* the one allowed exit */}
                  <path
                    d={egress.d}
                    stroke={VIOLET}
                    strokeOpacity={0.8}
                    strokeWidth={1.25}
                    fill="none"
                    markerEnd={`url(#${id}-violet)`}
                    shapeRendering="crispEdges"
                  />
                  {!reduced && <Pulse key={`e${run}`} d={egress.d} len={egress.len} duration={0.7} dash={14} />}
                  {cards.map((C, i) => {
                    const stopX = W.cx - 15;
                    const full = trace([
                      [A.r, A.cy],
                      [fx, A.cy],
                      [fx, C.cy],
                      [strict ? stopX : C.x, C.cy],
                    ]);
                    return (
                      <g key={i}>
                        <motion.path
                          d={full.d}
                          fill="none"
                          strokeWidth={1}
                          shapeRendering="crispEdges"
                          initial={false}
                          animate={{ stroke: strict ? TRACE : AMBER, strokeOpacity: strict ? 1 : 0.6 }}
                          transition={{ duration: 0.35 }}
                          strokeDasharray={strict ? "none" : "4 3"}
                          markerEnd={strict ? undefined : `url(#${id}-amber)`}
                        />
                        {!reduced && (
                          <Pulse
                            key={`p${i}-${run}-${mode}`}
                            d={full.d}
                            len={full.len}
                            color={strict ? "rgb(255 255 255 / 0.55)" : AMBER}
                            duration={strict ? 0.75 : 0.95}
                            delay={i * 0.12}
                            dash={16}
                          />
                        )}
                        {strict && (
                          <g transform={`translate(${stopX - 6} ${C.cy})`}>
                            <path d="M-3.5 -3.5 L3.5 3.5 M3.5 -3.5 L-3.5 3.5" stroke={RED} strokeWidth={1.5} />
                          </g>
                        )}
                      </g>
                    );
                  })}
                </>
              );
            })()}
          </svg>
        )}

        {/* Inside: the agent's process and its one door out */}
        <div className="relative z-10 flex flex-col">
          <p className="eyebrow !text-[10.5px]">inside · agent process</p>
          <div className="mt-3 flex flex-1 flex-col justify-center sm:gap-[34px] sm:pr-2">
            <div ref={register.agent} className="border border-border-strong bg-bg px-3 py-2.5 font-mono">
              <div className="flex items-center justify-between gap-2 text-[12.5px]">
                <span className="text-fg">claude</span>
                <span className="text-[10px] tracking-[0.08em] text-muted uppercase">same user as you</span>
              </div>
              <p className="mt-1 text-[10.5px] text-muted">reads files · opens sockets · runs git</p>
            </div>
            <div className="mx-auto h-6 w-px bg-violet-lit/70 sm:hidden" aria-hidden="true" />
            <div
              ref={register.proxy}
              className="border border-violet-hi/60 bg-violet/[0.1] px-3 py-2 font-mono text-[11px] shadow-[0_0_24px_rgb(155_126_255/0.12)]"
            >
              <span className="text-violet-lit">127.0.0.1 → Hyperion proxy</span>
              <p className="mt-0.5 text-[10.5px] text-muted">
                {strict ? "the only way out" : "honoured only if it uses HTTP_PROXY"}
              </p>
            </div>
          </div>
        </div>

        {/* The wall: an open dashed outline by default, a solid lit barrier under --strict */}
        <div ref={register.wall} className="relative z-10 flex items-stretch justify-center">
          <motion.div
            className="relative flex min-h-6 w-full items-center justify-center overflow-hidden sm:min-h-0 sm:w-[22px]"
            initial={false}
            animate={{
              backgroundColor: strict ? RED : "rgb(245 185 66 / 0)",
              boxShadow: strict
                ? "0 0 0 1px rgb(255 77 90 / 0.9), 0 0 38px rgb(255 77 90 / 0.42)"
                : "0 0 0 1px rgb(245 185 66 / 0)",
            }}
            transition={{ duration: reduced ? 0 : 0.5, ease: EASE_OUT }}
          >
            <span
              aria-hidden="true"
              className={`absolute inset-0 border border-dashed border-amber/60 transition-opacity duration-300 ${strict ? "opacity-0" : "opacity-100"}`}
            />
            <span
              aria-hidden="true"
              className={`absolute inset-0 transition-opacity duration-300 ${strict ? "opacity-100" : "opacity-0"}`}
              style={{
                backgroundImage: "repeating-linear-gradient(135deg, rgb(9 9 11 / 0.16) 0 2px, transparent 2px 7px)",
              }}
            />
            <span
              className={`relative font-mono text-[9.5px] font-semibold tracking-[0.14em] whitespace-nowrap uppercase transition-colors duration-300 sm:[writing-mode:vertical-rl] ${
                strict ? "text-[#09090b]" : "text-amber"
              }`}
            >
              {strict ? "landlock + seccomp / seatbelt" : "no wall · same-user access"}
            </span>
          </motion.div>
        </div>

        {/* Outside: what the agent must not touch */}
        <div className="relative z-10 sm:pl-4">
          <p className="eyebrow !text-[10.5px]">outside · your machine</p>
          <ul className="mt-3 grid gap-2">
            {SURFACES.map((s, i) => (
              <li
                key={s.target}
                ref={register[`c${i}` as "c0"]}
                className={`relative overflow-hidden border px-3 py-2 font-mono transition-[border-color,background-color] duration-300 ${
                  strict ? "border-border bg-bg/40" : "border-amber/35 bg-bg"
                }`}
              >
                {/* lock bar */}
                <motion.span
                  aria-hidden="true"
                  className="absolute inset-y-0 left-0 w-[3px] origin-top bg-[#ff4d5a] shadow-[0_0_12px_rgb(255_77_90/0.55)]"
                  initial={false}
                  animate={{ scaleY: strict ? 1 : 0 }}
                  transition={{ duration: reduced ? 0 : 0.35, delay: reduced ? 0 : i * 0.05, ease: EASE_OUT }}
                />
                <div className="flex items-center justify-between gap-2">
                  <span
                    className={`truncate text-[12px] transition-colors duration-300 ${strict ? "text-muted" : "text-fg"}`}
                  >
                    {s.target}
                  </span>
                  <span
                    aria-hidden="true"
                    className={`h-[6px] w-[6px] shrink-0 transition-colors duration-300 ${strict ? "bg-[#ff4d5a]" : "bg-amber"}`}
                  />
                </div>
                <p
                  className={`mt-0.5 text-[10.5px] transition-colors duration-300 ${strict ? "text-[#ff4d5a]/85" : "text-amber"}`}
                >
                  {strict ? `■ ${s.shut}` : `○ ${s.open}`}
                </p>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}
