// Hyperion landing page behaviour. No dependencies, no build step.
(() => {
  "use strict";

  const REPO = "aetosdios27/hyperion";
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const root = document.documentElement;

  const cssVar = (name) => getComputedStyle(root).getPropertyValue(name).trim();
  const isDark = () => {
    const forced = root.dataset.theme;
    if (forced) return forced === "dark";
    return !window.matchMedia("(prefers-color-scheme: light)").matches;
  };

  /* ---------------------------------------------------------------------------------
   * ASCII dither field
   * A slow interference pattern, ordered-dithered (4x4 Bayer) into a glyph ramp. The
   * brand mark, a 3x3 dot-grid H, emerges from the noise; the cursor leaves a Phosphor
   * glow. Pre-rendered glyph atlases keep it to one drawImage per cell.
   * ------------------------------------------------------------------------------- */
  const canvas = document.getElementById("dither");
  const ctx = canvas.getContext("2d", { alpha: true });
  const RAMP = [" ", ".", "·", ":", "-", "=", "+", "*", "#", "%"];
  const BAYER = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5].map((v) => (v + 0.5) / 16);
  const CW = 10;
  const CH = 15;
  let dpr = 1;
  let cols = 0;
  let rows = 0;
  let width = 0;
  let height = 0;
  let atlases = null;
  const pointer = { x: -9999, y: -9999, energy: 0 };

  function buildAtlases() {
    const make = (rgb, alphaFor) => {
      const c = document.createElement("canvas");
      c.width = Math.ceil(CW * RAMP.length * dpr);
      c.height = Math.ceil(CH * dpr);
      const g = c.getContext("2d");
      g.scale(dpr, dpr);
      g.font = '500 12px "Geist Mono", ui-monospace, monospace';
      g.textAlign = "center";
      g.textBaseline = "middle";
      RAMP.forEach((ch, i) => {
        g.fillStyle = `rgb(${rgb} / ${alphaFor(i)})`;
        g.fillText(ch, i * CW + CW / 2, CH / 2 + 0.5);
      });
      return c;
    };
    const dark = isDark();
    atlases = {
      base: make(cssVar("--dither"), (i) => (dark ? 0.1 : 0.12) + (i / RAMP.length) * (dark ? 0.32 : 0.4)),
      mark: make(cssVar("--dither-mark"), (i) => 0.22 + (i / RAMP.length) * 0.7),
      glow: make(cssVar("--glow"), (i) => 0.25 + (i / RAMP.length) * 0.75),
    };
  }

  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    width = window.innerWidth;
    height = window.innerHeight;
    canvas.width = Math.floor(width * dpr);
    canvas.height = Math.floor(height * dpr);
    cols = Math.ceil(width / CW);
    rows = Math.ceil(height / CH);
    buildAtlases();
  }

  // The 3x3 H, on the brand grid (centres 5/12/19 of 24); off-dots are dimmer.
  const DOTS = [];
  for (let r = 0; r < 3; r++) {
    for (let c = 0; c < 3; c++) {
      DOTS.push({ c, r, off: c === 1 && r !== 1 });
    }
  }

  function frame(t) {
    const time = t / 1000;
    const wide = width >= 820;
    const S = wide ? Math.min(width * 0.3, height * 0.56) : Math.min(width, height) * 0.62;
    const cx = wide ? width * 0.8 : width * 0.5;
    const cy = wide ? height * 0.46 : height * 0.3;
    const unit = S / 24;
    const radius = 2.35 * unit * 1.25;
    const markFade = Math.max(0, 1 - window.scrollY / (height * 0.9)) * (wide ? 1 : 0.55);

    pointer.energy *= 0.96;
    const glowR = 150;

    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    const sw = CW * dpr;
    const sh = CH * dpr;

    for (let row = 0; row < rows; row++) {
      const py = row * CH + CH / 2;
      for (let col = 0; col < cols; col++) {
        const px = col * CW + CW / 2;

        // Background interference field, contrast-shaped into drifting clouds: empty
        // space, then dense glyph clusters. Kept below the mark's brightness.
        let f =
          0.5 +
          0.22 * Math.sin(px * 0.0055 + time * 0.32) +
          0.2 * Math.sin(py * 0.0075 - time * 0.24 + Math.sin(px * 0.0031 + time * 0.18) * 2.2) +
          0.12 * Math.sin((px + py) * 0.004 + time * 0.5);
        f = Math.min(1, Math.max(0, (f - 0.42) / 0.5));
        let v = f * f * (3 - 2 * f) * 0.72;
        let atlas = atlases.base;

        // Brand mark emerging from the noise.
        if (markFade > 0) {
          let m = 0;
          for (let i = 0; i < 9; i++) {
            const d = DOTS[i];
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
          m *= markFade;
          if (m > v) {
            v = m;
            atlas = atlases.mark;
          }
        }

        // Cursor glow in Phosphor.
        if (pointer.energy > 0.02) {
          const dx = px - pointer.x;
          const dy = py - pointer.y;
          const g = Math.exp(-(dx * dx + dy * dy) / (2 * glowR * glowR)) * pointer.energy;
          if (g > 0.08) {
            v = Math.min(1, v + g * 0.75);
            if (g > 0.18) atlas = atlases.glow;
          }
        }

        const threshold = BAYER[(row & 3) * 4 + (col & 3)];
        let idx = Math.floor(v * (RAMP.length - 1) + threshold);
        if (idx <= 0) continue;
        if (idx >= RAMP.length) idx = RAMP.length - 1;
        ctx.drawImage(atlas, idx * sw, 0, sw, sh, col * sw, row * sh, sw, sh);
      }
    }
  }

  let last = 0;
  let running = false;
  function loop(t) {
    if (!running) return;
    if (t - last >= 1000 / 30) {
      last = t;
      frame(t);
    }
    requestAnimationFrame(loop);
  }
  function start() {
    if (running || reducedMotion) return;
    running = true;
    requestAnimationFrame(loop);
  }
  function stop() {
    running = false;
  }

  resize();
  (document.fonts ? document.fonts.ready : Promise.resolve()).then(() => {
    buildAtlases();
    frame(performance.now());
    start();
  });
  window.addEventListener("resize", () => {
    resize();
    frame(performance.now());
  });
  document.addEventListener("visibilitychange", () => (document.hidden ? stop() : start()));
  window.addEventListener(
    "pointermove",
    (e) => {
      pointer.x = e.clientX;
      pointer.y = e.clientY;
      pointer.energy = Math.min(1, pointer.energy + 0.35);
    },
    { passive: true },
  );
  if (reducedMotion) window.addEventListener("scroll", () => frame(performance.now()), { passive: true });

  /* ---------------------------------------------------------------------------------
   * Theme toggle
   * ------------------------------------------------------------------------------- */
  document.getElementById("theme-toggle")?.addEventListener("click", () => {
    const next = isDark() ? "light" : "dark";
    root.dataset.theme = next;
    try {
      localStorage.setItem("hyperion-theme", next);
    } catch (_) {}
    buildAtlases();
    frame(performance.now());
  });
  window.matchMedia("(prefers-color-scheme: light)").addEventListener("change", () => {
    buildAtlases();
    frame(performance.now());
  });

  /* ---------------------------------------------------------------------------------
   * Copy buttons
   * ------------------------------------------------------------------------------- */
  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (_) {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      let ok = false;
      try {
        ok = document.execCommand("copy");
      } catch (_) {}
      ta.remove();
      return ok;
    }
  }
  document.querySelectorAll("[data-copy]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const src = document.querySelector(btn.dataset.copy);
      if (!src) return;
      const ok = await copyText(src.textContent.trim());
      const label = btn.querySelector(".copy-label");
      btn.classList.toggle("copied", ok);
      label.textContent = ok ? "copied" : "press ⌘C";
      setTimeout(() => {
        btn.classList.remove("copied");
        label.textContent = "copy";
      }, 1800);
    });
  });

  /* ---------------------------------------------------------------------------------
   * Live GitHub star count (cached for 10 minutes; buttons work without it)
   * ------------------------------------------------------------------------------- */
  const fmtStars = (n) => (n >= 1000 ? `${(n / 1000).toFixed(n >= 10000 ? 0 : 1)}k` : String(n));
  function showStars(n) {
    document.querySelectorAll("[data-star-count]").forEach((el) => {
      el.textContent = fmtStars(n);
      el.hidden = false;
    });
  }
  (async () => {
    try {
      const cached = JSON.parse(sessionStorage.getItem("hyperion-stars") || "null");
      if (cached && Date.now() - cached.at < 600000) return showStars(cached.n);
    } catch (_) {}
    try {
      const res = await fetch(`https://api.github.com/repos/${REPO}`, { headers: { Accept: "application/vnd.github+json" } });
      if (!res.ok) return;
      const n = (await res.json()).stargazers_count;
      // A tiny count is anti-social-proof; the buttons still work without it.
      if (typeof n !== "number" || n < 10) return;
      showStars(n);
      try {
        sessionStorage.setItem("hyperion-stars", JSON.stringify({ n, at: Date.now() }));
      } catch (_) {}
    } catch (_) {}
  })();

  /* ---------------------------------------------------------------------------------
   * Terminal demo
   * ------------------------------------------------------------------------------- */
  const term = document.getElementById("term");
  const S = (cls, text) => `<span class="${cls}">${text}</span>`;
  const SCRIPT = [
    { type: "cmd", prefix: S("t-acc", "$ "), text: "hyperion run --preset default --env-file .env -- claude" },
    { type: "out", wait: 350, html: "" },
    { type: "out", wait: 60, html: `  ${S("t-bold", "●·● ●●● ●·● hyperion")}  ${S("t-dim", "session started")}` },
    { type: "out", wait: 60, html: `    ${S("t-dim", "proxy     ")} http://127.0.0.1:41207` },
    { type: "out", wait: 60, html: `    ${S("t-dim", "policy    ")} preset default ${S("t-dim", "· stripe · github · cloud · messaging")}` },
    { type: "out", wait: 60, html: `    ${S("t-dim", "ghosts    ")} STRIPE_API_KEY ${S("t-dim", "→")} ${S("t-ghost", "HYP_GHOST_STRIPE_API_KEY")}` },
    { type: "out", wait: 60, html: `               GITHUB_TOKEN ${S("t-dim", "→")} ${S("t-ghost", "HYP_GHOST_GITHUB_TOKEN")}` },
    { type: "out", wait: 300, html: "" },
    { type: "cmd", prefix: S("t-dim", "› "), text: "refund the duplicate charge on order #4821" },
    { type: "out", wait: 700, html: "" },
    { type: "out", wait: 500, html: `  ${S("t-dim", "12:04:11")}  ${S("t-ok", "✓")}  GET   api.github.com/repos/acme/shop/issues/4821  ${S("t-ok", "200")}  ${S("t-ghost", "⇄ GITHUB_TOKEN")}` },
    { type: "out", wait: 900, html: `  ${S("t-dim", "12:04:13")}  ${S("t-sig t-bold", "‖")}  POST  api.stripe.com/v1/refunds  ${S("t-sig t-bold", "FROZEN")} ${S("t-dim", "· stripe")}` },
    { type: "out", wait: 300, html: "" },
    { type: "out", wait: 80, html: `  ${S("t-sig", "╭─")} ${S("t-bold", "●·● hyperion")} ${S("t-dim", "· request paused · expires in 4:58")}` },
    { type: "out", wait: 80, html: `  ${S("t-sig", "│")}  ${S("t-bold", "POST api.stripe.com/v1/refunds")}   ${S("t-ghost", "⇄ STRIPE_API_KEY")}` },
    { type: "out", wait: 80, html: `  ${S("t-sig", "│")}  ${S("t-dim", "charge=ch_3PxK…9fQ  amount=4900")}` },
    { type: "out", wait: 80, html: `  ${S("t-sig", "╰─")} ${S("t-acc", "[a]")} approve  ${S("t-dim", "[s]")} allow for session  ${S("t-dim", "[d]")} deny  ${S("t-dim", "[e]")} edit  ${S("t-dim", "[v]")} details` },
    { type: "out", wait: 1600, html: "" },
    { type: "out", wait: 200, html: `  ${S("t-dim", "12:04:19")}  ${S("t-ok", "✓")}  POST  api.stripe.com/v1/refunds  ${S("t-ok", "approved →")} ${S("t-ok", "200")}  ${S("t-ghost", "⇄ STRIPE_API_KEY")}` },
    { type: "out", wait: 600, html: `  ${S("t-dim", "✻")} Refunded $49.00 on order #4821. The key never left Hyperion.` },
  ];

  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  let lines = [];
  const render = (withCursor) => {
    term.innerHTML = lines.join("\n") + (withCursor ? '<span class="cursor"></span>' : "");
  };

  async function playTerminal() {
    for (;;) {
      lines = [];
      for (const step of SCRIPT) {
        if (step.type === "cmd") {
          lines.push(step.prefix);
          const i = lines.length - 1;
          for (const ch of step.text) {
            lines[i] += ch === "<" ? "&lt;" : ch;
            render(true);
            await sleep(24 + Math.random() * 30);
          }
          await sleep(250);
        } else {
          await sleep(step.wait);
          lines.push(step.html);
          render(true);
        }
      }
      await sleep(5200);
    }
  }

  if (term) {
    if (reducedMotion) {
      lines = SCRIPT.map((s) => (s.type === "cmd" ? s.prefix + s.text : s.html));
      render(false);
    } else {
      const io = new IntersectionObserver((entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          io.disconnect();
          playTerminal();
        }
      });
      io.observe(term);
    }
  }

  /* ---------------------------------------------------------------------------------
   * Reveal sections on scroll
   * ------------------------------------------------------------------------------- */
  if (!reducedMotion && "IntersectionObserver" in window) {
    const targets = document.querySelectorAll(".section .wrap > *, .footer-top");
    targets.forEach((el) => el.classList.add("reveal"));
    const io = new IntersectionObserver(
      (entries) => {
        entries.forEach((e) => {
          if (e.isIntersecting) {
            e.target.classList.add("in");
            io.unobserve(e.target);
          }
        });
      },
      { rootMargin: "0px 0px -10% 0px" },
    );
    targets.forEach((el) => io.observe(el));
  }
})();
