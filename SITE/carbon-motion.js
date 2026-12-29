/* ============================================================================
   AURA — IBM Carbon v11 Kinetic Motion & Unified Portal UX Engine
   Zero dependencies · HiDPI Canvas · IntersectionObserver · Reduced Motion
   ============================================================================ */
(function () {
  "use strict";

  const root = document.documentElement;
  const THEMES = [
    { id: "g100", label: "G100" },
    { id: "g90", label: "G90" },
    { id: "g10", label: "G10" },
    { id: "white", label: "WHITE" },
  ];

  /* ── 1. Reduced Motion & Toggle Management ───────────────────────────────── */
  const mqReduce =
    window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)");

  function getSavedMotionPref() {
    try {
      return localStorage.getItem("aura-motion-pref");
    } catch (_) {
      return null;
    }
  }

  function isReducedMotion() {
    const pref = getSavedMotionPref();
    if (pref === "reduced") return true;
    if (pref === "on") return false;
    return !!(mqReduce && mqReduce.matches);
  }

  function syncMotionState() {
    const reduced = isReducedMotion();
    root.setAttribute("data-motion", reduced ? "reduced" : "on");
    document.querySelectorAll("[data-motion-toggle]").forEach((btn) => {
      btn.setAttribute("aria-pressed", reduced ? "true" : "false");
      const lbl = btn.querySelector("[data-motion-label]") || btn;
      lbl.textContent = reduced ? "Motion: Reduced" : "Motion: On";
    });
    if (reduced) {
      document.querySelectorAll("[data-reveal], [data-line-reveal]").forEach((el) => {
        el.classList.add("is-visible");
      });
      const hero = document.querySelector(".portal-hero");
      if (hero) hero.classList.add("is-ready");
      finalizeCounters();
    }
    document.dispatchEvent(
      new CustomEvent("aura:motion-change", { detail: { reduced } }),
    );
  }

  if (!isReducedMotion()) {
    root.classList.add("js-motion-ready");
  }
  root.setAttribute("data-motion", isReducedMotion() ? "reduced" : "on");

  document.addEventListener("click", (e) => {
    const toggle = e.target.closest("[data-motion-toggle]");
    if (!toggle) return;
    const nextReduced = !isReducedMotion();
    try {
      localStorage.setItem("aura-motion-pref", nextReduced ? "reduced" : "on");
    } catch (_) {}
    if (!nextReduced) {
      root.classList.add("js-motion-ready");
    }
    syncMotionState();
  });

  if (mqReduce && typeof mqReduce.addEventListener === "function") {
    mqReduce.addEventListener("change", () => {
      if (!getSavedMotionPref()) syncMotionState();
    });
  }

  /* ── 2. Official 4-Theme IBM Carbon Cycler ───────────────────────────────── */
  function readSavedTheme() {
    try {
      return (
        localStorage.getItem("aura-site-theme") ||
        localStorage.getItem("aura-theme") ||
        "g100"
      );
    } catch (_) {
      return "g100";
    }
  }

  function applyTheme(id) {
    const found = THEMES.find((t) => t.id === id) || THEMES[0];
    root.setAttribute("data-theme", found.id);
    try {
      localStorage.setItem("aura-site-theme", found.id);
      localStorage.setItem("aura-theme", found.id);
    } catch (_) {}
    const lbl = document.getElementById("themeLabel");
    if (lbl) lbl.textContent = found.label;
    document.querySelectorAll("[data-set-theme]").forEach((el) => {
      el.classList.toggle("is-active", el.getAttribute("data-set-theme") === found.id);
    });
    document.dispatchEvent(new CustomEvent("aura:theme-change", { detail: found }));
  }

  applyTheme(readSavedTheme());

  const themeBtn = document.getElementById("themeToggle");
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const cur = root.getAttribute("data-theme") || "g100";
      const idx = THEMES.findIndex((t) => t.id === cur);
      applyTheme(THEMES[(idx + 1) % THEMES.length].id);
    });
  }

  document.addEventListener("click", (e) => {
    const btn = e.target.closest("[data-set-theme]");
    if (!btn) return;
    applyTheme(btn.getAttribute("data-set-theme"));
  });

  /* ── 3. Header Controller: Sliding Indicator, Dropdown, Drawer, Scroll Rail */
  function initNavIndicator() {
    const nav = document.querySelector(".portal-nav");
    if (!nav) return;
    const indicator = nav.querySelector(".portal-nav__indicator");
    const links = Array.from(nav.querySelectorAll(".portal-nav__link"));
    if (!indicator || !links.length) return;

    const getActive = () => nav.querySelector(".portal-nav__link.is-active");

    function moveTo(target) {
      if (!target) {
        indicator.style.opacity = "0";
        return;
      }
      const nr = nav.getBoundingClientRect();
      const tr = target.getBoundingClientRect();
      if (nr.width === 0 || tr.width === 0) return;
      const x = tr.left - nr.left;
      indicator.style.opacity = "1";
      indicator.style.transform = `translateX(${x.toFixed(1)}px) scaleX(${tr.width.toFixed(1)})`;
    }

    nav.classList.add("has-indicator");
    const updateActive = () => moveTo(getActive());

    links.forEach((link) => {
      link.addEventListener("mouseenter", () => moveTo(link));
      link.addEventListener("focus", () => moveTo(link));
    });
    nav.addEventListener("mouseleave", updateActive);
    window.addEventListener("resize", updateActive, { passive: true });
    if (document.fonts && document.fonts.ready) {
      document.fonts.ready.then(updateActive).catch(() => {});
    }
    requestAnimationFrame(updateActive);
  }

  function initDropdowns() {
    const dropdowns = Array.from(document.querySelectorAll(".portal-dropdown"));
    if (!dropdowns.length) return;

    function closeAll(except) {
      dropdowns.forEach((dd) => {
        if (dd === except) return;
        dd.classList.remove("is-open");
        const t = dd.querySelector("[data-dropdown-toggle]");
        if (t) t.setAttribute("aria-expanded", "false");
      });
    }

    dropdowns.forEach((dd) => {
      const toggle = dd.querySelector("[data-dropdown-toggle]");
      if (!toggle) return;
      toggle.addEventListener("click", (e) => {
        e.stopPropagation();
        const willOpen = !dd.classList.contains("is-open");
        closeAll(dd);
        dd.classList.toggle("is-open", willOpen);
        toggle.setAttribute("aria-expanded", willOpen ? "true" : "false");
      });
    });

    document.addEventListener("click", () => closeAll(null));
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeAll(null);
    });
  }

  function initDrawer() {
    const drawer = document.getElementById("portalDrawer");
    const backdrop = document.getElementById("portalDrawerBackdrop");
    const toggle = document.querySelector("[data-drawer-toggle]");
    if (!drawer || !toggle) return;

    function setOpen(open) {
      drawer.classList.toggle("is-open", open);
      if (backdrop) backdrop.classList.toggle("is-open", open);
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
      drawer.setAttribute("aria-hidden", open ? "false" : "true");
    }

    toggle.addEventListener("click", () => {
      setOpen(!drawer.classList.contains("is-open"));
    });
    if (backdrop) backdrop.addEventListener("click", () => setOpen(false));
    drawer.querySelectorAll("a").forEach((a) => {
      a.addEventListener("click", () => setOpen(false));
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") setOpen(false);
    });
  }

  function initScrollRail() {
    const bar = document.querySelector(".portal-scroll-rail__bar");
    if (!bar) return;
    let ticking = false;

    function update() {
      ticking = false;
      const doc = document.documentElement;
      const max = doc.scrollHeight - doc.clientHeight;
      const ratio = max > 0 ? Math.min(1, Math.max(0, window.scrollY / max)) : 0;
      bar.style.transform = `scaleX(${ratio.toFixed(4)})`;
    }

    const onScroll = () => {
      if (!ticking) {
        ticking = true;
        requestAnimationFrame(update);
      }
    };

    window.addEventListener("scroll", onScroll, { passive: true });
    window.addEventListener("resize", onScroll, { passive: true });
    update();
  }

  /* ── 4. Hero Procedural Kinetic Canvas (HiDPI, Magnetic Grid + Pulses) ──── */
  function initHeroCanvas() {
    const canvas = document.getElementById("heroKineticCanvas");
    if (!canvas) return;
    const host = canvas.parentElement || document.body;
    const ctx = canvas.getContext("2d", { alpha: false });
    if (!ctx) return;

    let w = 0;
    let h = 0;
    let dpr = 1;
    let inView = true;
    let rafId = null;
    let lastTs = performance.now();
    let time = 0;

    const pointer = { x: -9999, y: -9999, tx: -9999, ty: -9999, active: false };
    const GRID = 48;
    const pulses = [];
    const frames = [];

    function getPalette() {
      const t = root.getAttribute("data-theme") || "g100";
      if (t === "g90") {
        return {
          bg: "#262626",
          grid: [111, 111, 111],
          gridA: 0.14,
          tick: [120, 169, 255],
          p1: [15, 98, 254],
          p2: [69, 137, 255],
          p3: [51, 177, 255],
          light: false,
        };
      }
      if (t === "g10") {
        return {
          bg: "#f4f4f4",
          grid: [141, 141, 141],
          gridA: 0.16,
          tick: [15, 98, 254],
          p1: [15, 98, 254],
          p2: [0, 114, 195],
          p3: [0, 67, 206],
          light: true,
        };
      }
      if (t === "white") {
        return {
          bg: "#ffffff",
          grid: [168, 168, 168],
          gridA: 0.16,
          tick: [15, 98, 254],
          p1: [15, 98, 254],
          p2: [0, 114, 195],
          p3: [0, 67, 206],
          light: true,
        };
      }
      return {
        bg: "#161616",
        grid: [82, 82, 82],
        gridA: 0.18,
        tick: [69, 137, 255],
        p1: [15, 98, 254],
        p2: [69, 137, 255],
        p3: [51, 177, 255],
        light: false,
      };
    }

    function rgba(c, a) {
      return `rgba(${c[0]},${c[1]},${c[2]},${Math.max(0, Math.min(1, a)).toFixed(3)})`;
    }

    function seedEntities() {
      pulses.length = 0;
      const cols = Math.max(4, Math.ceil(w / GRID));
      const rows = Math.max(4, Math.ceil(h / GRID));
      for (let i = 0; i < 14; i++) {
        const horiz = i % 2 === 0;
        pulses.push({
          horiz,
          lane: horiz
            ? (1 + Math.floor(Math.random() * Math.max(1, rows - 2))) * GRID
            : (1 + Math.floor(Math.random() * Math.max(1, cols - 2))) * GRID,
          pos: Math.random() * (horiz ? w : h),
          speed: (65 + Math.random() * 115) * (Math.random() > 0.5 ? 1 : -1),
          len: 90 + Math.random() * 150,
          tone: i % 3,
          alpha: 0.24 + Math.random() * 0.3,
        });
      }
      frames.length = 0;
      for (let i = 0; i < 6; i++) {
        frames.push({
          gx: Math.floor(Math.random() * Math.max(1, cols - 3)) * GRID,
          gy: Math.floor(Math.random() * Math.max(1, rows - 3)) * GRID,
          gw: (2 + Math.floor(Math.random() * 3)) * GRID,
          gh: (1 + Math.floor(Math.random() * 3)) * GRID,
          phase: Math.random() * Math.PI * 2,
          speed: 0.2 + Math.random() * 0.35,
          dx: (Math.random() - 0.5) * 14,
          dy: (Math.random() - 0.5) * 10,
        });
      }
    }

    function resize() {
      const rect = host.getBoundingClientRect();
      w = Math.max(1, Math.round(rect.width));
      h = Math.max(1, Math.round(rect.height));
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      seedEntities();
      drawFrame(0);
    }

    function drawFrame(dt) {
      const pal = getPalette();
      time += dt;

      if (pointer.active) {
        pointer.x += (pointer.tx - pointer.x) * Math.min(1, dt * 8);
        pointer.y += (pointer.ty - pointer.y) * Math.min(1, dt * 8);
      }

      ctx.fillStyle = pal.bg;
      ctx.fillRect(0, 0, w, h);

      // Subtle architectural IBM 2x coordinate grid
      ctx.beginPath();
      for (let x = 0; x <= w; x += GRID) {
        ctx.moveTo(x + 0.5, 0);
        ctx.lineTo(x + 0.5, h);
      }
      for (let y = 0; y <= h; y += GRID) {
        ctx.moveTo(0, y + 0.5);
        ctx.lineTo(w, y + 0.5);
      }
      ctx.strokeStyle = rgba(pal.grid, pal.gridA);
      ctx.lineWidth = 1;
      ctx.stroke();

      // Magnetic field ticks around pointer
      const magRadius = 220;
      const magSq = magRadius * magRadius;
      for (let y = GRID; y < h; y += GRID) {
        for (let x = GRID; x < w; x += GRID) {
          let prox = 0;
          let ox = 0;
          let oy = 0;
          if (pointer.active) {
            const dx = x - pointer.x;
            const dy = y - pointer.y;
            const d2 = dx * dx + dy * dy;
            if (d2 < magSq && d2 > 1) {
              const d = Math.sqrt(d2);
              prox = 1 - d / magRadius;
              const pull = prox * prox * 5.5;
              ox = -(dx / d) * pull;
              oy = -(dy / d) * pull;
            }
          }
          if (prox > 0.04) {
            const sz = 2.5 + prox * 3.5;
            ctx.beginPath();
            ctx.moveTo(x + ox - sz, y + oy);
            ctx.lineTo(x + ox + sz, y + oy);
            ctx.moveTo(x + ox, y + oy - sz);
            ctx.lineTo(x + ox, y + oy + sz);
            ctx.strokeStyle = rgba(pal.p3, 0.16 + prox * 0.55);
            ctx.lineWidth = 1;
            ctx.stroke();
          } else if ((x / GRID + y / GRID) % 2 === 0) {
            ctx.fillStyle = rgba(pal.tick, pal.light ? 0.18 : 0.22);
            ctx.fillRect(x - 1, y - 1, 2, 2);
          }
        }
      }

      // Gently drifting Carbon blueprint frames + precision corner brackets
      for (let i = 0; i < frames.length; i++) {
        const f = frames[i];
        const driftX = Math.sin(time * f.speed + f.phase) * f.dx;
        const driftY = Math.cos(time * f.speed * 0.8 + f.phase) * f.dy;
        const pulseA = 0.08 + 0.06 * Math.sin(time * 0.9 + f.phase);
        const fx = f.gx + driftX;
        const fy = f.gy + driftY;
        ctx.strokeStyle = rgba(pal.p2, pal.light ? pulseA * 0.95 : pulseA);
        ctx.lineWidth = 1;
        ctx.strokeRect(fx + 0.5, fy + 0.5, f.gw, f.gh);

        const c = 8;
        ctx.beginPath();
        ctx.moveTo(fx, fy + c); ctx.lineTo(fx, fy); ctx.lineTo(fx + c, fy);
        ctx.moveTo(fx + f.gw - c, fy + f.gh); ctx.lineTo(fx + f.gw, fy + f.gh); ctx.lineTo(fx + f.gw, fy + f.gh - c);
        ctx.strokeStyle = rgba(pal.p3, (pal.light ? 0.24 : 0.28) + 0.1 * Math.sin(time + f.phase));
        ctx.stroke();
      }

      // Orthogonal vector light pulses
      if (!isReducedMotion()) {
        const cols = Math.max(4, Math.ceil(w / GRID));
        const rows = Math.max(4, Math.ceil(h / GRID));
        for (let i = 0; i < pulses.length; i++) {
          const p = pulses[i];
          p.pos += p.speed * dt;
          const limit = p.horiz ? w : h;
          if (p.speed > 0 && p.pos - p.len > limit + 40) {
            p.pos = -40;
            p.lane = (1 + Math.floor(Math.random() * Math.max(1, (p.horiz ? rows : cols) - 2))) * GRID;
          } else if (p.speed < 0 && p.pos + p.len < -40) {
            p.pos = limit + 40;
            p.lane = (1 + Math.floor(Math.random() * Math.max(1, (p.horiz ? rows : cols) - 2))) * GRID;
          }
          const dir = p.speed > 0 ? 1 : -1;
          const rgb = p.tone === 0 ? pal.p1 : p.tone === 1 ? pal.p2 : pal.p3;
          const a = pal.light ? p.alpha * 0.72 : p.alpha;

          let grad;
          if (p.horiz) {
            const x0 = p.pos - dir * p.len;
            const x1 = p.pos;
            grad = ctx.createLinearGradient(x0, p.lane, x1, p.lane);
            grad.addColorStop(0, rgba(rgb, 0));
            grad.addColorStop(1, rgba(rgb, a));
            ctx.beginPath();
            ctx.moveTo(x0, p.lane + 0.5);
            ctx.lineTo(x1, p.lane + 0.5);
            ctx.strokeStyle = grad;
            ctx.lineWidth = 1.5;
            ctx.stroke();
            ctx.fillStyle = rgba(pal.p3, Math.min(0.85, a + 0.25));
            ctx.fillRect(x1 - 2, p.lane - 1.5, 4, 4);
          } else {
            const y0 = p.pos - dir * p.len;
            const y1 = p.pos;
            grad = ctx.createLinearGradient(p.lane, y0, p.lane, y1);
            grad.addColorStop(0, rgba(rgb, 0));
            grad.addColorStop(1, rgba(rgb, a));
            ctx.beginPath();
            ctx.moveTo(p.lane + 0.5, y0);
            ctx.lineTo(p.lane + 0.5, y1);
            ctx.strokeStyle = grad;
            ctx.lineWidth = 1.5;
            ctx.stroke();
            ctx.fillStyle = rgba(pal.p3, Math.min(0.85, a + 0.25));
            ctx.fillRect(p.lane - 1.5, y1 - 2, 4, 4);
          }
        }
      }
    }

    function stopLoop() {
      if (rafId !== null) {
        cancelAnimationFrame(rafId);
        rafId = null;
      }
    }

    function tick(now) {
      rafId = null;
      if (!inView || document.hidden || isReducedMotion()) {
        drawFrame(0);
        return;
      }
      const dt = Math.min(0.05, Math.max(0.001, (now - lastTs) / 1000));
      lastTs = now;
      drawFrame(dt);
      rafId = requestAnimationFrame(tick);
    }

    function startLoop() {
      if (isReducedMotion()) {
        stopLoop();
        drawFrame(0);
        return;
      }
      if (inView && !document.hidden && rafId === null) {
        lastTs = performance.now();
        rafId = requestAnimationFrame(tick);
      }
    }

    host.addEventListener("pointermove", (e) => {
      const rect = host.getBoundingClientRect();
      pointer.tx = e.clientX - rect.left;
      pointer.ty = e.clientY - rect.top;
      if (!pointer.active) {
        pointer.x = pointer.tx;
        pointer.y = pointer.ty;
        pointer.active = true;
      }
    }, { passive: true });

    host.addEventListener("pointerleave", () => {
      pointer.active = false;
    }, { passive: true });

    if ("IntersectionObserver" in window) {
      const io = new IntersectionObserver(
        (entries) => {
          inView = entries[0] ? entries[0].isIntersecting : true;
          if (inView) startLoop();
          else stopLoop();
        },
        { threshold: 0.01 },
      );
      io.observe(host);
    }

    document.addEventListener("visibilitychange", () => {
      if (document.hidden) stopLoop();
      else startLoop();
    });
    document.addEventListener("aura:theme-change", () => drawFrame(0));
    document.addEventListener("aura:motion-change", startLoop);

    if ("ResizeObserver" in window) {
      new ResizeObserver(resize).observe(host);
    } else {
      window.addEventListener("resize", resize, { passive: true });
    }

    resize();
    startLoop();
  }

  /* ── 5. Hero Staggered Reveal & Live Telemetry Count-Up ──────────────────── */
  let countersDone = false;

  function formatCounter(el, val) {
    const pre = el.getAttribute("data-count-prefix") || "";
    const suf = el.getAttribute("data-count-suffix") || "";
    return `${pre}${Math.round(val)}${suf}`;
  }

  function finalizeCounters() {
    document.querySelectorAll("[data-count-to]").forEach((el) => {
      const to = Number(el.getAttribute("data-count-to"));
      if (!Number.isNaN(to)) el.textContent = formatCounter(el, to);
    });
    countersDone = true;
  }

  function startCounters() {
    if (countersDone || isReducedMotion()) {
      finalizeCounters();
      return;
    }
    const els = Array.from(document.querySelectorAll("[data-count-to]"));
    if (!els.length) return;
    countersDone = true;
    const duration = 900;
    let start = null;

    function step(now) {
      if (isReducedMotion()) {
        finalizeCounters();
        return;
      }
      if (start === null) start = now;
      const t = Math.max(0, Math.min(1, (now - start) / duration));
      const eased = 1 - Math.pow(1 - t, 3);
      els.forEach((el) => {
        const to = Number(el.getAttribute("data-count-to")) || 0;
        el.textContent = formatCounter(el, to * eased);
      });
      if (t < 1) requestAnimationFrame(step);
      else finalizeCounters();
    }

    requestAnimationFrame(step);
  }

  function initHeroReveal() {
    const hero = document.querySelector(".portal-hero");
    if (!hero) return;
    if (isReducedMotion()) {
      hero.classList.add("is-ready");
      finalizeCounters();
      return;
    }
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        hero.classList.add("is-ready");
        setTimeout(startCounters, 240);
      });
    });
  }

  /* ── 6. Scroll Choreography (IntersectionObserver) ───────────────────────── */
  function initScrollReveals() {
    const items = Array.from(document.querySelectorAll("[data-reveal], [data-line-reveal]"));
    if (!items.length) return;

    document.querySelectorAll("[data-stagger]").forEach((group) => {
      Array.from(group.querySelectorAll("[data-reveal]")).forEach((el, idx) => {
        el.style.setProperty("--stagger-idx", String(idx));
      });
    });

    if (isReducedMotion() || !("IntersectionObserver" in window)) {
      items.forEach((el) => el.classList.add("is-visible"));
      return;
    }

    const io = new IntersectionObserver(
      (entries, obs) => {
        entries.forEach((entry) => {
          if (!entry.isIntersecting) return;
          entry.target.classList.add("is-visible");
          obs.unobserve(entry.target);
        });
      },
      { threshold: 0.12, rootMargin: "0px 0px -32px 0px" },
    );

    items.forEach((el) => io.observe(el));
  }

  /* ── 7. Cursor-Tracking Carbon Spotlight Cards ───────────────────────────── */
  function initSpotlights() {
    const finePointer =
      window.matchMedia && window.matchMedia("(pointer: fine)").matches;
    if (!finePointer) return;

    document.querySelectorAll(".carbon-card").forEach((card) => {
      let raf = null;
      let mx = 0;
      let my = 0;

      card.addEventListener("pointermove", (e) => {
        if (isReducedMotion()) return;
        const rect = card.getBoundingClientRect();
        mx = e.clientX - rect.left;
        my = e.clientY - rect.top;
        if (raf === null) {
          raf = requestAnimationFrame(() => {
            card.style.setProperty("--mx", `${mx.toFixed(1)}px`);
            card.style.setProperty("--my", `${my.toFixed(1)}px`);
            raf = null;
          });
        }
      }, { passive: true });
    });
  }

  /* ── 8. Interactive Architecture & Signal-Flow Visualizer ────────────────── */
  const ARCH_NODES = {
    trust: {
      eyebrow: "NODE 01 · ZERO-TRUST ANCHOR",
      title: "Browser & Ed25519 Trust Anchor",
      body: "WebFlash, DIOS OS Installer and GApps Builder verify Ed25519 signatures and SHA-256 chunks locally in browser RAM via zero-import Pure-Rust WebAssembly.",
      specs: [
        ["WASM IMPORTS", "0 (CI-verified)"],
        ["DIOS PUBKEY", "0a79a9a1...ace45fd"],
        ["TRANSPORT", "WebUSB ADB / Fastboot"],
      ],
      ctaLabel: "Open WebFlash",
      ctaHref: "./webflash.html",
      traces: ["t-trust-engine"],
    },
    engine: {
      eyebrow: "NODE 02 · DUAL-ENVIRONMENT CORE",
      title: "AURA Dual-Engine (120 Hz ↔ ~70 FPS)",
      body: "One Pure-Rust DisplayList UI drives Android HWUI via AuraBridge.dex at 120 Hz and native DRM/KMS Recovery at ~70 FPS with zero duplicate UI code.",
      specs: [
        ["ANDROID GPU", "120 Hz AuraBridge"],
        ["RECOVERY DRM", "~70 FPS Atomic KMS"],
        ["DESIGN SYSTEM", "IBM Carbon v11"],
      ],
      ctaLabel: "Launch WASM Simulator",
      ctaHref: "./simulator.html",
      traces: ["t-trust-engine", "t-engine-kernel", "t-engine-runtime"],
    },
    kernel: {
      eyebrow: "NODE 03 · ISOLATED GPLV2 BOUNDARY",
      title: "aura_su.ko Generic Netlink UAPI",
      body: "Minimal GKI 2.0 kernel module communicating strictly over \"aura_su_v1\" with Ed25519 challenge-verify pinning, global SELinux Enforcing, and zero /system/bin/su.",
      specs: [
        ["KMI POOLS", "6.1 / 6.6 / 6.12+"],
        ["SELINUX", "Enforcing (Scoped)"],
        ["LICENSE SPLIT", "GPLv2 LKM ↔ MIT/Apache"],
      ],
      ctaLabel: "Read Architecture Docs",
      ctaHref: "./wiki.html",
      traces: ["t-engine-kernel", "t-kernel-runtime"],
    },
    runtime: {
      eyebrow: "NODE 04 · TARGET ENVIRONMENTS",
      title: "Android, DIOS OS & AURA Linux",
      body: "Runs across stock Android 10–17, native Clean-AOSP-17 DIOS installs, and sandboxed ARM64 Linux namespaces with AURA Files & E2EE Cloud Backup.",
      specs: [
        ["TRUST MODES", "Ghost / Vault / Full"],
        ["DIOS INSTALL", "Device-ID Gated"],
        ["GAPPS", "Zero-Blob Recipes"],
      ],
      ctaLabel: "Open DIOS Installer",
      ctaHref: "./webflash.html#dios",
      traces: ["t-engine-runtime", "t-kernel-runtime"],
    },
  };

  function initArchVisualizer() {
    const viz = document.getElementById("archVisualizer");
    if (!viz) return;
    const buttons = Array.from(viz.querySelectorAll("[data-arch-node]"));
    const traces = Array.from(viz.querySelectorAll("[data-trace]"));
    const inner = viz.querySelector(".circuit-detail__inner");
    const elEye = viz.querySelector("[data-arch-eyebrow]");
    const elTitle = viz.querySelector("[data-arch-title]");
    const elBody = viz.querySelector("[data-arch-body]");
    const elSpecs = viz.querySelector("[data-arch-specs]");
    const elCta = viz.querySelector("[data-arch-cta]");
    if (!buttons.length || !inner) return;

    function selectNode(id, animate) {
      const data = ARCH_NODES[id];
      if (!data) return;

      buttons.forEach((b) => {
        const active = b.getAttribute("data-arch-node") === id;
        b.setAttribute("aria-pressed", active ? "true" : "false");
        b.classList.toggle("is-selected", active);
      });

      traces.forEach((t) => {
        t.classList.toggle("is-lit", data.traces.includes(t.getAttribute("data-trace")));
      });

      const commit = () => {
        if (elEye) elEye.textContent = data.eyebrow;
        if (elTitle) elTitle.textContent = data.title;
        if (elBody) elBody.textContent = data.body;
        if (elSpecs) {
          elSpecs.innerHTML = data.specs
            .map(([k, v]) => `<div class="circuit-spec"><span>${k}</span><span>${v}</span></div>`)
            .join("");
        }
        if (elCta) {
          elCta.href = data.ctaHref;
          const lbl = elCta.querySelector("[data-arch-cta-label]");
          if (lbl) lbl.textContent = data.ctaLabel;
        }
        inner.classList.remove("is-pulsing");
      };

      if (animate && !isReducedMotion()) {
        inner.classList.add("is-pulsing");
        setTimeout(commit, 130);
      } else {
        commit();
      }
    }

    buttons.forEach((btn) => {
      btn.addEventListener("click", () => selectNode(btn.getAttribute("data-arch-node"), true));
    });

    selectNode("engine", false);
  }

  /* ── 9. Copy Buttons with "Copied ✓" Feedback ────────────────────────────── */
  function initCopyButtons() {
    document.addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-copy-target], #copyVerifyBtn");
      if (!btn) return;
      const targetId =
        btn.getAttribute("data-copy-target") ||
        (btn.id === "copyVerifyBtn" ? "verifyCodeBlock" : null);
      const target = targetId ? document.getElementById(targetId) : null;
      if (!target) return;

      const text = target.textContent.trim();
      const orig = btn.getAttribute("data-orig-label") || btn.textContent;
      if (!btn.hasAttribute("data-orig-label")) btn.setAttribute("data-orig-label", orig);

      try {
        await navigator.clipboard.writeText(text);
        btn.textContent = "Copied \u2713";
        btn.classList.add("is-copied");
        setTimeout(() => {
          btn.textContent = orig;
          btn.classList.remove("is-copied");
        }, 1600);
      } catch (_) {}
    });
  }

  /* ── 10. WebFlash 3-Tab Controller with Hash Routing ─────────────────────── */
  function initWebFlashTabs() {
    const tabBar = document.querySelector("[data-wf-tabs]");
    if (!tabBar) return;
    const tabs = Array.from(tabBar.querySelectorAll(".wf-tab[data-wf-tab]"));
    const indicator = tabBar.querySelector(".wf-tabs__indicator");
    const panels = Array.from(document.querySelectorAll(".wf-tabpanel[data-wf-panel]"));
    if (!tabs.length || !panels.length) return;

    function resolveTabFromHash(hash) {
      const h = String(hash || "").replace(/^#/, "").toLowerCase();
      if (h === "dios" || h === "diosinstallersection") return "dios";
      if (h === "vault" || h === "auravaultwizard") return "vault";
      return "root";
    }

    function moveIndicator(btn) {
      if (!indicator || !btn) return;
      const barRect = tabBar.getBoundingClientRect();
      const btnRect = btn.getBoundingClientRect();
      if (!barRect.width || !btnRect.width) return;
      const x = btnRect.left - barRect.left + tabBar.scrollLeft;
      indicator.style.transform = `translateX(${x.toFixed(1)}px) scaleX(${btnRect.width.toFixed(1)})`;
    }

    tabBar.classList.add("has-indicator");

    function activate(tabId, opts) {
      const o = opts || {};
      const activeTab = tabs.find((t) => t.getAttribute("data-wf-tab") === tabId) || tabs[0];
      const realId = activeTab.getAttribute("data-wf-tab");

      tabs.forEach((t) => {
        const on = t === activeTab;
        t.classList.toggle("is-active", on);
        t.setAttribute("aria-selected", on ? "true" : "false");
        t.setAttribute("tabindex", on ? "0" : "-1");
      });

      panels.forEach((p) => {
        const on = p.getAttribute("data-wf-panel") === realId;
        p.classList.toggle("is-active", on);
        p.hidden = !on;
      });

      requestAnimationFrame(() => moveIndicator(activeTab));

      if (o.updateHash && window.history && typeof window.history.replaceState === "function") {
        window.history.replaceState(null, "", `#${realId}`);
      }
      if (o.scrollTarget) {
        const el = document.getElementById(o.scrollTarget);
        if (el) {
          requestAnimationFrame(() => {
            el.scrollIntoView({ behavior: isReducedMotion() ? "auto" : "smooth", block: "start" });
          });
        }
      }
    }

    tabs.forEach((btn, idx) => {
      btn.addEventListener("click", () => {
        activate(btn.getAttribute("data-wf-tab"), { updateHash: true });
      });
      btn.addEventListener("keydown", (e) => {
        if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
          e.preventDefault();
          const dir = e.key === "ArrowRight" ? 1 : -1;
          const next = tabs[(idx + dir + tabs.length) % tabs.length];
          next.focus();
          activate(next.getAttribute("data-wf-tab"), { updateHash: true });
        }
      });
    });

    window.addEventListener("hashchange", () => {
      const raw = window.location.hash.replace(/^#/, "");
      const tabId = resolveTabFromHash(raw);
      const scrollTarget =
        raw === "auraVaultWizard" || raw === "diosInstallerSection" || raw === "webPatcherSection" || raw === "recoveryHijackWizard"
          ? raw
          : null;
      activate(tabId, { updateHash: false, scrollTarget });
    });

    window.addEventListener("resize", () => {
      const active = tabs.find((t) => t.classList.contains("is-active"));
      if (active) moveIndicator(active);
    }, { passive: true });

    const initHash = window.location.hash.replace(/^#/, "");
    const initTab = resolveTabFromHash(initHash);
    activate(initTab, {
      updateHash: false,
      scrollTarget:
        initHash === "auraVaultWizard" || initHash === "diosInstallerSection"
          ? initHash
          : null,
    });
  }

  /* ── 11. Optional Live Release Tag Enrichment (zero alpha leaks) ─────────── */
  function initReleaseBadge() {
    const badge = document.getElementById("releaseBadge");
    const tagEl = document.getElementById("latestReleaseTag");
    if (!badge && !tagEl) return;

    fetch("https://api.github.com/repos/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/releases/latest")
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        const raw = data && typeof data.tag_name === "string" ? data.tag_name.trim() : "";
        if (!raw || /alpha/i.test(raw)) return;
        const clean = raw.toUpperCase();
        if (badge) {
          badge.textContent = `${clean} · Pure Rust · Android 10–17 & Recovery · MIT / Apache-2.0`;
        }
        if (tagEl) {
          tagEl.textContent = `AURA-${clean}.zip`;
        }
      })
      .catch(() => {});
  }

  /* ── Boot ────────────────────────────────────────────────────────────────── */
  syncMotionState();
  initNavIndicator();
  initDropdowns();
  initDrawer();
  initScrollRail();
  initHeroCanvas();
  initHeroReveal();
  initScrollReveals();
  initSpotlights();
  initArchVisualizer();
  initCopyButtons();
  initWebFlashTabs();
  initReleaseBadge();
})();
