/* ============================================================================
   AURA 9-Chapter Endless Generative IBM Kinetic Canvas (Web Canvas2D Port)
   Faithful port of CRATES/aura-core/src/kinetic_bg.rs for the AURA Website:
   1. Orbital Bonds       4. Architectural Axis   7. Harmonic Lissajous
   2. Infinite Lemniscate 5. Planetary Epicycles  8. Quantum Lattice
   3. Matrix Streamlines  6. Concentric Pulse     9. Golden Arc Dial
   ============================================================================ */
(function () {
  const CHAPTERS = [
    "ORBITAL BONDS",
    "INFINITE LEMNISCATE",
    "MATRIX STREAMLINES",
    "ARCHITECTURAL AXIS",
    "PLANETARY EPICYCLES",
    "CONCENTRIC PULSE",
    "HARMONIC LISSAJOUS",
    "QUANTUM LATTICE",
    "GOLDEN ARC DIAL",
  ];

  const CHAPTER_DURATION = 14.0;
  const XFADE = 2.6;
  const TAU = Math.PI * 2;

  const canvas = document.getElementById("auraKineticBg");
  if (!canvas) return;
  const ctx = canvas.getContext("2d", { alpha: false });

  let enabled = localStorage.getItem("aura-site-kinetic") !== "off";
  if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    enabled = false;
  }

  let showcase = false;
  let showcaseBlend = 0;
  let simTime = 0;
  let chapterOffset = 0;
  let lastTs = performance.now();
  let impulses = [];
  let w = 0, h = 0, dpr = 1;
  let lastChapterIdx = -1;
  let rafId = null;

  function isDarkTheme() {
    const t = document.documentElement.getAttribute("data-theme") || "g100";
    return t === "g100" || t === "g90";
  }

  function themeColors() {
    const t = document.documentElement.getAttribute("data-theme") || "g100";
    if (t === "g90") {
      return { bg: "#262626", primary: [120, 169, 255], blue: [69, 137, 255], cyan: [51, 177, 255], teal: [8, 189, 186], mono: [168, 168, 168], dot: [111, 111, 111] };
    }
    if (t === "g10") {
      return { bg: "#f4f4f4", primary: [15, 98, 254], blue: [0, 67, 206], cyan: [0, 114, 195], teal: [0, 125, 121], mono: [111, 111, 111], dot: [198, 198, 198] };
    }
    if (t === "white") {
      return { bg: "#ffffff", primary: [15, 98, 254], blue: [0, 67, 206], cyan: [0, 114, 195], teal: [0, 125, 121], mono: [111, 111, 111], dot: [208, 208, 208] };
    }
    return { bg: "#161616", primary: [69, 137, 255], blue: [15, 98, 254], cyan: [51, 177, 255], teal: [8, 189, 186], mono: [198, 198, 198], dot: [82, 82, 82] };
  }

  function rgba(rgb, a) {
    return `rgba(${rgb[0]},${rgb[1]},${rgb[2]},${Math.max(0, Math.min(1, a)).toFixed(3)})`;
  }

  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    w = window.innerWidth;
    h = window.innerHeight;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  function currentChapterIdx() {
    const idx = Math.floor(simTime / CHAPTER_DURATION);
    return (idx + chapterOffset) % CHAPTERS.length;
  }

  function syncLabels() {
    const idx = currentChapterIdx();
    if (idx === lastChapterIdx) return;
    lastChapterIdx = idx;
    const name = CHAPTERS[idx];
    document.querySelectorAll("[data-aura-chapter]").forEach((el) => {
      el.textContent = name;
    });
  }

  function ensureRunning() {
    if (rafId === null) {
      lastTs = performance.now();
      rafId = requestAnimationFrame(frame);
    }
  }

  function drawDotGrid(pal, intensity) {
    const step = 44;
    ctx.fillStyle = rgba(pal.dot, (isDarkTheme() ? 0.34 : 0.48) * (0.65 + 0.35 * intensity));
    for (let y = step * 0.5; y < h; y += step) {
      for (let x = step * 0.5; x < w; x += step) {
        ctx.fillRect(x, y, 1.5, 1.5);
      }
    }
  }

  function drawChapter(ch, t, alpha, pal, intensity) {
    if (alpha <= 0.01) return;
    const cx = w * 0.5;
    const cy = h * 0.5;
    const R = Math.min(w, h) * (0.31 + 0.04 * intensity);
    const aScale = alpha * (0.45 + 0.55 * intensity);

    ctx.save();
    ctx.lineCap = "round";

    if (ch === 0) {
      // 1. Orbital Bonds
      for (let i = 0; i < 4; i++) {
        const rr = R * (0.42 + i * 0.24);
        ctx.beginPath();
        ctx.arc(cx, cy, rr, 0, TAU);
        ctx.strokeStyle = rgba(i % 2 === 0 ? pal.primary : pal.mono, aScale * (0.35 - i * 0.04));
        ctx.lineWidth = i === 1 ? 1.5 : 1.0;
        ctx.stroke();

        const ang = t * (0.35 + i * 0.14) * (i % 2 === 0 ? 1 : -1) + i * 1.4;
        const bx = cx + Math.cos(ang) * rr;
        const by = cy + Math.sin(ang) * rr;
        ctx.beginPath();
        ctx.arc(bx, by, 3.6 + i * 0.5, 0, TAU);
        ctx.fillStyle = rgba(i % 2 === 0 ? pal.cyan : pal.primary, aScale * 0.9);
        ctx.fill();

        const ang2 = ang + Math.PI * 0.65;
        const bx2 = cx + Math.cos(ang2) * rr;
        const by2 = cy + Math.sin(ang2) * rr;
        ctx.beginPath();
        ctx.moveTo(bx, by);
        ctx.lineTo(bx2, by2);
        ctx.strokeStyle = rgba(pal.blue, aScale * 0.28);
        ctx.lineWidth = 1.0;
        ctx.stroke();
      }
    } else if (ch === 1) {
      // 2. Infinite Lemniscate
      for (let layer = 0; layer < 3; layer++) {
        const s = R * (0.95 + layer * 0.14);
        ctx.beginPath();
        const steps = 110;
        for (let i = 0; i <= steps; i++) {
          const u = (i / steps) * TAU;
          const denom = 1 + Math.sin(u) * Math.sin(u);
          const lx = (s * Math.cos(u)) / denom;
          const ly = (s * Math.sin(u) * Math.cos(u)) / denom;
          const rot = t * 0.12 + layer * 0.26;
          const rx = cx + lx * Math.cos(rot) - ly * Math.sin(rot);
          const ry = cy + lx * Math.sin(rot) + ly * Math.cos(rot);
          if (i === 0) ctx.moveTo(rx, ry);
          else ctx.lineTo(rx, ry);
        }
        ctx.strokeStyle = rgba(layer === 0 ? pal.cyan : pal.primary, aScale * (0.55 - layer * 0.14));
        ctx.lineWidth = layer === 0 ? 1.8 : 1.1;
        ctx.stroke();
      }
      for (let p = 0; p < 5; p++) {
        const u = t * 0.72 + p * (TAU / 5);
        const denom = 1 + Math.sin(u) * Math.sin(u);
        const lx = (R * 0.95 * Math.cos(u)) / denom;
        const ly = (R * 0.95 * Math.sin(u) * Math.cos(u)) / denom;
        const rot = t * 0.12;
        const px = cx + lx * Math.cos(rot) - ly * Math.sin(rot);
        const py = cy + lx * Math.sin(rot) + ly * Math.cos(rot);
        ctx.beginPath();
        ctx.arc(px, py, 4.2, 0, TAU);
        ctx.fillStyle = rgba(pal.cyan, aScale * 0.95);
        ctx.fill();
      }
    } else if (ch === 2) {
      // 3. Matrix Streamlines (seamless full edge-to-edge travel)
      const lanes = 9;
      for (let i = 0; i < lanes; i++) {
        const frac = (i + 1) / (lanes + 1);
        const ly = h * frac;
        ctx.beginPath();
        ctx.moveTo(0, ly);
        ctx.lineTo(w, ly);
        ctx.strokeStyle = rgba(pal.mono, aScale * 0.14);
        ctx.lineWidth = 1;
        ctx.stroke();

        const tail = 140 + (i % 3) * 85;
        const pad = 40;
        const span = w + tail + pad * 2;
        const speed = 135 + (i % 4) * 48;
        const dir = i % 2 === 0 ? 1 : -1;
        const raw = ((t * speed + i * 213) % span + span) % span;
        const headX = dir > 0 ? -pad + raw : w + pad - raw;
        const tailX = headX - dir * tail;

        ctx.beginPath();
        ctx.moveTo(tailX, ly);
        ctx.lineTo(headX, ly);
        ctx.strokeStyle = rgba(i % 3 === 0 ? pal.cyan : pal.primary, aScale * 0.72);
        ctx.lineWidth = 2.0;
        ctx.stroke();

        ctx.beginPath();
        ctx.arc(headX, ly, 3.6, 0, TAU);
        ctx.fillStyle = rgba(pal.cyan, aScale * 0.95);
        ctx.fill();
      }
      // Converging IBM Plex splines
      const rootX = w * 0.16;
      for (let i = 0; i < 7; i++) {
        const ty = h * (0.24 + (i / 6) * 0.52);
        const tx = w * 0.80;
        ctx.beginPath();
        ctx.moveTo(rootX, cy);
        ctx.bezierCurveTo(rootX + w * 0.22, cy, tx - w * 0.18, ty, tx, ty);
        ctx.strokeStyle = rgba(pal.primary, aScale * 0.42);
        ctx.lineWidth = 1.25;
        ctx.stroke();
        ctx.beginPath();
        ctx.arc(tx, ty, 7, 0, TAU);
        ctx.strokeStyle = rgba(pal.mono, aScale * 0.55);
        ctx.stroke();
      }
    } else if (ch === 3) {
      // 4. Architectural Axis
      const side = R * 1.48;
      const x0 = cx - side * 0.5;
      const y0 = cy - side * 0.5;
      ctx.strokeStyle = rgba(pal.mono, aScale * 0.42);
      ctx.lineWidth = 1.2;
      ctx.strokeRect(x0, y0, side, side);
      ctx.beginPath();
      ctx.moveTo(x0, y0); ctx.lineTo(x0 + side, y0 + side);
      ctx.moveTo(x0 + side, y0); ctx.lineTo(x0, y0 + side);
      ctx.strokeStyle = rgba(pal.primary, aScale * 0.34);
      ctx.stroke();
      for (let k = 0; k < 4; k++) {
        const rr = R * (0.35 + k * 0.22);
        ctx.beginPath();
        ctx.arc(cx, cy, rr, t * 0.25 + k, t * 0.25 + k + Math.PI * 1.35);
        ctx.strokeStyle = rgba(k % 2 === 0 ? pal.primary : pal.teal, aScale * 0.62);
        ctx.lineWidth = 1.5;
        ctx.stroke();
      }
    } else if (ch === 4) {
      // 5. Planetary Epicycles
      const r1 = R * 0.72;
      const r2 = R * 0.28;
      const a1 = t * 0.45;
      const a2 = -t * 1.35;
      const p1x = cx + Math.cos(a1) * r1;
      const p1y = cy + Math.sin(a1) * r1;
      const p2x = p1x + Math.cos(a2) * r2;
      const p2y = p1y + Math.sin(a2) * r2;

      ctx.beginPath(); ctx.arc(cx, cy, r1, 0, TAU);
      ctx.strokeStyle = rgba(pal.primary, aScale * 0.42); ctx.lineWidth = 1.2; ctx.stroke();
      ctx.beginPath(); ctx.arc(p1x, p1y, r2, 0, TAU);
      ctx.strokeStyle = rgba(pal.cyan, aScale * 0.55); ctx.stroke();
      ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(p1x, p1y); ctx.lineTo(p2x, p2y);
      ctx.strokeStyle = rgba(pal.mono, aScale * 0.45); ctx.stroke();

      ctx.beginPath();
      for (let i = 0; i <= 140; i++) {
        const bt = t - (i / 140) * 6.0;
        const bx = cx + Math.cos(bt * 0.45) * r1 + Math.cos(-bt * 1.35) * r2;
        const by = cy + Math.sin(bt * 0.45) * r1 + Math.sin(-bt * 1.35) * r2;
        if (i === 0) ctx.moveTo(bx, by); else ctx.lineTo(bx, by);
      }
      ctx.strokeStyle = rgba(pal.teal, aScale * 0.55); ctx.lineWidth = 1.6; ctx.stroke();
      ctx.beginPath(); ctx.arc(p2x, p2y, 4.5, 0, TAU);
      ctx.fillStyle = rgba(pal.cyan, aScale * 0.95); ctx.fill();
    } else if (ch === 5) {
      // 6. Concentric Pulse
      for (let i = 0; i < 6; i++) {
        const p = ((t * 0.22 + i / 6) % 1);
        const rr = R * 0.15 + p * R * 1.35;
        const fade = Math.sin(p * Math.PI);
        ctx.beginPath();
        ctx.arc(cx, cy, rr, 0, TAU);
        ctx.strokeStyle = rgba(i % 2 === 0 ? pal.primary : pal.cyan, aScale * fade * 0.65);
        ctx.lineWidth = 1.6;
        ctx.stroke();
      }
    } else if (ch === 6) {
      // 7. Harmonic Lissajous
      ctx.beginPath();
      const steps = 160;
      for (let i = 0; i <= steps; i++) {
        const u = (i / steps) * TAU;
        const lx = cx + Math.sin(3 * u + t * 0.55) * R * 0.92;
        const ly = cy + Math.sin(2 * u) * R * 0.78;
        if (i === 0) ctx.moveTo(lx, ly); else ctx.lineTo(lx, ly);
      }
      ctx.strokeStyle = rgba(pal.primary, aScale * 0.62);
      ctx.lineWidth = 1.6;
      ctx.stroke();
      for (let p = 0; p < 4; p++) {
        const u = t * 0.6 + p * (Math.PI * 0.5);
        const px = cx + Math.sin(3 * u + t * 0.55) * R * 0.92;
        const py = cy + Math.sin(2 * u) * R * 0.78;
        ctx.beginPath(); ctx.arc(px, py, 4.2, 0, TAU);
        ctx.fillStyle = rgba(pal.cyan, aScale * 0.95); ctx.fill();
      }
    } else if (ch === 7) {
      // 8. Quantum Lattice
      const cols = 7, rows = 5;
      const sx = R * 0.42, sy = R * 0.42;
      for (let r = 0; r < rows; r++) {
        for (let c = 0; c < cols; c++) {
          const gx = cx + (c - (cols - 1) / 2) * sx;
          const gy = cy + (r - (rows - 1) / 2) * sy;
          const wave = Math.sin(t * 1.4 + c * 0.7 + r * 0.55);
          const size = 10 + wave * 5;
          ctx.strokeStyle = rgba(wave > 0 ? pal.primary : pal.teal, aScale * (0.28 + 0.35 * Math.abs(wave)));
          ctx.lineWidth = 1.2;
          ctx.strokeRect(gx - size * 0.5, gy - size * 0.5, size, size);
        }
      }
    } else {
      // 9. Golden Arc Dial
      for (let i = 0; i < 6; i++) {
        const rr = R * (0.34 + i * 0.16);
        const start = t * (0.24 + i * 0.08) * (i % 2 === 0 ? 1 : -1);
        const sweep = Math.PI * (0.55 + (i % 3) * 0.35);
        ctx.beginPath();
        ctx.arc(cx, cy, rr, start, start + sweep);
        ctx.strokeStyle = rgba(i % 2 === 0 ? pal.cyan : pal.primary, aScale * 0.68);
        ctx.lineWidth = i === 2 ? 2.2 : 1.3;
        ctx.stroke();
      }
    }

    ctx.restore();
  }

  function frame(now) {
    const dt = Math.min(0.05, Math.max(0.001, (now - lastTs) / 1000));
    lastTs = now;
    if (enabled || showcase) {
      simTime += dt;
    }
    const targetBlend = showcase ? 1 : 0;
    showcaseBlend += (targetBlend - showcaseBlend) * Math.min(1, dt * 6);

    const pal = themeColors();
    ctx.fillStyle = pal.bg;
    ctx.fillRect(0, 0, w, h);

    if (enabled || showcase) {
      drawDotGrid(pal, showcaseBlend);
      const pos = simTime / CHAPTER_DURATION;
      const idx = Math.floor(pos);
      const local = (pos - idx) * CHAPTER_DURATION;
      const curCh = (idx + chapterOffset) % CHAPTERS.length;
      const nextCh = (curCh + 1) % CHAPTERS.length;

      if (local > CHAPTER_DURATION - XFADE) {
        const k = (local - (CHAPTER_DURATION - XFADE)) / XFADE;
        drawChapter(curCh, simTime, 1 - k, pal, showcaseBlend);
        drawChapter(nextCh, simTime, k, pal, showcaseBlend);
      } else {
        drawChapter(curCh, simTime, 1, pal, showcaseBlend);
      }

      // Interactive click/tap orbital impulses
      for (let i = impulses.length - 1; i >= 0; i--) {
        const imp = impulses[i];
        imp.age += dt;
        if (imp.age >= 1.1) {
          impulses.splice(i, 1);
          continue;
        }
        const p = imp.age / 1.1;
        const r = 14 + p * 140;
        ctx.beginPath();
        ctx.arc(imp.x, imp.y, r, 0, TAU);
        ctx.strokeStyle = rgba(pal.cyan, (1 - p) * 0.65);
        ctx.lineWidth = 1.6;
        ctx.stroke();
      }
    }

    syncLabels();
    if (enabled || showcase || showcaseBlend > 0.001 || impulses.length > 0) {
      rafId = requestAnimationFrame(frame);
    } else {
      rafId = null;
    }
  }

  window.addEventListener("resize", () => {
    resize();
    ensureRunning();
  });
  document.addEventListener("aura:theme-change", () => {
    ensureRunning();
  });
  window.addEventListener("pointerdown", (e) => {
    if (!enabled && !showcase) return;
    if (impulses.length >= 6) impulses.shift();
    impulses.push({ x: e.clientX, y: e.clientY, age: 0 });
    ensureRunning();
  });

  resize();
  syncLabels();
  ensureRunning();

  window.AuraKinetic = {
    isEnabled: () => enabled,
    setEnabled(v) {
      enabled = !!v;
      localStorage.setItem("aura-site-kinetic", enabled ? "on" : "off");
      document.dispatchEvent(new CustomEvent("aura:kinetic-change", { detail: { enabled, showcase } }));
      ensureRunning();
    },
    toggleEnabled() {
      this.setEnabled(!enabled);
    },
    setShowcase(v) {
      showcase = !!v;
      if (showcase) enabled = true;
      document.body.classList.toggle("aura-showcase", showcase);
      document.dispatchEvent(new CustomEvent("aura:kinetic-change", { detail: { enabled, showcase } }));
      ensureRunning();
    },
    toggleShowcase() {
      this.setShowcase(!showcase);
    },
    nextChapter() {
      chapterOffset = (chapterOffset + 1) % CHAPTERS.length;
      lastChapterIdx = -1;
      syncLabels();
      ensureRunning();
    },
  };
})();
