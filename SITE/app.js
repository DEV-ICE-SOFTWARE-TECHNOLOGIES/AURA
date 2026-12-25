/* ============================================================================
   DEV-ICE AURA — Official 4-Theme IBM Carbon Cycler, Kinetic Controls & UI
   ============================================================================ */
(function () {
  const THEMES = [
    { id: "g100", label: "G100" },
    { id: "g90", label: "G90" },
    { id: "g10", label: "G10" },
    { id: "white", label: "WHITE" },
  ];

  const root = document.documentElement;
  const themeBtn = document.getElementById("themeToggle");
  const themeLbl = document.getElementById("themeLabel");

  function applyTheme(id) {
    const found = THEMES.find((t) => t.id === id) || THEMES[0];
    root.setAttribute("data-theme", found.id);
    localStorage.setItem("aura-site-theme", found.id);
    if (themeLbl) themeLbl.textContent = found.label;
    document.querySelectorAll("[data-set-theme]").forEach((tag) => {
      tag.classList.toggle("cds-tag--blue", tag.getAttribute("data-set-theme") === found.id);
    });
    document.dispatchEvent(new CustomEvent("aura:theme-change", { detail: found }));
  }

  applyTheme(localStorage.getItem("aura-site-theme") || "g100");

  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const cur = root.getAttribute("data-theme") || "g100";
      const idx = THEMES.findIndex((t) => t.id === cur);
      const next = THEMES[(idx + 1) % THEMES.length];
      applyTheme(next.id);
    });
  }

  document.querySelectorAll("[data-set-theme]").forEach((tag) => {
    tag.addEventListener("click", () => applyTheme(tag.getAttribute("data-set-theme")));
  });

  /* Kinetic Canvas Toggle & Playful Screensaver Showcase */
  const kineticBtn = document.getElementById("kineticToggle");
  const showcaseBtn = document.getElementById("showcaseToggle");
  const nextChBtn = document.getElementById("nextChapterBtn");
  const hudChapterBtn = document.getElementById("hudChapterBtn");
  const hudReturnBtn = document.getElementById("hudReturnBtn");

  function syncKineticBtn() {
    if (!kineticBtn || !window.AuraKinetic) return;
    const on = window.AuraKinetic.isEnabled();
    kineticBtn.classList.toggle("is-on", on);
    const span = kineticBtn.querySelector("span");
    if (span) span.textContent = on ? "KINETIC: ON" : "KINETIC: OFF";
  }

  if (kineticBtn) {
    kineticBtn.addEventListener("click", () => {
      if (window.AuraKinetic) window.AuraKinetic.toggleEnabled();
      syncKineticBtn();
    });
    syncKineticBtn();
  }

  if (showcaseBtn) {
    showcaseBtn.addEventListener("click", () => {
      if (window.AuraKinetic) window.AuraKinetic.toggleShowcase();
    });
  }

  if (nextChBtn) {
    nextChBtn.addEventListener("click", () => {
      if (window.AuraKinetic) window.AuraKinetic.nextChapter();
    });
  }

  if (hudChapterBtn) {
    hudChapterBtn.addEventListener("click", () => {
      if (window.AuraKinetic) window.AuraKinetic.nextChapter();
    });
  }

  if (hudReturnBtn) {
    hudReturnBtn.addEventListener("click", () => {
      if (window.AuraKinetic) window.AuraKinetic.setShowcase(false);
    });
  }

  document.addEventListener("aura:kinetic-change", syncKineticBtn);

  /* Quick Start Code Tabs + Copy */
  const tabs = document.querySelectorAll(".code-tab");
  const blocks = document.querySelectorAll(".code-block");
  const copyBtn = document.getElementById("copyCodeBtn");

  tabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      const id = tab.getAttribute("data-tab");
      tabs.forEach((t) => t.classList.toggle("is-active", t === tab));
      blocks.forEach((b) => b.classList.toggle("is-active", b.id === "code-" + id));
    });
  });

  if (copyBtn) {
    copyBtn.addEventListener("click", async () => {
      const active = document.querySelector(".code-block.is-active");
      if (!active) return;
      try {
        await navigator.clipboard.writeText(active.textContent.trim());
        copyBtn.textContent = "Copied";
        setTimeout(() => { copyBtn.textContent = "Copy"; }, 1400);
      } catch (_) {}
    });
  }

  /* Inline Install Command Copy Buttons */
  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const targetId = btn.getAttribute("data-copy-target");
      const el = targetId ? document.getElementById(targetId) : null;
      if (!el) return;
      try {
        await navigator.clipboard.writeText(el.textContent.trim());
        const prev = btn.textContent;
        btn.textContent = "Copied";
        setTimeout(() => { btn.textContent = prev || "Copy"; }, 1400);
      } catch (_) {}
    });
  });

  /* Zero-Trust Attestation Verify Box Copy */
  const verifyCopyBtn = document.getElementById("copyVerifyBtn");
  const verifyCode = document.getElementById("verifyCodeBlock");
  if (verifyCopyBtn && verifyCode) {
    verifyCopyBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(verifyCode.textContent.trim());
        verifyCopyBtn.textContent = "Copied";
        setTimeout(() => { verifyCopyBtn.textContent = "Copy"; }, 1400);
      } catch (_) {}
    });
  }

  /* Hardware Captures Lightbox */
  const lb = document.getElementById("lightbox");
  const lbImg = document.getElementById("lightboxImg");
  const lbCap = document.getElementById("lightboxCaption");
  const lbClose = document.getElementById("lightboxClose");

  document.querySelectorAll(".shot-card").forEach((card) => {
    card.addEventListener("click", () => {
      if (!lb || !lbImg || !lbCap) return;
      lbImg.src = card.getAttribute("data-src") || "";
      lbImg.alt = card.getAttribute("data-caption") || "";
      lbCap.textContent = card.getAttribute("data-caption") || "";
      lb.hidden = false;
    });
  });

  const closeLb = () => { if (lb) lb.hidden = true; };
  if (lbClose) lbClose.addEventListener("click", closeLb);
  if (lb) lb.addEventListener("click", (e) => { if (e.target === lb) closeLb(); });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeLb();
      if (window.AuraKinetic && document.body.classList.contains("aura-showcase")) {
        window.AuraKinetic.setShowcase(false);
      }
    }
  });

  /* Optional Live Release Badge Enrichment */
  const badge = document.getElementById("releaseBadge");
  if (badge) {
    fetch("https://api.github.com/repos/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/releases/latest")
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (data && data.tag_name) {
          badge.textContent = `${data.tag_name.toUpperCase()} · AURA-SU NATIVE · 13 PURE-RUST CRATES · ZERO-TOUCH ROOT · MIT / APACHE-2.0`;
        }
      })
      .catch(() => {});
  }
})();
