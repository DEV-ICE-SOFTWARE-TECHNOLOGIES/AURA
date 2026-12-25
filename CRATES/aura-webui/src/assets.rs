//! Embedded IBM Carbon Localhost WebUI shell & optional `aura-wasm` asset loader.
//!
//! Serves a self-contained IBM Carbon Gray 100 interface that connects directly to
//! `POST /api/v1/rpc` using the 256-bit Bearer token. When `aura_wasm.wasm` is staged
//! on disk (or supplied via config), the shell boots the full 1:1 Pure-Rust `aura-wasm`
//! canvas and synchronizes live `SettingSchema`, `RuntimeControlState`, and queued actions.

use std::fs;
use std::path::Path;

/// Self-contained IBM Carbon Localhost WebUI HTML shell (`GET /`).
pub const INDEX_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>AURA — Localhost WebUI (127.0.0.1)</title>
  <style>
    :root {
      --bg: #161616; --layer-01: #262626; --layer-02: #393939;
      --border: #393939; --border-strong: #6f6f6f;
      --text-01: #f4f4f4; --text-02: #c6c6c6; --text-03: #8d8d8d;
      --interactive: #0f62fe; --interactive-hover: #0353e9;
      --success: #42be65; --warning: #f1c21b; --danger: #fa4d56;
    }
    * { box-sizing: border-box; border-radius: 0; }
    body {
      margin: 0; background: var(--bg); color: var(--text-01);
      font-family: "IBM Plex Sans", system-ui, -apple-system, sans-serif;
      min-height: 100vh; display: flex; flex-direction: column;
    }
    .mono { font-family: "IBM Plex Mono", ui-monospace, monospace; }
    header {
      height: 48px; background: #161616; border-bottom: 1px solid var(--border);
      display: flex; align-items: center; justify-content: space-between; padding: 0 16px;
    }
    .brand { display: flex; align-items: center; gap: 10px; font-size: 15px; font-weight: 500; }
    .tag {
      font-size: 11px; padding: 3px 8px; letter-spacing: 0.06em; text-transform: uppercase;
      background: var(--layer-01); color: var(--text-02); border-left: 3px solid var(--interactive);
    }
    .tag.ok { border-left-color: var(--success); color: var(--success); }
    .tag.err { border-left-color: var(--danger); color: var(--danger); }
    main {
      flex: 1; display: grid; grid-template-columns: minmax(300px, 380px) 1fr;
      gap: 16px; padding: 16px; max-width: 1440px; width: 100%; margin: 0 auto;
    }
    @media (max-width: 900px) { main { grid-template-columns: 1fr; } }
    .card {
      background: var(--layer-01); border: 1px solid var(--border);
      border-left: 3px solid var(--interactive); padding: 16px;
      display: flex; flex-direction: column; gap: 12px;
    }
    .eyebrow { font-size: 11px; letter-spacing: 0.08em; text-transform: uppercase; color: var(--text-03); }
    h2 { margin: 0; font-size: 18px; font-weight: 400; }
    input[type="password"], input[type="text"] {
      width: 100%; padding: 10px 12px; background: var(--bg); color: var(--text-01);
      border: 1px solid var(--border-strong); font-size: 13px;
    }
    .row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
    button {
      padding: 10px 14px; background: var(--interactive); color: #fff;
      border: 0; font-size: 13px; font-weight: 500; cursor: pointer;
    }
    button:hover { background: var(--interactive-hover); }
    button.sec { background: var(--layer-02); color: var(--text-01); }
    button.danger { background: #da1e28; }
    .stage {
      background: #0d0d0d; border: 1px solid var(--border); padding: 16px;
      display: flex; flex-direction: column; align-items: center; gap: 12px;
    }
    canvas { background: #161616; border: 1px solid var(--border-strong); max-width: 100%; height: auto; touch-action: none; }
    pre {
      margin: 0; width: 100%; padding: 12px; background: #0a0a0a; border: 1px solid var(--border);
      color: #a8b3cf; font-size: 12px; max-height: 260px; overflow: auto; white-space: pre-wrap;
    }
    .schema-list { display: flex; flex-direction: column; gap: 8px; width: 100%; }
    .schema-item {
      background: var(--bg); border: 1px solid var(--border); padding: 10px 12px;
      display: flex; justify-content: space-between; align-items: center; gap: 12px;
    }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <span>AURA</span>
      <span class="tag mono">LOCALHOST WEBUI · 127.0.0.1</span>
    </div>
    <span id="connTag" class="tag mono">LOCKED</span>
  </header>
  <main>
    <section style="display:flex;flex-direction:column;gap:16px;">
      <div class="card">
        <div class="eyebrow mono">ZERO-TRUST BEARER AUTH</div>
        <h2>Authenticate Session</h2>
        <p style="margin:0;font-size:13px;color:var(--text-02);">
          Paste the 256-bit token from <code class="mono">/data/adb/aura/webui.token</code> (0600 root:root).
        </p>
        <input id="tokenInput" class="mono" type="password" placeholder="64-char hex bearer token..." autocomplete="off" />
        <div class="row">
          <button id="btnConnect" type="button">Connect to aurad</button>
          <button id="btnRefresh" class="sec" type="button">Sync Schema</button>
          <button id="btnRotate" class="sec" type="button">Rotate Token</button>
        </div>
      </div>

      <div class="card">
        <div class="eyebrow mono">DAEMON &amp; ROOT TELEMETRY</div>
        <h2>Live RPC Inspector</h2>
        <div class="row">
          <button class="sec" type="button" data-rpc="ping">Ping</button>
          <button class="sec" type="button" data-rpc="status">Status</button>
          <button class="sec" type="button" data-rpc="modules">Modules</button>
          <button class="sec" type="button" data-rpc="snapshots">Snapshots</button>
        </div>
        <pre id="rpcLog" class="mono">[aura-webui] Loopback-only bridge ready (127.0.0.1). Authenticate to invoke /api/v1/rpc.</pre>
      </div>
    </section>

    <section class="stage">
      <div class="row" style="width:100%;justify-content:space-between;">
        <span class="eyebrow mono" id="modeLabel">AURA-WASM LIVE CANVAS / CARBON RPC DECK</span>
        <span class="mono" style="font-size:12px;color:var(--text-03);" id="wasmStatus">Checking /aura_wasm.wasm...</span>
      </div>
      <canvas id="auraCanvas" width="540" height="1170" hidden></canvas>
      <div id="rpcDeck" class="schema-list"></div>
    </section>
  </main>
  <script src="/app.js"></script>
</body>
</html>
"#;

/// Minimal JS bridge connecting `aura-wasm` (when staged) and the fallback Carbon RPC deck
/// directly to `POST /api/v1/rpc` with `Authorization: Bearer <token>`.
pub const APP_JS: &str = r#"(function () {
  const $ = (id) => document.getElementById(id);
  const tokenInput = $("tokenInput");
  const connTag = $("connTag");
  const rpcLog = $("rpcLog");
  const rpcDeck = $("rpcDeck");
  const canvas = $("auraCanvas");
  const ctx = canvas.getContext("2d", { alpha: false });
  let wasm = null;
  let ptrDown = false;
  let lastTs = performance.now();

  const saved = sessionStorage.getItem("aura_webui_token");
  if (saved) tokenInput.value = saved;

  function log(msg) {
    rpcLog.textContent += "\n" + msg;
    rpcLog.scrollTop = rpcLog.scrollHeight;
  }

  function setConn(ok, text) {
    connTag.textContent = text;
    connTag.className = "tag mono " + (ok ? "ok" : "err");
  }

  async function rpc(payload) {
    const token = tokenInput.value.trim();
    if (!token) throw new Error("Bearer token required");
    sessionStorage.setItem("aura_webui_token", token);
    const resp = await fetch("/api/v1/rpc", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": "Bearer " + token
      },
      body: JSON.stringify(payload)
    });
    const text = await resp.text();
    let json;
    try { json = JSON.parse(text); } catch (_) { throw new Error("HTTP " + resp.status + ": " + text); }
    if (!resp.ok) throw new Error("HTTP " + resp.status + ": " + (json.message || text));
    return json;
  }

  function writeWasmStr(str) {
    const bytes = new TextEncoder().encode(str);
    const ptr = wasm.aura_wasm_alloc(bytes.length);
    new Uint8Array(wasm.memory.buffer, ptr, bytes.length).set(bytes);
    return [ptr, bytes.length];
  }

  function blitFrame() {
    if (!wasm) return;
    const ptr = wasm.aura_wasm_frame_ptr();
    const len = wasm.aura_wasm_frame_len();
    const w = wasm.aura_wasm_width();
    const h = wasm.aura_wasm_height();
    if (!ptr || len !== w * h * 4) return;
    if (canvas.width !== w || canvas.height !== h) { canvas.width = w; canvas.height = h; }
    const view = new Uint8ClampedArray(wasm.memory.buffer, ptr, len);
    ctx.putImageData(new ImageData(view, w, h), 0, 0);
  }

  async function drainWasmActions() {
    if (!wasm || !wasm.aura_wasm_poll_action) return;
    while (true) {
      const len = wasm.aura_wasm_poll_action();
      if (!len) break;
      const ptr = wasm.aura_wasm_action_ptr();
      const raw = new TextDecoder().decode(new Uint8Array(wasm.memory.buffer, ptr, len));
      try {
        const action = JSON.parse(raw);
        if (action.kind === "apply_root_setting") {
          const res = await rpc({ op: "apply_setting", key: action.key, value: action.value });
          if (res.status === "ok" && wasm.aura_wasm_apply_setting_result) {
            const [p, l] = writeWasmStr(JSON.stringify(res.data));
            wasm.aura_wasm_apply_setting_result(p, l);
            wasm.aura_wasm_dealloc(p, l);
            blitFrame();
          }
          log("[rpc] apply_setting " + action.key + " -> " + res.status);
        } else if (action.kind === "module_toggled") {
          const res = await rpc({ op: "set_module_enabled", id: action.id, enabled: action.enabled });
          log("[rpc] set_module_enabled " + action.id + " -> " + res.status);
        } else if (action.kind === "restore_snapshot") {
          const res = await rpc({ op: "restore_snapshot", snapshot_id: action.snapshot_id });
          log("[rpc] restore_snapshot -> " + res.status);
        } else if (action.kind === "webui_control") {
          const res = await rpc({ op: "web_ui_control", action: action.action, port: action.port });
          log("[rpc] web_ui_control " + action.action + " -> " + res.status);
        }
      } catch (err) {
        log("[err] action bridge: " + err.message);
      }
    }
  }

  function renderFallbackDeck(schema) {
    rpcDeck.innerHTML = "";
    if (!schema || !Array.isArray(schema.groups)) return;
    for (const grp of schema.groups) {
      const hdr = document.createElement("div");
      hdr.className = "eyebrow mono";
      hdr.style.marginTop = "8px";
      hdr.textContent = (grp.eyebrow || grp.id) + " — " + grp.title;
      rpcDeck.appendChild(hdr);
      for (const item of grp.items || []) {
        const row = document.createElement("div");
        row.className = "schema-item";
        const left = document.createElement("div");
        const titleEl = document.createElement("strong");
        titleEl.textContent = item.title || "";
        const keyEl = document.createElement("div");
        keyEl.className = "mono";
        keyEl.style.cssText = "font-size:11px;color:var(--text-03);";
        keyEl.textContent = item.key || "";
        left.appendChild(titleEl);
        left.appendChild(keyEl);
        const right = document.createElement("div");
        if (item.control && item.control.kind === "toggle") {
          const btn = document.createElement("button");
          btn.className = item.control.value ? "" : "sec";
          btn.textContent = item.control.value ? "ON" : "OFF";
          btn.onclick = async () => {
            try {
              const res = await rpc({ op: "apply_setting", key: item.key, value: { type: "bool", value: !item.control.value } });
              log("[rpc] " + item.key + " -> " + JSON.stringify(res));
              await syncSchema();
            } catch (e) { log("[err] " + e.message); }
          };
          right.appendChild(btn);
        } else if (item.control && item.control.kind === "read_only_badge") {
          const tag = document.createElement("span");
          tag.className = "tag mono";
          tag.textContent = item.control.value || "";
          right.appendChild(tag);
        } else {
          const tag = document.createElement("span");
          tag.className = "tag mono";
          tag.textContent = item.control ? item.control.kind : "control";
          right.appendChild(tag);
        }
        row.appendChild(left);
        row.appendChild(right);
        rpcDeck.appendChild(row);
      }
    }
  }

  async function syncSchema() {
    try {
      const st = await rpc({ op: "get_status" });
      if (st.status !== "ok") throw new Error(st.message || "status failed");
      setConn(true, "CONNECTED · UID " + (st.data.euid ?? 0));
      const sc = await rpc({ op: "get_settings_schema", context: "localhost_web_ui" });
      if (sc.status === "ok") {
        if (wasm && wasm.aura_wasm_set_root_schema) {
          const [p, l] = writeWasmStr(JSON.stringify(sc.data));
          wasm.aura_wasm_set_root_schema(p, l);
          wasm.aura_wasm_dealloc(p, l);
          blitFrame();
        } else {
          renderFallbackDeck(sc.data);
        }
        log("[sync] Loaded SettingSchema (" + (sc.data.groups ? sc.data.groups.length : 0) + " groups)");
      }
    } catch (err) {
      setConn(false, "AUTH ERROR");
      log("[err] " + err.message);
    }
  }

  async function tryBootWasm() {
    try {
      const resp = await fetch("/aura_wasm.wasm");
      if (!resp.ok) {
        $("wasmStatus").textContent = "Carbon RPC Deck active (aura_wasm.wasm optional)";
        return;
      }
      const bytes = await resp.arrayBuffer();
      const { instance } = await WebAssembly.instantiate(bytes, {});
      wasm = instance.exports;
      wasm.aura_wasm_init(540, 1170);
      canvas.hidden = false;
      rpcDeck.hidden = true;
      blitFrame();
      $("wasmStatus").textContent = "aura-wasm live (" + (bytes.byteLength / 1024).toFixed(0) + " KB)";
      const toCoords = (e) => {
        const r = canvas.getBoundingClientRect();
        return [
          Math.max(0, Math.min(canvas.width - 1, Math.round(((e.clientX - r.left) / Math.max(1, r.width)) * canvas.width))),
          Math.max(0, Math.min(canvas.height - 1, Math.round(((e.clientY - r.top) / Math.max(1, r.height)) * canvas.height)))
        ];
      };
      canvas.addEventListener("pointerdown", (e) => { ptrDown = true; const [x, y] = toCoords(e); if (wasm.aura_wasm_pointer(x, y, 1) === 1) blitFrame(); drainWasmActions(); });
      canvas.addEventListener("pointermove", (e) => { if (!ptrDown) return; const [x, y] = toCoords(e); if (wasm.aura_wasm_pointer(x, y, 2) === 1) blitFrame(); });
      const up = (e) => { if (!ptrDown) return; ptrDown = false; const [x, y] = toCoords(e); if (wasm.aura_wasm_pointer(x, y, 0) === 1) blitFrame(); drainWasmActions(); };
      canvas.addEventListener("pointerup", up);
      canvas.addEventListener("pointercancel", up);
      const tick = (now) => {
        const dt = Math.min(50, Math.max(1, Math.round(now - lastTs)));
        lastTs = now;
        if (wasm.aura_wasm_tick(dt) === 1) blitFrame();
        requestAnimationFrame(tick);
      };
      requestAnimationFrame(tick);
    } catch (e) {
      $("wasmStatus").textContent = "Carbon RPC Deck active";
    }
  }

  $("btnConnect").onclick = syncSchema;
  $("btnRefresh").onclick = syncSchema;
  $("btnRotate").onclick = async () => {
    try {
      const res = await rpc({ op: "web_ui_control", action: "rotate_token", port: null });
      log("[auth] Token rotated: " + JSON.stringify(res));
      sessionStorage.removeItem("aura_webui_token");
      setConn(false, "TOKEN ROTATED");
    } catch (e) { log("[err] " + e.message); }
  };

  document.querySelectorAll("[data-rpc]").forEach((btn) => {
    btn.onclick = async () => {
      const kind = btn.getAttribute("data-rpc");
      const req = kind === "ping" ? { op: "ping" }
        : kind === "status" ? { op: "get_status" }
        : kind === "modules" ? { op: "list_modules" }
        : { op: "list_snapshots" };
      try {
        const res = await rpc(req);
        log("[" + kind + "] " + JSON.stringify(res, null, 2));
      } catch (e) { log("[err] " + e.message); }
    };
  });

  tryBootWasm();
})();
"#;

/// Attempts to load `aura_wasm.wasm` bytes from an explicit path or well-known AURA staging paths.
pub fn load_wasm_asset(explicit_path: Option<&Path>) -> Option<Vec<u8>> {
    if let Some(p) = explicit_path
        && let Ok(bytes) = fs::read(p)
        && bytes.starts_with(b"\0asm")
    {
        return Some(bytes);
    }
    for candidate in [
        "/data/adb/modules/aura/aura-assets/aura_wasm.wasm",
        "/data/adb/aura/aura_wasm.wasm",
    ] {
        if let Ok(bytes) = fs::read(candidate)
            && bytes.starts_with(b"\0asm")
        {
            return Some(bytes);
        }
    }
    None
}
