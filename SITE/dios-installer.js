// Pure ES module for the AURA DIOS Web-Installer & Client-Side 1-Pass Offline ZIP Builder.
// Zero external dependencies; enforces pinned DIOS-Releases Ed25519 trust anchor and fail-closed device gate.

export const DIOS_RELEASES_REPO = "DEV-ICE-SOFTWARE-TECHNOLOGIES/DIOS-Releases";
export const DIOS_RELEASES_INDEX_URL =
  "https://raw.githubusercontent.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/DIOS-Releases/main/catalog/devices-index.json";
export const DIOS_RELEASES_INDEX_SIG_URL =
  "https://raw.githubusercontent.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/DIOS-Releases/main/catalog/devices-index.json.sig";
export const DIOS_RELEASES_PUBKEY_HEX =
  "0a79a9a17a2a47fc906752ac8be4bb0ad8644d19657365cc13434f520ace45fd";

export const ALLOWED_RECOVERY_PARTITIONS = ["recovery", "vendor_boot"];

export const DIOS_I18N = {
  en: {
    nonChromiumBanner:
      "WebUSB requires a Chromium browser (Chrome / Edge / Brave) over HTTPS or localhost. USB flashing is disabled here — Option B (1-Pass Offline ZIP & WASM verification) works in any browser.",
    chromiumBanner:
      "WebUSB detected. Connect via Fastboot (getvar:product) or ADB (ro.product.vendor.device) to verify your device against the signed DIOS-Releases catalog.",
    indexNotLoaded: "Load & WASM-verify the signed DIOS-Releases catalog first.",
    deviceNotProbed: "Connect your device via WebFastboot or WebUSB ADB to run the authoritative Device-ID check.",
    gateReady: "VERIFIED — Ready to download, SHA-256 verify, and flash AURA Recovery",
    gateNotPublished: "FLASH LOCKED — No signed DIOS release published yet for this device.",
    gateUnsupported: "FLASH LOCKED — Device ID / SoC is not in the signed DIOS-Releases catalog.",
    gateVerifyFailed: "FLASH LOCKED — Ed25519 signature or schema verification failed.",
    wifiLocalOnly:
      "RAM-ONLY: Wi-Fi credentials stay strictly inside browser memory to build the handoff envelope and are never uploaded to any server.",
  },
  de: {
    nonChromiumBanner:
      "WebUSB erfordert einen Chromium-Browser (Chrome / Edge / Brave) über HTTPS oder localhost. USB-Flashen ist hier gesperrt — Option B (1-Pass Offline-ZIP & WASM-Prüfung) funktioniert in jedem Browser.",
    chromiumBanner:
      "WebUSB erkannt. Per Fastboot (getvar:product) oder ADB (ro.product.vendor.device) verbinden, um das Gerät gegen den signierten DIOS-Releases-Katalog zu prüfen.",
    indexNotLoaded: "Zuerst den signierten DIOS-Releases-Katalog laden & per WASM prüfen.",
    deviceNotProbed: "Gerät per WebFastboot oder WebUSB ADB verbinden, um den autoritativen Device-ID-Check auszuführen.",
    gateReady: "VERIFIZIERT — Bereit zum Laden, SHA-256-Prüfen und Flashen von AURA Recovery",
    gateNotPublished: "FLASH GESPERRT — Noch kein signiertes DIOS-Release für dieses Gerät veröffentlicht.",
    gateUnsupported: "FLASH GESPERRT — Device-ID / SoC nicht im signierten DIOS-Releases-Katalog enthalten.",
    gateVerifyFailed: "FLASH GESPERRT — Ed25519-Signatur- oder Schema-Prüfung fehlgeschlagen.",
    wifiLocalOnly:
      "NUR IM RAM: WLAN-Daten verbleiben ausschließlich im Browser-Speicher für das Handoff-Ticket und werden niemals an einen Server gesendet.",
  },
};

export function detectWebUsbSupport(nav = typeof navigator !== "undefined" ? navigator : null) {
  const supported = !!(nav && nav.usb && typeof nav.usb.requestDevice === "function");
  return {
    supported,
    messageEn: supported ? DIOS_I18N.en.chromiumBanner : DIOS_I18N.en.nonChromiumBanner,
    messageDe: supported ? DIOS_I18N.de.chromiumBanner : DIOS_I18N.de.nonChromiumBanner,
  };
}

export function resolveRecoveryPartition(offer) {
  const part = String(offer?.recovery_partition || "").trim();
  if (!ALLOWED_RECOVERY_PARTITIONS.includes(part)) {
    throw new Error(
      `Unsupported recovery_partition '${part || "(empty)"}' (allowed: ${ALLOWED_RECOVERY_PARTITIONS.join(", ")})`,
    );
  }
  return part;
}

export function evaluateDiosWebGate(matchResult, lang = "en") {
  const t = DIOS_I18N[lang] || DIOS_I18N.en;
  if (!matchResult || typeof matchResult !== "object") {
    return {
      canFlash: false,
      status: "idle",
      showAvbYellow: false,
      message: t.indexNotLoaded,
    };
  }
  if (
    matchResult.status === "available" &&
    matchResult.can_flash === true &&
    matchResult.offer &&
    ALLOWED_RECOVERY_PARTITIONS.includes(matchResult.offer.recovery_partition)
  ) {
    return {
      canFlash: true,
      status: "available",
      showAvbYellow: matchResult.offer.avb_lock_mode === "yellow-custom-key",
      message: `${t.gateReady} (${matchResult.offer.device_key} · ${matchResult.offer.version} -> ${matchResult.offer.recovery_partition})`,
    };
  }
  if (matchResult.status === "not_published_yet") {
    return {
      canFlash: false,
      status: "not_published_yet",
      showAvbYellow: false,
      message: matchResult.reason || t.gateNotPublished,
    };
  }
  if (matchResult.status === "verification_failed") {
    return {
      canFlash: false,
      status: "verification_failed",
      showAvbYellow: false,
      message: `${t.gateVerifyFailed} ${matchResult.reason || ""}`.trim(),
    };
  }
  return {
    canFlash: false,
    status: "unsupported_device",
    showAvbYellow: false,
    message: matchResult.reason || t.gateUnsupported,
  };
}

export function validateEphemeralWifiInput(ssid, psk, security = "wpa2_wpa3") {
  const cleanSsid = String(ssid || "").trim();
  if (!cleanSsid) return { ok: true, empty: true, ticket: null };
  const enc = new TextEncoder();
  const ssidBytes = enc.encode(cleanSsid);
  if (ssidBytes.length < 1 || ssidBytes.length > 32) {
    return { ok: false, error: "Wi-Fi SSID must be 1..32 UTF-8 bytes." };
  }
  if (/[\x00\r\n]/.test(cleanSsid)) {
    return { ok: false, error: "Wi-Fi SSID contains invalid control characters." };
  }
  const sec = String(security || "wpa2_wpa3").trim().toLowerCase();
  const cleanPsk = String(psk || "").trim();
  if (sec !== "open") {
    const pskBytes = enc.encode(cleanPsk);
    if (pskBytes.length < 8 || pskBytes.length > 64) {
      return { ok: false, error: "Wi-Fi password must be 8..64 bytes for secured networks." };
    }
    if (/[\x00\r\n]/.test(cleanPsk)) {
      return { ok: false, error: "Wi-Fi password contains invalid control characters." };
    }
  }
  return {
    ok: true,
    empty: false,
    ticket: {
      wifi_ssid: cleanSsid,
      wifi_psk: sec === "open" ? null : cleanPsk,
      wifi_security: sec,
    },
  };
}

// ── Pure-JS CRC32 & STORE ZIP Builder (zero dependencies, zero recompression) ──
const CRC32_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  CRC32_TABLE[i] = c >>> 0;
}

export function crc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    c = CRC32_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

export function buildStoreZip(entries) {
  const enc = new TextEncoder();
  const parts = [];
  const central = [];
  let offset = 0;

  for (const { name, data } of entries) {
    const norm = String(name || "").replace(/^\/+/, "");
    if (!norm || norm.includes("..") || norm.includes("\\")) {
      throw new Error(`Unsafe ZIP entry name rejected: ${name}`);
    }
    const nameBytes = enc.encode(norm);
    const u8 = data instanceof Uint8Array ? data : new Uint8Array(data);
    const crc = crc32(u8);
    const size = u8.byteLength;

    const lfh = new Uint8Array(30 + nameBytes.length);
    const lv = new DataView(lfh.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint16(6, 0x0800, true); // UTF-8
    lv.setUint16(8, 0, true); // STORE
    lv.setUint32(14, crc, true);
    lv.setUint32(18, size, true);
    lv.setUint32(22, size, true);
    lv.setUint16(26, nameBytes.length, true);
    lfh.set(nameBytes, 30);
    parts.push(lfh, u8);

    const cdh = new Uint8Array(46 + nameBytes.length);
    const cv = new DataView(cdh.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(8, 0x0800, true);
    cv.setUint16(10, 0, true); // STORE
    cv.setUint32(16, crc, true);
    cv.setUint32(20, size, true);
    cv.setUint32(24, size, true);
    cv.setUint16(28, nameBytes.length, true);
    cv.setUint32(42, offset, true);
    cdh.set(nameBytes, 46);
    central.push(cdh);

    offset += lfh.byteLength + size;
  }

  let cdSize = 0;
  for (const c of central) cdSize += c.byteLength;
  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, entries.length, true);
  ev.setUint16(10, entries.length, true);
  ev.setUint32(12, cdSize, true);
  ev.setUint32(16, offset, true);

  return new Blob([...parts, ...central, eocd], { type: "application/zip" });
}

export function buildOfflineDiosZipEntries({
  manifestName,
  manifestText,
  manifestSigText,
  diosFiles,
  gappsCatalogName,
  gappsCatalogBytes,
  gappsCatalogSigText,
  gappsChunks,
}) {
  const enc = new TextEncoder();
  const updatedManifest = String(manifestText || "").replace(
    /mode\s*=\s*"dynamic_online"/,
    'mode = "embedded_offline"',
  );
  const entries = [
    { name: manifestName, data: enc.encode(updatedManifest) },
    { name: `${manifestName}.sig`, data: enc.encode(String(manifestSigText || "").trim() + "\n") },
  ];
  for (const f of diosFiles || []) {
    entries.push({ name: f.name, data: f.data });
  }
  if (gappsCatalogBytes && gappsCatalogSigText && gappsCatalogName) {
    entries.push({ name: `addons/aura-gapps/${gappsCatalogName}`, data: gappsCatalogBytes });
    entries.push({
      name: `addons/aura-gapps/${gappsCatalogName}.sig`,
      data: enc.encode(String(gappsCatalogSigText).trim() + "\n"),
    });
    for (const ch of gappsChunks || []) {
      entries.push({ name: `addons/aura-gapps/${ch.name}`, data: ch.data });
    }
  }
  return entries;
}
