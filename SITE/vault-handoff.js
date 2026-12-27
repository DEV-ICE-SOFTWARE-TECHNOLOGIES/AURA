// Pure ES module for the automatic AURA <-> WebFlash AVB Yellow handoff & relock flow.
// Zero external dependencies; enforces AURAVLT1 encrypted-only vault transfer and hard dry-run gate.

export const AURAVLT1_MAGIC = [0x41, 0x55, 0x52, 0x41, 0x56, 0x4c, 0x54, 0x31]; // "AURAVLT1"

export const VAULT_I18N = {
  en: {
    title: "AURA Vault · AVB Yellow Relock (Auto-Sync)",
    connectSync: "1. Connect & Sync with AURA (WebUSB ADB)",
    syncing: "Reading handoff manifest from device...",
    backupSave: "Download encrypted vault-keys.enc backup",
    backupConfirm: "I have safely stored the encrypted key backup (AURAVLT1).",
    relockBtn: "4. Start 1-Click AVB Yellow Relock",
    relockConnectFastboot: "4b. Connect Fastboot & Flash avb_custom_key",
    relockFinishLock: "4c. Connect Reloaded Bootloader & Lock",
    waitingBootloaderBanner:
      "Device rebooting to Bootloader — once in Fastboot Mode, click here to connect USB & flash avb_custom_key.",
    waitingReloadBanner:
      "Custom AVB key flashed & bootloader reloading — once back in Fastboot Mode, click once more to lock (flashing lock).",
    redWarn:
      "WARNING: `fastboot flashing lock` performs a FACTORY RESET (/data wipe). NEVER disable 'OEM Unlocking' in Developer Options.",
    confirmDevice:
      "CONFIRM ON YOUR PIXEL 7 PRO NOW: Use Volume + Power on the device screen to confirm locking.",
    reimportBtn: "5. Push encrypted vault-keys.enc back via WebUSB ADB",
    blockedTitle: "LOCK BLOCKED — Complete these steps in the AURA In-App Wizard first:",
    readyTitle: "READY FOR AVB YELLOW RELOCK",
    needBackup: "Confirm that the encrypted vault-keys.enc backup is stored safely.",
    needDryRun: "Mandatory unlocked dry-run reboot has not been verified yet.",
    needOem: "OEM Unlocking is disabled (sys.oem_unlock_allowed != 1).",
    needChain: "AVB2 lock-set chain verification has not passed.",
    alreadyYellow: "Device is already locked in AVB Yellow.",
    invalidWasm: "WASM handoff integrity check failed.",
  },
  de: {
    title: "AURA Vault · AVB Yellow Relock (Auto-Sync)",
    connectSync: "1. Mit AURA auf dem Gerät verbinden (WebUSB ADB)",
    syncing: "Lese Handoff-Manifest vom Gerät...",
    backupSave: "Verschlüsseltes vault-keys.enc Backup herunterladen",
    backupConfirm: "Ich habe das verschlüsselte Key-Backup (AURAVLT1) sicher gespeichert.",
    relockBtn: "4. 1-Klick AVB Yellow Relock starten",
    relockConnectFastboot: "4b. Fastboot verbinden & avb_custom_key flashen",
    relockFinishLock: "4c. Neu geladenen Bootloader verbinden & sperren",
    waitingBootloaderBanner:
      "Gerät startet in den Bootloader neu — sobald es im Fastboot-Modus ist, hier klicken, um USB zu verbinden & avb_custom_key zu flashen.",
    waitingReloadBanner:
      "Custom-AVB-Key geflasht & Bootloader lädt neu — sobald es wieder im Fastboot-Modus ist, noch einmal klicken zum Sperren (flashing lock).",
    redWarn:
      "WARNUNG: `fastboot flashing lock` führt einen FACTORY RESET (/data Wipe) durch. 'OEM-Entsperrung' in den Entwickleroptionen NIEMALS ausschalten.",
    confirmDevice:
      "JETZT AM PIXEL 7 PRO BESTÄTIGEN: Lautstärke + Power auf dem Gerätedisplay zum Sperren bestätigen.",
    reimportBtn: "5. Verschlüsseltes vault-keys.enc per WebUSB ADB zurückpushen",
    blockedTitle: "LOCK GESPERRT — Bitte zuerst im AURA-In-App-Wizard abschließen:",
    readyTitle: "BEREIT FÜR AVB YELLOW RELOCK",
    needBackup: "Bitte bestätigen, dass das verschlüsselte vault-keys.enc Backup gespeichert ist.",
    needDryRun: "Pflicht-Trockentest nach Neustart wurde noch nicht verifiziert.",
    needOem: "OEM-Entsperrung ist ausgeschaltet (sys.oem_unlock_allowed != 1).",
    needChain: "AVB2-Kettenprüfung wurde noch nicht bestanden.",
    alreadyYellow: "Gerät ist bereits in AVB Yellow gesperrt.",
    invalidWasm: "WASM-Integritätsprüfung des Handoff-Manifests fehlgeschlagen.",
  },
};

export function hasAuraVaultMagic(bytes) {
  if (!bytes || bytes.byteLength < AURAVLT1_MAGIC.length) return false;
  for (let i = 0; i < AURAVLT1_MAGIC.length; i++) {
    if (bytes[i] !== AURAVLT1_MAGIC[i]) return false;
  }
  return true;
}

export function decodeBase64(b64) {
  const clean = String(b64 || "").replace(/\s+/g, "");
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function parseHandoffOutput(rawStdout) {
  const text = String(rawStdout || "").trim();
  const start = text.indexOf("{");
  const end = text.lastIndexOf("}");
  if (start === -1 || end === -1 || end <= start) {
    throw new Error("No JSON object found in `aura avb handoff --json` output");
  }
  const manifest = JSON.parse(text.slice(start, end + 1));
  if (manifest.schema_version !== 1) {
    throw new Error(`Unsupported handoff schema_version: ${manifest.schema_version}`);
  }
  if (!manifest.pkmd_b64 || !manifest.pkmd_sha256 || !manifest.key_fingerprint_sha256) {
    throw new Error("Handoff manifest missing required pkmd fields");
  }
  const pkmdBytes = decodeBase64(manifest.pkmd_b64);
  let encryptedVaultBytes = null;
  if (manifest.encrypted_vault_b64) {
    encryptedVaultBytes = decodeBase64(manifest.encrypted_vault_b64);
    if (!hasAuraVaultMagic(encryptedVaultBytes)) {
      throw new Error("Refusing plaintext key in handoff: missing AURAVLT1 magic header");
    }
  }
  return { manifest, rawJson: text.slice(start, end + 1), pkmdBytes, encryptedVaultBytes };
}

export function buildBackupFilename(manifest) {
  const dev = String(manifest?.device || "device")
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, "");
  const fp8 = String(manifest?.key_fingerprint_sha256 || "unknown")
    .toLowerCase()
    .replace(/[^a-f0-9]/g, "")
    .slice(0, 8);
  return `aura-vault-${dev || "device"}-${fp8 || "unknown"}.enc`;
}

export function evaluateLockReadiness(manifest, wasmSummary, backupConfirmed, lang = "en") {
  const t = VAULT_I18N[lang] || VAULT_I18N.en;
  const reasons = [];
  if (!manifest || !wasmSummary || wasmSummary.valid !== true) {
    reasons.push(t.invalidWasm);
  }
  if (!manifest?.dry_run_verified || !manifest?.dry_run_boot_id) {
    reasons.push(t.needDryRun);
  }
  if (!manifest?.oem_unlock_allowed) {
    reasons.push(t.needOem);
  }
  if (!manifest?.chain_verified) {
    reasons.push(t.needChain);
  }
  if (String(manifest?.verified_boot_state || "").toLowerCase() === "yellow") {
    reasons.push(t.alreadyYellow);
  }
  if (wasmSummary && wasmSummary.ready_for_lock === false && Array.isArray(wasmSummary.blocking_reasons)) {
    for (const r of wasmSummary.blocking_reasons) {
      if (!reasons.includes(r)) reasons.push(r);
    }
  }
  if (!backupConfirmed) {
    reasons.push(t.needBackup);
  }
  return { canLock: reasons.length === 0, reasons };
}

export async function runAutoRelockSequence({
  adbRebootBootloader,
  connectFastboot,
  sendCmd,
  flashPartition,
  rebootBootloader = null,
  pkmdBytes,
  phase = "full",
  onProgress = () => {},
}) {
  if (!pkmdBytes || pkmdBytes.byteLength < 8) {
    throw new Error("Missing verified avb_pkmd.bin bytes");
  }
  if (phase === "full" || phase === "reboot_adb") {
    if (typeof adbRebootBootloader === "function") {
      onProgress("adb_reboot_bootloader");
      await adbRebootBootloader();
    }
    if (phase === "reboot_adb") {
      return { ok: true, step: "waiting_bootloader" };
    }
  }
  if (phase === "full" || phase === "flash_key") {
    onProgress("connect_fastboot");
    await connectFastboot();

    onProgress("erase_avb_custom_key");
    await sendCmd("erase:avb_custom_key");

    onProgress("flash_avb_custom_key");
    await flashPartition("avb_custom_key", pkmdBytes);

    if (typeof rebootBootloader === "function") {
      onProgress("reboot_bootloader");
      await rebootBootloader();
    }
    if (phase === "flash_key") {
      return { ok: true, step: "waiting_bootloader_reload" };
    }
  }
  if (phase === "full" || phase === "lock") {
    if (phase === "lock") {
      onProgress("connect_fastboot");
      await connectFastboot();
    }
    onProgress("flashing_lock");
    await sendCmd("flashing lock");

    onProgress("confirm_on_device");
    return { ok: true, step: "confirm_on_device" };
  }
  throw new Error(`Unsupported relock phase: ${phase}`);
}
