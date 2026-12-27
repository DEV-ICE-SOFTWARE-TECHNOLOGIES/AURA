# AURA GApps Zero-Blob Recipes

Declarative recipe blueprints for the **AURA GApps Kiosk-Installer** (`aura-installer-lite`, Schema v2 `ui_mode = "installer-only"`).

- **Zero-Blob Guarantee:** This directory contains **no** proprietary `.apk`, `.jar`, `.so`, or keybox files.
- **Anti-Bootloop Gates (`CRATES/aura-pkg/src/gapps_gates.rs`):**
  1. `verify_apk_has_classes_dex` — rejects broken odex-only or stripped APKs before flashing.
  2. `verify_elf64_dt_needed` — validates ELF64 AArch64 headers and catches missing shared library deps.
  3. `verify_uses_library_deps` — ensures required framework JARs exist on the target ROM.
  4. `slice_privapp_permissions_xml` — retains only `<privapp-permissions>` blocks for installed packages.
- **Delivery Modes:** Offline-AIO, ~5 MB Net-Installer (Ed25519 catalog + SHA-256 chunk streaming), and Online Hub auto-registration.
- **Browser Builder:** See `SITE/gapps-builder.html` (uses `aura-wasm` exports `aura_wasm_verify_catalog` and `aura_wasm_verify_sha256` with zero JS imports).
