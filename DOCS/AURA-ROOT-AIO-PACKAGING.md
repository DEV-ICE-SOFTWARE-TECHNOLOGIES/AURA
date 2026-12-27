# Single Self-Contained Release ZIP (`AURA-VXXXXXX.zip`) Packaging Specification

> **Design Principle:** One official release archive — zero online dependency, zero third-party root installers.
>
> **`AURA-VXXXXXX.zip`** bundles everything required to install and run native **`AURA-SU`** completely offline in both **Booted Android** and **Custom Recovery**:
> - `system/bin/aura` — static `aarch64-unknown-linux-musl` binary with embedded `AuraBridge.dex`
> - `aura-assets/aura-init` — PID 1 shim restoring `init.real` atomically
> - `aura-assets/AuraTrigger/AuraTrigger.apk` (+ `.idsig`, `trigger.cert.sha256`, stored with `ZIP_STORED`)
> - `aura-assets/kmi-pool-manifest.json` & `aura-assets/kmi-SHA256SUMS.txt`
> - `aura-assets/kmi-pool/<kmi>_aura_su.ko` — ephemeral CI-built GKI 2.0 modules (`android14-6.1`, `android15-6.6`, `android16-6.12`)
>
> AURA **does not** bundle or install Magisk, Kitsune Mask, KernelSU, SukiSU, or APatch. Users already running another root solution can still select **Keep Current Root** to use AURA as their Root Manager before migrating to `AURA-SU`.

---

## 1. Archive Layout

```text
AURA-VXXXXXX.zip
├── META-INF/com/google/android/
│   ├── update-binary                  # Dual-mode lazy extractor (Recovery + Android fallback)
│   └── updater-script
├── module.prop                        # Stamped with version=VXXXXXX, versionCode=YYMMXX
├── customize.sh                       # SKIPUNZIP=1 companion setup launcher (excludes kmi-pool/*)
├── action.sh / service.sh / post-fs-data.sh / sepolicy.rule
├── late-load.d/99-aura-daemon.sh
├── system/bin/aura                    # Static ARM64 musl binary (embedded AuraBridge.dex)
└── aura-assets/
    ├── aura-init                      # PID 1 shim (0755)
    ├── AuraTrigger/
    │   ├── AuraTrigger.apk            # Frozen Zero-UI stub (ZIP_STORED)
    │   ├── AuraTrigger.apk.idsig
    │   └── trigger.cert.sha256
    ├── kmi-pool-manifest.json         # Schema v1 KMI → zip_entry + SHA-256 index
    ├── kmi-SHA256SUMS.txt
    └── kmi-pool/
        ├── android14-6.1_aura_su.ko
        ├── android15-6.6_aura_su.ko
        └── android16-6.12_aura_su.ko
```

---

## 2. Strict Recovery Lazy-Extraction

In Custom Recovery (`BOOTMODE=false`), `META-INF/com/google/android/update-binary` **never** blanket-unzips `$ZIPFILE`:
1. Extracts only `system/bin/aura` → `/tmp/aura-arm64` (+ `kmi-pool-manifest.json` and `aura-init` into `/data/adb/aura/` if mounted).
2. Launches `aura setup --backend recovery --zip "$ZIPFILE"`.
3. `aura-pkg::lazy_payload::inspect_setup_zip()` reads only the ZIP Central Directory to detect bundled KMIs (`PayloadBundleKind::SelfContainedAuraSu`).
4. When installing native `AURA-SU`, `OfflineZipLkmSource` streams **only the single matching `<kmi>_aura_su.ko`** via `stream_extract_aura_su_lkm()`, verifying its SHA-256 on the fly against `kmi-pool-manifest.json` (fail-closed deletion on mismatch).

In Booted Android (`BOOTMODE=true`), `customize.sh` sets `SKIPUNZIP=1`, unpacks only minimal runtime files (explicitly excluding `aura-assets/kmi-pool/*`), launches `aura setup --backend android --zip "$ZIPFILE"`, installs the module-free runtime under `/data/adb/aura/` (`0700`/`0600`), and marks `$MODPATH/remove` for traceless self-deletion (unless the expert System-App overlay toggle is enabled).

---

## 3. OTA Self-Updates (`AURA-VXXXXXX.zip`)

`aura update check` / `aura update apply` (and the 1-Tap GUI Update card in `Overview` and `System`) download the latest **`AURA-VXXXXXX.zip`** directly over Pure-Rust `rustls` HTTPS + `AndroidDnsResolver`, verify it against `SHA256SUMS.txt` (+ optional Ed25519 signature), atomically replace `/data/adb/aura/bin/{aura,su,aura-init}`, update `/data/adb/aura/version`, and restart `aurad` with automatic rollback if verification fails.
