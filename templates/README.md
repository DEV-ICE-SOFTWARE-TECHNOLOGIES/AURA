# AURA Package Templates

Clean, declarative TOML starter templates for **Systemless Modules** (Magisk / KernelSU / APatch), **Modular System Mod Packs**, and **Custom ROMs** — zero legacy Edify or C scripts required.

## Available Templates

| Template | Directory | Target Kind | Features |
|---|---|---|---|
| **Systemless Module** | [systemless-module/](systemless-module/aura-manifest.toml) | `systemless-module` | Declarative `system.prop` checkboxes, atomic `/data/adb/modules_update` staging, rollback guard |
| **Modular System Mod** | [mod-package/](mod-package/aura-manifest.toml) | `system-mod` | Exclusive IBM Carbon Radio profiles + selective component checkboxes |
| **Custom ROM Installer** | [custom-rom/](custom-rom/aura-manifest.toml) | `custom-rom` | Device codename allowlist, inactive A/B slot guard, GApps/MicroG/Vanilla radio group, wipe checklist |

## Pack, Inspect & Verify in 1 Command

```bash
# 1. Pack any template directory into a Zip-Slip-clean AURA ZIP + SHA-256
aura pack templates/systemless-module --out dist/aura-audio-tuning.zip

# 2. Inspect manifest & compatibility metadata
aura inspect dist/aura-audio-tuning.zip

# 3. Verify SHA-256 (and optional Ed25519 signature)
aura verify dist/aura-audio-tuning.zip --sha256 <hex>
```

> **Standard Magisk / KernelSU / APatch ZIPs work automatically too:**  
> Drop any existing module `.zip` containing a `module.prop` into `/sdcard/Download/` — AURA automatically wraps it into an interactive IBM Carbon Wizard with Pre-Flight checks, Dry-Run preview, and safe staging.
