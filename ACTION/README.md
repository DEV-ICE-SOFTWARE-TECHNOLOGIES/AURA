# AURA GitHub Action — Automated Packaging & Online Hub Publishing

> **Successor to `Miustone/aroma-next-action`** — zero manual AURA binary bundling, zero manual updates.

External Magisk/KernelSU/APatch modules, system mods, kernels, and Custom ROM repositories can automatically wrap every release with the latest **Pure-Rust AURA Universal Runtime** (`120 Hz Android GPU + ~70 FPS Recovery DRM/KMS`), sign it with SHA-256 / Ed25519, and list it directly in the **AURA Online Hub** (`REGISTRY/registry.json` & `REGISTRY/registry.tsv`).

## 10-Line Developer Workflow

Drop `.github/workflows/release-aura.yml` into your repository:

```yaml
name: Build AURA Flashable Package
on:
  release:
    types: [published]

jobs:
  package:
    runs-on: ubuntu-latest
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@v4
      - uses: DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/ACTION@main
        with:
          source_dir: "."
          hub_category: "module"        # module | mod | rom | kernel
          output_zip: "dist/MyMod-AURA.zip"
          upload_to_release: "true"
          publish_to_hub: "true"
          github_token: ${{ secrets.GITHUB_TOKEN }}
          ed25519_private_key: ${{ secrets.AURA_ED25519_KEY }} # optional
```

## Features

1. **Zero-Manifest Auto-Wrap & Schema v2/v3 Roadmap:** Works out of the box with either an explicit `aura-manifest.toml` / `aura-manifest.json` (Schema v2; planned Schema v3 adds `[[vfs.rules]]`, `[[rro.overlays]]`, `[props]`, `[sepolicy]`, `[tuning]`) **or** a standard Magisk/KernelSU/APatch `module.prop` (with planned automatic conversion into Zero-Touch VFS rules; see [`DOCS/WIKI.md`](../DOCS/WIKI.md)).
2. **Local CI CLI (`aura pack --ci`):** Test and sign locally before pushing:
   ```bash
   aura pack . --ci --lint-only --json
   aura pack . --ci --out dist/MyMod-AURA.zip --sign-key-hex "$AURA_ED25519_KEY" --json
   ```
3. **Cryptographic Verification:** Generates `SHA256SUMS.txt` and optional detached Ed25519 `.sig` / `.pub` signatures verified natively by `aura-pkg`.
4. **Automated Online Hub Validation:** Every Hub entry in `REGISTRY/registry.json` & `REGISTRY/registry.tsv` is schema-validated via `aura registry validate` in `.github/workflows/registry-validate.yml`.
