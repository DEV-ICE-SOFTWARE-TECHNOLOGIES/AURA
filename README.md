# AURA — All-in-One Universal Runtime for Android

> **Clean-room Rust engine for Android recovery, booted root environments (Magisk / KernelSU / APatch), desktop simulation, and WebAssembly.**
>
> *Inspired by [amarullz's AROMA Installer](https://github.com/amarullz/AROMA-Installer).*

## Design Goals

- **100 % Pure Rust, Zero C Legacy:** Memory-safe, race-free, single static `arm64-v8a` binary (`aarch64-unknown-linux-musl` for Android 10–17 & Recovery, native `wasm32` for browser simulation).
- **100 % Authentic IBM Design Language:** Official IBM Color Palette (`Gray 100`, `Gray 90`, `Gray 10`, `White`), embedded **IBM Plex Sans & Mono**, IBM Carbon 32×32 vector iconography, IBM 2x Grid responsive layouts, playful IBM Splashscreen & IBM Productive/Expressive motion curves.
- **Cryptographic Package Security (`aura-pkg`):** Built-in SHA-256 and **Ed25519** signature verification, safe ZIP path-traversal guards, and modern JSON/TOML wizard schemas.
- **Unified Multi-Backend Architecture:**
  - `aura-core` — Platform-independent UI state machine, vector renderer, themes, i18n, layout, and input physics.
  - `aura-pkg` — Pure-Rust ZIP inspection, SHA-256 / Ed25519 verification, and wizard manifest loading.
  - `aura-platform` — `DisplayBackend`, `InputBackend`, and `SystemBackend` traits + headless PNG exporter & Linux fb0/evdev/FIFO backend.
  - `aura-cli` — Standalone static binary (`aura`) for Recovery, Android Bootmode, headless verification, and screenshot rendering.
  - `aura-wasm` — Native WebAssembly browser simulator (direct RGBA framebuffer → HTML5 Canvas, zero Emscripten shims).

## Quick Start

```bash
# Run unit & rendering tests
cargo test --workspace

# Render a live QHD+ (1440x3120) preview screenshot from the demo wizard
cargo run -p aura-cli -- render --manifest examples/demo-wizard.json --out preview.png --width 1440 --height 3120 --theme carbon-dark

# Verify a package manifest & SHA-256
cargo run -p aura-cli -- inspect examples/demo-wizard.json
```

## License

Dual-licensed under either of:

- **MIT License** ([LICENSE-MIT](LICENSE-MIT))
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))

at your option.

*AURA is an original clean-room Rust implementation inspired by amarullz's AROMA Installer.*
