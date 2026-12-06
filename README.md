# AROMA — Android Rust OS Modification Architecture

> **Clean-room Rust engine for Android recovery, booted root environments (Magisk / KernelSU / APatch), desktop simulation, and WebAssembly.**
>
> *Inspired by [amarullz's AROMA Installer](https://github.com/amarullz/AROMA-Installer).*

## Design Goals

- **100 % Pure Rust, Zero C Legacy:** Memory-safe, race-free, single static binary (`musl` for Android `arm64`/`arm32`, native `wasm32` for browser simulation).
- **Anti-Aliased 2D Vector UI (`tiny-skia`):** Crisp rounded cards, dynamic theming (6 built-in themes including IBM Carbon Dark / White & AMOLED Pure), responsive scaling across Phones, Foldables, Tablets, and Landscape.
- **Cryptographic Package Security (`aroma-pkg`):** Built-in SHA-256 and **Ed25519** signature verification, safe ZIP path-traversal guards, and modern JSON/TOML wizard schemas.
- **Unified Multi-Backend Architecture:**
  - `aroma-core` — Platform-independent UI state machine, vector renderer, themes, i18n, layout, and input physics.
  - `aroma-pkg` — Pure-Rust ZIP inspection, SHA-256 / Ed25519 verification, and wizard manifest loading.
  - `aroma-platform` — `DisplayBackend`, `InputBackend`, and `SystemBackend` traits + headless PNG exporter & Linux fb0/evdev/FIFO backend.
  - `aroma-cli` — Standalone static binary (`aroma`) for Recovery, Android Bootmode, headless verification, and screenshot rendering.
  - `aroma-wasm` — Native WebAssembly browser simulator (direct RGBA framebuffer → HTML5 Canvas, zero Emscripten shims).

## Quick Start

```bash
# Run unit & rendering tests
cargo test --workspace

# Render a live QHD+ (1440x3120) preview screenshot from the demo wizard
cargo run -p aroma-cli -- render --manifest examples/demo-wizard.json --out preview.png --width 1440 --height 3120 --theme carbon-dark

# Verify a package manifest & SHA-256
cargo run -p aroma-cli -- inspect examples/demo-wizard.json
```

## License

Dual-licensed under either of:

- **MIT License** ([LICENSE-MIT](LICENSE-MIT))
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))

at your option.

*AROMA is an original clean-room Rust implementation inspired by amarullz's AROMA Installer.*
