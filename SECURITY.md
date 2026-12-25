# Security Policy — AURA

AURA is designed from the ground up as a **100 % clean-room, Pure-Rust, zero-trust runtime** for Android 10–17 and Custom Recovery. Security invariants are enforced automatically in CI on every push and pull request.

## Supported Versions

| Version / Branch | Supported |
| --- | --- |
| `main` | Yes (actively patched & audited) |
| Latest `VYYMMXX` release | Yes |
| Older `VYYMMXX` releases | Upgrade to latest release |

## Reporting a Vulnerability

Please **do not** open public issues for security vulnerabilities.

Use GitHub's private advisory flow:
- **GitHub Security Advisories:** <https://github.com/DEV-ICE-SOFTWARE-TECHNOLOGIES/AURA/security/advisories/new>

Include, if possible:
1. Affected crate, file path, or CLI subcommand
2. Android version, root method (Magisk / KernelSU / APatch / Recovery), and `aura` version tag
3. Minimal reproduction steps or proof-of-concept

We aim to acknowledge reports within **72 hours** and ship fixes with regression tests directly on `main`.

## Verifiable Security Guarantees

Every guarantee below is backed by code in this repository and checked automatically by [`.github/workflows/ci.yml`](.github/workflows/ci.yml), [`.github/workflows/security.yml`](.github/workflows/security.yml), and GitHub **CodeQL**:

| Guarantee | Mechanism | Automated Verification |
| --- | --- | --- |
| **Memory Safety & Zero C Legacy** | Pure-Rust static `aarch64-unknown-linux-musl` binary; no C/C++ legacy parsers or Emscripten shims | `cargo clippy --workspace --all-targets -- -D warnings` + `cross-android-static` |
| **Continuous Dependency Auditing** | `cargo-audit` (RustSec advisory database) + GitHub Dependabot (`zip >= 9.0.5` enforced) | `.github/workflows/security.yml` (push, PR, weekly cron) |
| **Static Application Security Testing** | GitHub CodeQL semantic analysis on `main` | CodeQL dynamic workflow (`security/code-scanning`) |
| **Zero-Import Browser WASM** | `aura_wasm.wasm` instantiates with `{}` (zero JS host imports, zero network/FS access) | `WebAssembly.Module.imports(m).length === 0` in `ci.yml` & `security.yml` |
| **Zero Prebuilt Third-Party Blobs** | No `.apk`, `.so`, `.ko`, `.jks`, `.keystore`, `.pem`, or `.p12` committed to git | `git ls-files` policy gate in `security.yml` |
| **Authenticated Root IPC (`aurad`)** | Unix-domain socket authenticated via kernel `SO_PEERCRED`; `AuraTrigger` stub pinned by V2 cert SHA-256 and locked to `OpenGui`-only | Unit/integration tests in `CRATES/aura-su/src/ipc.rs` |
| **Anti-Injection Physical Gate** | `PhysicalInputGate` grabs all trusted hardware-key `evdev` nodes (`EVIOCGRAB`, rejects `uinput`/`BUS_VIRTUAL`), binds keyed HMAC-SHA256 `ConfirmToken` (OS CSPRNG key, constant-time compare) | Unit tests in `CRATES/aura-platform/src/seamless/input_gate.rs` |
| **Cryptographic Pairing & Rescue Auth** | Strict Ed25519 challenge-signature verification (`verify_strict`), signed recovery handoffs, and sealed `memfd_create` (`F_SEAL_WRITE\|SHRINK\|GROW\|SEAL`) | Unit tests in `rescue_stream.rs`, `seamless`, and `memfd_exec.rs` |
| **Verified Downloads & Packaging** | Mandatory `SHA256SUMS.txt` verification in `SCRIPTS/aura_package.py` and `aura-cli` Hub downloads; Zip-Slip path guards; `1 MiB` bounded V1 cert parsing | `aura-pkg`, `aura-cli`, and `security.yml` checks |
| **Safe Network Defaults** | Optional `aura-webui` binds strictly to `127.0.0.1` (default OFF) with 256-bit CSPRNG `0600` Bearer token, DNS-rebinding & CSRF guards | Unit tests in `CRATES/aura-webui` |

## Monorepo License & UAPI Isolation Boundary

- **Userspace (`CRATES/*`):** 100% clean-room Pure Rust dual-licensed `MIT OR Apache-2.0`. No C/C++, `cc`, `bindgen`, `openssl-sys`, or GPL/LGPL/AGPL dependencies are permitted in `CRATES/*`.
- **Kernel Module (`KERNEL/aura-su-lkm/` — implemented & live-verified):** Isolated strictly behind the Linux Generic Netlink UAPI (`"aura_su_v1"`) and licensed **GPLv2-only** as required by the Linux kernel module ABI. Compiled `.ko` files are built ephemerally in CI (`.github/workflows/lkm-kmi.yml`, `SCRIPTS/build-aura-su-lkm.sh` with `struct module` BTF ABI parity, `__versions` CRC & 8/8 KCFI verification) and shipped only as release assets — never committed to Git.

## AURA-SU Zero-Touch Security Model

Implemented native engine architecture (replacing global `su` / `throne_uid` / Zygisk stacks, live-verified on Pixel 7 Pro Android 17 `Enforcing`):
- **No Filesystem UAPI Traces:** Uses Generic Netlink (`"aura_su_v1"`, v1) with zero `/dev` nodes and zero `/proc` files.
- **Scoped `u:r:su:s0` Domain:** Global SELinux stays 100% `Enforcing`; only the `su` type is marked permissive in `policydb->permissive_map` for `aurad`.
- **Ed25519 Control-Plane Pinning:** `CMD_AUTH_CHALLENGE` (32-byte CSPRNG nonce, 5 s TTL) + `CMD_AUTH_VERIFY` over `("AURA_SU_AUTH_V1" || session_id || nonce || pid || binary_sha256)` pins strictly `(task_tgid, binary_inode + dev_t, mount_ns_inum)` inside the kernel. First-boot `su.key` migration verifies the seed matches `/sys/module/aura_su/parameters/pubkey_hex` before writing `0600` `/data/adb/aura/su.key`.
- **Granular Roles & FRP-Write-Guard:** Least-privilege UID roles (`ROLE_SYSFS_HARDWARE`, `ROLE_NETWORK_GUARD`, TTL-expiring `ROLE_ONE_SHOT`, hardware-gated `ROLE_FULL_ROOT`), optional Landlock enforcement, and kernel-level `-EACCES` protection on `frp`/`persistent` partitions while **`AURA Vault`** (`AVB Yellow`) is active.

## Honest Hardware Attestation Policy & Optional BYO `AttestationProvider`

- **Honest Threat Model:** Local root detection (RASP, Promon, Guardsquare, AppDome) is mitigated cleanly via Zero-Touch isolation (zero global `su`, zero Zygote injection, scoped VFS routing). Server-side hardware key attestation (`MEETS_DEVICE_INTEGRITY` / `STRONG`) is bound cryptographically to TEE/StrongBox (EL3). AURA ships **zero OEM keyboxes**, **zero keybox links**, and **zero keybox fetchers** in Git or the Online Hub.
- **5 Mandatory Guardrails (implemented in `CRATES/aura-su/src/attestation.rs`, feature `dev-attestation-hook` OFF by default):**
  1. Strictly separated from standard release binaries (default: `HardwarePassthrough`, feature OFF by default; Zero-Blob applies without exception).
  2. Two separated modes: `StagingTestCa` (for dev builds/CI) and `ByoAdapter` (for authorized developer/OEM material).
  3. Per-UID opt-in allowlist (`target_packages`) only — rejects empty allowlists or `"*"` wildcards.
  4. Physical `evdev` `PhysicalInputGate` required to enable or swap providers; Trust Bar openly shows `"CUSTOM ATTESTATION · DEV"` and **never** spoofs `AVB GREEN`.
  5. Secrets stay strictly `0600` under `/data/adb/aura/attest/` as `ZeroizingSecret` and are hard-excluded from Cloud Backup (`CRATES/aura-files/src/backup/planner.rs`), AURA DNA, and `aura doctor --report` (`CRATES/aura-core/src/blackbox.rs`).
