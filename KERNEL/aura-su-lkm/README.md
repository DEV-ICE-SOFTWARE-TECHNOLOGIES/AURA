# `KERNEL/aura-su-lkm/` — AURA-SU Minimal GKI 2.0 Kernel Module (`aura_su.ko`)

**License:** Strictly **GPL-2.0-only** (isolated from `CRATES/*` `MIT OR Apache-2.0` behind the Linux Generic Netlink UAPI `"aura_su_v1"`).  
**Targets:** ARM64 GKI 2.0 (`android14-6.1`, `android15-6.6`, `android16-6.12+`).  
**Zero-Blob Policy:** Compiled `.ko` binaries are built ephemerally in GitHub Actions (`.github/workflows/lkm-kmi.yml`) and shipped solely as release assets — never committed to Git.

## Zero-Touch Invariants
- **No** global `/system/bin/su`
- **No** hardcoded `throne_uid`
- **No** global Zygote injection
- **No** `/dev` nodes or `/proc` UAPI files
- Generic Netlink family `"aura_su_v1"` (version `1`) with Ed25519 challenge-verify handshake (`"AURA_SU_AUTH_V1" || le64(session_id) || nonce[32] || le32(pid) || binary_sha256[32]`, 5 s TTL) and `(task_tgid, exe_inode, exe_dev, mount_ns_inum)` pinning.

## Generic Netlink ABI (`include/aura_su_uapi.h`)
Mirrors `CRATES/aura-su/src/uapi.rs` and `CRATES/aura-su/src/uapi_netlink.rs` identically:
- `0x01` `CMD_GET_INFO`
- `0x02` `CMD_AUTH_CHALLENGE`
- `0x03` `CMD_AUTH_VERIFY`
- `0x10` `CMD_GRANT_UID`
- `0x11` `CMD_REVOKE_UID`
- `0x20` `CMD_VFS_RULE_ADD`
- `0x21` `CMD_VFS_RULE_DEL`
- `0x22` `CMD_VFS_COMMIT`
- `0x30` `CMD_FRP_GUARD_SET`
- `0x31` `CMD_STEALTH_CONFIG`
- `0x32` `CMD_SEPOLICY_PATCH`

## Build & Host Verification
```sh
# Run host C unit tests (RFC 8032 Ed25519, cross-language AURA vector, RCU VFS, grants, FRP guard)
make test

# Out-of-tree ARM64 GKI 2.0 module build (requires matching GKI kernel headers)
make KDIR=/path/to/gki-headers ARCH=arm64 LLVM=1
```
