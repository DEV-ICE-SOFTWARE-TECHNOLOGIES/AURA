/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * AURA-SU Generic Netlink UAPI ("aura_su_v1") — exact C ABI mirror of:
 *   - CRATES/aura-su/src/uapi.rs
 *   - CRATES/aura-su/src/uapi_netlink.rs
 *
 * Copyright (C) 2026 DEV-ICE SOFTWARE TECHNOLOGIES
 */
#ifndef AURA_SU_UAPI_H
#define AURA_SU_UAPI_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stdint.h>
typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#endif

#define AURA_SU_GENL_FAMILY     "aura_su_v1"
#define AURA_SU_UAPI_VERSION    1U

#define AURA_SU_AUTH_DOMAIN     "AURA_SU_AUTH_V1"
#define AURA_SU_AUTH_DOMAIN_LEN 15U
#define AURA_SU_NONCE_LEN       32U
#define AURA_SU_NONCE_TTL_SECS  5U
#define AURA_SU_SHA256_LEN      32U
#define AURA_SU_ED25519_PK_LEN  32U
#define AURA_SU_ED25519_SIG_LEN 64U

#define AURA_SU_AUTH_MSG_LEN \
	(AURA_SU_AUTH_DOMAIN_LEN + 8U + AURA_SU_NONCE_LEN + 4U + AURA_SU_SHA256_LEN)

/* Generic Netlink command opcodes (matches Rust AuraSuCmd) */
enum aura_su_cmd {
	AURA_SU_CMD_GET_INFO       = 0x01,
	AURA_SU_CMD_AUTH_CHALLENGE = 0x02,
	AURA_SU_CMD_AUTH_VERIFY    = 0x03,
	AURA_SU_CMD_GRANT_UID      = 0x10,
	AURA_SU_CMD_REVOKE_UID     = 0x11,
	AURA_SU_CMD_PROMPT_CONFIG  = 0x12,
	AURA_SU_CMD_PROMPT_DECISION = 0x13,
	AURA_SU_CMD_PROMPT_SUBSCRIBE = 0x14,
	AURA_SU_CMD_PROMPT_WAIT    = 0x15,
	AURA_SU_CMD_VFS_RULE_ADD   = 0x20,
	AURA_SU_CMD_VFS_RULE_DEL   = 0x21,
	AURA_SU_CMD_VFS_COMMIT     = 0x22,
	AURA_SU_CMD_FRP_GUARD_SET  = 0x30,
	AURA_SU_CMD_STEALTH_CONFIG = 0x31,
	AURA_SU_CMD_SEPOLICY_PATCH = 0x32,
	AURA_SU_EVT_SU_PROMPT_REQUEST = 0x40,
};

/* Netlink attribute IDs (matches Rust AuraSuAttr 1..=33) */
enum aura_su_attr {
	AURA_SU_ATTR_UNSPEC        = 0,
	AURA_SU_ATTR_ABI_VERSION   = 1,
	AURA_SU_ATTR_KMI           = 2,
	AURA_SU_ATTR_BOOT_MODE     = 3,
	AURA_SU_ATTR_TRUST_MODE    = 4,
	AURA_SU_ATTR_SESSION_ID    = 5,
	AURA_SU_ATTR_NONCE         = 6,
	AURA_SU_ATTR_PID           = 7,
	AURA_SU_ATTR_BINARY_SHA256 = 8,
	AURA_SU_ATTR_SIGNATURE     = 9,
	AURA_SU_ATTR_UID           = 10,
	AURA_SU_ATTR_ROLES         = 11,
	AURA_SU_ATTR_FLAGS         = 12,
	AURA_SU_ATTR_TTL_SECS      = 13,
	AURA_SU_ATTR_RULE_ID       = 14,
	AURA_SU_ATTR_VFS_OP        = 15,
	AURA_SU_ATTR_VFS_SCOPE     = 16,
	AURA_SU_ATTR_TARGET_PATH   = 17,
	AURA_SU_ATTR_BACKING_PATH  = 18,
	AURA_SU_ATTR_TARGET_UIDS   = 19,
	AURA_SU_ATTR_SELINUX_CTX   = 20,
	AURA_SU_ATTR_GID           = 21,
	AURA_SU_ATTR_MODE          = 22,
	AURA_SU_ATTR_FRP_ENABLED   = 23,
	AURA_SU_ATTR_STEALTH_FLAGS = 24,
	AURA_SU_ATTR_SEPOLICY_RULE = 25,
	AURA_SU_ATTR_REQUEST_ID    = 26,
	AURA_SU_ATTR_PROMPT_MODE   = 27,
	AURA_SU_ATTR_PROMPT_DECISION = 28,
	AURA_SU_ATTR_COMM          = 29,
	AURA_SU_ATTR_ARGV_PREVIEW  = 30,
	AURA_SU_ATTR_ZERO_TOUCH_UIDS = 31,
	AURA_SU_ATTR_DENIED_UIDS   = 32,
	AURA_SU_ATTR_TIMEOUT_SECS  = 33,
	__AURA_SU_ATTR_MAX,
};

#define AURA_SU_ATTR_MAX (__AURA_SU_ATTR_MAX - 1)

/* Granular UID role bitmask (matches Rust ROLE_*) */
#define AURA_SU_ROLE_SYSFS_HARDWARE (1U << 0)
#define AURA_SU_ROLE_NETWORK_GUARD  (1U << 1)
#define AURA_SU_ROLE_ONE_SHOT       (1U << 2)
#define AURA_SU_ROLE_FULL_ROOT      (1U << 3)
#define AURA_SU_ROLE_ALL_MASK       0x0FU

/* Grant flags bitmask (matches Rust FLAG_*) */
#define AURA_SU_FLAG_EXPOSE_LEGACY_SU_SHIM (1U << 0)
#define AURA_SU_FLAG_LANDLOCK_ENFORCE      (1U << 1)
#define AURA_SU_FLAG_ALL_MASK              0x03U

/* Stealth flags bitmask (matches Rust STEALTH_FLAG_*) */
#define AURA_SU_STEALTH_MASK_CMDLINE     (1U << 0)
#define AURA_SU_STEALTH_HIDE_MODULES     (1U << 1)
#define AURA_SU_STEALTH_FILTER_MOUNTINFO (1U << 2)

/* VFS operations */
enum aura_su_vfs_op {
	AURA_SU_VFS_OP_REPLACE  = 0,
	AURA_SU_VFS_OP_ADD      = 1,
	AURA_SU_VFS_OP_WHITEOUT = 2,
};

/* VFS visibility scopes */
enum aura_su_vfs_scope {
	AURA_SU_VFS_SCOPE_SYSTEM       = 0,
	AURA_SU_VFS_SCOPE_APP_ALLOWLIST = 1,
	AURA_SU_VFS_SCOPE_SLOT_A       = 2,
	AURA_SU_VFS_SCOPE_SLOT_B       = 3,
};

/* Boot mode values */
enum aura_su_boot_mode {
	AURA_SU_BOOT_EARLY = 0,
	AURA_SU_BOOT_LATE  = 1,
};

/* Trust mode values */
enum aura_su_trust_mode {
	AURA_SU_TRUST_GHOST_SESSION = 0,
	AURA_SU_TRUST_AURA_VAULT    = 1,
	AURA_SU_TRUST_AURA_FULL     = 2,
};

#define AURA_SU_MAX_PATH_LEN   256U
#define AURA_SU_MAX_CTX_LEN    128U
#define AURA_SU_MAX_TARGET_UID 32U
#define AURA_SU_MAX_VFS_RULES  128U
#define AURA_SU_MAX_GRANTS     64U

/* Interactive root prompt modes */
#define AURA_SU_PROMPT_MODE_STRICT      0U
#define AURA_SU_PROMPT_MODE_INTERACTIVE 1U
#define AURA_SU_PROMPT_DEFAULT_TIMEOUT_SECS 20U
#define AURA_SU_MAX_ZERO_TOUCH_UIDS     128U
#define AURA_SU_MAX_DENIED_UIDS         64U
#define AURA_SU_MAX_PENDING_PROMPTS     16U
#define AURA_SU_COMM_LEN                16U
#define AURA_SU_ARGV_PREVIEW_LEN        128U

/* Interactive prompt decision codes */
enum aura_su_prompt_decision {
	AURA_SU_DECISION_DENY_ONCE     = 0,
	AURA_SU_DECISION_DENY_PERM     = 1,
	AURA_SU_DECISION_ALLOW_ONESHOT = 2,
	AURA_SU_DECISION_ALLOW_SCOPED  = 3,
	AURA_SU_DECISION_ALLOW_FULL    = 4,
};

#endif /* AURA_SU_UAPI_H */
