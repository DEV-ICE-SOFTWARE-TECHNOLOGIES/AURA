/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef AURA_SU_ED25519_H
#define AURA_SU_ED25519_H

#include "aura_su_uapi.h"

#ifdef __KERNEL__
#include <linux/stddef.h>
#else
#include <stddef.h>
#endif

/**
 * aura_su_ed25519_verify - Strict RFC 8032 Ed25519 signature verification.
 * @sig:     64-byte signature (R || S). Enforces canonical S < L.
 * @msg:     Message byte buffer.
 * @msg_len: Message length in bytes.
 * @pk:      32-byte compressed Ed25519 public key.
 *
 * Returns 0 on valid signature, negative errno (-EINVAL / -EPERM) otherwise.
 */
int aura_su_ed25519_verify(const u8 sig[64], const u8 *msg, size_t msg_len,
			   const u8 pk[32]);

/**
 * aura_su_build_auth_msg - Build the exact AURA_SU_AUTH_V1 handshake payload.
 */
void aura_su_build_auth_msg(u8 out[AURA_SU_AUTH_MSG_LEN], u64 session_id,
			    const u8 nonce[AURA_SU_NONCE_LEN], u32 pid,
			    const u8 binary_sha256[AURA_SU_SHA256_LEN]);

#endif /* AURA_SU_ED25519_H */
