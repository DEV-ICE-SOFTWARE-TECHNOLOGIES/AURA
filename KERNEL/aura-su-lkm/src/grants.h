/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef AURA_SU_GRANTS_H
#define AURA_SU_GRANTS_H

#include "aura_su_uapi.h"

struct aura_su_grant {
	u32 uid;
	u32 roles;
	u32 flags;
	u32 ttl_secs;
	u64 expires_at_sec; /* 0 = persistent until revoked */
	u8  active;
};

void aura_su_grants_init(void);
int  aura_su_grant_set(u32 uid, u32 roles, u32 flags, u32 ttl_secs, u64 now_sec);
int  aura_su_grant_revoke(u32 uid);
int  aura_su_grant_lookup(u32 uid, u64 now_sec, struct aura_su_grant *out);
u32  aura_su_grant_active_count(u64 now_sec);

void aura_su_frp_guard_set(int enabled);
int  aura_su_frp_guard_get(void);
/* Returns -EACCES when FRP guard is active and part_name targets frp/persistent. */
int  aura_su_frp_guard_check_write(const char *part_name);

#endif /* AURA_SU_GRANTS_H */
