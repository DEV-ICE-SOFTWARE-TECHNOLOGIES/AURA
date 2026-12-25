/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Granular UID capability grants (with monotonic TTL expiry) & FRP-Write-Guard.
 */
#include "grants.h"

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#else
#include <errno.h>
#include <string.h>
#endif

static struct aura_su_grant grant_table[AURA_SU_MAX_GRANTS];
static int frp_guard_enabled;

#ifdef __KERNEL__
static DEFINE_SPINLOCK(grants_lock);
#endif

void aura_su_grants_init(void)
{
	memset(grant_table, 0, sizeof(grant_table));
	frp_guard_enabled = 0;
}

static int is_expired(const struct aura_su_grant *g, u64 now_sec)
{
	return g->expires_at_sec != 0 && now_sec >= g->expires_at_sec;
}

int aura_su_grant_set(u32 uid, u32 roles, u32 flags, u32 ttl_secs, u64 now_sec)
{
	size_t i;
	size_t free_slot = AURA_SU_MAX_GRANTS;
#ifdef __KERNEL__
	unsigned long irq_flags;
#endif

	if (roles == 0 || (roles & ~AURA_SU_ROLE_ALL_MASK) != 0)
		return -EINVAL;
	if ((flags & ~AURA_SU_FLAG_ALL_MASK) != 0)
		return -EINVAL;
	if ((roles & AURA_SU_ROLE_ONE_SHOT) != 0 && ttl_secs == 0)
		return -EINVAL;

#ifdef __KERNEL__
	spin_lock_irqsave(&grants_lock, irq_flags);
#endif
	for (i = 0; i < AURA_SU_MAX_GRANTS; i++) {
		if (grant_table[i].active && grant_table[i].uid == uid) {
			free_slot = i;
			break;
		}
		if (free_slot == AURA_SU_MAX_GRANTS &&
		    (!grant_table[i].active || is_expired(&grant_table[i], now_sec))) {
			free_slot = i;
		}
	}
	if (free_slot == AURA_SU_MAX_GRANTS) {
#ifdef __KERNEL__
		spin_unlock_irqrestore(&grants_lock, irq_flags);
#endif
		return -ENOSPC;
	}

	grant_table[free_slot].uid = uid;
	grant_table[free_slot].roles = roles;
	grant_table[free_slot].flags = flags;
	grant_table[free_slot].ttl_secs = ttl_secs;
	grant_table[free_slot].expires_at_sec = ttl_secs > 0 ? (now_sec + (u64)ttl_secs) : 0;
	grant_table[free_slot].active = 1;

#ifdef __KERNEL__
	spin_unlock_irqrestore(&grants_lock, irq_flags);
#endif
	return 0;
}

int aura_su_grant_revoke(u32 uid)
{
	size_t i;
	int found = -ENOENT;
#ifdef __KERNEL__
	unsigned long irq_flags;
	spin_lock_irqsave(&grants_lock, irq_flags);
#endif
	for (i = 0; i < AURA_SU_MAX_GRANTS; i++) {
		if (grant_table[i].active && grant_table[i].uid == uid) {
			memset(&grant_table[i], 0, sizeof(grant_table[i]));
			found = 0;
			break;
		}
	}
#ifdef __KERNEL__
	spin_unlock_irqrestore(&grants_lock, irq_flags);
#endif
	return found;
}

int aura_su_grant_lookup(u32 uid, u64 now_sec, struct aura_su_grant *out)
{
	size_t i;
	int found = 0;
#ifdef __KERNEL__
	unsigned long irq_flags;
	spin_lock_irqsave(&grants_lock, irq_flags);
#endif
	for (i = 0; i < AURA_SU_MAX_GRANTS; i++) {
		if (grant_table[i].active && grant_table[i].uid == uid) {
			if (is_expired(&grant_table[i], now_sec)) {
				memset(&grant_table[i], 0, sizeof(grant_table[i]));
				break;
			}
			if (out)
				*out = grant_table[i];
			found = 1;
			break;
		}
	}
#ifdef __KERNEL__
	spin_unlock_irqrestore(&grants_lock, irq_flags);
#endif
	return found;
}

u32 aura_su_grant_active_count(u64 now_sec)
{
	size_t i;
	u32 count = 0;
#ifdef __KERNEL__
	unsigned long irq_flags;
	spin_lock_irqsave(&grants_lock, irq_flags);
#endif
	for (i = 0; i < AURA_SU_MAX_GRANTS; i++) {
		if (!grant_table[i].active)
			continue;
		if (is_expired(&grant_table[i], now_sec)) {
			memset(&grant_table[i], 0, sizeof(grant_table[i]));
			continue;
		}
		count++;
	}
#ifdef __KERNEL__
	spin_unlock_irqrestore(&grants_lock, irq_flags);
#endif
	return count;
}

void aura_su_frp_guard_set(int enabled)
{
	frp_guard_enabled = enabled ? 1 : 0;
}

int aura_su_frp_guard_get(void)
{
	return frp_guard_enabled;
}

int aura_su_frp_guard_check_write(const char *part_name)
{
	if (!frp_guard_enabled || !part_name)
		return 0;
	if (strcmp(part_name, "frp") == 0 || strcmp(part_name, "persistent") == 0)
		return -EACCES;
	return 0;
}
