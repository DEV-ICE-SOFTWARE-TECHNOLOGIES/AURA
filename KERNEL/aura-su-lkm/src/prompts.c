/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Interactive AURA-SU prompt policy & pending request table.
 */
#include "prompts.h"
#include "grants.h"

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#else
#include <errno.h>
#include <string.h>
#endif

static u8  prompt_mode = AURA_SU_PROMPT_MODE_STRICT;
static u32 prompt_timeout_secs = AURA_SU_PROMPT_DEFAULT_TIMEOUT_SECS;
static u32 zero_touch_uids[AURA_SU_MAX_ZERO_TOUCH_UIDS];
static u32 zero_touch_count;
static u32 denied_uids[AURA_SU_MAX_DENIED_UIDS];
static u32 denied_count;
static u64 next_request_id = 1;
static struct aura_su_prompt_slot prompt_slots[AURA_SU_MAX_PENDING_PROMPTS];

#ifdef __KERNEL__
static DEFINE_SPINLOCK(prompts_lock);
#endif

static void copy_bounded(char *dst, size_t dst_len, const char *src)
{
	size_t i;

	if (!dst || dst_len == 0)
		return;
	if (!src) {
		dst[0] = '\0';
		return;
	}
	for (i = 0; i + 1 < dst_len && src[i] != '\0'; i++)
		dst[i] = src[i];
	dst[i] = '\0';
}

void aura_su_prompts_init(void)
{
	prompt_mode = AURA_SU_PROMPT_MODE_STRICT;
	prompt_timeout_secs = AURA_SU_PROMPT_DEFAULT_TIMEOUT_SECS;
	zero_touch_count = 0;
	denied_count = 0;
	next_request_id = 1;
	memset(zero_touch_uids, 0, sizeof(zero_touch_uids));
	memset(denied_uids, 0, sizeof(denied_uids));
	memset(prompt_slots, 0, sizeof(prompt_slots));
}

void aura_su_prompt_config_set(u8 mode, u32 timeout_secs,
			       const u32 *zt_uids, u32 zt_count,
			       const u32 *den_uids, u32 den_count)
{
#ifdef __KERNEL__
	unsigned long irq_flags;
	spin_lock_irqsave(&prompts_lock, irq_flags);
#endif
	prompt_mode = (mode == AURA_SU_PROMPT_MODE_INTERACTIVE)
		? AURA_SU_PROMPT_MODE_INTERACTIVE
		: AURA_SU_PROMPT_MODE_STRICT;
	if (timeout_secs >= 5U && timeout_secs <= 60U)
		prompt_timeout_secs = timeout_secs;
	else
		prompt_timeout_secs = AURA_SU_PROMPT_DEFAULT_TIMEOUT_SECS;

	zero_touch_count = 0;
	if (zt_uids && zt_count > 0) {
		u32 n = zt_count > AURA_SU_MAX_ZERO_TOUCH_UIDS
			? AURA_SU_MAX_ZERO_TOUCH_UIDS : zt_count;
		memcpy(zero_touch_uids, zt_uids, (size_t)n * sizeof(u32));
		zero_touch_count = n;
	}

	denied_count = 0;
	if (den_uids && den_count > 0) {
		u32 n = den_count > AURA_SU_MAX_DENIED_UIDS
			? AURA_SU_MAX_DENIED_UIDS : den_count;
		memcpy(denied_uids, den_uids, (size_t)n * sizeof(u32));
		denied_count = n;
	}
#ifdef __KERNEL__
	spin_unlock_irqrestore(&prompts_lock, irq_flags);
#endif
}

u8 aura_su_prompt_mode_get(void)
{
	return prompt_mode;
}

u32 aura_su_prompt_timeout_get(void)
{
	return prompt_timeout_secs;
}

static int list_contains_uid(const u32 *arr, u32 count, u32 uid)
{
	u32 i;

	for (i = 0; i < count; i++) {
		if (arr[i] == uid)
			return 1;
	}
	return 0;
}

int aura_su_prompt_is_zero_touch(u32 uid)
{
	int res;
#ifdef __KERNEL__
	unsigned long irq_flags;
	spin_lock_irqsave(&prompts_lock, irq_flags);
#endif
	res = list_contains_uid(zero_touch_uids, zero_touch_count, uid);
#ifdef __KERNEL__
	spin_unlock_irqrestore(&prompts_lock, irq_flags);
#endif
	return res;
}

int aura_su_prompt_is_denied(u32 uid)
{
	int res;
#ifdef __KERNEL__
	unsigned long irq_flags;
	spin_lock_irqsave(&prompts_lock, irq_flags);
#endif
	res = list_contains_uid(denied_uids, denied_count, uid);
#ifdef __KERNEL__
	spin_unlock_irqrestore(&prompts_lock, irq_flags);
#endif
	return res;
}

int aura_su_prompt_deny_perm_add(u32 uid)
{
	int rc = 0;
#ifdef __KERNEL__
	unsigned long irq_flags;
	spin_lock_irqsave(&prompts_lock, irq_flags);
#endif
	if (!list_contains_uid(denied_uids, denied_count, uid)) {
		if (denied_count >= AURA_SU_MAX_DENIED_UIDS)
			rc = -ENOSPC;
		else
			denied_uids[denied_count++] = uid;
	}
#ifdef __KERNEL__
	spin_unlock_irqrestore(&prompts_lock, irq_flags);
#endif
	return rc;
}

int aura_su_prompt_deny_perm_remove(u32 uid)
{
	u32 i;
	int found = -ENOENT;
#ifdef __KERNEL__
	unsigned long irq_flags;
	spin_lock_irqsave(&prompts_lock, irq_flags);
#endif
	for (i = 0; i < denied_count; i++) {
		if (denied_uids[i] == uid) {
			denied_uids[i] = denied_uids[denied_count - 1];
			denied_count--;
			found = 0;
			break;
		}
	}
#ifdef __KERNEL__
	spin_unlock_irqrestore(&prompts_lock, irq_flags);
#endif
	return found;
}

int aura_su_prompt_uid_eligible(u32 uid)
{
	if (uid < 10000U && uid != 2000U)
		return 0;
	if (aura_su_prompt_mode_get() != AURA_SU_PROMPT_MODE_INTERACTIVE)
		return 0;
	if (aura_su_prompt_is_zero_touch(uid) || aura_su_prompt_is_denied(uid))
		return 0;
	return 1;
}

int aura_su_prompt_enqueue(u32 uid, u32 pid, const char *comm,
			   const char *argv_preview, u64 *out_request_id,
			   int *out_slot_idx)
{
	int i;
	int free_idx = -1;
	u64 rid;
#ifdef __KERNEL__
	unsigned long irq_flags;
	spin_lock_irqsave(&prompts_lock, irq_flags);
#endif
	for (i = 0; i < (int)AURA_SU_MAX_PENDING_PROMPTS; i++) {
		if (prompt_slots[i].state == AURA_SU_PROMPT_STATE_FREE) {
			free_idx = i;
			break;
		}
	}
	if (free_idx < 0) {
#ifdef __KERNEL__
		spin_unlock_irqrestore(&prompts_lock, irq_flags);
#endif
		return -EBUSY;
	}
	rid = next_request_id++;
	if (next_request_id == 0)
		next_request_id = 1;

	memset(&prompt_slots[free_idx], 0, sizeof(prompt_slots[free_idx]));
	prompt_slots[free_idx].state = AURA_SU_PROMPT_STATE_PENDING;
	prompt_slots[free_idx].request_id = rid;
	prompt_slots[free_idx].uid = uid;
	prompt_slots[free_idx].pid = pid;
	prompt_slots[free_idx].decision = AURA_SU_DECISION_DENY_ONCE;
	copy_bounded(prompt_slots[free_idx].comm, AURA_SU_COMM_LEN, comm);
	copy_bounded(prompt_slots[free_idx].argv_preview,
		     AURA_SU_ARGV_PREVIEW_LEN, argv_preview);

	if (out_request_id)
		*out_request_id = rid;
	if (out_slot_idx)
		*out_slot_idx = free_idx;
#ifdef __KERNEL__
	spin_unlock_irqrestore(&prompts_lock, irq_flags);
#endif
	return 0;
}

int aura_su_prompt_decide(u64 request_id, u8 decision, u32 roles, u32 flags,
			  u32 ttl_secs, u64 now_sec, int *out_slot_idx)
{
	int i;
	int found_idx = -1;
	u32 uid = 0;
#ifdef __KERNEL__
	unsigned long irq_flags;
	spin_lock_irqsave(&prompts_lock, irq_flags);
#endif
	for (i = 0; i < (int)AURA_SU_MAX_PENDING_PROMPTS; i++) {
		if (prompt_slots[i].state == AURA_SU_PROMPT_STATE_PENDING &&
		    prompt_slots[i].request_id == request_id) {
			found_idx = i;
			uid = prompt_slots[i].uid;
			prompt_slots[i].decision = decision;
			prompt_slots[i].roles = roles;
			prompt_slots[i].flags = flags;
			prompt_slots[i].ttl_secs = ttl_secs;
			prompt_slots[i].state = AURA_SU_PROMPT_STATE_DECIDED;
			break;
		}
	}
#ifdef __KERNEL__
	spin_unlock_irqrestore(&prompts_lock, irq_flags);
#endif
	if (found_idx < 0)
		return -ENOENT;

	if (decision == AURA_SU_DECISION_DENY_PERM) {
		(void)aura_su_prompt_deny_perm_add(uid);
	} else if (decision == AURA_SU_DECISION_ALLOW_ONESHOT) {
		u32 eff_ttl = ttl_secs > 0 ? ttl_secs : 600U;
		u32 eff_roles = roles ? (roles | AURA_SU_ROLE_ONE_SHOT)
			: (AURA_SU_ROLE_ONE_SHOT | AURA_SU_ROLE_FULL_ROOT);
		u32 eff_flags = flags | AURA_SU_FLAG_EXPOSE_LEGACY_SU_SHIM;
		(void)aura_su_grant_set(uid, eff_roles, eff_flags, eff_ttl, now_sec);
	} else if (decision == AURA_SU_DECISION_ALLOW_SCOPED) {
		u32 eff_roles = roles & ~AURA_SU_ROLE_FULL_ROOT;
		if (eff_roles == 0)
			eff_roles = AURA_SU_ROLE_SYSFS_HARDWARE;
		(void)aura_su_grant_set(uid, eff_roles, flags, ttl_secs, now_sec);
	} else if (decision == AURA_SU_DECISION_ALLOW_FULL) {
		u32 eff_roles = roles ? roles : AURA_SU_ROLE_FULL_ROOT;
		u32 eff_flags = flags | AURA_SU_FLAG_EXPOSE_LEGACY_SU_SHIM;
		(void)aura_su_grant_set(uid, eff_roles, eff_flags, ttl_secs, now_sec);
	}

	if (out_slot_idx)
		*out_slot_idx = found_idx;
	return 0;
}

void aura_su_prompt_timeout_slot(u64 request_id, struct aura_su_prompt_slot *out)
{
	int i;
#ifdef __KERNEL__
	unsigned long irq_flags;
	spin_lock_irqsave(&prompts_lock, irq_flags);
#endif
	for (i = 0; i < (int)AURA_SU_MAX_PENDING_PROMPTS; i++) {
		if (prompt_slots[i].request_id == request_id &&
		    prompt_slots[i].state != AURA_SU_PROMPT_STATE_FREE) {
			if (prompt_slots[i].state == AURA_SU_PROMPT_STATE_PENDING) {
				/* Fail-closed timeout: DENY_ONCE without permanent block. */
				prompt_slots[i].decision = AURA_SU_DECISION_DENY_ONCE;
				prompt_slots[i].roles = 0;
				prompt_slots[i].flags = 0;
				prompt_slots[i].ttl_secs = 0;
				prompt_slots[i].state = AURA_SU_PROMPT_STATE_TIMED_OUT;
			}
			if (out)
				*out = prompt_slots[i];
			memset(&prompt_slots[i], 0, sizeof(prompt_slots[i]));
			break;
		}
	}
#ifdef __KERNEL__
	spin_unlock_irqrestore(&prompts_lock, irq_flags);
#endif
}

int aura_su_prompt_take_result(u64 request_id, struct aura_su_prompt_slot *out)
{
	int i;
	int found = 0;
#ifdef __KERNEL__
	unsigned long irq_flags;
	spin_lock_irqsave(&prompts_lock, irq_flags);
#endif
	for (i = 0; i < (int)AURA_SU_MAX_PENDING_PROMPTS; i++) {
		if (prompt_slots[i].request_id == request_id &&
		    prompt_slots[i].state != AURA_SU_PROMPT_STATE_FREE) {
			if (out)
				*out = prompt_slots[i];
			memset(&prompt_slots[i], 0, sizeof(prompt_slots[i]));
			found = 1;
			break;
		}
	}
#ifdef __KERNEL__
	spin_unlock_irqrestore(&prompts_lock, irq_flags);
#endif
	return found;
}

int aura_su_prompt_is_pending(u64 request_id)
{
	int i;
	int pending = 0;
#ifdef __KERNEL__
	unsigned long irq_flags;
	spin_lock_irqsave(&prompts_lock, irq_flags);
#endif
	for (i = 0; i < (int)AURA_SU_MAX_PENDING_PROMPTS; i++) {
		if (prompt_slots[i].request_id == request_id &&
		    prompt_slots[i].state == AURA_SU_PROMPT_STATE_PENDING) {
			pending = 1;
			break;
		}
	}
#ifdef __KERNEL__
	spin_unlock_irqrestore(&prompts_lock, irq_flags);
#endif
	return pending;
}
