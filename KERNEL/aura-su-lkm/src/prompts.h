/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Interactive AURA-SU prompt policy, Zero-Touch protection list, permanent deny list,
 * and pending prompt wait table (host C11 testable + Linux kernel waitqueue safe).
 */
#ifndef AURA_SU_PROMPTS_H
#define AURA_SU_PROMPTS_H

#include "aura_su_uapi.h"

#define AURA_SU_PROMPT_STATE_FREE      0U
#define AURA_SU_PROMPT_STATE_PENDING   1U
#define AURA_SU_PROMPT_STATE_DECIDED   2U
#define AURA_SU_PROMPT_STATE_TIMED_OUT 3U

struct aura_su_prompt_slot {
	u8  state;
	u64 request_id;
	u32 uid;
	u32 pid;
	char comm[AURA_SU_COMM_LEN];
	char argv_preview[AURA_SU_ARGV_PREVIEW_LEN];
	u8  decision;
	u32 roles;
	u32 flags;
	u32 ttl_secs;
};

void aura_su_prompts_init(void);
void aura_su_prompt_config_set(u8 mode, u32 timeout_secs,
			       const u32 *zt_uids, u32 zt_count,
			       const u32 *denied_uids, u32 denied_count);
u8   aura_su_prompt_mode_get(void);
u32  aura_su_prompt_timeout_get(void);
int  aura_su_prompt_is_zero_touch(u32 uid);
int  aura_su_prompt_is_denied(u32 uid);
int  aura_su_prompt_deny_perm_add(u32 uid);
int  aura_su_prompt_deny_perm_remove(u32 uid);
int  aura_su_prompt_uid_eligible(u32 uid);

int  aura_su_prompt_enqueue(u32 uid, u32 pid, const char *comm,
			    const char *argv_preview, u64 *out_request_id,
			    int *out_slot_idx);
int  aura_su_prompt_decide(u64 request_id, u8 decision, u32 roles, u32 flags,
			   u32 ttl_secs, u64 now_sec, int *out_slot_idx);
void aura_su_prompt_timeout_slot(u64 request_id, struct aura_su_prompt_slot *out);
int  aura_su_prompt_take_result(u64 request_id, struct aura_su_prompt_slot *out);
int  aura_su_prompt_is_pending(u64 request_id);

#endif /* AURA_SU_PROMPTS_H */
