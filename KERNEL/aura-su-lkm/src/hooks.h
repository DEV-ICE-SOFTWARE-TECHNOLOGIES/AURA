/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef AURA_SU_HOOKS_H
#define AURA_SU_HOOKS_H

#include "aura_su_uapi.h"

/* Pure decision helpers (host-unit-testable under C11 -Wall -Wextra -Werror) */
int aura_su_hooks_should_spawn_daemon(const char *exec_path, int already_spawned);
int aura_su_hooks_should_elevate_exec(u32 uid, const char *exec_path,
				      const char *daemon_path, u64 now_sec);
int aura_su_hooks_should_prompt_exec(u32 uid, const char *exec_path,
				     u64 now_sec, int daemon_authed);
int aura_su_hooks_should_expose_su_path(u32 uid, const char *path, u64 now_sec);
int aura_su_hooks_should_hide_path(u32 uid, const char *path);
int aura_su_hooks_path_is_system_target(const char *path);
int aura_su_hooks_parse_slot_id(const char *slot_str);

#ifdef __KERNEL__
int  aura_su_hooks_init(unsigned int boot_mode, const char *daemon_path,
			const char *active_slot);
void aura_su_hooks_exit(void);
void aura_su_hooks_set_active_slot(const char *active_slot);
void aura_su_hooks_set_daemon_path(const char *daemon_path);
void aura_su_hooks_set_daemon_authed(int authed);
void aura_su_hooks_sync_vfs(u32 active_count);
void aura_su_hooks_sync_frp(int enabled);
void aura_su_hooks_sync_stealth(u32 flags);
#endif

#endif /* AURA_SU_HOOKS_H */
