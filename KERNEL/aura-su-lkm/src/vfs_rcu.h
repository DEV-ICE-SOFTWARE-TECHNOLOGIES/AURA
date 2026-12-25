/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef AURA_SU_VFS_RCU_H
#define AURA_SU_VFS_RCU_H

#include "aura_su_uapi.h"

struct aura_su_vfs_rule {
	u32 rule_id;
	u8  op;
	u8  scope;
	u32 uid;
	u32 gid;
	u32 mode;
	u32 target_uid_count;
	u32 target_uids[AURA_SU_MAX_TARGET_UID];
	char target_path[AURA_SU_MAX_PATH_LEN];
	char backing_path[AURA_SU_MAX_PATH_LEN];
	char selinux_ctx[AURA_SU_MAX_CTX_LEN];
};

struct aura_su_vfs_table {
	u32 count;
	struct aura_su_vfs_rule rules[AURA_SU_MAX_VFS_RULES];
};

struct aura_su_stealth_cfg {
	u32 flags;
};

int aura_su_validate_target_path(const char *path);
int aura_su_validate_backing_path(const char *path);
int aura_su_validate_vfs_rule(const struct aura_su_vfs_rule *rule);

void aura_su_vfs_init(void);
void aura_su_vfs_exit(void);
int  aura_su_vfs_stage_add(const struct aura_su_vfs_rule *rule);
int  aura_su_vfs_stage_del(u32 rule_id);
u32  aura_su_vfs_commit(void);
u32  aura_su_vfs_active_count(void);

/* Zero-Touch resolution: returns 1 if redirected for (uid, slot_id), 0 if untouched stock EROFS. */
int aura_su_vfs_resolve(u32 uid, int slot_id, const char *target_path,
			struct aura_su_vfs_rule *out_rule);

void aura_su_stealth_set(u32 flags);
u32  aura_su_stealth_get(void);
int  aura_su_should_hide_mountinfo_line(u32 uid, const char *line);
int  aura_su_should_hide_proc_module(u32 uid, const char *mod_name);

#endif /* AURA_SU_VFS_RCU_H */
