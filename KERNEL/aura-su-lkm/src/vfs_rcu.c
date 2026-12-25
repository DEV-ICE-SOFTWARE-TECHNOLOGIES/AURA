/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * RCU double-buffered Opt-In VFS routing table & Zero-Touch /proc masking helpers.
 */
#include "vfs_rcu.h"

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#else
#include <errno.h>
#include <string.h>
#endif

static const char *const ALLOWED_TARGET_PREFIXES[] = {
	"/system/",
	"/vendor/",
	"/product/",
	"/system_ext/",
	"/odm/",
	"/apex/",
};

static const char *const ALLOWED_BACKING_PREFIXES[] = {
	"/data/adb/aura/",
	"/data/vendor_de/aura/",
};

static int has_prefix(const char *s, const char *p)
{
	return strncmp(s, p, strlen(p)) == 0;
}

static size_t bounded_len(const char *s, size_t max_len)
{
	size_t i = 0;
	while (i < max_len && s[i] != '\0')
		i++;
	return i;
}

static int validate_clean_abs_path(const char *path)
{
	const char *p;
	size_t len;

	if (!path || path[0] != '/')
		return -EINVAL;
	len = bounded_len(path, AURA_SU_MAX_PATH_LEN);
	if (len == 0 || len >= AURA_SU_MAX_PATH_LEN)
		return -EINVAL;

	for (p = path; *p != '\0'; p++) {
		unsigned char c = (unsigned char)*p;
		if (c < 0x20 || c == 0x7f || c == '\\')
			return -EINVAL;
		if (c == '/' && p[1] == '.' &&
		    (p[2] == '/' || p[2] == '\0' ||
		     (p[2] == '.' && (p[3] == '/' || p[3] == '\0'))))
			return -EINVAL;
	}
	return 0;
}

int aura_su_validate_target_path(const char *path)
{
	size_t i;
	if (validate_clean_abs_path(path) != 0)
		return -EINVAL;
	for (i = 0; i < sizeof(ALLOWED_TARGET_PREFIXES) / sizeof(ALLOWED_TARGET_PREFIXES[0]); i++) {
		if (has_prefix(path, ALLOWED_TARGET_PREFIXES[i]))
			return 0;
	}
	return -EINVAL;
}

int aura_su_validate_backing_path(const char *path)
{
	size_t i;
	if (validate_clean_abs_path(path) != 0)
		return -EINVAL;
	for (i = 0; i < sizeof(ALLOWED_BACKING_PREFIXES) / sizeof(ALLOWED_BACKING_PREFIXES[0]); i++) {
		if (has_prefix(path, ALLOWED_BACKING_PREFIXES[i]))
			return 0;
	}
	return -EINVAL;
}

int aura_su_validate_vfs_rule(const struct aura_su_vfs_rule *rule)
{
	if (!rule || rule->rule_id == 0)
		return -EINVAL;
	if (rule->op > AURA_SU_VFS_OP_WHITEOUT)
		return -EINVAL;
	if (rule->scope > AURA_SU_VFS_SCOPE_SLOT_B)
		return -EINVAL;
	if (rule->mode > 07777U)
		return -EINVAL;
	if (rule->target_uid_count > AURA_SU_MAX_TARGET_UID)
		return -EINVAL;
	if (aura_su_validate_target_path(rule->target_path) != 0)
		return -EINVAL;

	if (rule->op == AURA_SU_VFS_OP_WHITEOUT) {
		if (rule->backing_path[0] != '\0')
			return -EINVAL;
	} else {
		if (aura_su_validate_backing_path(rule->backing_path) != 0)
			return -EINVAL;
	}

	if (rule->scope == AURA_SU_VFS_SCOPE_APP_ALLOWLIST && rule->target_uid_count == 0)
		return -EINVAL;
	if (rule->scope != AURA_SU_VFS_SCOPE_APP_ALLOWLIST && rule->target_uid_count != 0)
		return -EINVAL;

	return 0;
}

static struct aura_su_vfs_table staging_tbl;
static struct aura_su_vfs_table active_buf_a;
static struct aura_su_vfs_table active_buf_b;
static int active_buf_idx;
static u32 stealth_flags = AURA_SU_STEALTH_MASK_CMDLINE |
			   AURA_SU_STEALTH_HIDE_MODULES |
			   AURA_SU_STEALTH_FILTER_MOUNTINFO;

#ifdef __KERNEL__
static DEFINE_SPINLOCK(vfs_write_lock);
static struct aura_su_vfs_table __rcu *active_tbl_ptr;
#else
static struct aura_su_vfs_table *active_tbl_ptr;
#endif

void aura_su_vfs_init(void)
{
	memset(&staging_tbl, 0, sizeof(staging_tbl));
	memset(&active_buf_a, 0, sizeof(active_buf_a));
	memset(&active_buf_b, 0, sizeof(active_buf_b));
	active_buf_idx = 0;
#ifdef __KERNEL__
	rcu_assign_pointer(active_tbl_ptr, &active_buf_a);
#else
	active_tbl_ptr = &active_buf_a;
#endif
}

void aura_su_vfs_exit(void)
{
#ifdef __KERNEL__
	unsigned long flags;
	spin_lock_irqsave(&vfs_write_lock, flags);
	rcu_assign_pointer(active_tbl_ptr, NULL);
	spin_unlock_irqrestore(&vfs_write_lock, flags);
	synchronize_rcu();
#else
	active_tbl_ptr = NULL;
#endif
}

int aura_su_vfs_stage_add(const struct aura_su_vfs_rule *rule)
{
	u32 i;
	int ret;
#ifdef __KERNEL__
	unsigned long flags;
#endif

	ret = aura_su_validate_vfs_rule(rule);
	if (ret != 0)
		return ret;

#ifdef __KERNEL__
	spin_lock_irqsave(&vfs_write_lock, flags);
#endif
	for (i = 0; i < staging_tbl.count; i++) {
		if (staging_tbl.rules[i].rule_id == rule->rule_id) {
			staging_tbl.rules[i] = *rule;
			goto out_ok;
		}
	}
	if (staging_tbl.count >= AURA_SU_MAX_VFS_RULES) {
#ifdef __KERNEL__
		spin_unlock_irqrestore(&vfs_write_lock, flags);
#endif
		return -ENOSPC;
	}
	staging_tbl.rules[staging_tbl.count++] = *rule;
out_ok:
#ifdef __KERNEL__
	spin_unlock_irqrestore(&vfs_write_lock, flags);
#endif
	return 0;
}

int aura_su_vfs_stage_del(u32 rule_id)
{
	u32 i;
	int found = -ENOENT;
#ifdef __KERNEL__
	unsigned long flags;
	spin_lock_irqsave(&vfs_write_lock, flags);
#endif
	for (i = 0; i < staging_tbl.count; i++) {
		if (staging_tbl.rules[i].rule_id == rule_id) {
			if (i + 1 < staging_tbl.count)
				staging_tbl.rules[i] = staging_tbl.rules[staging_tbl.count - 1];
			staging_tbl.count--;
			found = 0;
			break;
		}
	}
#ifdef __KERNEL__
	spin_unlock_irqrestore(&vfs_write_lock, flags);
#endif
	return found;
}

u32 aura_su_vfs_commit(void)
{
	struct aura_su_vfs_table *next;
	u32 count;
#ifdef __KERNEL__
	unsigned long flags;
	spin_lock_irqsave(&vfs_write_lock, flags);
#endif
	next = (active_buf_idx == 0) ? &active_buf_b : &active_buf_a;
	active_buf_idx ^= 1;
	*next = staging_tbl;
	count = next->count;
#ifdef __KERNEL__
	rcu_assign_pointer(active_tbl_ptr, next);
	spin_unlock_irqrestore(&vfs_write_lock, flags);
	synchronize_rcu();
#else
	active_tbl_ptr = next;
#endif
	return count;
}

u32 aura_su_vfs_active_count(void)
{
	u32 count = 0;
	struct aura_su_vfs_table *tbl;
#ifdef __KERNEL__
	rcu_read_lock();
	tbl = rcu_dereference(active_tbl_ptr);
	if (tbl)
		count = tbl->count;
	rcu_read_unlock();
#else
	tbl = active_tbl_ptr;
	if (tbl)
		count = tbl->count;
#endif
	return count;
}

static int uid_in_rule(const struct aura_su_vfs_rule *rule, u32 uid)
{
	u32 i;
	for (i = 0; i < rule->target_uid_count; i++) {
		if (rule->target_uids[i] == uid)
			return 1;
	}
	return 0;
}

int aura_su_vfs_resolve(u32 uid, int slot_id, const char *target_path,
			struct aura_su_vfs_rule *out_rule)
{
	struct aura_su_vfs_table *tbl;
	u32 i;
	int matched = 0;

	if (!target_path)
		return 0;

#ifdef __KERNEL__
	rcu_read_lock();
	tbl = rcu_dereference(active_tbl_ptr);
#else
	tbl = active_tbl_ptr;
#endif
	if (tbl) {
		for (i = 0; i < tbl->count; i++) {
			const struct aura_su_vfs_rule *r = &tbl->rules[i];
			if (strncmp(r->target_path, target_path, AURA_SU_MAX_PATH_LEN) != 0)
				continue;
			if (r->scope == AURA_SU_VFS_SCOPE_SLOT_A && slot_id != 0)
				continue;
			if (r->scope == AURA_SU_VFS_SCOPE_SLOT_B && slot_id != 1)
				continue;
			if (r->scope == AURA_SU_VFS_SCOPE_APP_ALLOWLIST && !uid_in_rule(r, uid))
				continue;
			if (out_rule)
				*out_rule = *r;
			matched = 1;
			break;
		}
	}
#ifdef __KERNEL__
	rcu_read_unlock();
#endif
	return matched;
}

void aura_su_stealth_set(u32 flags)
{
	stealth_flags = flags & 0x07U;
}

u32 aura_su_stealth_get(void)
{
	return stealth_flags;
}

int aura_su_should_hide_mountinfo_line(u32 uid, const char *line)
{
	if (uid < 10000U || !(stealth_flags & AURA_SU_STEALTH_FILTER_MOUNTINFO) || !line)
		return 0;
	if (strstr(line, "/data/adb/aura") || strstr(line, "/data/vendor_de/aura/vfs"))
		return 1;
	return 0;
}

int aura_su_should_hide_proc_module(u32 uid, const char *mod_name)
{
	if (uid < 10000U || !(stealth_flags & AURA_SU_STEALTH_HIDE_MODULES) || !mod_name)
		return 0;
	return strcmp(mod_name, "aura_su") == 0;
}
