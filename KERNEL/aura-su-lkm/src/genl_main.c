/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * AURA-SU Minimal GKI 2.0 Linux Kernel Module (aura_su.ko)
 *
 * Exposes exclusively the Generic Netlink family "aura_su_v1" (version 1):
 *   - zero /dev nodes
 *   - zero /proc UAPI files
 *   - zero global /system/bin/su
 *   - zero hardcoded throne_uid
 *   - Ed25519 challenge-verify handshake + (tgid, exe_inode, exe_dev, mnt_ns_inum) pinning
 */
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/math64.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/ns_common.h>
#include <linux/nsproxy.h>
#include <linux/random.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/version.h>
#include <linux/wait.h>
#include <net/genetlink.h>

#include "aura_su_uapi.h"
#include "ed25519.h"
#include "grants.h"
#include "hooks.h"
#include "prompts.h"
#include "vfs_rcu.h"

static char pubkey_hex[65] = "";
module_param_string(pubkey_hex, pubkey_hex, sizeof(pubkey_hex), 0400);
MODULE_PARM_DESC(pubkey_hex, "Pinned 32-byte Ed25519 public key (64 hex chars)");

static unsigned int boot_mode = AURA_SU_BOOT_LATE;
module_param(boot_mode, uint, 0400);
MODULE_PARM_DESC(boot_mode, "0=EarlyBoot, 1=LateLoad");

static unsigned int trust_mode = AURA_SU_TRUST_AURA_FULL;
module_param(trust_mode, uint, 0400);
MODULE_PARM_DESC(trust_mode, "0=GhostSession, 1=AuraVault, 2=AuraFull");

static char kmi_str[48] = "unknown";
module_param_string(kmi_str, kmi_str, sizeof(kmi_str), 0400);
MODULE_PARM_DESC(kmi_str, "GKI KMI release string");

static char daemon_path[AURA_SU_MAX_PATH_LEN] = "/data/adb/aura/bin/aura";
module_param_string(daemon_path, daemon_path, sizeof(daemon_path), 0400);
MODULE_PARM_DESC(daemon_path, "Absolute path to AURA daemon binary");

static char active_slot[8] = "_a";
module_param_string(active_slot, active_slot, sizeof(active_slot), 0400);
MODULE_PARM_DESC(active_slot, "Active A/B slot suffix (_a or _b)");

static unsigned int hooks_enable = 1;
module_param(hooks_enable, uint, 0400);
MODULE_PARM_DESC(hooks_enable, "0=UAPI-only (no kprobes), 1=enable active hooks");

static DEFINE_MUTEX(auth_lock);
static u8 pinned_pk[AURA_SU_ED25519_PK_LEN];
static bool pinned_pk_ready;

static u64 pending_session_id;
static u64 next_session_id = 1;
static u8 pending_nonce[AURA_SU_NONCE_LEN];
static unsigned long pending_deadline;
static bool pending_valid;

struct pinned_control_plane {
	bool active;
	pid_t tgid;
	unsigned long exe_ino;
	dev_t exe_dev;
	uintptr_t mnt_ns_id;
};

static struct pinned_control_plane control_plane;
static u32 prompt_event_portid;
static wait_queue_head_t prompt_wqs[AURA_SU_MAX_PENDING_PROMPTS];

static int hex_nibble(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return 10 + (c - 'a');
	if (c >= 'A' && c <= 'F')
		return 10 + (c - 'A');
	return -1;
}

static int parse_hex32(const char *hex, u8 out[32])
{
	size_t i;
	if (!hex || strnlen(hex, 65) != 64)
		return -EINVAL;
	for (i = 0; i < 32; i++) {
		int hi = hex_nibble(hex[i * 2]);
		int lo = hex_nibble(hex[i * 2 + 1]);
		if (hi < 0 || lo < 0)
			return -EINVAL;
		out[i] = (u8)((hi << 4) | lo);
	}
	return 0;
}

static int snapshot_current_caller(struct pinned_control_plane *out)
{
	struct mm_struct *mm;
	struct file *exe;
	struct inode *ino;

	memset(out, 0, sizeof(*out));
	out->tgid = current->tgid;

	mm = get_task_mm(current);
	if (!mm)
		return -EPERM;

	rcu_read_lock();
	exe = rcu_dereference(mm->exe_file);
	if (!exe) {
		rcu_read_unlock();
		mmput(mm);
		return -EPERM;
	}
	ino = file_inode(exe);
	out->exe_ino = ino->i_ino;
	out->exe_dev = ino->i_sb ? ino->i_sb->s_dev : 0;
	rcu_read_unlock();
	mmput(mm);

	task_lock(current);
	if (current->nsproxy && current->nsproxy->mnt_ns)
		out->mnt_ns_id = (uintptr_t)current->nsproxy->mnt_ns;
	task_unlock(current);

	out->active = true;
	return 0;
}

static bool caller_matches_pin(void)
{
	struct pinned_control_plane now;

	if (!control_plane.active)
		return false;
	if (snapshot_current_caller(&now) != 0)
		return false;
	return now.tgid == control_plane.tgid &&
	       now.exe_ino == control_plane.exe_ino &&
	       now.exe_dev == control_plane.exe_dev &&
	       now.mnt_ns_id == control_plane.mnt_ns_id;
}

static u64 now_boottime_sec(void)
{
	return div_u64(ktime_get_boot_fast_ns(), NSEC_PER_SEC);
}

static const struct nla_policy aura_su_policy[AURA_SU_ATTR_MAX + 1] = {
	[AURA_SU_ATTR_ABI_VERSION]   = { .type = NLA_U32 },
	[AURA_SU_ATTR_KMI]           = { .type = NLA_NUL_STRING, .len = 47 },
	[AURA_SU_ATTR_BOOT_MODE]     = { .type = NLA_U8 },
	[AURA_SU_ATTR_TRUST_MODE]    = { .type = NLA_U8 },
	[AURA_SU_ATTR_SESSION_ID]    = { .type = NLA_U64 },
	[AURA_SU_ATTR_NONCE]         = { .type = NLA_BINARY, .len = AURA_SU_NONCE_LEN },
	[AURA_SU_ATTR_PID]           = { .type = NLA_U32 },
	[AURA_SU_ATTR_BINARY_SHA256] = { .type = NLA_BINARY, .len = AURA_SU_SHA256_LEN },
	[AURA_SU_ATTR_SIGNATURE]     = { .type = NLA_BINARY, .len = AURA_SU_ED25519_SIG_LEN },
	[AURA_SU_ATTR_UID]           = { .type = NLA_U32 },
	[AURA_SU_ATTR_ROLES]         = { .type = NLA_U32 },
	[AURA_SU_ATTR_FLAGS]         = { .type = NLA_U32 },
	[AURA_SU_ATTR_TTL_SECS]      = { .type = NLA_U32 },
	[AURA_SU_ATTR_RULE_ID]       = { .type = NLA_U32 },
	[AURA_SU_ATTR_VFS_OP]        = { .type = NLA_U8 },
	[AURA_SU_ATTR_VFS_SCOPE]     = { .type = NLA_U8 },
	[AURA_SU_ATTR_TARGET_PATH]   = { .type = NLA_NUL_STRING, .len = AURA_SU_MAX_PATH_LEN - 1 },
	[AURA_SU_ATTR_BACKING_PATH]  = { .type = NLA_NUL_STRING, .len = AURA_SU_MAX_PATH_LEN - 1 },
	[AURA_SU_ATTR_TARGET_UIDS]   = { .type = NLA_BINARY, .len = AURA_SU_MAX_TARGET_UID * 4 },
	[AURA_SU_ATTR_SELINUX_CTX]   = { .type = NLA_NUL_STRING, .len = AURA_SU_MAX_CTX_LEN - 1 },
	[AURA_SU_ATTR_GID]           = { .type = NLA_U32 },
	[AURA_SU_ATTR_MODE]          = { .type = NLA_U32 },
	[AURA_SU_ATTR_FRP_ENABLED]   = { .type = NLA_U8 },
	[AURA_SU_ATTR_STEALTH_FLAGS] = { .type = NLA_U32 },
	[AURA_SU_ATTR_SEPOLICY_RULE] = { .type = NLA_NUL_STRING, .len = 255 },
	[AURA_SU_ATTR_REQUEST_ID]    = { .type = NLA_U64 },
	[AURA_SU_ATTR_PROMPT_MODE]   = { .type = NLA_U8 },
	[AURA_SU_ATTR_PROMPT_DECISION] = { .type = NLA_U8 },
	[AURA_SU_ATTR_COMM]          = { .type = NLA_NUL_STRING, .len = AURA_SU_COMM_LEN - 1 },
	[AURA_SU_ATTR_ARGV_PREVIEW]  = { .type = NLA_NUL_STRING, .len = AURA_SU_ARGV_PREVIEW_LEN - 1 },
	[AURA_SU_ATTR_ZERO_TOUCH_UIDS] = { .type = NLA_BINARY, .len = AURA_SU_MAX_ZERO_TOUCH_UIDS * 4 },
	[AURA_SU_ATTR_DENIED_UIDS]   = { .type = NLA_BINARY, .len = AURA_SU_MAX_DENIED_UIDS * 4 },
	[AURA_SU_ATTR_TIMEOUT_SECS]  = { .type = NLA_U32 },
};

static struct genl_family aura_su_genl_family;

static int send_simple_reply(struct genl_info *info, u8 cmd,
			     int (*fill)(struct sk_buff *, void *), void *ctx)
{
	struct sk_buff *msg;
	void *hdr;
	int ret;

	msg = genlmsg_new(NLMSG_GOODSIZE, GFP_KERNEL);
	if (!msg)
		return -ENOMEM;

	hdr = genlmsg_put_reply(msg, info, &aura_su_genl_family, 0, cmd);
	if (!hdr) {
		nlmsg_free(msg);
		return -EMSGSIZE;
	}

	ret = fill(msg, ctx);
	if (ret != 0) {
		genlmsg_cancel(msg, hdr);
		nlmsg_free(msg);
		return ret;
	}

	genlmsg_end(msg, hdr);
	return genlmsg_reply(msg, info);
}

static int fill_get_info(struct sk_buff *msg, void *ctx)
{
	bool authed = *(bool *)ctx;
	u64 now = now_boottime_sec();

	if (nla_put_u32(msg, AURA_SU_ATTR_ABI_VERSION, AURA_SU_UAPI_VERSION) ||
	    nla_put_string(msg, AURA_SU_ATTR_KMI, kmi_str) ||
	    nla_put_u8(msg, AURA_SU_ATTR_BOOT_MODE, (u8)boot_mode) ||
	    nla_put_u8(msg, AURA_SU_ATTR_TRUST_MODE, (u8)trust_mode) ||
	    nla_put_u8(msg, AURA_SU_ATTR_FRP_ENABLED, (u8)aura_su_frp_guard_get()) ||
	    nla_put_u32(msg, AURA_SU_ATTR_RULE_ID, aura_su_vfs_active_count()) ||
	    nla_put_u32(msg, AURA_SU_ATTR_UID, aura_su_grant_active_count(now)) ||
	    nla_put_u32(msg, AURA_SU_ATTR_FLAGS, authed ? 1U : 0U))
		return -EMSGSIZE;
	return 0;
}

static int cmd_get_info(struct sk_buff *skb, struct genl_info *info)
{
	bool authed;

	mutex_lock(&auth_lock);
	authed = caller_matches_pin();
	mutex_unlock(&auth_lock);
	return send_simple_reply(info, AURA_SU_CMD_GET_INFO, fill_get_info, &authed);
}

struct challenge_reply_ctx {
	u64 session_id;
	u8 nonce[AURA_SU_NONCE_LEN];
};

static int fill_challenge(struct sk_buff *msg, void *ctx)
{
	struct challenge_reply_ctx *c = ctx;

	if (nla_put_u64_64bit(msg, AURA_SU_ATTR_SESSION_ID, c->session_id,
			      AURA_SU_ATTR_UNSPEC) ||
	    nla_put(msg, AURA_SU_ATTR_NONCE, AURA_SU_NONCE_LEN, c->nonce) ||
	    nla_put_u32(msg, AURA_SU_ATTR_TTL_SECS, AURA_SU_NONCE_TTL_SECS))
		return -EMSGSIZE;
	return 0;
}

static int cmd_auth_challenge(struct sk_buff *skb, struct genl_info *info)
{
	struct challenge_reply_ctx ctx;

	if (!uid_eq(current_euid(), GLOBAL_ROOT_UID))
		return -EPERM;

	mutex_lock(&auth_lock);
	pending_session_id = next_session_id++;
	if (next_session_id == 0)
		next_session_id = 1;
	get_random_bytes(pending_nonce, AURA_SU_NONCE_LEN);
	pending_deadline = jiffies + msecs_to_jiffies(AURA_SU_NONCE_TTL_SECS * 1000U);
	pending_valid = true;

	ctx.session_id = pending_session_id;
	memcpy(ctx.nonce, pending_nonce, AURA_SU_NONCE_LEN);
	mutex_unlock(&auth_lock);

	return send_simple_reply(info, AURA_SU_CMD_AUTH_CHALLENGE, fill_challenge, &ctx);
}

static int cmd_auth_verify(struct sk_buff *skb, struct genl_info *info)
{
	u8 msg_buf[AURA_SU_AUTH_MSG_LEN];
	u64 sid;
	u32 pid;
	const u8 *bin_sha;
	const u8 *sig;
	int ret;

	if (!uid_eq(current_euid(), GLOBAL_ROOT_UID))
		return -EPERM;
	if (!info->attrs[AURA_SU_ATTR_SESSION_ID] ||
	    !info->attrs[AURA_SU_ATTR_PID] ||
	    !info->attrs[AURA_SU_ATTR_BINARY_SHA256] ||
	    !info->attrs[AURA_SU_ATTR_SIGNATURE])
		return -EINVAL;
	if (nla_len(info->attrs[AURA_SU_ATTR_BINARY_SHA256]) != AURA_SU_SHA256_LEN ||
	    nla_len(info->attrs[AURA_SU_ATTR_SIGNATURE]) != AURA_SU_ED25519_SIG_LEN)
		return -EINVAL;

	sid = nla_get_u64(info->attrs[AURA_SU_ATTR_SESSION_ID]);
	pid = nla_get_u32(info->attrs[AURA_SU_ATTR_PID]);
	bin_sha = nla_data(info->attrs[AURA_SU_ATTR_BINARY_SHA256]);
	sig = nla_data(info->attrs[AURA_SU_ATTR_SIGNATURE]);

	mutex_lock(&auth_lock);
	if (!pinned_pk_ready) {
		mutex_unlock(&auth_lock);
		return -ENOKEY;
	}
	if (!pending_valid || time_after(jiffies, pending_deadline)) {
		pending_valid = false;
		mutex_unlock(&auth_lock);
		return -ETIMEDOUT;
	}
	if (sid != pending_session_id) {
		mutex_unlock(&auth_lock);
		return -EINVAL;
	}

	aura_su_build_auth_msg(msg_buf, sid, pending_nonce, pid, bin_sha);
	pending_valid = false;

	ret = aura_su_ed25519_verify(sig, msg_buf, sizeof(msg_buf), pinned_pk);
	if (ret != 0) {
		mutex_unlock(&auth_lock);
		return -EPERM;
	}

	ret = snapshot_current_caller(&control_plane);
	if (ret == 0)
		aura_su_hooks_set_daemon_authed(1);
	mutex_unlock(&auth_lock);
	return ret;
}

static int require_pinned_daemon(void)
{
	bool ok;

	if (!uid_eq(current_euid(), GLOBAL_ROOT_UID))
		return -EPERM;
	mutex_lock(&auth_lock);
	ok = caller_matches_pin();
	mutex_unlock(&auth_lock);
	return ok ? 0 : -EPERM;
}

static int cmd_grant_uid(struct sk_buff *skb, struct genl_info *info)
{
	int ret = require_pinned_daemon();
	u32 uid, roles, flags, ttl;

	if (ret != 0)
		return ret;
	if (!info->attrs[AURA_SU_ATTR_UID] || !info->attrs[AURA_SU_ATTR_ROLES])
		return -EINVAL;

	uid = nla_get_u32(info->attrs[AURA_SU_ATTR_UID]);
	roles = nla_get_u32(info->attrs[AURA_SU_ATTR_ROLES]);
	flags = info->attrs[AURA_SU_ATTR_FLAGS] ? nla_get_u32(info->attrs[AURA_SU_ATTR_FLAGS]) : 0;
	ttl = info->attrs[AURA_SU_ATTR_TTL_SECS] ? nla_get_u32(info->attrs[AURA_SU_ATTR_TTL_SECS]) : 0;

	return aura_su_grant_set(uid, roles, flags, ttl, now_boottime_sec());
}

static int cmd_revoke_uid(struct sk_buff *skb, struct genl_info *info)
{
	int ret = require_pinned_daemon();

	if (ret != 0)
		return ret;
	if (!info->attrs[AURA_SU_ATTR_UID])
		return -EINVAL;
	return aura_su_grant_revoke(nla_get_u32(info->attrs[AURA_SU_ATTR_UID]));
}

static int cmd_vfs_rule_add(struct sk_buff *skb, struct genl_info *info)
{
	struct aura_su_vfs_rule *rule;
	int ret = require_pinned_daemon();

	if (ret != 0)
		return ret;
	if (!info->attrs[AURA_SU_ATTR_RULE_ID] ||
	    !info->attrs[AURA_SU_ATTR_VFS_OP] ||
	    !info->attrs[AURA_SU_ATTR_VFS_SCOPE] ||
	    !info->attrs[AURA_SU_ATTR_TARGET_PATH])
		return -EINVAL;

	rule = kzalloc(sizeof(*rule), GFP_KERNEL);
	if (!rule)
		return -ENOMEM;

	rule->rule_id = nla_get_u32(info->attrs[AURA_SU_ATTR_RULE_ID]);
	rule->op = nla_get_u8(info->attrs[AURA_SU_ATTR_VFS_OP]);
	rule->scope = nla_get_u8(info->attrs[AURA_SU_ATTR_VFS_SCOPE]);
	rule->uid = info->attrs[AURA_SU_ATTR_UID] ? nla_get_u32(info->attrs[AURA_SU_ATTR_UID]) : 0;
	rule->gid = info->attrs[AURA_SU_ATTR_GID] ? nla_get_u32(info->attrs[AURA_SU_ATTR_GID]) : 0;
	rule->mode = info->attrs[AURA_SU_ATTR_MODE] ? nla_get_u32(info->attrs[AURA_SU_ATTR_MODE]) : 0644U;
	strscpy(rule->target_path, nla_data(info->attrs[AURA_SU_ATTR_TARGET_PATH]),
		sizeof(rule->target_path));
	if (info->attrs[AURA_SU_ATTR_BACKING_PATH])
		strscpy(rule->backing_path, nla_data(info->attrs[AURA_SU_ATTR_BACKING_PATH]),
			sizeof(rule->backing_path));
	if (info->attrs[AURA_SU_ATTR_SELINUX_CTX])
		strscpy(rule->selinux_ctx, nla_data(info->attrs[AURA_SU_ATTR_SELINUX_CTX]),
			sizeof(rule->selinux_ctx));
	if (info->attrs[AURA_SU_ATTR_TARGET_UIDS]) {
		int blen = nla_len(info->attrs[AURA_SU_ATTR_TARGET_UIDS]);
		if (blen < 0 || (blen % 4) != 0 ||
		    (u32)(blen / 4) > AURA_SU_MAX_TARGET_UID) {
			kfree(rule);
			return -EINVAL;
		}
		rule->target_uid_count = (u32)(blen / 4);
		memcpy(rule->target_uids, nla_data(info->attrs[AURA_SU_ATTR_TARGET_UIDS]),
		       (size_t)blen);
	}

	ret = aura_su_vfs_stage_add(rule);
	kfree(rule);
	return ret;
}

static int cmd_vfs_rule_del(struct sk_buff *skb, struct genl_info *info)
{
	int ret = require_pinned_daemon();

	if (ret != 0)
		return ret;
	if (!info->attrs[AURA_SU_ATTR_RULE_ID])
		return -EINVAL;
	return aura_su_vfs_stage_del(nla_get_u32(info->attrs[AURA_SU_ATTR_RULE_ID]));
}

static int fill_u32_rule_count(struct sk_buff *msg, void *ctx)
{
	u32 count = *(u32 *)ctx;
	return nla_put_u32(msg, AURA_SU_ATTR_RULE_ID, count) ? -EMSGSIZE : 0;
}

static int cmd_vfs_commit(struct sk_buff *skb, struct genl_info *info)
{
	int ret = require_pinned_daemon();
	u32 count;

	if (ret != 0)
		return ret;
	count = aura_su_vfs_commit();
	aura_su_hooks_sync_vfs(count);
	return send_simple_reply(info, AURA_SU_CMD_VFS_COMMIT, fill_u32_rule_count, &count);
}

static int fill_frp_state(struct sk_buff *msg, void *ctx)
{
	u8 enabled = *(u8 *)ctx;

	if (nla_put_u8(msg, AURA_SU_ATTR_FRP_ENABLED, enabled) ||
	    nla_put_string(msg, AURA_SU_ATTR_TARGET_PATH, "frp"))
		return -EMSGSIZE;
	return 0;
}

static int cmd_frp_guard_set(struct sk_buff *skb, struct genl_info *info)
{
	int ret = require_pinned_daemon();
	u8 enabled;

	if (ret != 0)
		return ret;
	if (!info->attrs[AURA_SU_ATTR_FRP_ENABLED])
		return -EINVAL;
	enabled = nla_get_u8(info->attrs[AURA_SU_ATTR_FRP_ENABLED]) ? 1 : 0;
	aura_su_frp_guard_set(enabled);
	aura_su_hooks_sync_frp(enabled);
	return send_simple_reply(info, AURA_SU_CMD_FRP_GUARD_SET, fill_frp_state, &enabled);
}

static int cmd_stealth_config(struct sk_buff *skb, struct genl_info *info)
{
	int ret = require_pinned_daemon();

	if (ret != 0)
		return ret;
	if (!info->attrs[AURA_SU_ATTR_STEALTH_FLAGS])
		return -EINVAL;
	{
		u32 flags = nla_get_u32(info->attrs[AURA_SU_ATTR_STEALTH_FLAGS]);

		aura_su_stealth_set(flags);
		aura_su_hooks_sync_stealth(flags);
	}
	return 0;
}

static int cmd_sepolicy_patch(struct sk_buff *skb, struct genl_info *info)
{
	int ret = require_pinned_daemon();
	const char *rule;

	if (ret != 0)
		return ret;
	if (!info->attrs[AURA_SU_ATTR_SEPOLICY_RULE])
		return -EINVAL;
	rule = nla_data(info->attrs[AURA_SU_ATTR_SEPOLICY_RULE]);
	/* Never allow permissive rules. */
	if (strnstr(rule, "permissive", 255) || strnstr(rule, "PERMISSIVE", 255))
		return -EINVAL;
	return 0;
}

static int cmd_prompt_config(struct sk_buff *skb, struct genl_info *info)
{
	int ret = require_pinned_daemon();
	u8 mode = AURA_SU_PROMPT_MODE_STRICT;
	u32 timeout_secs = AURA_SU_PROMPT_DEFAULT_TIMEOUT_SECS;
	const u32 *zt_uids = NULL;
	u32 zt_count = 0;
	const u32 *den_uids = NULL;
	u32 den_count = 0;

	if (ret != 0)
		return ret;
	if (info->attrs[AURA_SU_ATTR_PROMPT_MODE])
		mode = nla_get_u8(info->attrs[AURA_SU_ATTR_PROMPT_MODE]);
	if (info->attrs[AURA_SU_ATTR_TIMEOUT_SECS])
		timeout_secs = nla_get_u32(info->attrs[AURA_SU_ATTR_TIMEOUT_SECS]);
	if (info->attrs[AURA_SU_ATTR_ZERO_TOUCH_UIDS]) {
		int blen = nla_len(info->attrs[AURA_SU_ATTR_ZERO_TOUCH_UIDS]);
		if (blen < 0 || (blen % 4) != 0)
			return -EINVAL;
		zt_uids = nla_data(info->attrs[AURA_SU_ATTR_ZERO_TOUCH_UIDS]);
		zt_count = (u32)(blen / 4);
	}
	if (info->attrs[AURA_SU_ATTR_DENIED_UIDS]) {
		int blen = nla_len(info->attrs[AURA_SU_ATTR_DENIED_UIDS]);
		if (blen < 0 || (blen % 4) != 0)
			return -EINVAL;
		den_uids = nla_data(info->attrs[AURA_SU_ATTR_DENIED_UIDS]);
		den_count = (u32)(blen / 4);
	}
	aura_su_prompt_config_set(mode, timeout_secs, zt_uids, zt_count, den_uids, den_count);
	return 0;
}

static int cmd_prompt_subscribe(struct sk_buff *skb, struct genl_info *info)
{
	int ret = require_pinned_daemon();

	if (ret != 0)
		return ret;
	mutex_lock(&auth_lock);
	prompt_event_portid = info->snd_portid;
	mutex_unlock(&auth_lock);
	return 0;
}

static int cmd_prompt_decision(struct sk_buff *skb, struct genl_info *info)
{
	int ret = require_pinned_daemon();
	u64 rid;
	u8 decision;
	u32 roles = 0, flags = 0, ttl = 0;
	int slot_idx = -1;

	if (ret != 0)
		return ret;
	if (!info->attrs[AURA_SU_ATTR_REQUEST_ID] ||
	    !info->attrs[AURA_SU_ATTR_PROMPT_DECISION])
		return -EINVAL;
	rid = nla_get_u64(info->attrs[AURA_SU_ATTR_REQUEST_ID]);
	decision = nla_get_u8(info->attrs[AURA_SU_ATTR_PROMPT_DECISION]);
	if (info->attrs[AURA_SU_ATTR_ROLES])
		roles = nla_get_u32(info->attrs[AURA_SU_ATTR_ROLES]);
	if (info->attrs[AURA_SU_ATTR_FLAGS])
		flags = nla_get_u32(info->attrs[AURA_SU_ATTR_FLAGS]);
	if (info->attrs[AURA_SU_ATTR_TTL_SECS])
		ttl = nla_get_u32(info->attrs[AURA_SU_ATTR_TTL_SECS]);

	ret = aura_su_prompt_decide(rid, decision, roles, flags, ttl,
				    now_boottime_sec(), &slot_idx);
	if (ret == 0 && slot_idx >= 0 && slot_idx < (int)AURA_SU_MAX_PENDING_PROMPTS)
		wake_up_interruptible(&prompt_wqs[slot_idx]);
	return ret;
}

struct prompt_reply_ctx {
	u64 request_id;
	u8  decision;
	u32 roles;
	u32 flags;
	u32 ttl_secs;
};

static int fill_prompt_decision_reply(struct sk_buff *msg, void *ctx)
{
	struct prompt_reply_ctx *c = ctx;

	if (nla_put_u64_64bit(msg, AURA_SU_ATTR_REQUEST_ID, c->request_id,
			      AURA_SU_ATTR_UNSPEC) ||
	    nla_put_u8(msg, AURA_SU_ATTR_PROMPT_DECISION, c->decision) ||
	    nla_put_u32(msg, AURA_SU_ATTR_ROLES, c->roles) ||
	    nla_put_u32(msg, AURA_SU_ATTR_FLAGS, c->flags) ||
	    nla_put_u32(msg, AURA_SU_ATTR_TTL_SECS, c->ttl_secs))
		return -EMSGSIZE;
	return 0;
}

static int emit_prompt_request_event(u32 portid, u64 rid, u32 uid, u32 pid,
				     const char *comm, const char *argv_preview)
{
	struct sk_buff *ev;
	void *hdr;

	if (portid == 0)
		return -ENOTCONN;
	ev = genlmsg_new(NLMSG_GOODSIZE, GFP_KERNEL);
	if (!ev)
		return -ENOMEM;
	hdr = genlmsg_put(ev, 0, 0, &aura_su_genl_family, 0,
			  AURA_SU_EVT_SU_PROMPT_REQUEST);
	if (!hdr) {
		nlmsg_free(ev);
		return -EMSGSIZE;
	}
	if (nla_put_u64_64bit(ev, AURA_SU_ATTR_REQUEST_ID, rid,
			      AURA_SU_ATTR_UNSPEC) ||
	    nla_put_u32(ev, AURA_SU_ATTR_UID, uid) ||
	    nla_put_u32(ev, AURA_SU_ATTR_PID, pid) ||
	    nla_put_string(ev, AURA_SU_ATTR_COMM, comm ? comm : "") ||
	    nla_put_string(ev, AURA_SU_ATTR_ARGV_PREVIEW, argv_preview ? argv_preview : "")) {
		genlmsg_cancel(ev, hdr);
		nlmsg_free(ev);
		return -EMSGSIZE;
	}
	genlmsg_end(ev, hdr);
	return genlmsg_unicast(&init_net, ev, portid);
}

static int cmd_prompt_wait(struct sk_buff *skb, struct genl_info *info)
{
	struct aura_su_grant g;
	struct aura_su_prompt_slot slot_res;
	struct prompt_reply_ctx reply;
	const char *comm = "";
	const char *argv_preview = "";
	u32 ruid, pid, portid, timeout_secs;
	u64 rid = 0;
	int slot_idx = -1;
	int ret;
	long wrc;

	if (!uid_eq(current_euid(), GLOBAL_ROOT_UID))
		return -EPERM;
	ruid = from_kuid_munged(&init_user_ns, current_uid());
	if (ruid == 0)
		return -EINVAL;

	/* Fast-path if already granted. */
	if (aura_su_grant_lookup(ruid, now_boottime_sec(), &g)) {
		reply.request_id = 0;
		reply.decision = (g.roles & AURA_SU_ROLE_FULL_ROOT)
			? AURA_SU_DECISION_ALLOW_FULL
			: AURA_SU_DECISION_ALLOW_SCOPED;
		reply.roles = g.roles;
		reply.flags = g.flags;
		reply.ttl_secs = g.ttl_secs;
		return send_simple_reply(info, AURA_SU_CMD_PROMPT_WAIT,
					 fill_prompt_decision_reply, &reply);
	}

	if (!aura_su_prompt_uid_eligible(ruid))
		return -EACCES;

	mutex_lock(&auth_lock);
	portid = prompt_event_portid;
	mutex_unlock(&auth_lock);
	if (portid == 0)
		return -EACCES;

	pid = (u32)current->tgid;
	if (info->attrs[AURA_SU_ATTR_COMM])
		comm = nla_data(info->attrs[AURA_SU_ATTR_COMM]);
	if (info->attrs[AURA_SU_ATTR_ARGV_PREVIEW])
		argv_preview = nla_data(info->attrs[AURA_SU_ATTR_ARGV_PREVIEW]);

	ret = aura_su_prompt_enqueue(ruid, pid, comm, argv_preview, &rid, &slot_idx);
	if (ret != 0)
		return ret;

	ret = emit_prompt_request_event(portid, rid, ruid, pid, comm, argv_preview);
	if (ret != 0) {
		aura_su_prompt_timeout_slot(rid, NULL);
		return -EACCES;
	}

	timeout_secs = aura_su_prompt_timeout_get();
	wrc = wait_event_interruptible_timeout(
		prompt_wqs[slot_idx],
		!aura_su_prompt_is_pending(rid),
		msecs_to_jiffies(timeout_secs * 1000U));

	memset(&slot_res, 0, sizeof(slot_res));
	if (wrc <= 0)
		aura_su_prompt_timeout_slot(rid, &slot_res);
	else
		(void)aura_su_prompt_take_result(rid, &slot_res);

	reply.request_id = rid;
	reply.decision = slot_res.decision;
	reply.roles = slot_res.roles;
	reply.flags = slot_res.flags;
	reply.ttl_secs = slot_res.ttl_secs;
	return send_simple_reply(info, AURA_SU_CMD_PROMPT_WAIT,
				 fill_prompt_decision_reply, &reply);
}

static const struct genl_small_ops aura_su_ops[] = {
	{ .cmd = AURA_SU_CMD_GET_INFO,         .validate = GENL_DONT_VALIDATE_STRICT, .doit = cmd_get_info },
	{ .cmd = AURA_SU_CMD_AUTH_CHALLENGE,   .validate = GENL_DONT_VALIDATE_STRICT, .doit = cmd_auth_challenge },
	{ .cmd = AURA_SU_CMD_AUTH_VERIFY,      .validate = GENL_DONT_VALIDATE_STRICT, .doit = cmd_auth_verify },
	{ .cmd = AURA_SU_CMD_GRANT_UID,        .validate = GENL_DONT_VALIDATE_STRICT, .doit = cmd_grant_uid },
	{ .cmd = AURA_SU_CMD_REVOKE_UID,       .validate = GENL_DONT_VALIDATE_STRICT, .doit = cmd_revoke_uid },
	{ .cmd = AURA_SU_CMD_PROMPT_CONFIG,    .validate = GENL_DONT_VALIDATE_STRICT, .doit = cmd_prompt_config },
	{ .cmd = AURA_SU_CMD_PROMPT_DECISION,  .validate = GENL_DONT_VALIDATE_STRICT, .doit = cmd_prompt_decision },
	{ .cmd = AURA_SU_CMD_PROMPT_SUBSCRIBE, .validate = GENL_DONT_VALIDATE_STRICT, .doit = cmd_prompt_subscribe },
	{ .cmd = AURA_SU_CMD_PROMPT_WAIT,      .validate = GENL_DONT_VALIDATE_STRICT, .doit = cmd_prompt_wait },
	{ .cmd = AURA_SU_CMD_VFS_RULE_ADD,     .validate = GENL_DONT_VALIDATE_STRICT, .doit = cmd_vfs_rule_add },
	{ .cmd = AURA_SU_CMD_VFS_RULE_DEL,     .validate = GENL_DONT_VALIDATE_STRICT, .doit = cmd_vfs_rule_del },
	{ .cmd = AURA_SU_CMD_VFS_COMMIT,       .validate = GENL_DONT_VALIDATE_STRICT, .doit = cmd_vfs_commit },
	{ .cmd = AURA_SU_CMD_FRP_GUARD_SET,    .validate = GENL_DONT_VALIDATE_STRICT, .doit = cmd_frp_guard_set },
	{ .cmd = AURA_SU_CMD_STEALTH_CONFIG,   .validate = GENL_DONT_VALIDATE_STRICT, .doit = cmd_stealth_config },
	{ .cmd = AURA_SU_CMD_SEPOLICY_PATCH,   .validate = GENL_DONT_VALIDATE_STRICT, .doit = cmd_sepolicy_patch },
};

static struct genl_family aura_su_genl_family = {
	.name = AURA_SU_GENL_FAMILY,
	.version = AURA_SU_UAPI_VERSION,
	.maxattr = AURA_SU_ATTR_MAX,
	.policy = aura_su_policy,
	.module = THIS_MODULE,
	.parallel_ops = true,
	.small_ops = aura_su_ops,
	.n_small_ops = ARRAY_SIZE(aura_su_ops),
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	.resv_start_op = AURA_SU_EVT_SU_PROMPT_REQUEST + 1,
#endif
};

static int __init aura_su_init(void)
{
	int ret;
	int i;

	aura_su_vfs_init();
	aura_su_grants_init();
	aura_su_prompts_init();
	for (i = 0; i < (int)AURA_SU_MAX_PENDING_PROMPTS; i++)
		init_waitqueue_head(&prompt_wqs[i]);
	if (trust_mode == AURA_SU_TRUST_AURA_VAULT)
		aura_su_frp_guard_set(1);

	if (pubkey_hex[0] != '\0') {
		if (parse_hex32(pubkey_hex, pinned_pk) == 0)
			pinned_pk_ready = true;
		else
			pr_warn("aura_su: invalid pubkey_hex parameter; auth disabled\n");
	}

	ret = genl_register_family(&aura_su_genl_family);
	if (ret != 0) {
		aura_su_vfs_exit();
		return ret;
	}

	if (hooks_enable)
		aura_su_hooks_init(boot_mode, daemon_path, active_slot);

	pr_info("aura_su: registered Generic Netlink family %s v%u (mode=%u, trust=%u, slot=%s, hooks=%u)\n",
		AURA_SU_GENL_FAMILY, AURA_SU_UAPI_VERSION, boot_mode, trust_mode, active_slot,
		hooks_enable);
	return 0;
}

static void __exit aura_su_exit(void)
{
	aura_su_hooks_exit();
	genl_unregister_family(&aura_su_genl_family);
	aura_su_vfs_exit();
	pr_info("aura_su: unloaded\n");
}

module_init(aura_su_init);
module_exit(aura_su_exit);

MODULE_LICENSE("GPL v2");
MODULE_AUTHOR("DEV-ICE SOFTWARE TECHNOLOGIES");
MODULE_DESCRIPTION("AURA-SU minimal GKI 2.0 Zero-Touch root UAPI module");
MODULE_VERSION("1.0");
