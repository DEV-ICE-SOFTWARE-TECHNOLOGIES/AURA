/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * AURA-SU active GKI 2.0 (android14-6.1+) kernel hooks:
 *   1. One-shot call_usermodehelper launcher for `aurad` as uid=0 / u:r:kernel:s0
 *   2. On-demand exec credential elevation strictly for granted UIDs (zero global /system/bin/su)
 *   3. Zero-Touch RCU VFS path redirect via getname_flags kretprobe
 *   4. FRP/persistent block write guard via submit_bio kprobe
 *
 * Copyright (C) 2026 DEV-ICE SOFTWARE TECHNOLOGIES
 */
#include "hooks.h"
#include "grants.h"
#include "prompts.h"
#include "vfs_rcu.h"

#ifdef __KERNEL__
#include <linux/atomic.h>
#include <linux/binfmts.h>
#include <linux/bitops.h>
#include <linux/bio.h>
#include <linux/blk_types.h>
#include <linux/blkdev.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/kmod.h>
#include <linux/kprobes.h>
#include <linux/ktime.h>
#include <linux/lsm_hooks.h>
#include <linux/math64.h>
#include <linux/mutex.h>
#include <linux/ptrace.h>
#include <linux/rcupdate.h>
#include <linux/sched/task.h>
#include <linux/string.h>
#include <linux/uidgid.h>
#include <linux/umh.h>
#include <linux/version.h>
#include <linux/workqueue.h>
#ifdef AURA_SU_HAS_SELINUX_HEADERS
#include "avc_ss.h"
#include "avtab.h"
#include "constraint.h"
#include "objsec.h"
#include "policydb.h"
#include "security.h"
#include "services.h"
#endif
#else
#include <string.h>
#endif

static int aura_su_ends_with(const char *str, const char *suffix)
{
	size_t slen, suflen;

	if (!str || !suffix)
		return 0;
	slen = strlen(str);
	suflen = strlen(suffix);
	if (suflen > slen)
		return 0;
	return strcmp(str + (slen - suflen), suffix) == 0;
}

static int aura_su_starts_with(const char *str, const char *prefix)
{
	size_t plen;

	if (!str || !prefix)
		return 0;
	plen = strlen(prefix);
	return strncmp(str, prefix, plen) == 0;
}

int aura_su_hooks_should_spawn_daemon(const char *exec_path, int already_spawned)
{
	if (already_spawned || !exec_path)
		return 0;
	return strcmp(exec_path, "/system/bin/bootstat") == 0 ||
	       strcmp(exec_path, "/apex/com.android.adbd/bin/adbd") == 0 ||
	       strcmp(exec_path, "/system/bin/adbd") == 0 ||
	       strcmp(exec_path, "/system/bin/app_process64") == 0 ||
	       strcmp(exec_path, "/system/bin/sh") == 0;
}

int aura_su_hooks_should_elevate_exec(u32 uid, const char *exec_path,
				      const char *daemon_path, u64 now_sec)
{
	struct aura_su_grant g;

	if (!exec_path)
		return 0;
	if (!aura_su_grant_lookup(uid, now_sec, &g))
		return 0;
	if ((g.roles & AURA_SU_ROLE_FULL_ROOT) == 0)
		return 0;
	if (daemon_path && daemon_path[0] != '\0' && strcmp(exec_path, daemon_path) == 0)
		return 1;
	if (strcmp(exec_path, "/data/adb/aura/bin/aura") == 0 ||
	    strcmp(exec_path, "/data/local/tmp/aura") == 0)
		return 1;
	if ((g.flags & AURA_SU_FLAG_EXPOSE_LEGACY_SU_SHIM) != 0 &&
	    aura_su_ends_with(exec_path, "/su"))
		return 1;
	return 0;
}

static int aura_su_is_legacy_su_path(const char *path)
{
	if (!path || path[0] != '/' || path[1] != 's')
		return 0;
	return strcmp(path, "/system/bin/su") == 0 ||
	       strcmp(path, "/system/xbin/su") == 0 ||
	       strcmp(path, "/sbin/su") == 0;
}

int aura_su_hooks_should_expose_su_path(u32 uid, const char *path, u64 now_sec)
{
	struct aura_su_grant g;

	if (!aura_su_is_legacy_su_path(path))
		return 0;
	if (aura_su_grant_lookup(uid, now_sec, &g)) {
		return (g.roles & AURA_SU_ROLE_FULL_ROOT) != 0 &&
		       (g.flags & AURA_SU_FLAG_EXPOSE_LEGACY_SU_SHIM) != 0;
	}
	return aura_su_prompt_uid_eligible(uid);
}

int aura_su_hooks_should_prompt_exec(u32 uid, const char *exec_path,
				     u64 now_sec, int daemon_authed)
{
	struct aura_su_grant g;

	if (!daemon_authed || !exec_path)
		return 0;
	if (!aura_su_is_legacy_su_path(exec_path) && !aura_su_ends_with(exec_path, "/su"))
		return 0;
	if (aura_su_grant_lookup(uid, now_sec, &g))
		return 0;
	return aura_su_prompt_uid_eligible(uid);
}

int aura_su_hooks_should_hide_path(u32 uid, const char *path)
{
	if (uid < 10000U || !path)
		return 0;
	if (path[0] != '/' || (path[1] != 's' && path[1] != 'd'))
		return 0;
	if (!(aura_su_stealth_get() & AURA_SU_STEALTH_HIDE_MODULES))
		return 0;
	if (strcmp(path, "/sys/module/aura_su") == 0 ||
	    aura_su_starts_with(path, "/sys/module/aura_su/"))
		return 1;
	if (strcmp(path, "/data/adb/aura") == 0 ||
	    aura_su_starts_with(path, "/data/adb/aura/"))
		return 1;
	return 0;
}

int aura_su_hooks_path_is_system_target(const char *path)
{
	if (!path)
		return 0;
	return aura_su_starts_with(path, "/system/") ||
	       aura_su_starts_with(path, "/vendor/") ||
	       aura_su_starts_with(path, "/product/") ||
	       aura_su_starts_with(path, "/system_ext/") ||
	       aura_su_starts_with(path, "/odm/") ||
	       aura_su_starts_with(path, "/apex/");
}

int aura_su_hooks_parse_slot_id(const char *slot_str)
{
	if (!slot_str)
		return 0;
	if (strcmp(slot_str, "b") == 0 || strcmp(slot_str, "_b") == 0 ||
	    strcmp(slot_str, "B") == 0 || strcmp(slot_str, "_B") == 0)
		return 1;
	return 0;
}

#ifdef __KERNEL__

typedef unsigned long (*aura_kallsyms_lookup_t)(const char *name);
typedef int (*aura_commit_creds_t)(struct cred *new);
typedef struct subprocess_info *(*aura_umh_setup_t)(
	const char *path, char **argv, char **envp, gfp_t gfp_mask,
	int (*init)(struct subprocess_info *info, struct cred *new),
	void (*cleanup)(struct subprocess_info *), void *data);
typedef int (*aura_umh_exec_t)(struct subprocess_info *info, int wait);

#define AURA_SU_MAX_SPAWN_ATTEMPTS 64

static DEFINE_MUTEX(hooks_reg_lock);
static aura_commit_creds_t fn_commit_creds;
static aura_umh_setup_t fn_umh_setup;
static aura_umh_exec_t fn_umh_exec;

#ifdef AURA_SU_HAS_SELINUX_HEADERS
typedef void *(*aura_symtab_search_t)(struct symtab *s, const char *name);
typedef typeof(&ebitmap_set_bit) aura_ebitmap_set_bit_t;
typedef int (*aura_secctx_to_secid_t)(const char *secdata, u32 seclen, u32 *secid);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
typedef int (*aura_avc_ss_reset_t)(u32 seqno);
#else
typedef int (*aura_avc_ss_reset_t)(struct selinux_avc *avc, u32 seqno);
#endif
typedef struct avtab_node *(*aura_avtab_search_node_t)(struct avtab *h,
						      const struct avtab_key *key);
typedef struct avtab_node *(*aura_avtab_insert_nonunique_t)(struct avtab *h,
							    const struct avtab_key *key,
							    const struct avtab_datum *datum);

static aura_symtab_search_t fn_symtab_search;
static aura_ebitmap_set_bit_t fn_ebitmap_set_bit;
static aura_secctx_to_secid_t fn_secctx_to_secid;
static aura_avc_ss_reset_t fn_avc_ss_reset;
static aura_avtab_search_node_t fn_avtab_search_node;
static aura_avtab_insert_nonunique_t fn_avtab_insert_nonunique;
static struct selinux_state *g_selinux_state;
static struct lsm_blob_sizes *g_selinux_blob_sizes;
static atomic_t g_su_policy_patched = ATOMIC_INIT(0);
static atomic_t g_su_sid = ATOMIC_INIT(0);
static int kp_selinux_commit_registered;
#endif

static char g_daemon_path[AURA_SU_MAX_PATH_LEN] = "/data/adb/aura/bin/aura";
static atomic_t g_active_slot_id = ATOMIC_INIT(0);
static atomic_t g_daemon_authed = ATOMIC_INIT(0);
static atomic_t g_daemon_spawned = ATOMIC_INIT(0);
static atomic_t g_daemon_spawning = ATOMIC_INIT(0);
static atomic_t g_daemon_attempts = ATOMIC_INIT(0);
static unsigned long g_last_spawn_jiffies;
static unsigned int g_boot_mode = AURA_SU_BOOT_LATE;
static unsigned long *g_tainted_mask;

static int kp_exec_registered;
static int kp_do_execveat_registered;
static int kp_filename_lookup_registered;
static int kp_do_filp_open_registered;
static int krp_getname_registered;
static int kp_bio_registered;

static u64 hooks_now_sec(void)
{
	return div_u64(ktime_get_boot_fast_ns(), NSEC_PER_SEC);
}

static unsigned long resolve_kallsyms_lookup_name(void)
{
	struct kprobe kp;
	unsigned long addr;

	memset(&kp, 0, sizeof(kp));
	kp.symbol_name = "kallsyms_lookup_name";
	if (register_kprobe(&kp) != 0)
		return 0;
	addr = (unsigned long)kp.addr;
	unregister_kprobe(&kp);
	return addr;
}

#ifdef AURA_SU_HAS_SELINUX_HEADERS
static u32 aura_su_lookup_perm_bit(struct class_datum *cd, const char *perm_name)
{
	struct perm_datum *pd;

	if (!cd || !perm_name || !fn_symtab_search)
		return 0;
	pd = fn_symtab_search(&cd->permissions, perm_name);
	if (!pd && cd->comdatum)
		pd = fn_symtab_search(&cd->comdatum->permissions, perm_name);
	if (!pd || pd->value == 0 || pd->value > 32)
		return 0;
	return 1U << (pd->value - 1U);
}

static int aura_su_avtab_allow_domains(struct policydb *p,
				       const char *const *domains, size_t ndomains,
				       u32 dst_type, const char *class_name,
				       const char *const *perms, size_t nperms)
{
	struct class_datum *cd;
	u32 perm_mask = 0;
	size_t i;
	int patched = 0;

	cd = fn_symtab_search(&p->p_classes, class_name);
	if (!cd || cd->value == 0)
		return 0;
	for (i = 0; i < nperms; i++)
		perm_mask |= aura_su_lookup_perm_bit(cd, perms[i]);
	if (perm_mask == 0)
		return 0;

	for (i = 0; i < ndomains; i++) {
		struct type_datum *td_src = fn_symtab_search(&p->p_types, domains[i]);
		struct avtab_key key;
		struct avtab_node *node;

		if (!td_src || td_src->value == 0)
			continue;
		key.source_type = (u16)td_src->value;
		key.target_type = (u16)dst_type;
		key.target_class = (u16)cd->value;
		key.specified = AVTAB_ALLOWED;

		node = fn_avtab_search_node(&p->te_avtab, &key);
		if (node) {
			node->datum.u.data |= perm_mask;
			patched++;
		} else {
			struct avtab_datum datum;

			datum.u.data = perm_mask;
			if (fn_avtab_insert_nonunique(&p->te_avtab, &key, &datum))
				patched++;
		}
	}
	return patched;
}

static void aura_su_add_type_attr(struct policydb *p, u32 type_val, const char *attr_name)
{
	struct type_datum *td_attr;

	td_attr = fn_symtab_search(&p->p_types, attr_name);
	if (p->type_attr_map_array && td_attr && td_attr->attribute &&
	    td_attr->value >= 1 && type_val >= 1 && type_val <= p->p_types.nprim) {
		(void)fn_ebitmap_set_bit(&p->type_attr_map_array[type_val - 1],
					 td_attr->value - 1, 1);
	}
}

static int aura_su_patch_connectto_mls(struct policydb *p, u32 su_type)
{
	struct class_datum *cd = fn_symtab_search(&p->p_classes, "unix_stream_socket");
	struct constraint_node *cn;
	u32 connectto_bit = aura_su_lookup_perm_bit(cd, "connectto");
	int patched = 0;

	if (!cd || !connectto_bit || su_type == 0)
		return 0;
	for (cn = cd->constraints; cn; cn = cn->next) {
		struct constraint_expr *e;

		if ((cn->permissions & connectto_bit) == 0)
			continue;
		for (e = cn->expr; e; e = e->next) {
			if (e->expr_type == CEXPR_NAMES &&
			    e->attr == (CEXPR_TYPE | CEXPR_TARGET) &&
			    e->op == CEXPR_EQ) {
				if (fn_ebitmap_set_bit(&e->names, su_type - 1, 1) == 0)
					patched++;
			}
		}
	}
	return patched;
}

static int aura_su_patch_policy_trigger_socket(struct selinux_policy *policy, u32 su_type)
{
	static const char *const app_domains[] = {
		"untrusted_app_all",
		"untrusted_app",
		"untrusted_app_29",
		"untrusted_app_30",
		"untrusted_app_32",
		"untrusted_app_34",
		"priv_app",
		"system_app",
	};
	static const char *const app_sock_perms[] = {
		"connectto",
		"read",
		"write",
		"getattr",
		"getopt",
	};
	static const char *const sys_domains[] = {
		"system_server",
		"surfaceflinger",
		"servicemanager",
		"audioserver",
		"mediaserver",
		"hal_graphics_composer_default",
		"hal_graphics_allocator_default",
		"hal_audio_default",
		"hal_vibrator_default",
		"hal_power_default",
	};
	static const char *const fd_perms[] = { "use" };
	static const char *const binder_perms[] = { "call", "transfer" };
	static const char *const fifo_perms[] = { "read", "write", "getattr", "ioctl" };
	static const char *const sys_sock_perms[] = { "read", "write", "getattr", "getopt" };
	static const char *const sm_domain[] = { "servicemanager" };
	static const char *const dir_perms[] = { "search" };
	static const char *const file_perms[] = { "read", "open", "getattr" };
	static const char *const proc_perms[] = { "getattr" };
	struct policydb *p = &policy->policydb;
	int patched = 0;

	if (!fn_symtab_search || !fn_ebitmap_set_bit ||
	    !fn_avtab_search_node || !fn_avtab_insert_nonunique)
		return -ENOSYS;

	/* Allow MLS-categorized app & system domains to interact with u:r:su:s0. */
	aura_su_add_type_attr(p, su_type, "mlstrustedobject");
	aura_su_add_type_attr(p, su_type, "mlstrustedsubject");

	patched += aura_su_avtab_allow_domains(p, app_domains, ARRAY_SIZE(app_domains),
					       su_type, "unix_stream_socket",
					       app_sock_perms, ARRAY_SIZE(app_sock_perms));
	patched += aura_su_avtab_allow_domains(p, sys_domains, ARRAY_SIZE(sys_domains),
					       su_type, "fd",
					       fd_perms, ARRAY_SIZE(fd_perms));
	patched += aura_su_avtab_allow_domains(p, sys_domains, ARRAY_SIZE(sys_domains),
					       su_type, "binder",
					       binder_perms, ARRAY_SIZE(binder_perms));
	patched += aura_su_avtab_allow_domains(p, sys_domains, ARRAY_SIZE(sys_domains),
					       su_type, "fifo_file",
					       fifo_perms, ARRAY_SIZE(fifo_perms));
	patched += aura_su_avtab_allow_domains(p, sys_domains, ARRAY_SIZE(sys_domains),
					       su_type, "unix_stream_socket",
					       sys_sock_perms, ARRAY_SIZE(sys_sock_perms));
	patched += aura_su_avtab_allow_domains(p, sm_domain, ARRAY_SIZE(sm_domain),
					       su_type, "dir",
					       dir_perms, ARRAY_SIZE(dir_perms));
	patched += aura_su_avtab_allow_domains(p, sm_domain, ARRAY_SIZE(sm_domain),
					       su_type, "file",
					       file_perms, ARRAY_SIZE(file_perms));
	patched += aura_su_avtab_allow_domains(p, sm_domain, ARRAY_SIZE(sm_domain),
					       su_type, "process",
					       proc_perms, ARRAY_SIZE(proc_perms));
	patched += aura_su_patch_connectto_mls(p, su_type);
	return patched;
}

static int aura_su_patch_policy_su_permissive(struct selinux_policy *policy)
{
	struct type_datum *td;
	int rc;
	int sock_rc;

	if (!policy || !fn_symtab_search || !fn_ebitmap_set_bit)
		return -ENOSYS;
	td = fn_symtab_search(&policy->policydb.p_types, "su");
	if (!td || td->value == 0)
		return -ENOENT;
	rc = fn_ebitmap_set_bit(&policy->policydb.permissive_map, td->value, 1);
	if (rc == 0) {
		sock_rc = aura_su_patch_policy_trigger_socket(policy, td->value);
		pr_info("aura_su: trigger socket allow rule patched %d domain(s)\n", sock_rc);
	}
	return rc;
}

static int kp_selinux_commit_pre(struct kprobe *p, struct pt_regs *regs)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
	struct selinux_load_state *load_state = (struct selinux_load_state *)regs->regs[0];
#else
	struct selinux_load_state *load_state = (struct selinux_load_state *)regs->regs[1];
#endif
	int rc;

	if (!load_state || !load_state->policy)
		return 0;
	rc = aura_su_patch_policy_su_permissive(load_state->policy);
	if (rc == 0) {
		atomic_set(&g_su_policy_patched, 1);
		atomic_set(&g_su_sid, 0);
		pr_info("aura_su: patched su type permissive in policydb\n");
	} else {
		pr_warn("aura_su: failed to patch su type permissive: %d\n", rc);
	}
	return 0;
}

static struct kprobe kp_selinux_commit = {
	.symbol_name = "selinux_policy_commit",
	.pre_handler = kp_selinux_commit_pre,
};

static u32 aura_su_resolve_su_sid(void)
{
	u32 sid = (u32)atomic_read(&g_su_sid);

	if (sid != 0)
		return sid;
	if (!fn_secctx_to_secid)
		return 0;
	if (fn_secctx_to_secid("u:r:su:s0", 9, &sid) == 0 && sid != 0) {
		atomic_set(&g_su_sid, (int)sid);
		return sid;
	}
	return 0;
}

static void aura_su_apply_su_sid_to_cred(struct cred *cred)
{
	struct task_security_struct *tsec;
	u32 su_sid = aura_su_resolve_su_sid();

	if (su_sid == 0 || !g_selinux_blob_sizes || !cred || !cred->security)
		return;
	tsec = (struct task_security_struct *)((char *)cred->security +
					       g_selinux_blob_sizes->lbs_cred);
	tsec->osid = su_sid;
	tsec->sid = su_sid;
	tsec->exec_sid = 0;
	tsec->create_sid = 0;
	tsec->keycreate_sid = 0;
	tsec->sockcreate_sid = 0;
}

static int aura_su_umh_init(struct subprocess_info *info, struct cred *new)
{
	if (aura_su_resolve_su_sid() == 0)
		return -EAGAIN;
	aura_su_apply_su_sid_to_cred(new);
	return 0;
}
#else
static void aura_su_apply_su_sid_to_cred(struct cred *cred)
{
	(void)cred;
}

static int aura_su_umh_init(struct subprocess_info *info, struct cred *new)
{
	(void)info;
	(void)new;
	return 0;
}
#endif

static int aura_run_umh(const char *path, char **argv, char **envp)
{
	struct subprocess_info *sub;

	if (!fn_umh_setup || !fn_umh_exec)
		return -ENOSYS;
	sub = fn_umh_setup(path, argv, envp, GFP_KERNEL, aura_su_umh_init, NULL, NULL);
	if (!sub)
		return -ENOMEM;
	/* Override CONFIG_STATIC_USERMODEHELPER_PATH="" before exec */
	sub->path = path;
	return fn_umh_exec(sub, UMH_WAIT_EXEC);
}

static void aura_su_spawn_daemon_fn(struct work_struct *work)
{
	static char *envp[] = {
		"HOME=/",
		"PATH=/system/bin:/vendor/bin:/data/adb/aura/bin:/data/local/tmp",
		NULL,
	};
	static char *argv_primary[] = {
		g_daemon_path,
		"daemon",
		"--socket",
		"/data/adb/aura/aurad.sock",
		NULL,
	};
	static char *argv_fallback[] = {
		"/data/local/tmp/aura",
		"daemon",
		"--socket",
		"/data/adb/aura/aurad.sock",
		NULL,
	};
	int rc;

	g_last_spawn_jiffies = jiffies;
	if (!fn_umh_setup || !fn_umh_exec) {
		pr_warn("aura_su: call_usermodehelper_setup/exec unavailable; skipping daemon spawn\n");
		atomic_set(&g_daemon_spawning, 0);
		return;
	}

	rc = aura_run_umh(argv_primary[0], argv_primary, envp);
	pr_info("aura_su: spawned %s daemon rc=%d\n", argv_primary[0], rc);
	if (rc != 0 && strcmp(argv_primary[0], argv_fallback[0]) != 0) {
		rc = aura_run_umh(argv_fallback[0], argv_fallback, envp);
		pr_info("aura_su: fallback spawn %s daemon rc=%d\n", argv_fallback[0], rc);
	}
	if (rc == 0) {
		atomic_set(&g_daemon_spawned, 1);
	} else {
		atomic_inc(&g_daemon_attempts);
		atomic_set(&g_daemon_spawning, 0);
	}
}

static DECLARE_WORK(daemon_spawn_work, aura_su_spawn_daemon_fn);

static struct cred *aura_prepare_root_cred(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 2, 0)
	return prepare_kernel_cred(&init_task);
#else
	return prepare_kernel_cred(NULL);
#endif
}

/*
 * Kprobe on global security_bprm_check(struct linux_binprm *bprm).
 * `bprm->filename` is already in kernel memory (zero user-fault risk in atomic context)
 * and guaranteed AAPCS64 register x0.
 */
static int kp_bprm_check_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct linux_binprm *bprm = (struct linux_binprm *)regs->regs[0];
	const char *path;
	u64 now;
	u32 uid;

	if (!bprm || !bprm->filename)
		return 0;
	path = bprm->filename;

	if (g_boot_mode == AURA_SU_BOOT_EARLY &&
	    atomic_read(&g_daemon_attempts) < AURA_SU_MAX_SPAWN_ATTEMPTS &&
#ifdef AURA_SU_HAS_SELINUX_HEADERS
	    atomic_read(&g_su_policy_patched) &&
#endif
	    time_after_eq(jiffies, g_last_spawn_jiffies + HZ) &&
	    aura_su_hooks_should_spawn_daemon(path, atomic_read(&g_daemon_spawned))) {
		if (atomic_cmpxchg(&g_daemon_spawning, 0, 1) == 0)
			queue_work(system_wq, &daemon_spawn_work);
	}

	now = hooks_now_sec();
	uid = from_kuid_munged(&init_user_ns, current_uid());
	if (uid != 0 && bprm->cred &&
	    strcmp(path, "/data/adb/aura/bin/su") == 0 &&
	    aura_su_hooks_should_prompt_exec(uid, path, now,
					     atomic_read(&g_daemon_authed))) {
		bprm->cred->uid = make_kuid(&init_user_ns, uid);
		bprm->cred->euid = GLOBAL_ROOT_UID;
		bprm->cred->suid = GLOBAL_ROOT_UID;
		bprm->cred->fsuid = GLOBAL_ROOT_UID;
		bprm->cred->cap_permitted = CAP_FULL_SET;
		bprm->cred->cap_effective = CAP_FULL_SET;
		aura_su_apply_su_sid_to_cred(bprm->cred);
		return 0;
	}

	if (aura_su_grant_active_count(now) == 0)
		return 0;

	if (uid == 0)
		return 0;

	if (aura_su_hooks_should_elevate_exec(uid, path, g_daemon_path, now) &&
	    fn_commit_creds) {
		struct cred *root_cred = aura_prepare_root_cred();

		if (root_cred) {
			aura_su_apply_su_sid_to_cred(root_cred);
			fn_commit_creds(root_cred);
			pr_info_ratelimited("aura_su: elevated uid=%u exec=%s\n", uid, path);
		}
	}
	return 0;
}

/*
 * Kprobe on do_execveat_common(int fd, struct filename *filename, ...).
 * Elevates granted UIDs BEFORE open_exec() and redirects `.../su` strictly for
 * allowlisted UIDs holding AURA_SU_FLAG_EXPOSE_LEGACY_SU_SHIM to `/data/adb/aura/bin/su`.
 */
static int kp_do_execveat_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct filename *fname = (struct filename *)regs->regs[1];
	char orig_path[AURA_SU_MAX_PATH_LEN];
	const char *path;
	u64 now;
	u32 uid;

	if (IS_ERR_OR_NULL(fname) || !fname->name)
		return 0;

	now = hooks_now_sec();
	uid = from_kuid_munged(&init_user_ns, current_uid());
	if (uid == 0)
		return 0;

	path = fname->name;
	if (aura_su_grant_active_count(now) > 0 &&
	    aura_su_hooks_should_elevate_exec(uid, path, g_daemon_path, now) &&
	    fn_commit_creds) {
		struct cred *root_cred = aura_prepare_root_cred();

		if (root_cred) {
			strscpy(orig_path, path, sizeof(orig_path));
			aura_su_apply_su_sid_to_cred(root_cred);
			fn_commit_creds(root_cred);
			if (aura_su_ends_with(orig_path, "/su") &&
			    fname->name == fname->iname) {
				strscpy((char *)fname->name, "/data/adb/aura/bin/su",
					sizeof("/data/adb/aura/bin/su"));
			}
			pr_info_ratelimited("aura_su: pre-exec elevated uid=%u exec=%s\n",
					    uid, orig_path);
		}
		return 0;
	}

	/* Interactive mode gatekeeper: preserve real uid=app_uid, set euid=0, redirect to static su shim. */
	if (aura_su_hooks_should_prompt_exec(uid, path, now,
					     atomic_read(&g_daemon_authed)) &&
	    fname->name == fname->iname && fn_commit_creds) {
		struct cred *gate_cred = aura_prepare_root_cred();

		if (gate_cred) {
			gate_cred->uid = make_kuid(&init_user_ns, uid);
			gate_cred->euid = GLOBAL_ROOT_UID;
			gate_cred->suid = GLOBAL_ROOT_UID;
			gate_cred->fsuid = GLOBAL_ROOT_UID;
			aura_su_apply_su_sid_to_cred(gate_cred);
			fn_commit_creds(gate_cred);
			strscpy((char *)fname->name, "/data/adb/aura/bin/su",
				sizeof("/data/adb/aura/bin/su"));
			pr_info_ratelimited("aura_su: prompt gatekeeper uid=%u\n", uid);
		}
	}
	return 0;
}

static struct kprobe kp_do_execveat = {
	.symbol_name = "do_execveat_common",
	.pre_handler = kp_do_execveat_pre,
};

static int aura_su_maybe_hide_fname(u32 uid, struct filename *fname)
{
	if (uid < 10000U || fname->name != fname->iname)
		return 0;
	if (aura_su_hooks_should_hide_path(uid, fname->name)) {
		strscpy((char *)fname->name, "/__a_h", sizeof("/__a_h"));
		return 1;
	}
	return 0;
}

/*
 * Kprobe on filename_lookup(int dfd, struct filename *name, ...).
 * Exposes `/system/bin/su`, `/system/xbin/su`, `/sbin/su` via `/system/bin/sh`
 * metadata (`0755`, shell_exec, readable by shell & untrusted_app under Enforcing)
 * strictly for allowlisted UIDs holding AURA_SU_FLAG_EXPOSE_LEGACY_SU_SHIM.
 * Zero-Touch: ungranted UIDs and disk stat as root still see -ENOENT.
 */
static int kp_filename_lookup_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct filename *fname = (struct filename *)regs->regs[1];
	u32 uid;

	if (IS_ERR_OR_NULL(fname) || !fname->name)
		return 0;

	uid = from_kuid_munged(&init_user_ns, current_uid());
	if (uid == 0)
		return 0;

	/* Hide AURA sysfs/runtime paths from unprivileged app UIDs with clean -ENOENT. */
	if (aura_su_maybe_hide_fname(uid, fname))
		return 0;

	if (fname->name != fname->iname)
		return 0;
	if (!aura_su_is_legacy_su_path(fname->name))
		return 0;

	if (aura_su_hooks_should_expose_su_path(uid, fname->name, hooks_now_sec()))
		strscpy((char *)fname->name, "/system/bin/sh", sizeof("/system/bin/sh"));
	return 0;
}

/*
 * Kprobe on do_filp_open(int dfd, struct filename *pathname, ...) so direct
 * open/openat/openat2/opendir calls on hidden AURA paths also return -ENOENT
 * for unprivileged app UIDs (>= 10000).
 */
static int kp_do_filp_open_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct filename *fname = (struct filename *)regs->regs[1];
	u32 uid;

	if (IS_ERR_OR_NULL(fname) || !fname->name)
		return 0;
	uid = from_kuid_munged(&init_user_ns, current_uid());
	aura_su_maybe_hide_fname(uid, fname);
	return 0;
}

static struct kprobe kp_do_filp_open = {
	.symbol_name = "do_filp_open",
	.pre_handler = kp_do_filp_open_pre,
};

static struct kprobe kp_filename_lookup = {
	.symbol_name = "filename_lookup",
	.pre_handler = kp_filename_lookup_pre,
};

static struct kprobe kp_exec = {
	.symbol_name = "security_bprm_check",
	.pre_handler = kp_bprm_check_pre,
};

/*
 * Kretprobe on getname_flags() for Zero-Touch RCU VFS redirection.
 * Returns immediately when no VFS rules are committed (zero overhead on stock apps).
 */
static int krp_getname_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct filename *fname;
	struct aura_su_vfs_rule rule;
	const char *target;
	u32 uid;
	int slot_id;

	if (aura_su_vfs_active_count() == 0)
		return 0;

	fname = (struct filename *)regs_return_value(regs);
	if (IS_ERR_OR_NULL(fname) || !fname->name)
		return 0;
	target = fname->name;
	if (!aura_su_hooks_path_is_system_target(target))
		return 0;

	uid = from_kuid_munged(&init_user_ns, current_uid());
	slot_id = atomic_read(&g_active_slot_id);
	if (!aura_su_vfs_resolve(uid, slot_id, target, &rule))
		return 0;

	if (rule.op == AURA_SU_VFS_OP_WHITEOUT) {
		strscpy((char *)fname->name, "/__aura_whiteout__", AURA_SU_MAX_PATH_LEN);
	} else if (rule.backing_path[0] != '\0') {
		strscpy((char *)fname->name, rule.backing_path, AURA_SU_MAX_PATH_LEN);
	}
	return 0;
}

static struct kretprobe krp_getname = {
	.kp.symbol_name = "getname_flags",
	.handler = krp_getname_ret,
	.maxactive = 64,
};

/*
 * Kprobe on submit_bio(struct bio *bio) enforcing FRP-Write-Guard.
 * Returns immediately when FRP guard is disabled.
 */
static int kp_submit_bio_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct bio *bio = (struct bio *)regs->regs[0];
	const char *volname;

	if (!aura_su_frp_guard_get())
		return 0;
	if (!bio || !op_is_write(bio_op(bio)) || !bio->bi_bdev)
		return 0;

	rcu_read_lock();
	if (bio->bi_bdev->bd_meta_info) {
		volname = bio->bi_bdev->bd_meta_info->volname;
		if (aura_su_frp_guard_check_write(volname) == -EACCES) {
			bio->bi_status = BLK_STS_PROTECTION;
			pr_warn_ratelimited("aura_su: FRP-Write-Guard blocked write to %s\n",
					    volname);
		}
	}
	rcu_read_unlock();
	return 0;
}

static struct kprobe kp_bio = {
	.symbol_name = "submit_bio",
	.pre_handler = kp_submit_bio_pre,
};

void aura_su_hooks_set_active_slot(const char *active_slot)
{
	atomic_set(&g_active_slot_id, aura_su_hooks_parse_slot_id(active_slot));
}

void aura_su_hooks_set_daemon_path(const char *daemon_path)
{
	if (daemon_path && daemon_path[0] == '/')
		strscpy(g_daemon_path, daemon_path, sizeof(g_daemon_path));
}

void aura_su_hooks_set_daemon_authed(int authed)
{
	atomic_set(&g_daemon_authed, authed ? 1 : 0);
}

void aura_su_hooks_sync_vfs(u32 active_count)
{
	int ret;

	mutex_lock(&hooks_reg_lock);
	if (active_count > 0 && !krp_getname_registered) {
		ret = register_kretprobe(&krp_getname);
		if (ret == 0)
			krp_getname_registered = 1;
		else
			pr_warn("aura_su: failed to register getname_flags kretprobe: %d\n", ret);
	} else if (active_count == 0 && krp_getname_registered) {
		unregister_kretprobe(&krp_getname);
		krp_getname_registered = 0;
	}
	mutex_unlock(&hooks_reg_lock);
}

static void aura_su_clear_oot_taint(void)
{
	if (!g_tainted_mask)
		return;
	if (!(aura_su_stealth_get() & AURA_SU_STEALTH_HIDE_MODULES))
		return;
#ifdef TAINT_OOT_MODULE
	clear_bit(TAINT_OOT_MODULE, g_tainted_mask);
#endif
#ifdef TAINT_UNSIGNED_MODULE
	clear_bit(TAINT_UNSIGNED_MODULE, g_tainted_mask);
#endif
}

void aura_su_hooks_sync_stealth(u32 flags)
{
	if (flags & AURA_SU_STEALTH_HIDE_MODULES)
		aura_su_clear_oot_taint();
}

void aura_su_hooks_sync_frp(int enabled)
{
	int ret;

	mutex_lock(&hooks_reg_lock);
	if (enabled && !kp_bio_registered) {
		ret = register_kprobe(&kp_bio);
		if (ret == 0)
			kp_bio_registered = 1;
		else
			pr_warn("aura_su: failed to register submit_bio kprobe: %d\n", ret);
	} else if (!enabled && kp_bio_registered) {
		unregister_kprobe(&kp_bio);
		kp_bio_registered = 0;
	}
	mutex_unlock(&hooks_reg_lock);
}

int aura_su_hooks_init(unsigned int boot_mode, const char *daemon_path,
		       const char *active_slot)
{
	unsigned long lookup_addr;
	aura_kallsyms_lookup_t lookup;
	int ret;

	g_boot_mode = boot_mode;
	atomic_set(&g_daemon_spawned, 0);
	atomic_set(&g_daemon_spawning, 0);
	atomic_set(&g_daemon_attempts, 0);
	g_last_spawn_jiffies = jiffies - HZ;
	aura_su_hooks_set_daemon_path(daemon_path);
	aura_su_hooks_set_active_slot(active_slot);

	lookup_addr = resolve_kallsyms_lookup_name();
	if (lookup_addr != 0) {
		lookup = (aura_kallsyms_lookup_t)lookup_addr;
		fn_commit_creds = (aura_commit_creds_t)lookup("commit_creds");
		fn_umh_setup = (aura_umh_setup_t)lookup("call_usermodehelper_setup");
		fn_umh_exec = (aura_umh_exec_t)lookup("call_usermodehelper_exec");
		g_tainted_mask = (unsigned long *)lookup("tainted_mask");
		aura_su_clear_oot_taint();
#ifdef AURA_SU_HAS_SELINUX_HEADERS
		fn_symtab_search = (aura_symtab_search_t)lookup("symtab_search");
		fn_ebitmap_set_bit = (aura_ebitmap_set_bit_t)lookup("ebitmap_set_bit");
		fn_secctx_to_secid = (aura_secctx_to_secid_t)lookup("security_secctx_to_secid");
		fn_avc_ss_reset = (aura_avc_ss_reset_t)lookup("avc_ss_reset");
		fn_avtab_search_node = (aura_avtab_search_node_t)lookup("avtab_search_node");
		fn_avtab_insert_nonunique =
			(aura_avtab_insert_nonunique_t)lookup("avtab_insert_nonunique");
		g_selinux_state = (struct selinux_state *)lookup("selinux_state");
		g_selinux_blob_sizes = (struct lsm_blob_sizes *)lookup("selinux_blob_sizes");
#endif
	}
	pr_info("aura_su: hooks init slot=%d commit_creds=%px umh_setup=%px umh_exec=%px\n",
		atomic_read(&g_active_slot_id), fn_commit_creds, fn_umh_setup, fn_umh_exec);

#ifdef AURA_SU_HAS_SELINUX_HEADERS
	atomic_set(&g_su_policy_patched, 0);
	atomic_set(&g_su_sid, 0);
	if (g_selinux_state && smp_load_acquire(&g_selinux_state->initialized)) {
		struct selinux_policy *pol;

		mutex_lock(&g_selinux_state->policy_mutex);
		pol = rcu_dereference_protected(g_selinux_state->policy,
						lockdep_is_held(&g_selinux_state->policy_mutex));
		ret = aura_su_patch_policy_su_permissive(pol);
		if (ret == 0) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
			if (fn_avc_ss_reset)
				fn_avc_ss_reset(pol->latest_granting);
#else
			if (fn_avc_ss_reset && g_selinux_state->avc)
				fn_avc_ss_reset(g_selinux_state->avc, pol->latest_granting);
#endif
			atomic_set(&g_su_policy_patched, 1);
			pr_info("aura_su: late-patched su type permissive in policydb\n");
		}
		mutex_unlock(&g_selinux_state->policy_mutex);
	}
	mutex_lock(&hooks_reg_lock);
	ret = register_kprobe(&kp_selinux_commit);
	if (ret == 0)
		kp_selinux_commit_registered = 1;
	else
		pr_warn("aura_su: failed to register selinux_policy_commit kprobe: %d\n", ret);
	mutex_unlock(&hooks_reg_lock);
#endif

	mutex_lock(&hooks_reg_lock);
	ret = register_kprobe(&kp_do_execveat);
	if (ret == 0)
		kp_do_execveat_registered = 1;
	else
		pr_warn("aura_su: failed to register do_execveat_common kprobe: %d\n", ret);
	ret = register_kprobe(&kp_filename_lookup);
	if (ret == 0)
		kp_filename_lookup_registered = 1;
	else
		pr_warn("aura_su: failed to register filename_lookup kprobe: %d\n", ret);
	ret = register_kprobe(&kp_do_filp_open);
	if (ret == 0)
		kp_do_filp_open_registered = 1;
	else
		pr_warn("aura_su: failed to register do_filp_open kprobe: %d\n", ret);
	ret = register_kprobe(&kp_exec);
	if (ret == 0)
		kp_exec_registered = 1;
	else
		pr_warn("aura_su: failed to register security_bprm_check kprobe: %d\n", ret);
	mutex_unlock(&hooks_reg_lock);

	/* Hot-path VFS & BIO probes are lazily registered only when active. */
	aura_su_hooks_sync_frp(aura_su_frp_guard_get());
	return 0;
}

void aura_su_hooks_exit(void)
{
	mutex_lock(&hooks_reg_lock);
	if (kp_bio_registered) {
		unregister_kprobe(&kp_bio);
		kp_bio_registered = 0;
	}
	if (krp_getname_registered) {
		unregister_kretprobe(&krp_getname);
		krp_getname_registered = 0;
	}
	if (kp_exec_registered) {
		unregister_kprobe(&kp_exec);
		kp_exec_registered = 0;
	}
	if (kp_do_filp_open_registered) {
		unregister_kprobe(&kp_do_filp_open);
		kp_do_filp_open_registered = 0;
	}
	if (kp_filename_lookup_registered) {
		unregister_kprobe(&kp_filename_lookup);
		kp_filename_lookup_registered = 0;
	}
	if (kp_do_execveat_registered) {
		unregister_kprobe(&kp_do_execveat);
		kp_do_execveat_registered = 0;
	}
#ifdef AURA_SU_HAS_SELINUX_HEADERS
	if (kp_selinux_commit_registered) {
		unregister_kprobe(&kp_selinux_commit);
		kp_selinux_commit_registered = 0;
	}
#endif
	mutex_unlock(&hooks_reg_lock);
	cancel_work_sync(&daemon_spawn_work);
	fn_commit_creds = NULL;
	fn_umh_setup = NULL;
	fn_umh_exec = NULL;
	g_tainted_mask = NULL;
#ifdef AURA_SU_HAS_SELINUX_HEADERS
	fn_symtab_search = NULL;
	fn_ebitmap_set_bit = NULL;
	fn_secctx_to_secid = NULL;
	fn_avc_ss_reset = NULL;
	fn_avtab_search_node = NULL;
	fn_avtab_insert_nonunique = NULL;
	g_selinux_state = NULL;
	g_selinux_blob_sizes = NULL;
#endif
}

#endif /* __KERNEL__ */
