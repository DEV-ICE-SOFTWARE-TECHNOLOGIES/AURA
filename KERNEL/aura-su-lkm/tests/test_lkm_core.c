/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Host C11 unit tests for KERNEL/aura-su-lkm/ core logic:
 *   - RFC 8032 Section 7.1 Ed25519 vectors (TEST 1, TEST 2, tampered, malleable S >= L)
 *   - Exact AURA_SU_AUTH_V1 byte layout matching CRATES/aura-su/src/uapi.rs
 *   - RCU VFS double-buffered staging/commit/resolve & path-traversal rejection
 *   - Zero-Touch /proc/self/mountinfo & /proc/modules masking
 *   - Granular UID grants with monotonic TTL expiry & FRP-Write-Guard (-EACCES)
 */
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "aura_su_uapi.h"
#include "ed25519.h"
#include "grants.h"
#include "hooks.h"
#include "prompts.h"
#include "vfs_rcu.h"

static void hex_to_bytes(const char *hex, u8 *out, size_t n)
{
	size_t i;
	for (i = 0; i < n; i++) {
		unsigned int v = 0;
		int rc = sscanf(hex + i * 2, "%2x", &v);
		assert(rc == 1);
		out[i] = (u8)v;
	}
}

static void test_ed25519_rfc8032(void)
{
	u8 pk[32], sig[64], bad[64], msg2[1] = { 0x72 }, msg3[2] = { 0xaf, 0x82 };

	/* RFC 8032 7.1 TEST 1: empty message */
	hex_to_bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", pk, 32);
	hex_to_bytes(
		"e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
		"5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
		sig, 64);
	assert(aura_su_ed25519_verify(sig, NULL, 0, pk) == 0);

	/* Tampered signature rejected */
	memcpy(bad, sig, 64);
	bad[0] ^= 0x01;
	assert(aura_su_ed25519_verify(bad, NULL, 0, pk) == -EPERM);

	/* Non-canonical S >= L rejected */
	memcpy(bad, sig, 64);
	memset(bad + 32, 0xff, 32);
	assert(aura_su_ed25519_verify(bad, NULL, 0, pk) == -EPERM);

	/* RFC 8032 7.1 TEST 2: single byte 0x72 */
	hex_to_bytes("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", pk, 32);
	hex_to_bytes(
		"92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
		"085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
		sig, 64);
	assert(aura_su_ed25519_verify(sig, msg2, sizeof(msg2), pk) == 0);

	/* RFC 8032 7.1 TEST 3: two bytes 0xaf 0x82 */
	hex_to_bytes("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", pk, 32);
	hex_to_bytes(
		"6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
		"18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
		sig, 64);
	assert(aura_su_ed25519_verify(sig, msg3, sizeof(msg3), pk) == 0);
}

static void test_auth_msg_layout(void)
{
	u8 msg[AURA_SU_AUTH_MSG_LEN];
	u8 nonce[AURA_SU_NONCE_LEN];
	u8 sha[AURA_SU_SHA256_LEN];

	memset(nonce, 0x5A, sizeof(nonce));
	memset(sha, 0xAB, sizeof(sha));
	aura_su_build_auth_msg(msg, 0x0102030405060708ULL, nonce, 4242U, sha);

	assert(AURA_SU_AUTH_MSG_LEN == 91U);
	assert(memcmp(msg, "AURA_SU_AUTH_V1", 15) == 0);
	assert(msg[15] == 0x08 && msg[22] == 0x01); /* little-endian session_id */
	assert(msg[23] == 0x5A && msg[54] == 0x5A);
	assert(msg[55] == (u8)(4242U & 0xff) && msg[56] == (u8)((4242U >> 8) & 0xff));
	assert(msg[59] == 0xAB && msg[90] == 0xAB);
}

static void test_vfs_rcu_and_stealth(void)
{
	struct aura_su_vfs_rule rule, out;

	aura_su_vfs_init();
	assert(aura_su_validate_target_path("/vendor/../system/bin/sh") == -EINVAL);
	assert(aura_su_validate_target_path("/system/etc/hosts") == 0);
	assert(aura_su_validate_backing_path("/tmp/bad") == -EINVAL);
	assert(aura_su_validate_backing_path("/data/vendor_de/aura/vfs/a.xml") == 0);

	memset(&rule, 0, sizeof(rule));
	rule.rule_id = 1;
	rule.op = AURA_SU_VFS_OP_REPLACE;
	rule.scope = AURA_SU_VFS_SCOPE_APP_ALLOWLIST;
	rule.mode = 0644U;
	rule.target_uid_count = 1;
	rule.target_uids[0] = 10200U;
	strcpy(rule.target_path, "/vendor/etc/mixer_paths.xml");
	strcpy(rule.backing_path, "/data/vendor_de/aura/vfs/mixer.xml");
	strcpy(rule.selinux_ctx, "u:object_r:vendor_configs_file:s0");

	assert(aura_su_vfs_stage_add(&rule) == 0);
	/* Staged rule is invisible until commit */
	assert(aura_su_vfs_active_count() == 0);
	assert(aura_su_vfs_commit() == 1);
	assert(aura_su_vfs_active_count() == 1);

	/* Zero-Touch UID sees untouched stock EROFS */
	assert(aura_su_vfs_resolve(10100U, 0, "/vendor/etc/mixer_paths.xml", &out) == 0);
	/* Allowlisted UID sees redirected rule */
	assert(aura_su_vfs_resolve(10200U, 0, "/vendor/etc/mixer_paths.xml", &out) == 1);
	assert(out.rule_id == 1);

	/* Delete + commit clears active table */
	assert(aura_su_vfs_stage_del(1) == 0);
	assert(aura_su_vfs_commit() == 0);
	assert(aura_su_vfs_resolve(10200U, 0, "/vendor/etc/mixer_paths.xml", &out) == 0);

	/* Stealth filtering hides entries from app UIDs only */
	aura_su_stealth_set(AURA_SU_STEALTH_MASK_CMDLINE |
			    AURA_SU_STEALTH_HIDE_MODULES |
			    AURA_SU_STEALTH_FILTER_MOUNTINFO);
	assert(aura_su_should_hide_mountinfo_line(10100U, "overlay /data/adb/aura/vfs") == 1);
	assert(aura_su_should_hide_mountinfo_line(0U, "overlay /data/adb/aura/vfs") == 0);
	assert(aura_su_should_hide_proc_module(10100U, "aura_su") == 1);
	assert(aura_su_should_hide_proc_module(0U, "aura_su") == 0);
	aura_su_vfs_exit();
}

static void test_grants_and_frp_guard(void)
{
	struct aura_su_grant g;

	aura_su_grants_init();
	/* One-shot without TTL rejected */
	assert(aura_su_grant_set(10200U, AURA_SU_ROLE_ONE_SHOT, 0, 0, 100) == -EINVAL);
	assert(aura_su_grant_set(10200U, AURA_SU_ROLE_ONE_SHOT | AURA_SU_ROLE_SYSFS_HARDWARE,
				 AURA_SU_FLAG_LANDLOCK_ENFORCE, 30, 100) == 0);
	assert(aura_su_grant_lookup(10200U, 129, &g) == 1);
	assert(aura_su_grant_lookup(10200U, 130, &g) == 0); /* expired */
	assert(aura_su_grant_active_count(130) == 0);

	assert(aura_su_grant_set(10201U, AURA_SU_ROLE_NETWORK_GUARD, 0, 0, 100) == 0);
	assert(aura_su_grant_revoke(10201U) == 0);
	assert(aura_su_grant_revoke(10201U) == -ENOENT);

	/* FRP write guard returns -EACCES on frp/persistent when active */
	assert(aura_su_frp_guard_check_write("frp") == 0);
	aura_su_frp_guard_set(1);
	assert(aura_su_frp_guard_check_write("frp") == -EACCES);
	assert(aura_su_frp_guard_check_write("persistent") == -EACCES);
	assert(aura_su_frp_guard_check_write("boot_a") == 0);
}

static void test_hooks_decisions(void)
{
	aura_su_grants_init();
	assert(aura_su_hooks_should_spawn_daemon("/system/bin/bootstat", 0) == 1);
	assert(aura_su_hooks_should_spawn_daemon("/apex/com.android.adbd/bin/adbd", 0) == 1);
	assert(aura_su_hooks_should_spawn_daemon("/system/bin/adbd", 0) == 1);
	assert(aura_su_hooks_should_spawn_daemon("/system/bin/sh", 0) == 1);
	assert(aura_su_hooks_should_spawn_daemon("/system/bin/bootstat", 1) == 0);
	assert(aura_su_hooks_should_spawn_daemon("/system/bin/ls", 0) == 0);

	assert(aura_su_hooks_path_is_system_target("/system/etc/hosts") == 1);
	assert(aura_su_hooks_path_is_system_target("/vendor/etc/mixer.xml") == 1);
	assert(aura_su_hooks_path_is_system_target("/data/local/tmp/foo") == 0);

	assert(aura_su_hooks_parse_slot_id("_a") == 0);
	assert(aura_su_hooks_parse_slot_id("_b") == 1);
	assert(aura_su_hooks_parse_slot_id("b") == 1);

	/* Ungranted UID never elevates */
	assert(aura_su_hooks_should_elevate_exec(10250U, "/data/adb/aura/bin/aura", NULL, 100) == 0);

	/* Sysfs-only grant never elevates exec */
	assert(aura_su_grant_set(10250U, AURA_SU_ROLE_SYSFS_HARDWARE, 0, 0, 100) == 0);
	assert(aura_su_hooks_should_elevate_exec(10250U, "/data/adb/aura/bin/aura", NULL, 100) == 0);

	/* Full-root grant without legacy su shim elevates ONLY aura binary */
	assert(aura_su_grant_set(10250U, AURA_SU_ROLE_FULL_ROOT, 0, 60, 100) == 0);
	assert(aura_su_hooks_should_elevate_exec(10250U, "/data/adb/aura/bin/aura", NULL, 110) == 1);
	assert(aura_su_hooks_should_elevate_exec(10250U, "/data/local/tmp/aura", NULL, 110) == 1);
	assert(aura_su_hooks_should_elevate_exec(10250U, "/system/bin/su", NULL, 110) == 0);
	/* Expired grant fails closed */
	assert(aura_su_hooks_should_elevate_exec(10250U, "/data/adb/aura/bin/aura", NULL, 160) == 0);

	/* Full-root grant WITH legacy su shim flag allows /su */
	assert(aura_su_grant_set(10251U, AURA_SU_ROLE_FULL_ROOT,
				 AURA_SU_FLAG_EXPOSE_LEGACY_SU_SHIM, 0, 100) == 0);
	assert(aura_su_hooks_should_elevate_exec(10251U, "/system/bin/su", NULL, 200) == 1);

	/* Zero-Touch su visibility: ungranted UIDs and grants without shim flag see nothing */
	assert(aura_su_hooks_should_expose_su_path(10999U, "/system/bin/su", 110) == 0);
	assert(aura_su_hooks_should_expose_su_path(10250U, "/system/bin/su", 110) == 0);
	assert(aura_su_hooks_should_expose_su_path(10251U, "/system/bin/su", 200) == 1);
	assert(aura_su_hooks_should_expose_su_path(10251U, "/system/xbin/su", 200) == 1);
	assert(aura_su_hooks_should_expose_su_path(10251U, "/sbin/su", 200) == 1);
	assert(aura_su_hooks_should_expose_su_path(10251U, "/system/bin/sh", 200) == 0);

	/* Stealth path hiding for unprivileged app UIDs (>= 10000) */
	aura_su_stealth_set(AURA_SU_STEALTH_HIDE_MODULES);
	assert(aura_su_hooks_should_hide_path(0U, "/sys/module/aura_su") == 0);
	assert(aura_su_hooks_should_hide_path(2000U, "/data/adb/aura/bin/su") == 0);
	assert(aura_su_hooks_should_hide_path(10320U, "/sys/module/aura_su") == 1);
	assert(aura_su_hooks_should_hide_path(10320U, "/sys/module/aura_su/parameters/pubkey_hex") == 1);
	assert(aura_su_hooks_should_hide_path(10320U, "/sys/module/binder") == 0);
	assert(aura_su_hooks_should_hide_path(10320U, "/sys/module/aura_su_foo") == 0);
	assert(aura_su_hooks_should_hide_path(10320U, "/data/adb/aura") == 1);
	assert(aura_su_hooks_should_hide_path(10320U, "/data/adb/aura/bin/su") == 1);
	assert(aura_su_hooks_should_hide_path(10320U, "/data/adb/other") == 0);
	/* Fast-prefix rejection & edge cases */
	assert(aura_su_hooks_should_hide_path(10320U, NULL) == 0);
	assert(aura_su_hooks_should_hide_path(10320U, "") == 0);
	assert(aura_su_hooks_should_hide_path(10320U, "/proc/self/maps") == 0);
	assert(aura_su_hooks_should_hide_path(10320U, "/apex/com.android.art") == 0);
	assert(aura_su_hooks_should_hide_path(10320U, "/system/bin/sh") == 0);
	assert(aura_su_hooks_should_hide_path(10320U, "/data/user/0/foo") == 0);
	aura_su_stealth_set(0U);
	assert(aura_su_hooks_should_hide_path(10320U, "/sys/module/aura_su") == 0);
	aura_su_stealth_set(AURA_SU_STEALTH_MASK_CMDLINE |
			    AURA_SU_STEALTH_HIDE_MODULES |
			    AURA_SU_STEALTH_FILTER_MOUNTINFO);
}

static void test_interactive_prompts(void)
{
	u32 zt_uids[2] = { 10150U, 10151U }; /* banking & wallet */
	u32 den_uids[1] = { 10299U };
	u64 rid = 0;
	int slot = -1;
	struct aura_su_prompt_slot res;
	struct aura_su_grant g;

	aura_su_grants_init();
	aura_su_prompts_init();

	/* Strict mode hides su from ungranted UIDs */
	assert(aura_su_hooks_should_expose_su_path(10309U, "/system/bin/su", 100) == 0);
	assert(aura_su_hooks_should_prompt_exec(10309U, "/system/bin/su", 100, 1) == 0);

	/* Switch to Interactive mode with Zero-Touch protection & permanent deny list */
	aura_su_prompt_config_set(AURA_SU_PROMPT_MODE_INTERACTIVE, 20,
				  zt_uids, 2, den_uids, 1);
	assert(aura_su_hooks_should_expose_su_path(10309U, "/system/bin/su", 100) == 1);
	assert(aura_su_hooks_should_prompt_exec(10309U, "/system/bin/su", 100, 1) == 1);
	/* Banking/Wallet/GMS UIDs stay 100% Zero-Touch (0% su visibility) */
	assert(aura_su_hooks_should_expose_su_path(10150U, "/system/bin/su", 100) == 0);
	assert(aura_su_hooks_should_prompt_exec(10150U, "/system/bin/su", 100, 1) == 0);
	/* Permanent deny list stays hidden */
	assert(aura_su_hooks_should_expose_su_path(10299U, "/system/bin/su", 100) == 0);

	/* Enqueue -> ALLOW_ONESHOT roundtrip */
	assert(aura_su_prompt_enqueue(10309U, 5555U, "org.adaway", "su -c id", &rid, &slot) == 0);
	assert(aura_su_prompt_is_pending(rid) == 1);
	assert(aura_su_prompt_decide(rid, AURA_SU_DECISION_ALLOW_ONESHOT,
				     AURA_SU_ROLE_FULL_ROOT, 0, 600, 100, &slot) == 0);
	assert(aura_su_prompt_take_result(rid, &res) == 1);
	assert(res.decision == AURA_SU_DECISION_ALLOW_ONESHOT);
	assert(aura_su_grant_lookup(10309U, 200, &g) == 1);
	assert(aura_su_grant_lookup(10309U, 700, &g) == 0);

	/* Timeout fails closed (DENY_ONCE) without permanently denying */
	assert(aura_su_prompt_enqueue(10310U, 5556U, "com.termux", "su", &rid, &slot) == 0);
	aura_su_prompt_timeout_slot(rid, &res);
	assert(res.decision == AURA_SU_DECISION_DENY_ONCE);
	assert(aura_su_prompt_is_denied(10310U) == 0);

	/* DENY_PERM adds UID to permanent deny list */
	assert(aura_su_prompt_enqueue(10311U, 5557U, "com.bad", "su", &rid, &slot) == 0);
	assert(aura_su_prompt_decide(rid, AURA_SU_DECISION_DENY_PERM, 0, 0, 0, 100, &slot) == 0);
	assert(aura_su_prompt_is_denied(10311U) == 1);
	assert(aura_su_hooks_should_expose_su_path(10311U, "/system/bin/su", 100) == 0);
}

int main(void)
{
	test_ed25519_rfc8032();
	test_auth_msg_layout();
	test_vfs_rcu_and_stealth();
	test_grants_and_frp_guard();
	test_hooks_decisions();
	test_interactive_prompts();
	printf("[OK] aura_su LKM core tests passed\n");
	return 0;
}
