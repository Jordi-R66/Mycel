#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "daemon/privs.h"

#include <cap-ng.h>
#include <grp.h>
#include <pwd.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <unistd.h>

MycelPrivsErr mycelDaemonApplyPrivs(const MycelPrivsConfig* cfg) {
	MycelPrivsErr output = MYCEL_PRIVS_ERR_NULL;

	if (cfg != nullptr) {
		output = MYCEL_PRIVS_OK;

		const bool has_user = (cfg->user != nullptr) && (cfg->user[0] != '\0');
		const bool has_group = (cfg->group != nullptr) && (cfg->group[0] != '\0');

		uid_t target_uid = getuid();
		gid_t target_gid = getgid();
		bool should_drop = false;

		if (has_user) {
			const struct passwd* pw = getpwnam(cfg->user);
			if (pw != nullptr) {
				target_uid = pw->pw_uid;
				target_gid = pw->pw_gid;
				should_drop = true;
			} else {
				output = MYCEL_PRIVS_ERR_LOOKUP;
			}
		}

		if ((output == MYCEL_PRIVS_OK) && has_group) {
			const struct group* gr = getgrnam(cfg->group);
			if (gr != nullptr) {
				target_gid = gr->gr_gid;
				should_drop = true;
			} else {
				output = MYCEL_PRIVS_ERR_LOOKUP;
			}
		}

		if ((output == MYCEL_PRIVS_OK) && should_drop) {
			const bool dropped =
				(setgroups(0U, nullptr) == 0) &&
				(setgid(target_gid) == 0) &&
				(setuid(target_uid) == 0) &&
				(geteuid() == target_uid) &&
				(getegid() == target_gid);
			output = dropped ? MYCEL_PRIVS_OK : MYCEL_PRIVS_ERR_DROP;
		}

		if (output == MYCEL_PRIVS_OK) {
			capng_clear(CAPNG_SELECT_CAPS);
			output = (capng_apply(CAPNG_SELECT_CAPS) == 0)
				? MYCEL_PRIVS_OK
				: MYCEL_PRIVS_ERR_DROP;
		}

		if ((output == MYCEL_PRIVS_OK) && cfg->disable_dumpable) {
			output = (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0)
				? MYCEL_PRIVS_OK
				: MYCEL_PRIVS_ERR_HARDEN;
		}

		if ((output == MYCEL_PRIVS_OK) && cfg->no_new_privs) {
			output = (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0)
				? MYCEL_PRIVS_OK
				: MYCEL_PRIVS_ERR_HARDEN;
		}
	}

	return output;
}