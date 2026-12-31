#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "common/paths.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#pragma region Internal helpers

static bool mycelCopyPath(const char* src, char* dst, size_t cap) {
	bool ok = false;

	if ((src != nullptr) && (dst != nullptr) && (cap > 0U)) {
		const size_t len = strlen(src);
		if ((len > 0U) && (len < cap)) {
			memcpy(dst, src, len + 1U);
			ok = true;
		}
	}

	return ok;
}

static bool mycelFormatUserSocketPath(char* out_path, size_t out_cap) {
	bool ok = false;

	if ((out_path != nullptr) && (out_cap > 0U)) {
		const char* xdg_runtime = getenv("XDG_RUNTIME_DIR");
		int written = -1;

		if ((xdg_runtime != nullptr) && (xdg_runtime[0] != '\0')) {
			written = snprintf(out_path, out_cap, "%s/mycel/myceld.sock", xdg_runtime);
		} else {
			written = snprintf(out_path, out_cap, "/tmp/mycel-%lu/myceld.sock", (unsigned long)geteuid());
		}

		ok = (written > 0) && ((size_t)written < out_cap);
	}

	return ok;
}

#pragma endregion

#pragma region Public API

bool mycelResolveDaemonSocketPath(const char* explicit_path, char* out_path, size_t out_cap) {
	bool ok = false;

	if ((out_path != nullptr) && (out_cap > 0U)) {
		out_path[0] = '\0';

		if (explicit_path != nullptr) {
			ok = mycelCopyPath(explicit_path, out_path, out_cap);
		} else {
			const char* env_sock = getenv("MYCEL_SOCKET");

			if ((env_sock != nullptr) && (env_sock[0] != '\0')) {
				ok = mycelCopyPath(env_sock, out_path, out_cap);
			} else if (geteuid() == 0U) {
				ok = mycelCopyPath("/run/mycel/myceld.sock", out_path, out_cap);
			} else {
				ok = mycelFormatUserSocketPath(out_path, out_cap);
			}
		}
	}

	return ok;
}

bool mycelResolveClientSocketPath(const char* explicit_path, char* out_path, size_t out_cap) {
	bool ok = false;

	if ((out_path != nullptr) && (out_cap > 0U)) {
		out_path[0] = '\0';

		if (explicit_path != nullptr) {
			ok = mycelCopyPath(explicit_path, out_path, out_cap);
		} else {
			const char* env_sock = getenv("MYCEL_SOCKET");

			if ((env_sock != nullptr) && (env_sock[0] != '\0')) {
				ok = mycelCopyPath(env_sock, out_path, out_cap);
			} else {
				char user_path[PATH_MAX] = {};
				const bool has_user_path = mycelFormatUserSocketPath(user_path, sizeof(user_path));

				if (has_user_path && (access(user_path, F_OK) == 0)) {
					ok = mycelCopyPath(user_path, out_path, out_cap);
				} else if (access("/run/mycel/myceld.sock", F_OK) == 0) {
					ok = mycelCopyPath("/run/mycel/myceld.sock", out_path, out_cap);
				} else if (has_user_path) {
					ok = mycelCopyPath(user_path, out_path, out_cap);
				} else {
					ok = mycelCopyPath("/run/mycel/myceld.sock", out_path, out_cap);
				}
			}
		}
	}

	return ok;
}

bool mycelResolveIdentityPath(const char* explicit_path, char* out_path, size_t out_cap) {
	bool ok = false;

	if ((out_path != nullptr) && (out_cap > 0U)) {
		out_path[0] = '\0';

		if (explicit_path != nullptr) {
			ok = mycelCopyPath(explicit_path, out_path, out_cap);
		} else {
			const char* env_key = getenv("MYCEL_KEY_FILE");

			if ((env_key != nullptr) && (env_key[0] != '\0')) {
				ok = mycelCopyPath(env_key, out_path, out_cap);
			} else if (geteuid() == 0U) {
				ok = mycelCopyPath("/var/lib/mycel/identity.key", out_path, out_cap);
			} else {
				const char* xdg_state = getenv("XDG_STATE_HOME");
				const char* home = getenv("HOME");
				int written = -1;

				if ((xdg_state != nullptr) && (xdg_state[0] != '\0')) {
					written = snprintf(out_path, out_cap, "%s/mycel/identity.key", xdg_state);
				} else if ((home != nullptr) && (home[0] != '\0')) {
					written = snprintf(out_path, out_cap, "%s/.local/state/mycel/identity.key", home);
				} else {
					written = snprintf(out_path, out_cap, "/tmp/mycel-%lu/identity.key", (unsigned long)geteuid());
				}

				ok = (written > 0) && ((size_t)written < out_cap);
			}
		}
	}

	return ok;
}

bool mycelEnsureParentDir(const char* file_path, mode_t mode) {
	bool ok = false;

	if ((file_path != nullptr) && (file_path[0] != '\0')) {
		char buf[PATH_MAX] = {};
		const size_t len = strlen(file_path);

		if (len < sizeof(buf)) {
			memcpy(buf, file_path, len + 1U);
			char* last_slash = strrchr(buf, '/');

			if ((last_slash == nullptr) || (last_slash == buf)) {
				ok = true;
			} else {
				*last_slash = '\0';
				ok = true;

				for (char* p = buf + 1; (*p != '\0') && ok; p++) {
					if (*p == '/') {
						*p = '\0';
						if ((mkdir(buf, mode) != 0) && (errno != EEXIST)) {
							ok = false;
						}
						*p = '/';
					}
				}

				if (ok && (mkdir(buf, mode) != 0) && (errno != EEXIST)) {
					ok = false;
				}
			}
		}
	}

	return ok;
}

#pragma endregion