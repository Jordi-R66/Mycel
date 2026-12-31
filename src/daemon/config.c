#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "daemon/config.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#pragma region Internal helpers

static bool mycelConfigFileExists(const char* path) {
	bool exists = false;

	if ((path != nullptr) && (path[0] != '\0')) {
		struct stat st = {};
		if ((stat(path, &st) == 0) && S_ISREG(st.st_mode)) {
			exists = true;
		}
	}

	return exists;
}

static char* mycelConfigTrim(char* str) {
	char* start = str;

	if (start != nullptr) {
		while ((*start != '\0') && isspace((unsigned char)*start)) {
			start++;
		}

		size_t len = strlen(start);
		while ((len > 0U) && isspace((unsigned char)start[len - 1U])) {
			start[len - 1U] = '\0';
			len--;
		}

		if ((len >= 2U) &&
			(((start[0] == '"') && (start[len - 1U] == '"')) ||
			 ((start[0] == '\'') && (start[len - 1U] == '\'')))) {
			start[len - 1U] = '\0';
			start++;
		}
	}

	return start;
}

static bool mycelConfigParseBool(const char* val, bool* out_bool) {
	bool ok = false;

	if ((val != nullptr) && (out_bool != nullptr)) {
		if ((strcasecmp(val, "1") == 0) ||
			(strcasecmp(val, "true") == 0) ||
			(strcasecmp(val, "yes") == 0) ||
			(strcasecmp(val, "on") == 0)) {
			*out_bool = true;
			ok = true;
		} else if ((strcasecmp(val, "0") == 0) ||
				   (strcasecmp(val, "false") == 0) ||
				   (strcasecmp(val, "no") == 0) ||
				   (strcasecmp(val, "off") == 0)) {
			*out_bool = false;
			ok = true;
		}
	}

	return ok;
}

static bool mycelConfigCopyStr(char* dst, size_t dst_cap, const char* src) {
	bool ok = false;

	if ((dst != nullptr) && (dst_cap > 0U) && (src != nullptr)) {
		const size_t len = strlen(src);
		if (len < dst_cap) {
			memcpy(dst, src, len + 1U);
			ok = true;
		}
	}

	return ok;
}

static MycelConfigErr mycelConfigApplyKeyValue(MycelDaemonConfigPtr cfg, const char* key, const char* val) {
	MycelConfigErr err = MYCEL_CONFIG_ERR_PARSE;

	if ((cfg != nullptr) && (key != nullptr) && (val != nullptr) && (key[0] != '\0')) {
		if (strcmp(key, "ipc_socket") == 0) {
			if (val[0] == '\0') {
				cfg->ipc_socket[0] = '\0';
				cfg->has_ipc_socket = false;
				err = MYCEL_CONFIG_OK;
			} else if (mycelConfigCopyStr(cfg->ipc_socket, sizeof(cfg->ipc_socket), val)) {
				cfg->has_ipc_socket = true;
				err = MYCEL_CONFIG_OK;
			} else {
				err = MYCEL_CONFIG_ERR_OVERFLOW;
			}
		} else if (strcmp(key, "key_file") == 0) {
			if (val[0] == '\0') {
				cfg->key_file[0] = '\0';
				cfg->has_key_file = false;
				err = MYCEL_CONFIG_OK;
			} else if (mycelConfigCopyStr(cfg->key_file, sizeof(cfg->key_file), val)) {
				cfg->has_key_file = true;
				err = MYCEL_CONFIG_OK;
			} else {
				err = MYCEL_CONFIG_ERR_OVERFLOW;
			}
		} else if (strcmp(key, "tap_name") == 0) {
			if (val[0] == '\0') {
				cfg->tap_name[0] = '\0';
				cfg->has_tap_name = false;
				err = MYCEL_CONFIG_OK;
			} else if (mycelConfigCopyStr(cfg->tap_name, sizeof(cfg->tap_name), val)) {
				cfg->has_tap_name = true;
				err = MYCEL_CONFIG_OK;
			} else {
				err = MYCEL_CONFIG_ERR_OVERFLOW;
			}
		} else if (strcmp(key, "tap") == 0) {
			bool enabled = true;
			if (mycelConfigParseBool(val, &enabled)) {
				cfg->disable_tap = !enabled;
				err = MYCEL_CONFIG_OK;
			}
		} else if (strcmp(key, "disable_tap") == 0) {
			bool disabled = false;
			if (mycelConfigParseBool(val, &disabled)) {
				cfg->disable_tap = disabled;
				err = MYCEL_CONFIG_OK;
			}
		} else if (strcmp(key, "ephemeral") == 0) {
			bool eph = false;
			if (mycelConfigParseBool(val, &eph)) {
				cfg->ephemeral = eph;
				err = MYCEL_CONFIG_OK;
			}
		} else if (strcmp(key, "outbound_only") == 0) {
			bool out_only = false;
			if (mycelConfigParseBool(val, &out_only)) {
				cfg->outbound_only = out_only;
				err = MYCEL_CONFIG_OK;
			}
		} else if (strcmp(key, "user") == 0) {
			if (val[0] == '\0') {
				cfg->drop_user[0] = '\0';
				cfg->has_drop_user = false;
				err = MYCEL_CONFIG_OK;
			} else if (mycelConfigCopyStr(cfg->drop_user, sizeof(cfg->drop_user), val)) {
				cfg->has_drop_user = true;
				err = MYCEL_CONFIG_OK;
			} else {
				err = MYCEL_CONFIG_ERR_OVERFLOW;
			}
		} else if (strcmp(key, "group") == 0) {
			if (val[0] == '\0') {
				cfg->drop_group[0] = '\0';
				cfg->has_drop_group = false;
				err = MYCEL_CONFIG_OK;
			} else if (mycelConfigCopyStr(cfg->drop_group, sizeof(cfg->drop_group), val)) {
				cfg->has_drop_group = true;
				err = MYCEL_CONFIG_OK;
			} else {
				err = MYCEL_CONFIG_ERR_OVERFLOW;
			}
		} else if (strcmp(key, "tick_ms") == 0) {
			char* end = nullptr;
			errno = 0;
			const unsigned long parsed = strtoul(val, &end, 10);
			if ((errno == 0) && (end != val) && (*end == '\0') && (parsed > 0UL) && (parsed <= 60000UL)) {
				cfg->tick_ms = (uint32_t)parsed;
				err = MYCEL_CONFIG_OK;
			}
		} else if (strcmp(key, "listen") == 0) {
			if (val[0] != '\0') {
				if (cfg->listen_count >= (size_t)MYCEL_CONFIG_MAX_LISTEN_SPECS) {
					err = MYCEL_CONFIG_ERR_OVERFLOW;
				} else if (mycelConfigCopyStr(cfg->listen_specs[cfg->listen_count], MYCEL_CONFIG_STR_MAX, val)) {
					cfg->listen_count++;
					err = MYCEL_CONFIG_OK;
				} else {
					err = MYCEL_CONFIG_ERR_OVERFLOW;
				}
			}
		} else if ((strcmp(key, "peer") == 0) || (strcmp(key, "bootstrap") == 0)) {
			if (val[0] != '\0') {
				if (cfg->bootstrap_count >= (size_t)MYCEL_CONFIG_MAX_BOOTSTRAP_PEERS) {
					err = MYCEL_CONFIG_ERR_OVERFLOW;
				} else if (mycelConfigCopyStr(cfg->bootstrap_peers[cfg->bootstrap_count], MYCEL_CONFIG_STR_MAX, val)) {
					cfg->bootstrap_count++;
					err = MYCEL_CONFIG_OK;
				} else {
					err = MYCEL_CONFIG_ERR_OVERFLOW;
				}
			}
		}
	}

	return err;
}

#pragma endregion

#pragma region Configuration API

void mycelConfigSetDefaults(MycelDaemonConfigPtr cfg) {
	if (cfg != nullptr) {
		memset(cfg, 0, sizeof(*cfg));
		cfg->tick_ms = (uint32_t)MYCEL_CONFIG_DEFAULT_TICK_MS;
	}
}

MycelConfigErr mycelConfigResolvePath(
	const char* explicit_path,
	char* out_path,
	size_t out_cap,
	bool* out_exists
) {
	MycelConfigErr err = MYCEL_CONFIG_ERR_NULL;

	if ((out_path != nullptr) && (out_exists != nullptr)) {
		*out_exists = false;
		if (out_cap == 0U) {
			err = MYCEL_CONFIG_ERR_INVALID_ARG;
		} else {
			out_path[0] = '\0';

			if ((explicit_path != nullptr) && (explicit_path[0] != '\0')) {
				if (mycelConfigCopyStr(out_path, out_cap, explicit_path)) {
					*out_exists = mycelConfigFileExists(out_path);
					err = MYCEL_CONFIG_OK;
				} else {
					err = MYCEL_CONFIG_ERR_OVERFLOW;
				}
			} else {
				char candidate[MYCEL_CONFIG_PATH_MAX] = {};
				bool resolved = false;

				if (geteuid() != 0U) {
					const char* xdg_cfg = getenv("XDG_CONFIG_HOME");
					const char* home = getenv("HOME");

					if ((xdg_cfg != nullptr) && (xdg_cfg[0] != '\0')) {
						const int n = snprintf(candidate, sizeof(candidate), "%s/mycel/myceld.conf", xdg_cfg);
						if ((n > 0) && ((size_t)n < sizeof(candidate)) && mycelConfigFileExists(candidate)) {
							resolved = mycelConfigCopyStr(out_path, out_cap, candidate);
						}
					} else if ((home != nullptr) && (home[0] != '\0')) {
						const int n = snprintf(candidate, sizeof(candidate), "%s/.config/mycel/myceld.conf", home);
						if ((n > 0) && ((size_t)n < sizeof(candidate)) && mycelConfigFileExists(candidate)) {
							resolved = mycelConfigCopyStr(out_path, out_cap, candidate);
						}
					}
				}

				if ((!resolved) && mycelConfigFileExists("/etc/mycel/myceld.conf")) {
					resolved = mycelConfigCopyStr(out_path, out_cap, "/etc/mycel/myceld.conf");
				}

				*out_exists = resolved;
				err = MYCEL_CONFIG_OK;
			}
		}
	}

	return err;
}

MycelConfigErr mycelConfigLoadFile(const char* path, MycelDaemonConfigPtr cfg) {
	MycelConfigErr err = MYCEL_CONFIG_ERR_NULL;

	if ((path != nullptr) && (cfg != nullptr)) {
		if (path[0] == '\0') {
			err = MYCEL_CONFIG_ERR_INVALID_ARG;
		} else {
			FILE* fp = fopen(path, "re");
			if (fp == nullptr) {
				err = MYCEL_CONFIG_ERR_IO;
			} else {
				char line[MYCEL_CONFIG_MAX_LINE_LEN] = {};
				err = MYCEL_CONFIG_OK;

				while ((err == MYCEL_CONFIG_OK) && (fgets(line, (int)sizeof(line), fp) != nullptr)) {
					const size_t raw_len = strlen(line);
					if ((raw_len == (sizeof(line) - 1U)) && (line[raw_len - 1U] != '\n') && (!feof(fp))) {
						err = MYCEL_CONFIG_ERR_OVERFLOW;
					} else {
						bool in_quotes = false;
						char quote_char = '\0';
						for (size_t i = 0U; line[i] != '\0'; i++) {
							if ((line[i] == '"') || (line[i] == '\'')) {
								if (!in_quotes) {
									in_quotes = true;
									quote_char = line[i];
								} else if (line[i] == quote_char) {
									in_quotes = false;
								}
							} else if ((!in_quotes) && ((line[i] == '#') || (line[i] == ';'))) {
								line[i] = '\0';
								break;
							}
						}

						char* trimmed = mycelConfigTrim(line);
						const size_t tlen = strlen(trimmed);

						if ((tlen > 0U) && !((trimmed[0] == '[') && (trimmed[tlen - 1U] == ']'))) {
							char* eq = strchr(trimmed, '=');
							if (eq == nullptr) {
								err = MYCEL_CONFIG_ERR_PARSE;
							} else {
								*eq = '\0';
								char* key = mycelConfigTrim(trimmed);
								char* val = mycelConfigTrim(eq + 1);
								err = mycelConfigApplyKeyValue(cfg, key, val);
							}
						}
					}
				}

				if ((err == MYCEL_CONFIG_OK) && ferror(fp)) {
					err = MYCEL_CONFIG_ERR_IO;
				}

				(void)fclose(fp);
			}
		}
	}

	return err;
}

#pragma endregion