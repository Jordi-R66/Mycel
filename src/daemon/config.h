#pragma once

#ifndef MYCEL_DAEMON_CONFIG_H
#define MYCEL_DAEMON_CONFIG_H 1

#include <stddef.h>
#include <stdint.h>

#pragma region Configuration constants and error codes

/// Global limits and default values for the myceld configuration parser.
typedef enum mycel_config_const : uint32_t {
	MYCEL_CONFIG_MAX_LISTEN_SPECS = 16U,		///< Maximum number of listen interface specifications allowed in a configuration file.
	MYCEL_CONFIG_MAX_BOOTSTRAP_PEERS = 32U,		///< Maximum number of bootstrap peer endpoints allowed in a configuration file.
	MYCEL_CONFIG_MAX_LINE_LEN = 512U,			///< Maximum length in bytes of a single line read from a configuration file (including NUL terminator).
	MYCEL_CONFIG_PATH_MAX = 4096U,				///< Maximum length in bytes of a filesystem path stored in the configuration (including NUL terminator).
	MYCEL_CONFIG_STR_MAX = 256U,				///< Maximum length in bytes of a generic string value such as an endpoint, socket, or user/group name.
	MYCEL_CONFIG_DEFAULT_TICK_MS = 250U			///< Default periodic reactor tick interval in milliseconds when not overridden by config or CLI.
} MycelConfigConst;

/// Return status codes for configuration resolution and parsing functions.
typedef enum mycel_config_err : int8_t {
	MYCEL_CONFIG_OK = 0,						///< Operation completed successfully.
	MYCEL_CONFIG_ERR_NULL = -1,					///< A required pointer argument was nullptr.
	MYCEL_CONFIG_ERR_INVALID_ARG = -2,			///< An argument value was invalid (e.g. empty path or zero output buffer capacity).
	MYCEL_CONFIG_ERR_IO = -3,					///< A filesystem I/O error occurred while opening or reading the configuration file.
	MYCEL_CONFIG_ERR_PARSE = -4,				///< A syntax error, unknown key, or invalid value was encountered while parsing the file.
	MYCEL_CONFIG_ERR_OVERFLOW = -5				///< A line, string value, or repeatable list exceeded its fixed buffer capacity.
} MycelConfigErr;

#pragma endregion

#pragma region Configuration structures

/// Parsed and merged runtime configuration for myceld.
typedef struct mycel_daemon_config {
	char config_path[MYCEL_CONFIG_PATH_MAX];								///< Resolved path to the active configuration file, if any.
	bool has_config_path;													///< True if config_path points to an existing configuration file.

	char ipc_socket[MYCEL_CONFIG_STR_MAX];									///< Configured Unix domain IPC socket path.
	bool has_ipc_socket;													///< True if ipc_socket was explicitly set.

	char key_file[MYCEL_CONFIG_PATH_MAX];									///< Configured persistent identity key file path.
	bool has_key_file;														///< True if key_file was explicitly set.

	char tap_name[MYCEL_CONFIG_STR_MAX];									///< Configured virtual Linux TAP interface name (e.g. "mycel0" or "mycel%d").
	bool has_tap_name;														///< True if tap_name was explicitly set.
	bool disable_tap;														///< True if the virtual TAP interface is explicitly disabled.

	char drop_user[MYCEL_CONFIG_STR_MAX];									///< Target system username for privilege dropping after interface initialization.
	bool has_drop_user;														///< True if drop_user was explicitly set.

	char drop_group[MYCEL_CONFIG_STR_MAX];									///< Target system group name for privilege dropping after interface initialization.
	bool has_drop_group;													///< True if drop_group was explicitly set.

	uint32_t tick_ms;														///< Periodic reactor tick interval in milliseconds (valid range: 1..60000).

	char listen_specs[MYCEL_CONFIG_MAX_LISTEN_SPECS][MYCEL_CONFIG_STR_MAX];	///< List of transport listen specifications (e.g. "udp://0.0.0.0:7777").
	size_t listen_count;													///< Number of valid entries in listen_specs.

	char bootstrap_peers[MYCEL_CONFIG_MAX_BOOTSTRAP_PEERS][MYCEL_CONFIG_STR_MAX];	///< List of bootstrap peer endpoints to connect to on startup and reload.
	size_t bootstrap_count;															///< Number of valid entries in bootstrap_peers.

	bool ephemeral;															///< True if the daemon should use a RAM-only ephemeral identity instead of a key file.
	bool outbound_only;														///< True if the daemon should bind an ephemeral UDP port (0) when no listen specs are given.
} MycelDaemonConfig, * MycelDaemonConfigPtr;

/// Size in bytes of the MycelDaemonConfig structure.
#define MYCEL_DAEMON_CONFIG_STRUCT_SIZE sizeof(MycelDaemonConfig)

#pragma endregion

#pragma region Configuration API

/// Initializes a MycelDaemonConfig structure to safe default values.
void mycelConfigSetDefaults(MycelDaemonConfigPtr cfg);

/// Resolves the configuration file path into out_path.
/// Checks explicit_path first, then $XDG_CONFIG_HOME/mycel/myceld.conf (or ~/.config/mycel/myceld.conf)
/// for non-root users, and finally /etc/mycel/myceld.conf.
/// Sets *out_exists to true if a regular file exists at the resolved path.
MycelConfigErr mycelConfigResolvePath(
	const char* explicit_path,
	char* out_path,
	size_t out_cap,
	bool* out_exists
);

/// Parses a key=value configuration file at path and populates cfg.
/// Supports '#' and ';' comments, optional [section] headers, quoted values,
/// and repeatable 'listen' / 'peer' / 'bootstrap' keys.
MycelConfigErr mycelConfigLoadFile(const char* path, MycelDaemonConfigPtr cfg);

#pragma endregion

#endif