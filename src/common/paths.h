#pragma once

#ifndef MYCEL_COMMON_PATHS_H
#define MYCEL_COMMON_PATHS_H 1

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

#pragma region Path resolution API

/// Resolves the IPC Unix socket path for myceld using the priority order:
/// explicit_path -> MYCEL_SOCKET -> /run/mycel/myceld.sock (if root) ->
/// $XDG_RUNTIME_DIR/mycel/myceld.sock -> /tmp/mycel-<uid>/myceld.sock.
/// Returns true if a valid null-terminated path was written into out_path.
bool mycelResolveDaemonSocketPath(const char* explicit_path, char* out_path, size_t out_cap);

/// Resolves the IPC Unix socket path for libmycel-client / mycel-ctl using:
/// explicit_path -> MYCEL_SOCKET -> existing user socket -> existing /run/mycel/myceld.sock
/// -> fallback user socket path.
/// Returns true if a valid null-terminated path was written into out_path.
bool mycelResolveClientSocketPath(const char* explicit_path, char* out_path, size_t out_cap);

/// Resolves the persistent identity key file path using:
/// explicit_path -> MYCEL_KEY_FILE -> /var/lib/mycel/identity.key (if root) ->
/// $XDG_STATE_HOME/mycel/identity.key -> $HOME/.local/state/mycel/identity.key ->
/// /tmp/mycel-<uid>/identity.key.
/// Returns true if a valid null-terminated path was written into out_path.
bool mycelResolveIdentityPath(const char* explicit_path, char* out_path, size_t out_cap);

/// Recursively creates all missing parent directories of file_path (equivalent to `mkdir -p`)
/// with permissions set to mode. Ignores existing directories (EEXIST).
/// Returns true on success or if file_path has no parent directory to create.
bool mycelEnsureParentDir(const char* file_path, mode_t mode);

#pragma endregion

#endif