#pragma once

#ifndef MYCEL_DAEMON_LOOP_H
#define MYCEL_DAEMON_LOOP_H 1

#include <stddef.h>
#include <stdint.h>

#include "common/ipc.h"
#include "core/node.h"
#include "daemon/tun.h"

#pragma region Daemon loop constants and errors

/// Reactor limits, default timings, and buffer capacities for myceld.
typedef enum mycel_daemon_const : uint32_t {
	MYCEL_DAEMON_MAX_IPC_CLIENTS = 16U,
	MYCEL_DAEMON_MAX_BOUND_PORTS = 16U,
	MYCEL_DAEMON_APP_HEADER_SIZE = 8U,
	MYCEL_DAEMON_MAX_EPOLL_EVENTS = 32U,
	MYCEL_DAEMON_DEFAULT_TICK_MS = 250U,
	MYCEL_DAEMON_IPC_BACKLOG = 16U,
	MYCEL_DAEMON_IPC_PATH_MAX = 108U,
	MYCEL_DAEMON_IPC_MAX_PEERS_EXPORT = 128U,
	MYCEL_DAEMON_IPC_BUF_SIZE = MYCEL_IPC_HEADER_SIZE + MYCEL_IPC_MAX_PAYLOAD_SIZE
} MycelDaemonConst;

/// Return status codes for daemon reactor operations.
typedef enum mycel_daemon_err : int8_t {
	MYCEL_DAEMON_OK = 0,
	MYCEL_DAEMON_ERR_NULL = -1,
	MYCEL_DAEMON_ERR_INVALID_ARG = -2,
	MYCEL_DAEMON_ERR_NOMEM = -3,
	MYCEL_DAEMON_ERR_IO = -4,
	MYCEL_DAEMON_ERR_STATE = -5
} MycelDaemonErr;

#pragma endregion

#pragma region Data structures

/// Callback invoked when the daemon reactor receives SIGHUP for live configuration reload.
typedef void (*MycelDaemonReloadFn)(void* user_ctx);

/// Per-connection state for a local Unix domain IPC client.
typedef struct mycel_ipc_client {
	int fd;
	bool active;
	bool handshake_done;
	uint8_t* rx_buf;
	size_t rx_cap;
	size_t rx_len;
	uint8_t* tx_buf;
	size_t tx_cap;
	size_t tx_len;
	size_t tx_off;
	uint32_t bound_ports[MYCEL_DAEMON_MAX_BOUND_PORTS];
	size_t bound_port_count;
} MycelIpcClient, * MycelIpcClientPtr;

/// Main epoll event loop state owning network interfaces, virtual TAP, timerfd, signalfd, and IPC clients.
typedef struct mycel_daemon_loop {
	MycelNodePtr node;
	int epoll_fd;
	int ipc_listen_fd;
	int timer_fd;
	int signal_fd;
	bool running;
	bool initialized;
	uint32_t tick_interval_ms;
	char ipc_socket_path[MYCEL_DAEMON_IPC_PATH_MAX];
	MycelTap tap;
	MycelDaemonReloadFn on_reload;
	void* reload_ctx;
	MycelIpcClient clients[MYCEL_DAEMON_MAX_IPC_CLIENTS];
	bool speedtest_pending;
	size_t speedtest_client_idx;
	uint32_t speedtest_id;
	uint32_t next_speedtest_id;
	MycelPeerId speedtest_peer;
	uint64_t speedtest_deadline_ms;
} MycelDaemonLoop, * MycelDaemonLoopPtr;

#define MYCEL_IPC_CLIENT_STRUCT_SIZE sizeof(MycelIpcClient)
#define MYCEL_DAEMON_LOOP_STRUCT_SIZE sizeof(MycelDaemonLoop)

#pragma endregion

#pragma region Daemon loop API

/// Initializes the epoll reactor, binds the Unix IPC listening socket, sets up the periodic
/// tick timerfd, optionally installs signalfd for SIGINT/SIGTERM/SIGHUP, and attaches all open node interfaces.
MycelDaemonErr mycelDaemonLoopInit(
	MycelDaemonLoopPtr loop,
	MycelNodePtr node,
	const char* ipc_socket_path,
	uint32_t tick_interval_ms,
	bool enable_signalfd
);

/// Closes all connected IPC clients, the virtual TAP interface, file descriptors, removes the IPC socket, and zeroes loop.
void mycelDaemonLoopDestroy(MycelDaemonLoopPtr loop);

/// Registers an optional SIGHUP callback used to reload runtime configuration without stopping the daemon.
void mycelDaemonLoopSetReloadHandler(MycelDaemonLoopPtr loop, MycelDaemonReloadFn fn, void* user_ctx);

/// Dynamically updates the periodic timerfd interval in milliseconds while the loop is running.
MycelDaemonErr mycelDaemonLoopSetTickInterval(MycelDaemonLoopPtr loop, uint32_t tick_interval_ms);

/// Opens a virtual Linux TAP interface (e.g. "mycel0" or "mycel%d") and registers it into the epoll reactor.
MycelDaemonErr mycelDaemonLoopAttachTap(MycelDaemonLoopPtr loop, const char* tap_name, uint32_t mtu);

/// Detaches and closes the active virtual Linux TAP interface if one is open.
void mycelDaemonLoopDetachTap(MycelDaemonLoopPtr loop);

/// Registers an open network interface file descriptor into the daemon epoll reactor.
MycelDaemonErr mycelDaemonLoopAttachIface(MycelDaemonLoopPtr loop, const MycelNetIface* iface);

/// Removes a network interface file descriptor from the daemon epoll reactor.
MycelDaemonErr mycelDaemonLoopDetachIface(MycelDaemonLoopPtr loop, const MycelNetIface* iface);

/// Runs a single epoll_wait iteration (up to timeout_ms) and dispatches all ready events.
MycelDaemonErr mycelDaemonLoopStep(MycelDaemonLoopPtr loop, int timeout_ms);

/// Runs the daemon event loop until mycelDaemonLoopStop() is called or a fatal I/O error occurs.
MycelDaemonErr mycelDaemonLoopRun(MycelDaemonLoopPtr loop);

/// Signals the event loop to exit cleanly after the current iteration.
void mycelDaemonLoopStop(MycelDaemonLoopPtr loop);

/// Node callback invoked when a DATA frame reaches this local node.
/// Extracts the 8-byte application port header, mirrors/injects local traffic into the TAP device,
/// and forwards the payload only to the IPC client that has bound dst_port.
void mycelDaemonLoopOnLocalData(void* user_ctx, const MycelIncomingMsg* msg);

/// Node callback invoked when a DIAG_SPEEDTEST_RESULT frame arrives; forwards it to the awaiting IPC client.
void mycelDaemonLoopOnDiagResult(void* user_ctx, const MycelPeerId* peer_id, const MycelDiagResult* result);

#pragma endregion

#endif