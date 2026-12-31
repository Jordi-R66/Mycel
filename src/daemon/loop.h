#pragma once

#ifndef MYCEL_DAEMON_LOOP_H
#define MYCEL_DAEMON_LOOP_H 1

#include <stddef.h>
#include <stdint.h>

#include "common/ipc.h"
#include "core/node.h"

#pragma region Daemon loop constants and errors

typedef enum mycel_daemon_const : uint32_t {
	MYCEL_DAEMON_MAX_IPC_CLIENTS = 16U,
	MYCEL_DAEMON_MAX_EPOLL_EVENTS = 32U,
	MYCEL_DAEMON_DEFAULT_TICK_MS = 250U,
	MYCEL_DAEMON_IPC_BACKLOG = 16U,
	MYCEL_DAEMON_IPC_PATH_MAX = 108U,
	MYCEL_DAEMON_IPC_MAX_PEERS_EXPORT = 128U,
	MYCEL_DAEMON_IPC_BUF_SIZE = MYCEL_IPC_HEADER_SIZE + MYCEL_IPC_MAX_PAYLOAD_SIZE
} MycelDaemonConst;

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
} MycelIpcClient, * MycelIpcClientPtr;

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
	MycelIpcClient clients[MYCEL_DAEMON_MAX_IPC_CLIENTS];
} MycelDaemonLoop, * MycelDaemonLoopPtr;

#define MYCEL_IPC_CLIENT_STRUCT_SIZE sizeof(MycelIpcClient)
#define MYCEL_DAEMON_LOOP_STRUCT_SIZE sizeof(MycelDaemonLoop)

#pragma endregion

#pragma region Daemon loop API

MycelDaemonErr mycelDaemonLoopInit(
	MycelDaemonLoopPtr loop,
	MycelNodePtr node,
	const char* ipc_socket_path,
	uint32_t tick_interval_ms,
	bool enable_signalfd
);

void mycelDaemonLoopDestroy(MycelDaemonLoopPtr loop);

MycelDaemonErr mycelDaemonLoopAttachIface(MycelDaemonLoopPtr loop, const MycelNetIface* iface);
MycelDaemonErr mycelDaemonLoopDetachIface(MycelDaemonLoopPtr loop, const MycelNetIface* iface);

MycelDaemonErr mycelDaemonLoopStep(MycelDaemonLoopPtr loop, int timeout_ms);
MycelDaemonErr mycelDaemonLoopRun(MycelDaemonLoopPtr loop);
void mycelDaemonLoopStop(MycelDaemonLoopPtr loop);

void mycelDaemonLoopOnLocalData(void* user_ctx, const MycelIncomingMsg* msg);

#pragma endregion

#endif