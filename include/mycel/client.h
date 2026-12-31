#pragma once

#ifndef MYCEL_INCLUDE_CLIENT_H
#define MYCEL_INCLUDE_CLIENT_H 1

#include "mycel/types.h"

#ifdef __cplusplus
extern "C" {
#endif

#pragma region Client macros definitions

#if defined(__GNUC__) || defined(__clang__)
#define MYCEL_API __attribute__((visibility("default")))
#else
#define MYCEL_API
#endif

#define MYCEL_DEFAULT_SOCKET_PATH "/run/mycel/myceld.sock" ///< Default system-wide myceld IPC socket path.
#define MYCEL_CLIENT_MAX_PAYLOAD_SIZE 16384                ///< Maximum application payload size accepted by mycelClientSend.

#pragma endregion

#pragma region Client API declarations

	/// Returns the packed client library API version (major << 16 | minor << 8 | patch).
	MYCEL_API uint32_t mycelApiVersion(void);

	/// Returns a static human-readable string describing the given MycelErr code.
	MYCEL_API const char* mycelErrStr(MycelErr err);

	/// Connects to a local myceld Unix IPC socket and performs the HELLO handshake.
	/// If socket_path is nullptr, the path is resolved automatically (MYCEL_SOCKET, XDG, /run).
	MYCEL_API MycelErr mycelClientConnect(MycelClientPtr* out_client, const char* socket_path);

	/// Closes the IPC connection and frees all resources associated with client.
	MYCEL_API void mycelClientDisconnect(MycelClientPtr client);

	/// Returns the underlying Unix socket file descriptor for external poll/epoll integration,
	/// or -1 if client is null or disconnected.
	MYCEL_API int mycelClientGetFd(const MycelClient* client);

	/// Queries the local daemon for a snapshot of its node status and traffic counters.
	MYCEL_API MycelErr mycelClientGetStatus(MycelClientPtr client, MycelNodeStatusPtr out_status);

	/// Retrieves up to max_peers known mesh peers from the daemon and writes the total count to out_count.
	MYCEL_API MycelErr mycelClientListPeers(MycelClientPtr client, MycelPeerInfoPtr out_peers, size_t max_peers, size_t* out_count);

	/// Exclusively binds a local application port (> 0) to this IPC client so incoming frames
	/// targeting this port are routed to it. Returns MYCEL_ERR_DENIED if another client owns the port.
	MYCEL_API MycelErr mycelClientBind(MycelClientPtr client, uint32_t port);

	/// Releases a previously bound local application port owned by this IPC client.
	MYCEL_API MycelErr mycelClientUnbind(MycelClientPtr client, uint32_t port);

	/// Sends an application payload to dest_id on dst_port (must be > 0), tagged with src_port (0 if unspecified).
	MYCEL_API MycelErr mycelClientSend(
		MycelClientPtr client,
		const MycelPublicPeerId* dest_id,
		uint32_t src_port,
		uint32_t dst_port,
		const uint8_t* payload,
		size_t payload_len
	);

	/// Waits up to timeout_ms (< 0 for infinite, 0 for non-blocking) for the next incoming message
	/// destined to one of this client's bound ports. The payload pointer remains valid until the next call.
	MYCEL_API MycelErr mycelClientRecv(MycelClientPtr client, MycelIncomingMsgPtr out_msg, int32_t timeout_ms);

	/// Requests an on-demand diagnostic speedtest against peer_id and blocks until the daemon returns
	/// the result or a timeout/policy error occurs.
	MYCEL_API MycelErr mycelClientSpeedtest(
		MycelClientPtr client,
		const MycelPublicPeerId* peer_id,
		uint32_t duration_ms,
		uint64_t max_bytes,
		MycelSpeedtestResultPtr out_result
	);

#pragma endregion

#ifdef __cplusplus
}
#endif

#endif