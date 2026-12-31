#pragma once

#ifndef MYCEL_INCLUDE_TYPES_H
#define MYCEL_INCLUDE_TYPES_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MYCEL_API_VERSION_MAJOR 0       ///< Public C ABI major version.
#define MYCEL_API_VERSION_MINOR 4       ///< Public C ABI minor version.
#define MYCEL_API_VERSION_PATCH 0       ///< Public C ABI patch version.
#define MYCEL_PUBLIC_PEER_ID_SIZE 32    ///< Size in bytes of a public SHA3-256 PeerID.
#define MYCEL_MAX_ENDPOINT_LEN 128      ///< Maximum length in bytes of a formatted endpoint string (including NUL).

#define MYCEL_PORT_NONE 0U              ///< Unspecified or invalid application port sentinel.
#define MYCEL_PORT_TUN_IPV6 1U          ///< Reserved system application port carrying IPv6 ULA TAP traffic.
#define MYCEL_PORT_SYSTEM_MAX 255U      ///< Upper bound of reserved system application ports.

#pragma region Constants declarations

	/// Error codes shared across the public C ABI, IPC protocol, and mycel-ctl CLI.
	typedef enum mycel_err {
		MYCEL_OK = 0,                   ///< Operation completed successfully.
		MYCEL_ERR_INVALID_ARG = -1,     ///< Invalid argument or malformed input.
		MYCEL_ERR_NOMEM = -2,           ///< Memory allocation failed.
		MYCEL_ERR_IO = -3,              ///< Underlying socket or I/O error.
		MYCEL_ERR_TIMEOUT = -4,         ///< Operation timed out before completion.
		MYCEL_ERR_NOT_CONNECTED = -5,   ///< IPC client is not connected or was disconnected.
		MYCEL_ERR_PEER_NOT_FOUND = -6,  ///< Target peer has no active session or route.
		MYCEL_ERR_MSG_TOO_LARGE = -7,   ///< Payload exceeds protocol or IPC limits.
		MYCEL_ERR_CRYPTO = -8,          ///< Cryptographic operation failed.
		MYCEL_ERR_DENIED = -9,          ///< Operation rejected by policy or exclusive port binding.
		MYCEL_ERR_INTERNAL = -10        ///< Internal or protocol framing error.
	} MycelErr;

	/// Underlying transport protocol kinds supported by libmycel and myceld.
	typedef enum mycel_transport_kind {
		MYCEL_TRANSPORT_UNKNOWN = 0,     ///< Unspecified or virtual transport.
		MYCEL_TRANSPORT_ETHERNET_L2 = 1, ///< Raw Ethernet frame transport (AF_PACKET).
		MYCEL_TRANSPORT_RAW_IP_L3 = 2,   ///< Raw IP packet transport (SOCK_RAW).
		MYCEL_TRANSPORT_UDP = 3,         ///< Non-blocking UDP datagram transport.
		MYCEL_TRANSPORT_TCP = 4          ///< Non-blocking TCP stream transport.
	} MycelTransportKind;

	/// Operational lifecycle states reported by a MycelNode instance.
	typedef enum mycel_node_state {
		MYCEL_STATE_STOPPED = 0,        ///< Node is stopped or uninitialized.
		MYCEL_STATE_STARTING = 1,       ///< Node is initializing subsystems.
		MYCEL_STATE_RUNNING = 2,        ///< Node is operational with at least one active transport interface.
		MYCEL_STATE_DEGRADED = 3        ///< Node is initialized but has no active transport interfaces.
	} MycelNodeState;

#pragma endregion

#pragma region Structures declaration

	/// Public 256-bit node identifier exported over IPC and the C ABI.
	typedef struct mycel_public_peer_id {
		uint8_t bytes[MYCEL_PUBLIC_PEER_ID_SIZE]; ///< Raw SHA3-256 PeerID bytes.
	} MycelPublicPeerId, * MycelPublicPeerIdPtr;

	/// Snapshot of an established remote peer exported by myceld.
	typedef struct mycel_peer_info {
		MycelPublicPeerId id;                    ///< Remote peer identifier.
		int32_t transport;                       ///< Underlying MycelTransportKind value.
		uint32_t rtt_ms;                         ///< Smoothed round-trip time in milliseconds.
		uint64_t last_seen_unix;                 ///< Last activity timestamp in Unix seconds.
		char endpoint[MYCEL_MAX_ENDPOINT_LEN];   ///< Formatted remote endpoint string.
	} MycelPeerInfo, * MycelPeerInfoPtr;

	/// Daemon status and aggregate traffic counters returned by STATUS_REQ.
	typedef struct mycel_node_status {
		MycelPublicPeerId self_id;               ///< Local node invariant PeerID.
		int32_t state;                           ///< Current MycelNodeState value.
		uint32_t active_peers;                   ///< Number of established link sessions.
		uint32_t known_routes;                   ///< Number of active entries in the Kademlia DHT.
		uint64_t rx_bytes;                       ///< Total wire bytes received across all interfaces.
		uint64_t tx_bytes;                       ///< Total wire bytes transmitted across all interfaces.
	} MycelNodeStatus, * MycelNodeStatusPtr;

	/// Incoming application payload delivered to an IPC client bound to dst_port.
	typedef struct mycel_incoming_msg {
		MycelPublicPeerId sender_id;             ///< Authenticated E2E sender PeerID.
		uint32_t src_port;                       ///< 32-bit application source port.
		uint32_t dst_port;                       ///< 32-bit application destination port.
		const uint8_t* payload;                  ///< Pointer to decrypted application payload bytes.
		size_t payload_len;                      ///< Length of payload in bytes.
		uint64_t timestamp_ms;                   ///< Monotonic reception timestamp in milliseconds.
	} MycelIncomingMsg, * MycelIncomingMsgPtr;

	/// Diagnostic speedtest metrics and status returned by SPEEDTEST_RESP.
	typedef struct mycel_speedtest_result {
		uint32_t test_id;                        ///< Correlation identifier matching the request.
		uint8_t status;                          ///< Completion or policy-denial status (MycelDiagStatus).
		uint32_t duration_ms;                    ///< Effective measured duration in milliseconds.
		uint64_t rx_bytes;                       ///< Total diagnostic bytes received.
		uint64_t tx_bytes;                       ///< Total diagnostic bytes transmitted.
		uint32_t rx_bps;                         ///< Measured receive throughput in bytes per second.
		uint32_t tx_bps;                         ///< Measured transmit throughput in bytes per second.
		uint16_t loss_permille;                  ///< Packet loss ratio in parts per thousand (0..1000).
		uint16_t jitter_ms;                      ///< Estimated inter-arrival jitter in milliseconds.
		uint16_t rtt_min_ms;                     ///< Minimum observed RTT in milliseconds.
		uint16_t rtt_avg_ms;                     ///< Average observed RTT in milliseconds.
		uint16_t rtt_max_ms;                     ///< Maximum observed RTT in milliseconds.
	} MycelSpeedtestResult, * MycelSpeedtestResultPtr;

	/// Opaque handle representing a connection to a local myceld IPC socket.
	typedef struct mycel_client MycelClient, * MycelClientPtr;

#define MYCEL_PEER_INFO_SIZE sizeof(MycelPeerInfo)               ///< Size in bytes of MycelPeerInfo.
#define MYCEL_NODE_STATUS_SIZE sizeof(MycelNodeStatus)           ///< Size in bytes of MycelNodeStatus.
#define MYCEL_INCOMING_MSG_SIZE sizeof(MycelIncomingMsg)         ///< Size in bytes of MycelIncomingMsg.
#define MYCEL_SPEEDTEST_RESULT_SIZE sizeof(MycelSpeedtestResult) ///< Size in bytes of MycelSpeedtestResult.

#pragma endregion

#ifdef __cplusplus
}
#endif

#endif