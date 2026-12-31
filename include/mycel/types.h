#pragma once

#ifndef MYCEL_INCLUDE_TYPES_H
#define MYCEL_INCLUDE_TYPES_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MYCEL_API_VERSION_MAJOR 0
#define MYCEL_API_VERSION_MINOR 2
#define MYCEL_API_VERSION_PATCH 0
#define MYCEL_PUBLIC_PEER_ID_SIZE 32
#define MYCEL_MAX_ENDPOINT_LEN 128

#define MYCEL_PORT_NONE 0U
#define MYCEL_PORT_TUN_IPV6 1U
#define MYCEL_PORT_SYSTEM_MAX 255U

#pragma region Constants declarations

	typedef enum mycel_err {
		MYCEL_OK = 0,
		MYCEL_ERR_INVALID_ARG = -1,
		MYCEL_ERR_NOMEM = -2,
		MYCEL_ERR_IO = -3,
		MYCEL_ERR_TIMEOUT = -4,
		MYCEL_ERR_NOT_CONNECTED = -5,
		MYCEL_ERR_PEER_NOT_FOUND = -6,
		MYCEL_ERR_MSG_TOO_LARGE = -7,
		MYCEL_ERR_CRYPTO = -8,
		MYCEL_ERR_DENIED = -9,
		MYCEL_ERR_INTERNAL = -10
	} MycelErr;

	typedef enum mycel_transport_kind {
		MYCEL_TRANSPORT_UNKNOWN = 0,
		MYCEL_TRANSPORT_ETHERNET_L2 = 1,
		MYCEL_TRANSPORT_RAW_IP_L3 = 2,
		MYCEL_TRANSPORT_UDP = 3,
		MYCEL_TRANSPORT_TCP = 4
	} MycelTransportKind;

	typedef enum mycel_node_state {
		MYCEL_STATE_STOPPED = 0,
		MYCEL_STATE_STARTING = 1,
		MYCEL_STATE_RUNNING = 2,
		MYCEL_STATE_DEGRADED = 3
	} MycelNodeState;

#pragma endregion

#pragma region Structures declaration

	typedef struct mycel_public_peer_id {
		uint8_t bytes[MYCEL_PUBLIC_PEER_ID_SIZE];
	} MycelPublicPeerId, * MycelPublicPeerIdPtr;

	typedef struct mycel_peer_info {
		MycelPublicPeerId id;
		int32_t transport;
		uint32_t rtt_ms;
		uint64_t last_seen_unix;
		char endpoint[MYCEL_MAX_ENDPOINT_LEN];
	} MycelPeerInfo, * MycelPeerInfoPtr;

	typedef struct mycel_node_status {
		MycelPublicPeerId self_id;
		int32_t state;
		uint32_t active_peers, known_routes;
		uint64_t rx_bytes, tx_bytes;
	} MycelNodeStatus, * MycelNodeStatusPtr;

	typedef struct mycel_incoming_msg {
		MycelPublicPeerId sender_id;
		uint32_t src_port;
		uint32_t dst_port;
		const uint8_t* payload;
		size_t payload_len;
		uint64_t timestamp_ms;
	} MycelIncomingMsg, * MycelIncomingMsgPtr;

	typedef struct mycel_client MycelClient, * MycelClientPtr;

#define MYCEL_PEER_INFO_SIZE sizeof(MycelPeerInfo)
#define MYCEL_NODE_STATUS_SIZE sizeof(MycelNodeStatus)
#define MYCEL_INCOMING_MSG_SIZE sizeof(MycelIncomingMsg)

#pragma endregion

#ifdef __cplusplus
}
#endif

#endif