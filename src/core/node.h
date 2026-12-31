#pragma once

#ifndef MYCEL_CORE_NODE_H
#define MYCEL_CORE_NODE_H 1

#include <stddef.h>
#include <stdint.h>

#include "mycel/types.h"
#include "common/frame.h"
#include "core/session.h"
#include "core/dht.h"
#include "core/diag.h"
#include "transport/transport.h"

#pragma region Node constants and errors

/// Default protocol limits, timers, and polling bounds for the core node orchestrator.
typedef enum mycel_node_const : uint32_t {
	MYCEL_NODE_DEFAULT_TTL = 8U,						///< Default hop limit for multi-hop routed frames.
	MYCEL_NODE_MAX_POLL_BATCH = 64U,					///< Maximum frames drained per interface per poll call.
	MYCEL_NODE_PING_PAYLOAD_SIZE = 8U,					///< Random nonce payload length for PING/PONG probes.
	MYCEL_NODE_ACK_PAYLOAD_SIZE = 4U,					///< Big-Endian acked sequence number payload length for ACK frames.
	MYCEL_NODE_MAX_PENDING_PINGS = 64U,					///< Maximum concurrent in-flight PING probes tracked for RTT/loss.
	MYCEL_NODE_DEFAULT_PING_TIMEOUT_MS = 3000U,			///< Default timeout (ms) before an unanswered PING counts as lost.
	MYCEL_NODE_MAX_PENDING_ACKS = 64U,					///< Maximum concurrent in-flight ACK_REQ frames tracked for packet loss.
	MYCEL_NODE_DEFAULT_ACK_TIMEOUT_MS = 2000U,			///< Default timeout (ms) before an unacknowledged ACK_REQ frame counts as lost.
	MYCEL_NODE_MAX_BURST_TRACKERS = 64U,				///< Maximum concurrent per-peer passive burst throughput trackers.
	MYCEL_NODE_BURST_MIN_FRAME_BYTES = 512U,			///< Minimum wire frame size (bytes) eligible for passive burst throughput estimation.
	MYCEL_NODE_BURST_MAX_GAP_MS = 100U,					///< Maximum inter-frame gap (ms) before a passive burst resets (excludes idle time).
	MYCEL_NODE_BURST_MIN_FRAMES = 3U,					///< Minimum back-to-back frames required in a burst before reporting burst_bps.
	MYCEL_NODE_RELAY_CANDIDATE_POOL = 16U,				///< Closest DHT peers evaluated by link cost during next-hop selection.
	MYCEL_NODE_MAX_PENDING_E2E = 16U,					///< Maximum queued application payloads awaiting E2E session setup.
	MYCEL_NODE_DEFAULT_E2E_QUEUE_TIMEOUT_MS = 5000U,	///< Timeout (ms) before queued E2E payloads are dropped.
	MYCEL_NODE_E2E_MAX_PAYLOAD_SIZE =
		MYCEL_FRAME_HARD_PAYLOAD_MAX -
		MYCEL_FRAME_BASE_HDR_SIZE -
		MYCEL_AUTH_TAG_SIZE								///< Maximum application payload size after E2E header and AEAD tag.
} MycelNodeConst;

/// Error codes returned by node lifecycle, routing, and I/O orchestration operations.
typedef enum mycel_node_err : int8_t {
	MYCEL_NODE_OK = 0,					///< Operation succeeded.
	MYCEL_NODE_ERR_NULL = -1,			///< Null pointer passed as argument.
	MYCEL_NODE_ERR_INVALID_ARG = -2,	///< Invalid parameter or malformed input.
	MYCEL_NODE_ERR_NOMEM = -3,			///< Subsystem memory allocation failed.
	MYCEL_NODE_ERR_STATE = -4,			///< Node is stopped or session is not in a valid state.
	MYCEL_NODE_ERR_CRYPTO = -5,			///< Underlying cryptographic primitive failed.
	MYCEL_NODE_ERR_SESSION = -6,		///< Session establishment, sealing, or lookup failed.
	MYCEL_NODE_ERR_DHT = -7,			///< Routing table or DHT payload codec error.
	MYCEL_NODE_ERR_TRANSPORT = -8,		///< Network interface open, parse, or send failed.
	MYCEL_NODE_ERR_NO_ROUTE = -9,		///< No direct session or closer relay candidate available for target.
	MYCEL_NODE_ERR_SELF_PEER = -10,		///< Operation targeted the local node's own PeerID.
	MYCEL_NODE_ERR_MSG_TOO_LARGE = -11,	///< Payload exceeds MYCEL_NODE_E2E_MAX_PAYLOAD_SIZE.
	MYCEL_NODE_ERR_WOULD_BLOCK = -12,	///< Transport TX queue is saturated; backpressure recorded.
	MYCEL_NODE_ERR_BUFFER = -13			///< Output buffer or wire serialization capacity exceeded.
} MycelNodeErr;

#pragma endregion

#pragma region Data structures

/// Event callbacks invoked by MycelNode to decouple core logic from the daemon IPC layer.
typedef struct mycel_node_callbacks {
	void (*on_local_data)(void* user_ctx, const MycelIncomingMsg* msg);										///< Invoked when an E2E-authenticated DATA frame addressed to the local node arrives.
	void (*on_peer_connected)(void* user_ctx, const MycelPeerId* peer_id, const MycelEndpoint* endpoint);	///< Invoked when a post-quantum link session reaches MYCEL_SESSION_ESTABLISHED.
	void (*on_peer_disconnected)(void* user_ctx, const MycelPeerId* peer_id);								///< Invoked when an established peer link session is closed or evicted.
	void (*on_diag_result)(void* user_ctx, const MycelPeerId* peer_id, const MycelDiagResult* result);		///< Invoked when a DIAG_SPEEDTEST_RESULT frame is received from peer_id.
	void* user_ctx;																							///< Opaque caller-owned context passed back to all callbacks.
} MycelNodeCallbacks, * MycelNodeCallbacksPtr;

/// Configuration parameters used when initializing a MycelNode instance.
typedef struct mycel_node_config {
	uint32_t local_caps;			///< Advertised capability bitmask (0 defaults to RELAY | DHT).
	size_t max_sessions;			///< Session table capacity (0 uses MYCEL_SESSION_DEFAULT_MAX_PEERS).
	uint64_t dht_stale_timeout_ms;	///< DHT inactivity eviction threshold (0 uses default).
	uint64_t ping_timeout_ms;		///< PING probe timeout in ms (0 uses default).
	MycelDiagPolicy diag_policy;	///< Responder speedtest policy (defaults to allow_incoming = false).
	MycelNodeCallbacks callbacks;	///< Optional upper-layer event hooks.
} MycelNodeConfig, * MycelNodeConfigPtr;

/// In-flight PING probe entry used to measure RTT and detect probe timeouts.
typedef struct mycel_pending_ping {
	bool active;									///< True while awaiting a matching PONG.
	MycelPeerId peer_id;							///< Target peer identifier.
	uint8_t token[MYCEL_NODE_PING_PAYLOAD_SIZE];	///< Random 8-byte correlation token.
	uint64_t sent_ms;								///< Monotonic timestamp (ms) when the PING was emitted.
} MycelPendingPing, * MycelPendingPingPtr;

/// In-flight ACK_REQ frame entry used to track packet loss and link RTT passively.
typedef struct mycel_pending_ack {
	bool active;			///< True while awaiting a matching MYCEL_FRAME_ACK.
	MycelPeerId peer_id;	///< Remote peer expected to acknowledge seq_num.
	uint32_t seq_num;		///< Link session sequence number of the frame sent with MYCEL_FLAG_ACK_REQ.
	uint64_t sent_ms;		///< Monotonic timestamp (ms) when the frame was emitted.
} MycelPendingAck, * MycelPendingAckPtr;

/// Per-peer sliding window tracking back-to-back full-size frames for passive burst throughput estimation.
typedef struct mycel_burst_tracker {
	bool active;				///< True while a burst measurement window is active for peer_id.
	MycelPeerId peer_id;		///< Remote peer sending the burst.
	uint64_t burst_start_ms;	///< Monotonic timestamp (ms) of the first frame in the current burst.
	uint64_t last_frame_ms;		///< Monotonic timestamp (ms) of the most recent frame in the current burst.
	uint64_t burst_bytes;		///< Total wire bytes accumulated in the current burst.
	uint32_t frame_count;		///< Number of eligible frames accumulated in the current burst.
} MycelBurstTracker, * MycelBurstTrackerPtr;

/// Queued application payload waiting for an E2E post-quantum session to complete.
typedef struct mycel_pending_e2e {
	bool active;			///< True while waiting for the E2E handshake to finish.
	MycelPeerId dest_id;	///< Final destination PeerID.
	uint64_t queued_ms;		///< Monotonic timestamp (ms) when the payload was queued.
	uint8_t* payload;		///< Heap-allocated copy of the plaintext application payload.
	size_t payload_len;		///< Length of payload in bytes.
} MycelPendingE2e, * MycelPendingE2ePtr;

/// Top-level core node aggregating link/E2E sessions, Kademlia DHT, diagnostics, transports, and telemetry counters.
typedef struct mycel_node {
	MycelNodeState state;													///< Current operational state (MycelNodeState).
	MycelSessionManager sessions;											///< Hop-by-hop link session table and anti-DoS cookies.
	MycelSessionManager e2e_sessions;										///< End-to-end node-to-node session table.
	MycelDhtTable dht;														///< Kademlia routing table and passive link metrics.
	MycelDiagManager diag;													///< On-demand diagnostic speedtest policy and session manager.
	MycelTransportManager transport;										///< Multi-interface network transport registry.
	MycelNodeCallbacks callbacks;											///< Registered daemon/test callbacks.
	MycelPendingPing pending_pings[MYCEL_NODE_MAX_PENDING_PINGS];			///< Active RTT/liveness probes.
	MycelPendingAck pending_acks[MYCEL_NODE_MAX_PENDING_ACKS];				///< Active ACK_REQ frames tracked for packet loss.
	MycelBurstTracker burst_trackers[MYCEL_NODE_MAX_BURST_TRACKERS];		///< Active per-peer passive burst throughput windows.
	MycelPendingE2e pending_e2e[MYCEL_NODE_MAX_PENDING_E2E];				///< Payloads queued during E2E handshake.
	uint64_t ping_timeout_ms;												///< Timeout threshold applied to PING probes during mycelNodeTick.
	uint64_t ack_timeout_ms;												///< Timeout threshold applied to ACK_REQ frames during mycelNodeTick.
	uint64_t e2e_queue_timeout_ms;											///< Expiry threshold for queued E2E payloads.
	uint64_t rx_bytes;														///< Total wire bytes received across all interfaces.
	uint64_t tx_bytes;														///< Total wire bytes transmitted across all interfaces.
	uint64_t relayed_frames;												///< Total multi-hop DATA frames forwarded.
	uint64_t dropped_frames;												///< Total malformed, expired, or unroutable frames dropped.
} MycelNode, * MycelNodePtr;

#define MYCEL_NODE_CALLBACKS_STRUCT_SIZE sizeof(MycelNodeCallbacks)		///< Size in bytes of MycelNodeCallbacks.
#define MYCEL_NODE_CONFIG_STRUCT_SIZE sizeof(MycelNodeConfig)			///< Size in bytes of MycelNodeConfig.
#define MYCEL_PENDING_PING_STRUCT_SIZE sizeof(MycelPendingPing)			///< Size in bytes of MycelPendingPing.
#define MYCEL_PENDING_ACK_STRUCT_SIZE sizeof(MycelPendingAck)			///< Size in bytes of MycelPendingAck.
#define MYCEL_BURST_TRACKER_STRUCT_SIZE sizeof(MycelBurstTracker)		///< Size in bytes of MycelBurstTracker.
#define MYCEL_PENDING_E2E_STRUCT_SIZE sizeof(MycelPendingE2e)			///< Size in bytes of MycelPendingE2e.
#define MYCEL_NODE_STRUCT_SIZE sizeof(MycelNode)						///< Size in bytes of MycelNode.

#pragma endregion

#pragma region Node lifecycle and interface management

/// Initializes node with local_identity and optional cfg (defaults applied if cfg is nullptr).
MycelNodeErr mycelNodeInit(
	MycelNodePtr node,
	const MycelIdentityKeyPair* local_identity,
	const MycelNodeConfig* cfg,
	uint64_t now_ms
);

/// Closes all interfaces, frees queued E2E payloads, scrubs cryptographic state, and resets node to MYCEL_STATE_STOPPED.
void mycelNodeDestroy(MycelNodePtr node);

/// Attaches and opens a new local network interface described by cfg.
MycelNodeErr mycelNodeAddIface(
	MycelNodePtr node,
	const MycelIfaceConfig* cfg,
	MycelNetIfacePtr* out_iface
);

/// Closes and detaches the local network interface identified by iface_id.
MycelNodeErr mycelNodeRemoveIface(MycelNodePtr node, uint16_t iface_id);

/// Hot-reloads the responder diagnostic speedtest policy (e.g. on SIGHUP).
MycelNodeErr mycelNodeUpdateDiagPolicy(MycelNodePtr node, const MycelDiagPolicy* policy);

#pragma endregion

#pragma region Peer operations, routing and event processing

/// Parses endpoint_str on iface_id and initiates a post-quantum link handshake with the remote peer.
MycelNodeErr mycelNodeConnectEndpoint(
	MycelNodePtr node,
	uint16_t iface_id,
	const char* endpoint_str,
	uint64_t now_ms
);

/// Closes any active link session with peer_id and notifies on_peer_disconnected if it was established.
MycelNodeErr mycelNodeDisconnectPeer(MycelNodePtr node, const MycelPeerId* peer_id);

/// Sends an E2E-encrypted application DATA payload to dest_id directly or via the lowest-cost closer relay peer.
/// If no E2E session exists yet, initiates the E2E handshake and queues the payload until established.
MycelNodeErr mycelNodeSendData(
	MycelNodePtr node,
	const MycelPeerId* dest_id,
	const uint8_t* payload,
	size_t payload_len,
	uint64_t now_ms
);

/// Emits an authenticated PING probe to peer_id and records it for RTT/loss measurement.
MycelNodeErr mycelNodeSendPing(MycelNodePtr node, const MycelPeerId* peer_id, uint64_t now_ms);

/// Sends an authenticated FIND_NODE query for target_id to an established peer_id.
MycelNodeErr mycelNodeSendFindNode(
	MycelNodePtr node,
	const MycelPeerId* peer_id,
	const MycelPeerId* target_id,
	uint64_t now_ms
);

/// Sends a DIAG_SPEEDTEST_REQ frame to an established peer_id that negotiated MYCEL_CAP_DIAG.
MycelNodeErr mycelNodeSendDiagReq(
	MycelNodePtr node,
	const MycelPeerId* peer_id,
	const MycelDiagReq* req,
	uint64_t now_ms
);

/// Sends a sequenced DIAG_SPEEDTEST_DATA frame to an established peer_id that negotiated MYCEL_CAP_DIAG.
MycelNodeErr mycelNodeSendDiagData(
	MycelNodePtr node,
	const MycelPeerId* peer_id,
	const MycelDiagDataHdr* hdr,
	const uint8_t* payload,
	size_t payload_len,
	uint64_t now_ms
);

/// Drains up to MYCEL_NODE_MAX_POLL_BATCH frames from iface_id, handling handshakes, control, E2E delivery, diagnostics, and relaying.
MycelNodeErr mycelNodePollIface(
	MycelNodePtr node,
	uint16_t iface_id,
	uint64_t now_ms,
	size_t* out_processed
);

/// Runs periodic maintenance: cookie rotation, link/E2E handshake expiry, stale DHT eviction, E2E queue expiry, ACK/PING/diag timeouts, and burst window expiry.
void mycelNodeTick(MycelNodePtr node, uint64_t now_ms);

#pragma endregion

#pragma region Status and IPC inspection helpers

/// Populates a public MycelNodeStatus snapshot for IPC status responses.
MycelNodeErr mycelNodeGetStatus(const MycelNode* node, MycelNodeStatusPtr out_status);

/// Exports up to max_peers currently established peers into out_peers for IPC peer listings.
MycelNodeErr mycelNodeExportPeers(
	const MycelNode* node,
	MycelPeerInfoPtr out_peers,
	size_t max_peers,
	size_t* out_count
);

#pragma endregion

#endif