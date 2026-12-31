#pragma once

#ifndef MYCEL_CORE_SESSION_H
#define MYCEL_CORE_SESSION_H 1

#include <stddef.h>
#include <stdint.h>

#include "mycel/types.h"
#include "common/frame.h"
#include "core/crypto.h"
#include "core/identity.h"

#pragma region Session constants and capabilities

/// Protocol sizing limits, timing defaults, and anti-replay parameters.
typedef enum mycel_session_const : uint32_t {
	MYCEL_SESSION_MAX_ADDR_LEN = 32U,					///< Maximum raw transport address size in bytes (MAC, IPv4/IPv6 + port).
	MYCEL_SESSION_COOKIE_PAYLOAD_SIZE = 64U,			///< COOKIE frame payload size (32-byte cookie + 32-byte echo nonce).
	MYCEL_SESSION_HS_INIT_PAYLOAD_SIZE = 6513U,			///< Legacy HANDSHAKE_INIT payload size (caps + nonce + cookie + DSA pub + KEM pub + sig).
	MYCEL_SESSION_HS_RESP_PAYLOAD_SIZE = 6385U,			///< Legacy HANDSHAKE_RESP payload size (caps + nonce + DSA pub + KEM ct + sig).
	MYCEL_SESSION_HS_INIT_DELEG_PAYLOAD_SIZE = 11804U,	///< Delegated HANDSHAKE_INIT payload size (caps + nonce + cookie + delegation + KEM pub + sig).
	MYCEL_SESSION_HS_RESP_DELEG_PAYLOAD_SIZE = 11676U,	///< Delegated HANDSHAKE_RESP payload size (caps + nonce + delegation + KEM ct + sig).
	MYCEL_SESSION_MAX_WIRE_FRAME_SIZE =
		MYCEL_FRAME_MAX_HDR_SIZE +
		MYCEL_FRAME_HARD_PAYLOAD_MAX +
		MYCEL_AUTH_TAG_SIZE,							///< Worst-case serialized frame size on the wire (16481 bytes).
	MYCEL_SESSION_REKEY_SEQ_LIMIT = 0xFFFF0000U,		///< TX sequence threshold triggering mandatory session rekeying.
	MYCEL_SESSION_REPLAY_WINDOW_SIZE = 64U,				///< Sliding anti-replay window width in packets.
	MYCEL_SESSION_DEFAULT_MAX_PEERS = 256U,				///< Default session table capacity when max_sessions is 0.
	MYCEL_SESSION_DEFAULT_HS_TIMEOUT_MS = 5000U,		///< Default handshake completion timeout in milliseconds.
	MYCEL_SESSION_DEFAULT_COOKIE_EPOCH_MS = 30000U		///< Default rotation interval for stateless anti-DoS cookie secrets.
} MycelSessionConst;

/// Bitmask of protocol capabilities negotiated during the post-quantum handshake.
typedef enum mycel_session_cap : uint32_t {
	MYCEL_CAP_NONE = 0x00000000U,		///< No optional capabilities enabled.
	MYCEL_CAP_RELAY = 0x00000001U,		///< Multi-hop routed frame relaying.
	MYCEL_CAP_DHT = 0x00000002U,		///< S/Kademlia FIND_NODE / FIND_NODE_RESP lookups.
	MYCEL_CAP_BRIDGE = 0x00000004U,		///< Split-brain BRIDGE_SYNC resorption.
	MYCEL_CAP_FRAGMENT = 0x00000008U,	///< Payload fragmentation and reassembly support.
	MYCEL_CAP_DIAG = 0x00000010U		///< Opt-in diagnostic speedtest capability.
} MycelSessionCap;

#pragma endregion

#pragma region Session errors, states and RX actions

/// Error codes returned by session management and frame protection operations.
typedef enum mycel_session_err : int8_t {
	MYCEL_SESSION_OK = 0,						///< Operation succeeded.
	MYCEL_SESSION_ERR_NULL = -1,				///< Null pointer passed as argument.
	MYCEL_SESSION_ERR_NOMEM = -2,				///< Session table or identity cache memory allocation failed.
	MYCEL_SESSION_ERR_BUFFER = -3,				///< Output buffer too small or incoherent input length.
	MYCEL_SESSION_ERR_FRAME = -4,				///< Malformed wire frame or invalid header.
	MYCEL_SESSION_ERR_CRYPTO = -5,				///< Underlying cryptographic primitive failed.
	MYCEL_SESSION_ERR_STATE = -6,				///< Frame or operation incompatible with current session state.
	MYCEL_SESSION_ERR_AUTH = -7,				///< Invalid ML-DSA signature, delegation, Poly1305 tag, or anti-DoS cookie.
	MYCEL_SESSION_ERR_REPLAY = -8,				///< Duplicate or out-of-window sequence number rejected.
	MYCEL_SESSION_ERR_REKEY_REQUIRED = -9,		///< TX sequence limit reached; handshake rekeying required.
	MYCEL_SESSION_ERR_NOT_FOUND = -10,			///< No matching session found in table.
	MYCEL_SESSION_ERR_TABLE_FULL = -11,			///< Maximum concurrent session capacity reached.
	MYCEL_SESSION_ERR_TIMEOUT = -12,			///< Handshake or session expired.
	MYCEL_SESSION_ERR_SELF_PEER = -13			///< Peer attempted to establish a session with local PeerID.
} MycelSessionErr;

/// Lifecycle state of an individual peer session slot.
typedef enum mycel_session_state : uint8_t {
	MYCEL_SESSION_CLOSED = 0U,		///< Unused slot or closed session.
	MYCEL_SESSION_INIT_SENT = 1U,	///< Initiator sent HANDSHAKE_INIT and awaits COOKIE or HANDSHAKE_RESP.
	MYCEL_SESSION_COOKIE_WAIT = 2U,	///< Initiator resent HANDSHAKE_INIT with cookie and awaits HANDSHAKE_RESP.
	MYCEL_SESSION_ESTABLISHED = 3U,	///< Session keys active; encrypted frame exchange permitted.
	MYCEL_SESSION_EXPIRED = 4U		///< Session expired or awaiting rekeying.
} MycelSessionState;

/// Directive returned to the transport/reactor layer after processing an incoming wire frame.
typedef enum mycel_session_action : uint8_t {
	MYCEL_SESSION_ACTION_NONE = 0U,						///< Packet consumed with no reply or upper-layer delivery.
	MYCEL_SESSION_ACTION_SEND_REPLY = 1U,				///< Control reply written to out_reply_buf; transmit to remote.
	MYCEL_SESSION_ACTION_HANDSHAKE_ESTABLISHED = 2U,	///< Initiator completed handshake; session is ready for traffic.
	MYCEL_SESSION_ACTION_DELIVER_FRAME = 3U,			///< Authenticated frame decrypted in place; deliver out_result->frame.
	MYCEL_SESSION_ACTION_DROPPED = 4U					///< Packet rejected (bad cookie, replay, auth failure, or bad state).
} MycelSessionAction;

#pragma endregion

#pragma region Data structures

/// Transport-agnostic remote endpoint descriptor bound to a local network interface.
typedef struct mycel_endpoint {
	uint16_t iface_id;							///< Local network interface index assigned by the daemon.
	uint8_t transport;							///< Underlying protocol (value of MycelTransportKind).
	uint8_t addr_len;							///< Active byte length in addr (<= MYCEL_SESSION_MAX_ADDR_LEN).
	uint8_t addr[MYCEL_SESSION_MAX_ADDR_LEN];	///< Opaque raw transport address.
	uint8_t addr_hash[MYCEL_CRYPTO_HASH_SIZE];	///< SHA3-256 digest of source address for stateless anti-DoS cookies.
} MycelEndpoint, * MycelEndpointPtr;

/// Per-peer cryptographic session and handshake state.
typedef struct mycel_session {
	MycelSessionState state;									///< Current session lifecycle state.
	bool is_initiator;											///< True if the local node initiated the handshake.
	bool rx_seq_initialized;									///< True once the first valid encrypted packet has been received.
	uint32_t offered_caps;										///< Capability bitmask advertised during handshake.
	uint32_t negotiated_caps;									///< Mutually agreed capability bitmask.
	MycelPeerId remote_peer_id;									///< Verified invariant SHA3-256 PeerID of the remote node.
	uint8_t remote_dsa_pub_key[MYCEL_CRYPTO_DSA_PUBKEY_SIZE];	///< Remote node active operational ML-DSA-65 public key.
	MycelEndpoint remote_endpoint;								///< Last authenticated transport endpoint for this peer.
	uint64_t created_ms;										///< Monotonic timestamp (ms) when the slot was allocated.
	uint64_t last_activity_ms;									///< Monotonic timestamp (ms) of the last authenticated event.
	uint64_t tx_seq;											///< Next outgoing AEAD sequence number.
	uint64_t rx_max_seq;										///< Highest authenticated incoming sequence number seen.
	uint64_t rx_replay_bitmap;									///< 64-bit sliding anti-replay window relative to rx_max_seq.
	MycelSessionKeys keys;										///< Directional ChaCha20-Poly1305 session keys and nonce salts.
	MycelKemKeyPair ephemeral_kem;								///< Ephemeral ML-KEM-768 key pair held during handshake.
	uint8_t local_nonce[MYCEL_CRYPTO_HASH_SIZE];				///< 32-byte random nonce generated by the local node.
	uint8_t cookie[MYCEL_CRYPTO_COOKIE_SIZE];					///< Anti-DoS cookie echoed during handshake retry.
	uint8_t init_transcript_hash[MYCEL_CRYPTO_HASH_SIZE];		///< SHA3-256 transcript digest of the latest HANDSHAKE_INIT.
} MycelSession, * MycelSessionPtr;

/// Global session table, local root/operational identity, anti-rollback cache, and stateless anti-DoS cookie state.
typedef struct mycel_session_manager {
	MycelIdentityKeyPair local_identity;	///< Local node root ML-DSA-65 identity key pair and invariant PeerID.
	bool has_delegation;					///< True when operational key delegation is active for outgoing handshakes.
	MycelIdentityKeyPair op_identity;		///< Active operational ML-DSA-65 key pair used when has_delegation is true.
	MycelKeyDelegation local_delegation;	///< Signed root-to-operational delegation attestation.
	MycelIdentityCache identity_cache;		///< Anti-rollback and grace-window cache for remote peer delegations.
	MycelCookieSecret cookie_secret;		///< Dual-epoch rotating HMAC secret for stateless cookies.
	uint32_t local_caps;					///< Local capability bitmask advertised to peers.
	uint64_t handshake_timeout_ms;			///< Expiration threshold for incomplete handshakes.
	uint64_t cookie_epoch_interval_ms;		///< Rotation period for cookie_secret.
	uint64_t last_cookie_rotate_ms;			///< Monotonic timestamp (ms) of the last cookie rotation.
	MycelSessionPtr sessions;				///< Heap-allocated array of session slots.
	size_t max_sessions;					///< Total slot capacity of sessions.
	size_t active_count;					///< Current number of non-closed session slots.
} MycelSessionManager, * MycelSessionManagerPtr;

/// Outcome of processing a single incoming wire packet.
typedef struct mycel_session_rx_result {
	MycelSessionAction action;	///< Action requested from the transport/reactor layer.
	MycelSessionPtr session;	///< Associated session slot, or nullptr for stateless cookie replies.
	MycelFrame frame;			///< Decoded and decrypted frame when action is MYCEL_SESSION_ACTION_DELIVER_FRAME.
	size_t reply_len;			///< Byte length written into out_reply_buf when action is MYCEL_SESSION_ACTION_SEND_REPLY.
} MycelSessionRxResult, * MycelSessionRxResultPtr;

#define MYCEL_ENDPOINT_STRUCT_SIZE sizeof(MycelEndpoint)				///< Size in bytes of MycelEndpoint.
#define MYCEL_SESSION_STRUCT_SIZE sizeof(MycelSession)					///< Size in bytes of MycelSession.
#define MYCEL_SESSION_MANAGER_STRUCT_SIZE sizeof(MycelSessionManager)	///< Size in bytes of MycelSessionManager.
#define MYCEL_SESSION_RX_RESULT_STRUCT_SIZE sizeof(MycelSessionRxResult)///< Size in bytes of MycelSessionRxResult.

#pragma endregion

#pragma region Functions declarations

#pragma region Manager lifecycle

/// Initializes mgr with local_identity, allocates max_sessions slots (default 256 if 0), and seeds cookie secrets.
MycelSessionErr mycelSessionManagerInit(
	MycelSessionManagerPtr mgr,
	const MycelIdentityKeyPair* local_identity,
	uint32_t local_caps,
	size_t max_sessions,
	uint64_t now_ms
);

/// Attaches a decoupled local identity (root + operational key + signed delegation) to mgr for delegated handshakes.
MycelSessionErr mycelSessionManagerSetLocalIdentity(
	MycelSessionManagerPtr mgr,
	const MycelLocalIdentity* local_id
);

/// Rotates the operational ML-DSA-65 key of mgr without changing its invariant root PeerID.
MycelSessionErr mycelSessionManagerRotateLocalKey(
	MycelSessionManagerPtr mgr,
	uint64_t now_sec,
	uint64_t ttl_sec,
	uint32_t grace_sec,
	uint8_t flags
);

/// Securely scrubs all cryptographic material in mgr and releases the session table and identity cache.
void mycelSessionManagerDestroy(MycelSessionManagerPtr mgr);

/// Rotates anti-DoS cookie secrets when due and evicts handshakes exceeding handshake_timeout_ms.
void mycelSessionManagerTick(MycelSessionManagerPtr mgr, uint64_t now_ms);

#pragma endregion

#pragma region Lookup, closure and IPC export

/// Returns true if endpoints a and b share identical iface_id, transport, addr_len, and raw addr bytes.
bool mycelEndpointEquals(const MycelEndpoint* a, const MycelEndpoint* b);

/// Finds an active session matching peer_id, or returns nullptr if none exists.
MycelSessionPtr mycelSessionFindByPeerId(MycelSessionManagerPtr mgr, const MycelPeerId* peer_id);

/// Finds an active session matching remote endpoint, or returns nullptr if none exists.
MycelSessionPtr mycelSessionFindByEndpoint(MycelSessionManagerPtr mgr, const MycelEndpoint* endpoint);

/// Scrubs cryptographic material of session, marks its slot closed, and decrements mgr->active_count.
void mycelSessionClose(MycelSessionManagerPtr mgr, MycelSessionPtr session);

/// Exports an established session into a public MycelPeerInfo record for IPC status/peer queries.
MycelSessionErr mycelSessionExportPeerInfo(
	const MycelSession* session,
	const char* formatted_endpoint,
	uint32_t rtt_ms,
	MycelPeerInfoPtr out_info
);

#pragma endregion

#pragma region Handshake and incoming frame dispatch

/// Allocates a handshake slot for remote and encodes an initial signed HANDSHAKE_INIT wire frame.
MycelSessionErr mycelSessionInitiate(
	MycelSessionManagerPtr mgr,
	const MycelEndpoint* remote,
	uint64_t now_ms,
	uint8_t* out_wire_buf,
	size_t out_cap,
	size_t* out_written
);

/// Processes an incoming wire packet from remote (handshake control or encrypted traffic decrypted in place).
MycelSessionErr mycelSessionProcessIncoming(
	MycelSessionManagerPtr mgr,
	const MycelEndpoint* remote,
	uint8_t* wire_buf,
	size_t wire_len,
	uint64_t now_ms,
	uint8_t* out_reply_buf,
	size_t reply_cap,
	MycelSessionRxResultPtr out_result
);

#pragma endregion

#pragma region Authenticated frame protection

/// Encodes, encrypts, and authenticates a frame under session's TX key and increments session->tx_seq.
MycelSessionErr mycelSessionSealFrame(
	MycelSessionPtr session,
	MycelFrameType type,
	uint8_t flags,
	uint8_t ttl,
	const MycelRoutingBlock* routes,
	const uint8_t* plaintext,
	size_t plaintext_len,
	uint8_t* out_wire_buf,
	size_t out_cap,
	size_t* out_written
);

/// Verifies the anti-replay window, authenticates and decrypts wire_buf in place, and populates out_frame.
MycelSessionErr mycelSessionOpenFrame(
	MycelSessionPtr session,
	uint8_t* wire_buf,
	size_t wire_len,
	uint64_t now_ms,
	MycelFramePtr out_frame
);

#pragma endregion

#pragma endregion

#endif