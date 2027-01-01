#pragma once

#ifndef MYCEL_CORE_NAT_H
#define MYCEL_CORE_NAT_H 1

#include <stddef.h>
#include <stdint.h>

#include "common/frame.h"
#include "common/wire.h"
#include "core/session.h"

#pragma region NAT hole punching constants, sub-opcodes and errors

/// Wire bounds, default probe cadence, and session table sizing for NAT hole punching.
typedef enum mycel_nat_const : uint32_t {
	MYCEL_NAT_PUNCH_REQ_WIRE_SIZE = 1U + MYCEL_PEER_ID_SIZE + 4U,	///< Serialized NAT_PUNCH_REQ payload size (37 bytes).
	MYCEL_NAT_PUNCH_PROBE_WIRE_SIZE = 1U + 4U + 8U,					///< Serialized NAT_PUNCH_PROBE payload size (13 bytes).
	MYCEL_NAT_PUNCH_MAX_NOTIFY_WIRE_SIZE =
		1U + 4U + MYCEL_PEER_ID_SIZE + 2U + 1U + 1U +
		MYCEL_SESSION_MAX_ADDR_LEN,									///< Worst-case NAT_PUNCH_NOTIFY payload size (73 bytes).
	MYCEL_NAT_MAX_SESSIONS = 16U,									///< Maximum concurrent NAT hole-punching attempts tracked.
	MYCEL_NAT_DEFAULT_MAX_PROBES = 8U,								///< Default number of direct UDP probes emitted per punch attempt.
	MYCEL_NAT_DEFAULT_PROBE_INTERVAL_MS = 150U,						///< Default interval (ms) between consecutive punch probes.
	MYCEL_NAT_DEFAULT_TIMEOUT_MS = 3000U							///< Default expiration timeout (ms) for an unanswered punch attempt.
} MycelNatConst;

/// Sub-opcodes carried in the first byte of MYCEL_FRAME_EXTENDED (0x0F) payloads for NAT traversal.
typedef enum mycel_nat_ext_opcode : uint8_t {
	MYCEL_EXT_NAT_PUNCH_REQ = 0x10U,	///< Initiator requests a common relay to coordinate hole punching.
	MYCEL_EXT_NAT_PUNCH_NOTIFY = 0x11U,	///< Relay notifies both peers of each other's observed endpoint.
	MYCEL_EXT_NAT_PUNCH_PROBE = 0x12U	///< Direct probe packet exchanged between peers to open NAT pinholes.
} MycelNatExtOpcode;

/// Error codes returned by NAT hole-punching codec and manager operations.
typedef enum mycel_nat_err : int8_t {
	MYCEL_NAT_OK = 0,					///< Operation succeeded.
	MYCEL_NAT_ERR_NULL = -1,			///< Null pointer passed as argument.
	MYCEL_NAT_ERR_INVALID_ARG = -2,		///< Invalid PeerID, endpoint, or punch parameter.
	MYCEL_NAT_ERR_WIRE = -3,			///< Wire serialization or deserialization failed.
	MYCEL_NAT_ERR_TABLE_FULL = -4,		///< Concurrent NAT punch session table is full.
	MYCEL_NAT_ERR_NOT_FOUND = -5		///< No matching active NAT punch session found.
} MycelNatErr;

#pragma endregion

#pragma region Data structures

/// Wire payload of a NAT_PUNCH_REQ frame sent to a common relay.
typedef struct mycel_nat_punch_req {
	MycelPeerId target_peer_id;		///< Remote PeerID to establish a direct UDP path with.
	uint32_t punch_id;				///< Initiator-chosen correlation identifier.
} MycelNatPunchReq, * MycelNatPunchReqPtr;

/// Wire payload of a NAT_PUNCH_NOTIFY frame sent by a relay to both peers.
typedef struct mycel_nat_punch_notify {
	uint32_t punch_id;								///< Correlation identifier matching the request.
	MycelPeerId peer_id;							///< PeerID of the remote peer to punch toward.
	uint16_t start_delay_ms;						///< Synchronized delay (ms) before emitting the first probe.
	uint8_t transport;								///< Transport kind (typically MYCEL_TRANSPORT_UDP).
	uint8_t addr_len;								///< Active byte length in addr[] (<= MYCEL_SESSION_MAX_ADDR_LEN).
	uint8_t addr[MYCEL_SESSION_MAX_ADDR_LEN];		///< Relay-observed external address of peer_id.
} MycelNatPunchNotify, * MycelNatPunchNotifyPtr;

/// Wire payload of a direct NAT_PUNCH_PROBE packet sent to open NAT mappings.
typedef struct mycel_nat_punch_probe {
	uint32_t punch_id;				///< Correlation identifier matching the active punch session.
	uint64_t nonce;					///< Probe sequence or random nonce for correlation.
} MycelNatPunchProbe, * MycelNatPunchProbePtr;

/// Active NAT hole-punching session tracked by a node.
typedef struct mycel_nat_session {
	bool active;					///< True while this punch attempt is in progress.
	uint32_t punch_id;				///< Correlation identifier for this attempt.
	MycelPeerId peer_id;			///< Remote peer being punched toward.
	MycelEndpoint target_endpoint;	///< Relay-observed external endpoint of peer_id.
	uint64_t next_probe_ms;			///< Monotonic timestamp (ms) when the next probe should be emitted.
	uint64_t expires_ms;			///< Monotonic timestamp (ms) when this attempt times out.
	uint8_t probes_sent;			///< Number of probes emitted so far.
	uint8_t max_probes;				///< Maximum probes to emit before stopping.
} MycelNatSession, * MycelNatSessionPtr;

/// Fixed-capacity manager tracking concurrent NAT hole-punching attempts.
typedef struct mycel_nat_manager {
	MycelNatSession sessions[MYCEL_NAT_MAX_SESSIONS];	///< Fixed pool of active punch sessions.
	uint32_t probe_interval_ms;							///< Interval (ms) between consecutive probes.
	uint32_t timeout_ms;								///< Expiration timeout (ms) per session.
	size_t active_count;								///< Number of currently active punch sessions.
} MycelNatManager, * MycelNatManagerPtr;

/// Callback invoked by mycelNatManagerTick() for each due NAT_PUNCH_PROBE packet.
typedef void (*MycelNatEmitProbeFn)(
	void* user_ctx,
	const MycelEndpoint* dst,
	const MycelNatPunchProbe* probe
);

#define MYCEL_NAT_PUNCH_REQ_STRUCT_SIZE sizeof(MycelNatPunchReq)
#define MYCEL_NAT_PUNCH_NOTIFY_STRUCT_SIZE sizeof(MycelNatPunchNotify)
#define MYCEL_NAT_PUNCH_PROBE_STRUCT_SIZE sizeof(MycelNatPunchProbe)
#define MYCEL_NAT_MANAGER_STRUCT_SIZE sizeof(MycelNatManager)

#pragma endregion

#pragma region Wire codecs

/// Encodes a NAT_PUNCH_REQ payload (including leading sub-opcode) into w.
MycelNatErr mycelNatEncodePunchReq(MycelWireWriterPtr w, const MycelNatPunchReq* req);

/// Decodes a NAT_PUNCH_REQ payload from r into out_req.
MycelNatErr mycelNatDecodePunchReq(MycelWireReaderPtr r, MycelNatPunchReqPtr out_req);

/// Encodes a NAT_PUNCH_NOTIFY payload (including leading sub-opcode) into w.
MycelNatErr mycelNatEncodePunchNotify(MycelWireWriterPtr w, const MycelNatPunchNotify* notify);

/// Decodes a NAT_PUNCH_NOTIFY payload from r into out_notify.
MycelNatErr mycelNatDecodePunchNotify(MycelWireReaderPtr r, MycelNatPunchNotifyPtr out_notify);

/// Encodes a NAT_PUNCH_PROBE payload (including leading sub-opcode) into w.
MycelNatErr mycelNatEncodePunchProbe(MycelWireWriterPtr w, const MycelNatPunchProbe* probe);

/// Decodes a NAT_PUNCH_PROBE payload from r into out_probe.
MycelNatErr mycelNatDecodePunchProbe(MycelWireReaderPtr r, MycelNatPunchProbePtr out_probe);

#pragma endregion

#pragma region NAT punch manager API

/// Initializes mgr with probe_interval_ms and timeout_ms (0 uses built-in defaults).
MycelNatErr mycelNatManagerInit(MycelNatManagerPtr mgr, uint32_t probe_interval_ms, uint32_t timeout_ms);

/// Clears all active NAT punch sessions in mgr.
void mycelNatManagerDestroy(MycelNatManagerPtr mgr);

/// Schedules a new NAT hole-punching session from a relay's NAT_PUNCH_NOTIFY message.
MycelNatErr mycelNatManagerStartPunch(
	MycelNatManagerPtr mgr,
	const MycelNatPunchNotify* notify,
	uint16_t local_iface_id,
	uint64_t now_ms
);

/// Emits due NAT_PUNCH_PROBE packets via emit_fn and evicts expired or exhausted sessions.
size_t mycelNatManagerTick(
	MycelNatManagerPtr mgr,
	uint64_t now_ms,
	MycelNatEmitProbeFn emit_fn,
	void* user_ctx
);

/// Marks the matching punch session as completed upon receiving a direct probe and returns its peer_id.
MycelNatErr mycelNatManagerCompletePunch(
	MycelNatManagerPtr mgr,
	uint32_t punch_id,
	MycelPeerIdPtr out_peer_id
);

#pragma endregion

#endif