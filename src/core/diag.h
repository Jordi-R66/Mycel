#pragma once

#ifndef MYCEL_CORE_DIAG_H
#define MYCEL_CORE_DIAG_H 1

#include <stddef.h>
#include <stdint.h>

#include "common/frame.h"
#include "common/wire.h"
#include "core/session.h"

#pragma region Diagnostic constants, sub-opcodes and errors

/// Wire bounds, default anti-abuse caps, and table sizing for on-demand diagnostic speedtests.
typedef enum mycel_diag_const : uint32_t {
	MYCEL_DIAG_REQ_WIRE_SIZE = 18U,							///< Serialized DIAG_SPEEDTEST_REQ payload size in bytes.
	MYCEL_DIAG_DATA_HDR_WIRE_SIZE = 17U,					///< Serialized DIAG_SPEEDTEST_DATA header size in bytes (before test payload).
	MYCEL_DIAG_RESULT_WIRE_SIZE = 44U,						///< Serialized DIAG_SPEEDTEST_RESULT payload size in bytes.
	MYCEL_DIAG_MAX_DATA_PAYLOAD =
		MYCEL_FRAME_SAFE_PAYLOAD_MAX -
		MYCEL_DIAG_DATA_HDR_WIRE_SIZE,						///< Maximum test payload bytes per DIAG_SPEEDTEST_DATA frame.
	MYCEL_DIAG_DEFAULT_MAX_DURATION_MS = 5000U,				///< Default responder hard cap on test duration (5 seconds).
	MYCEL_DIAG_DEFAULT_MAX_BYTES = 10485760U,				///< Default responder hard cap on test volume (10 MiB).
	MYCEL_DIAG_DEFAULT_COOLDOWN_MS = 30000U,				///< Default per-peer cooldown between speedtest sessions (30 seconds).
	MYCEL_DIAG_MAX_ALLOWLIST = 32U,							///< Maximum PeerIDs in the optional speedtest allowlist.
	MYCEL_DIAG_MAX_COOLDOWNS = 64U							///< Maximum concurrent per-peer cooldown records tracked.
} MycelDiagConst;

/// Sub-opcodes carried in the first byte of MYCEL_FRAME_EXTENDED (0x0F) payloads.
typedef enum mycel_ext_opcode : uint8_t {
	MYCEL_EXT_DIAG_SPEEDTEST_REQ = 0x01U,					///< Request a bounded diagnostic speedtest session.
	MYCEL_EXT_DIAG_SPEEDTEST_DATA = 0x02U,					///< Sequenced diagnostic test payload frame.
	MYCEL_EXT_DIAG_SPEEDTEST_RESULT = 0x03U					///< Final speedtest metrics or immediate policy-denial status.
} MycelExtOpcode;

/// Traffic direction requested for a diagnostic speedtest.
typedef enum mycel_diag_dir : uint8_t {
	MYCEL_DIAG_DIR_TX = 1U,									///< Initiator transmits test frames to responder.
	MYCEL_DIAG_DIR_RX = 2U,									///< Responder transmits test frames to initiator.
	MYCEL_DIAG_DIR_BIDIR = 3U								///< Bidirectional test traffic.
} MycelDiagDir;

/// Status codes returned in DIAG_SPEEDTEST_RESULT frames.
typedef enum mycel_diag_status : uint8_t {
	MYCEL_DIAG_STATUS_OK = 0U,								///< Speedtest completed normally.
	MYCEL_DIAG_STATUS_DENIED_POLICY = 1U,					///< Rejected by local refusal policy or allowlist.
	MYCEL_DIAG_STATUS_DENIED_CAP = 2U,						///< MYCEL_CAP_DIAG was not negotiated on the session.
	MYCEL_DIAG_STATUS_DENIED_BUSY = 3U,						///< Responder already has an active diagnostic session.
	MYCEL_DIAG_STATUS_DENIED_COOLDOWN = 4U,					///< Peer is still within its post-test cooldown window.
	MYCEL_DIAG_STATUS_INVALID_PARAMS = 5U,					///< Requested duration, direction, or byte cap is invalid.
	MYCEL_DIAG_STATUS_TIMEOUT = 6U							///< Session ended due to timeout or hard cap limit.
} MycelDiagStatus;

/// Error codes returned by diagnostic codec and manager operations.
typedef enum mycel_diag_err : int8_t {
	MYCEL_DIAG_OK = 0,										///< Operation succeeded.
	MYCEL_DIAG_ERR_NULL = -1,								///< Null pointer passed as argument.
	MYCEL_DIAG_ERR_INVALID_ARG = -2,						///< Invalid parameter, direction, or opcode.
	MYCEL_DIAG_ERR_WIRE = -3,								///< Wire serialization or deserialization failed.
	MYCEL_DIAG_ERR_BUFFER = -4,								///< Output buffer too small.
	MYCEL_DIAG_ERR_STATE = -5								///< No matching active diagnostic session.
} MycelDiagErr;

#pragma endregion

#pragma region Data structures

/// Wire payload of a DIAG_SPEEDTEST_REQ frame.
typedef struct mycel_diag_req {
	uint32_t test_id;										///< Initiator-chosen correlation identifier for this test.
	MycelDiagDir direction;									///< Requested test direction (TX, RX, or BIDIR).
	uint32_t duration_ms;									///< Requested duration in milliseconds.
	uint64_t max_bytes;										///< Requested maximum total bytes to transfer.
} MycelDiagReq, * MycelDiagReqPtr;

/// Wire header of a DIAG_SPEEDTEST_DATA frame.
typedef struct mycel_diag_data_hdr {
	uint32_t test_id;										///< Correlation identifier matching the active test.
	uint32_t seq_num;										///< Monotonic 0-based packet sequence number within the test.
	uint64_t sent_ms;										///< Sender monotonic timestamp (ms) for jitter/RTT estimation.
} MycelDiagDataHdr, * MycelDiagDataHdrPtr;

/// Wire payload of a DIAG_SPEEDTEST_RESULT frame.
typedef struct mycel_diag_result {
	uint32_t test_id;										///< Correlation identifier matching the request.
	MycelDiagStatus status;									///< Completion or policy-denial status code.
	uint32_t duration_ms;									///< Effective measured duration in milliseconds.
	uint64_t rx_bytes;										///< Total test bytes received during the session.
	uint64_t tx_bytes;										///< Total test bytes transmitted during the session.
	uint32_t rx_bps;										///< Measured receive throughput in bytes per second.
	uint32_t tx_bps;										///< Measured transmit throughput in bytes per second.
	uint16_t loss_permille;									///< Packet loss ratio in parts per thousand (0..1000).
	uint16_t jitter_ms;										///< Estimated inter-arrival jitter in milliseconds.
	uint16_t rtt_min_ms;									///< Minimum observed RTT in milliseconds.
	uint16_t rtt_avg_ms;									///< Average observed RTT in milliseconds.
	uint16_t rtt_max_ms;									///< Maximum observed RTT in milliseconds.
} MycelDiagResult, * MycelDiagResultPtr;

/// Hot-reloadable responder policy controlling incoming speedtest acceptance and anti-abuse caps.
typedef struct mycel_diag_policy {
	bool allow_incoming;									///< If false (default), all incoming requests are denied immediately.
	uint32_t max_duration_ms;								///< Hard cap on test duration in ms (0 uses default 5000 ms).
	uint64_t max_bytes;										///< Hard cap on test bytes (0 uses default 10 MiB).
	uint64_t cooldown_ms;									///< Per-peer cooldown interval in ms (0 uses default 30000 ms).
	MycelPeerId allowlist[MYCEL_DIAG_MAX_ALLOWLIST];		///< Optional PeerID allowlist (empty = allow any peer when allow_incoming is true).
	size_t allowlist_count;									///< Number of active entries in allowlist[].
} MycelDiagPolicy, * MycelDiagPolicyPtr;

/// Per-peer cooldown record preventing repeated back-to-back speedtest abuse.
typedef struct mycel_diag_cooldown {
	bool active;											///< True when this cooldown slot is occupied.
	MycelPeerId peer_id;									///< Peer identifier subject to cooldown.
	uint64_t until_ms;										///< Monotonic timestamp (ms) when cooldown expires.
} MycelDiagCooldown, * MycelDiagCooldownPtr;

/// Single active diagnostic speedtest session state.
typedef struct mycel_diag_session {
	bool active;											///< True while a speedtest session is running.
	uint32_t test_id;										///< Correlation identifier of the active test.
	MycelPeerId peer_id;									///< Remote peer participating in the test.
	MycelDiagDir direction;									///< Active test direction.
	uint64_t started_ms;									///< Monotonic start timestamp (ms).
	uint32_t max_duration_ms;								///< Enforced duration cap for this session (ms).
	uint64_t max_bytes;										///< Enforced byte cap for this session.
	uint64_t rx_bytes;										///< Total test bytes received so far.
	uint64_t tx_bytes;										///< Total test bytes transmitted so far.
	uint32_t rx_packets;									///< Total valid DIAG_SPEEDTEST_DATA frames received.
	uint32_t highest_seq;									///< Highest sequence number observed.
	bool seq_initialized;									///< True once the first data packet has been received.
	uint64_t last_rx_ms;									///< Monotonic timestamp (ms) of the previous data packet.
	uint64_t last_sender_ms;								///< Sender timestamp from the previous data packet.
	uint32_t jitter_ewma_ms;								///< Smoothed inter-arrival jitter estimate (ms).
	uint32_t rtt_min_ms;									///< Minimum RTT sample recorded (ms).
	uint32_t rtt_max_ms;									///< Maximum RTT sample recorded (ms).
	uint64_t rtt_sum_ms;									///< Sum of RTT samples for average computation.
	uint32_t rtt_samples;									///< Number of RTT samples recorded.
} MycelDiagSession, * MycelDiagSessionPtr;

/// Top-level diagnostic speedtest manager embedded in MycelNode.
typedef struct mycel_diag_manager {
	MycelDiagPolicy policy;									///< Active responder policy (hot-reloadable via SIGHUP).
	MycelDiagSession session;								///< Single concurrent diagnostic session slot.
	MycelDiagCooldown cooldowns[MYCEL_DIAG_MAX_COOLDOWNS];	///< Per-peer cooldown table.
} MycelDiagManager, * MycelDiagManagerPtr;

#define MYCEL_DIAG_REQ_STRUCT_SIZE sizeof(MycelDiagReq)				///< Size in bytes of MycelDiagReq.
#define MYCEL_DIAG_DATA_HDR_STRUCT_SIZE sizeof(MycelDiagDataHdr)	///< Size in bytes of MycelDiagDataHdr.
#define MYCEL_DIAG_RESULT_STRUCT_SIZE sizeof(MycelDiagResult)		///< Size in bytes of MycelDiagResult.
#define MYCEL_DIAG_POLICY_STRUCT_SIZE sizeof(MycelDiagPolicy)		///< Size in bytes of MycelDiagPolicy.
#define MYCEL_DIAG_MANAGER_STRUCT_SIZE sizeof(MycelDiagManager)		///< Size in bytes of MycelDiagManager.

#pragma endregion

#pragma region Wire codecs

/// Encodes a DIAG_SPEEDTEST_REQ payload (including leading sub-opcode) into w.
MycelDiagErr mycelDiagEncodeReq(MycelWireWriterPtr w, const MycelDiagReq* req);

/// Decodes a DIAG_SPEEDTEST_REQ payload (verifying leading sub-opcode) from r into out_req.
MycelDiagErr mycelDiagDecodeReq(MycelWireReaderPtr r, MycelDiagReqPtr out_req);

/// Encodes a DIAG_SPEEDTEST_DATA header and payload (including leading sub-opcode) into w.
MycelDiagErr mycelDiagEncodeData(
	MycelWireWriterPtr w,
	const MycelDiagDataHdr* hdr,
	const uint8_t* payload,
	size_t payload_len
);

/// Decodes a DIAG_SPEEDTEST_DATA header from r into out_hdr and returns the remaining payload pointer and length.
MycelDiagErr mycelDiagDecodeData(
	MycelWireReaderPtr r,
	MycelDiagDataHdrPtr out_hdr,
	const uint8_t** out_payload,
	size_t* out_payload_len
);

/// Encodes a DIAG_SPEEDTEST_RESULT payload (including leading sub-opcode) into w.
MycelDiagErr mycelDiagEncodeResult(MycelWireWriterPtr w, const MycelDiagResult* res);

/// Decodes a DIAG_SPEEDTEST_RESULT payload (verifying leading sub-opcode) from r into out_res.
MycelDiagErr mycelDiagDecodeResult(MycelWireReaderPtr r, MycelDiagResultPtr out_res);

#pragma endregion

#pragma region Policy and session management API

/// Initializes mgr with default-deny policy (allow_incoming = false) and default anti-abuse caps.
MycelDiagErr mycelDiagManagerInit(MycelDiagManagerPtr mgr, const MycelDiagPolicy* policy_opt);

/// Hot-reloads the responder policy (e.g. on SIGHUP) without disturbing cooldown records.
MycelDiagErr mycelDiagManagerUpdatePolicy(MycelDiagManagerPtr mgr, const MycelDiagPolicy* policy);

/// Evaluates an incoming DIAG_SPEEDTEST_REQ against MYCEL_CAP_DIAG, policy, allowlist, busy state, and cooldown.
/// Rejects without allocating or modifying active session state; returns MYCEL_DIAG_STATUS_OK when accepted.
MycelDiagStatus mycelDiagEvaluateIncomingReq(
	MycelDiagManagerPtr mgr,
	const MycelPeerId* peer_id,
	uint32_t negotiated_caps,
	const MycelDiagReq* req,
	uint64_t now_ms
);

/// Records an incoming DIAG_SPEEDTEST_DATA packet for the active session and reports whether a hard cap was reached.
MycelDiagErr mycelDiagRecordDataPacket(
	MycelDiagManagerPtr mgr,
	const MycelPeerId* peer_id,
	const MycelDiagDataHdr* hdr,
	size_t payload_len,
	uint32_t rtt_sample_ms,
	uint64_t now_ms,
	bool* out_cap_reached
);

/// Finalizes the active diagnostic session, computes throughput/loss/jitter/RTT metrics, arms peer cooldown, and clears state.
MycelDiagErr mycelDiagFinalizeSession(
	MycelDiagManagerPtr mgr,
	MycelDiagStatus final_status,
	uint64_t now_ms,
	MycelDiagResultPtr out_result
);

/// Checks whether the active diagnostic session has exceeded its duration cap; if so, finalizes it into out_result.
bool mycelDiagTick(MycelDiagManagerPtr mgr, uint64_t now_ms, MycelDiagResultPtr out_result);

#pragma endregion

#endif