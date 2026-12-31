#pragma once

#ifndef MYCEL_COMMON_IPC_H
#define MYCEL_COMMON_IPC_H 1

#include <stddef.h>
#include <stdint.h>

#include "mycel/types.h"
#include "common/wire.h"

#pragma region Constants Errors and Operations

/// Framing constants and payload limits for the Unix domain socket IPC protocol.
typedef enum mycel_ipc_const : uint32_t {
	MYCEL_IPC_MAGIC = 0x4D,             ///< Protocol magic byte ('M').
	MYCEL_IPC_VERSION = 1,              ///< IPC wire format version.
	MYCEL_IPC_HEADER_SIZE = 8,          ///< Fixed IPC frame header size in bytes.
	MYCEL_IPC_MAX_PAYLOAD_SIZE = 262144 ///< Maximum allowed IPC payload size in bytes (256 KiB).
} MycelIpcConst;

/// Error codes returned by IPC header and payload codecs.
typedef enum mycel_ipc_err : int8_t {
	MYCEL_IPC_OK = 0,               ///< Codec operation succeeded.
	MYCEL_IPC_ERR_NULL = -1,        ///< Required pointer argument was nullptr.
	MYCEL_IPC_ERR_WIRE = -2,        ///< Wire reader/writer encoding or bounds failure.
	MYCEL_IPC_ERR_MAGIC = -3,       ///< Invalid IPC magic byte.
	MYCEL_IPC_ERR_VERSION = -4,     ///< Unsupported IPC protocol version.
	MYCEL_IPC_ERR_OP = -5,          ///< Unknown or out-of-range IPC opcode.
	MYCEL_IPC_ERR_PAYLOAD_LEN = -6  ///< Payload length exceeds limits or leaves trailing bytes.
} MycelIpcErr;

/// IPC operation codes exchanged between libmycel-client and myceld.
typedef enum mycel_ipc_op : uint8_t {
	MYCEL_IPC_OP_HELLO_REQ = 0x01,      ///< Client IPC handshake request.
	MYCEL_IPC_OP_HELLO_RESP = 0x02,     ///< Daemon IPC handshake response.
	MYCEL_IPC_OP_STATUS_REQ = 0x03,     ///< Request node status snapshot.
	MYCEL_IPC_OP_STATUS_RESP = 0x04,    ///< Node status snapshot response.
	MYCEL_IPC_OP_PEERS_REQ = 0x05,      ///< Request list of established peers.
	MYCEL_IPC_OP_PEERS_RESP = 0x06,     ///< Peer list response.
	MYCEL_IPC_OP_SEND_REQ = 0x07,       ///< Send E2E payload to peer_id on dst_port.
	MYCEL_IPC_OP_SEND_RESP = 0x08,      ///< Send operation status response.
	MYCEL_IPC_OP_INCOMING_EVENT = 0x09, ///< Asynchronous incoming payload routed to a bound port.
	MYCEL_IPC_OP_BIND_REQ = 0x0A,       ///< Exclusively bind a local application port.
	MYCEL_IPC_OP_BIND_RESP = 0x0B,      ///< Port bind status response.
	MYCEL_IPC_OP_UNBIND_REQ = 0x0C,     ///< Release a previously bound local application port.
	MYCEL_IPC_OP_UNBIND_RESP = 0x0D,    ///< Port unbind status response.
	MYCEL_IPC_OP_SPEEDTEST_REQ = 0x0E,  ///< Trigger an on-demand diagnostic speedtest against peer_id.
	MYCEL_IPC_OP_SPEEDTEST_RESP = 0x0F  ///< Diagnostic speedtest metrics or error response.
} MycelIpcOp;

/// Fixed 8-byte header preceding every IPC message.
typedef struct mycel_ipc_header {
	uint8_t magic;        ///< Must equal MYCEL_IPC_MAGIC.
	uint8_t version;      ///< Must equal MYCEL_IPC_VERSION.
	MycelIpcOp op;        ///< IPC operation code.
	int8_t status;        ///< Mapped MycelErr status code (responses/events).
	uint32_t payload_len; ///< Payload byte length following this header.
} MycelIpcHeader, * MycelIpcHeaderPtr;

#pragma endregion

#pragma region Functions declarations

/// Validates and serializes an 8-byte IPC frame header into the wire writer.
/// Returns MYCEL_IPC_OK on success or a specific validation/wire error code.
MycelIpcErr mycelIpcHeaderEncode(MycelWireWriterPtr w, const MycelIpcHeader* hdr);

/// Reads and validates an 8-byte IPC frame header from the wire reader.
/// Zeroes out_hdr on failure and returns a specific validation/wire error code.
MycelIpcErr mycelIpcHeaderDecode(MycelWireReaderPtr r, MycelIpcHeaderPtr out_hdr);

/// Serializes a MycelNodeStatus snapshot (60 bytes) into the wire writer.
/// Returns MYCEL_IPC_OK on success, MYCEL_IPC_ERR_NULL or MYCEL_IPC_ERR_WIRE on failure.
MycelIpcErr mycelIpcEncodeNodeStatus(MycelWireWriterPtr w, const MycelNodeStatus* status);

/// Deserializes a 60-byte MycelNodeStatus snapshot from the wire reader.
/// Zeroes out_status on failure.
MycelIpcErr mycelIpcDecodeNodeStatus(MycelWireReaderPtr r, MycelNodeStatusPtr out_status);

/// Serializes a list of peer entries prefixed by a uint16_t count.
/// Validates endpoint string bounds and total IPC payload limits before writing.
MycelIpcErr mycelIpcEncodePeerList(MycelWireWriterPtr w, const MycelPeerInfo* peers, uint16_t count);

/// Deserializes a peer list into out_peers up to max_peers entries.
/// Always writes the wire count into out_count; returns MYCEL_IPC_ERR_PAYLOAD_LEN if count > max_peers.
MycelIpcErr mycelIpcDecodePeerList(MycelWireReaderPtr r, MycelPeerInfoPtr out_peers, size_t max_peers, size_t* out_count);

/// Serializes a SEND_REQ payload: dest_id (32B) | src_port (4B) | dst_port (4B) | payload.
/// Returns MYCEL_IPC_ERR_PAYLOAD_LEN if total size exceeds MYCEL_IPC_MAX_PAYLOAD_SIZE.
MycelIpcErr mycelIpcEncodeSendReq(
	MycelWireWriterPtr w,
	const MycelPublicPeerId* dest_id,
	uint32_t src_port,
	uint32_t dst_port,
	const uint8_t* payload,
	size_t payload_len
);

/// Deserializes a SEND_REQ payload with zero-copy slicing for the application payload.
/// Zeroes all output parameters on failure.
MycelIpcErr mycelIpcDecodeSendReq(
	MycelWireReaderPtr r,
	MycelPublicPeerIdPtr out_dest_id,
	uint32_t* out_src_port,
	uint32_t* out_dst_port,
	const uint8_t** out_payload,
	size_t* out_payload_len
);

/// Serializes an INCOMING_EVENT payload: sender_id (32B) | src_port (4B) | dst_port (4B) | timestamp_ms (8B) | payload.
/// Returns MYCEL_IPC_ERR_PAYLOAD_LEN if total size exceeds MYCEL_IPC_MAX_PAYLOAD_SIZE.
MycelIpcErr mycelIpcEncodeIncomingEvent(
	MycelWireWriterPtr w,
	const MycelPublicPeerId* sender_id,
	uint32_t src_port,
	uint32_t dst_port,
	uint64_t timestamp_ms,
	const uint8_t* payload,
	size_t payload_len
);

/// Deserializes an INCOMING_EVENT payload with zero-copy slicing for the application payload.
/// Zeroes all output parameters on failure.
MycelIpcErr mycelIpcDecodeIncomingEvent(
	MycelWireReaderPtr r,
	MycelPublicPeerIdPtr out_sender_id,
	uint32_t* out_src_port,
	uint32_t* out_dst_port,
	uint64_t* out_timestamp_ms,
	const uint8_t** out_payload,
	size_t* out_payload_len
);

/// Serializes a 4-byte application port request payload used by BIND_REQ and UNBIND_REQ.
/// Returns MYCEL_IPC_OK on success or MYCEL_IPC_ERR_WIRE if the writer lacks space.
MycelIpcErr mycelIpcEncodePortReq(MycelWireWriterPtr w, uint32_t port);

/// Deserializes a 4-byte application port request payload into out_port.
/// Fails with MYCEL_IPC_ERR_PAYLOAD_LEN if trailing bytes remain in the reader.
MycelIpcErr mycelIpcDecodePortReq(MycelWireReaderPtr r, uint32_t* out_port);

/// Serializes a SPEEDTEST_REQ payload: dest_id (32B) | duration_ms (4B) | max_bytes (8B).
/// Returns MYCEL_IPC_OK on success or MYCEL_IPC_ERR_WIRE if the writer lacks space.
MycelIpcErr mycelIpcEncodeSpeedtestReq(
	MycelWireWriterPtr w,
	const MycelPublicPeerId* dest_id,
	uint32_t duration_ms,
	uint64_t max_bytes
);

/// Deserializes a SPEEDTEST_REQ payload into out_dest_id, out_duration_ms, and out_max_bytes.
/// Fails with MYCEL_IPC_ERR_PAYLOAD_LEN if trailing bytes remain in the reader.
MycelIpcErr mycelIpcDecodeSpeedtestReq(
	MycelWireReaderPtr r,
	MycelPublicPeerIdPtr out_dest_id,
	uint32_t* out_duration_ms,
	uint64_t* out_max_bytes
);

/// Serializes a MycelSpeedtestResult payload (43 bytes) into the wire writer.
/// Returns MYCEL_IPC_OK on success or MYCEL_IPC_ERR_WIRE if the writer lacks space.
MycelIpcErr mycelIpcEncodeSpeedtestResp(
	MycelWireWriterPtr w,
	const MycelSpeedtestResult* result
);

/// Deserializes a 43-byte MycelSpeedtestResult payload from the wire reader.
/// Zeroes out_result on failure.
MycelIpcErr mycelIpcDecodeSpeedtestResp(
	MycelWireReaderPtr r,
	MycelSpeedtestResultPtr out_result
);

#pragma endregion

#endif