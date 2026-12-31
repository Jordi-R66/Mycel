#pragma once

#ifndef MYCEL_COMMON_IPC_H
#define MYCEL_COMMON_IPC_H 1

#include <stddef.h>
#include <stdint.h>

#include "mycel/types.h"
#include "common/wire.h"

#pragma region Constants Errors and Operations

typedef enum mycel_ipc_const : uint32_t {
	MYCEL_IPC_MAGIC = 0x4D,
	MYCEL_IPC_VERSION = 1,
	MYCEL_IPC_HEADER_SIZE = 8,
	MYCEL_IPC_MAX_PAYLOAD_SIZE = 262144
} MycelIpcConst;

typedef enum mycel_ipc_err : int8_t {
	MYCEL_IPC_OK = 0,
	MYCEL_IPC_ERR_NULL = -1,
	MYCEL_IPC_ERR_WIRE = -2,
	MYCEL_IPC_ERR_MAGIC = -3,
	MYCEL_IPC_ERR_VERSION = -4,
	MYCEL_IPC_ERR_OP = -5,
	MYCEL_IPC_ERR_PAYLOAD_LEN = -6
} MycelIpcErr;

typedef enum mycel_ipc_op : uint8_t {
	MYCEL_IPC_OP_HELLO_REQ = 0x01,
	MYCEL_IPC_OP_HELLO_RESP = 0x02,
	MYCEL_IPC_OP_STATUS_REQ = 0x03,
	MYCEL_IPC_OP_STATUS_RESP = 0x04,
	MYCEL_IPC_OP_PEERS_REQ = 0x05,
	MYCEL_IPC_OP_PEERS_RESP = 0x06,
	MYCEL_IPC_OP_SEND_REQ = 0x07,
	MYCEL_IPC_OP_SEND_RESP = 0x08,
	MYCEL_IPC_OP_INCOMING_EVENT = 0x09,
	MYCEL_IPC_OP_BIND_REQ = 0x0A,
	MYCEL_IPC_OP_BIND_RESP = 0x0B,
	MYCEL_IPC_OP_UNBIND_REQ = 0x0C,
	MYCEL_IPC_OP_UNBIND_RESP = 0x0D
} MycelIpcOp;

typedef struct mycel_ipc_header {
	uint8_t magic;
	uint8_t version;
	MycelIpcOp op;
	int8_t status;
	uint32_t payload_len;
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

#pragma endregion

#endif