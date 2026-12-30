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
	MYCEL_IPC_OP_INCOMING_EVENT = 0x09
} MycelIpcOp;

typedef struct mycel_ipc_header {
	uint8_t magic;
	uint8_t version;
	MycelIpcOp op;
	int8_t status;
	uint32_t payload_len;
} MycelIpcHeader, *MycelIpcHeaderPtr;

#pragma endregion

#pragma region Functions declarations

MycelIpcErr mycelIpcHeaderEncode(MycelWireWriterPtr w, const MycelIpcHeader* hdr);
MycelIpcErr mycelIpcHeaderDecode(MycelWireReaderPtr r, MycelIpcHeaderPtr out_hdr);

MycelIpcErr mycelIpcEncodeNodeStatus(MycelWireWriterPtr w, const MycelNodeStatus* status);
MycelIpcErr mycelIpcDecodeNodeStatus(MycelWireReaderPtr r, MycelNodeStatusPtr out_status);

MycelIpcErr mycelIpcEncodePeerList(MycelWireWriterPtr w, const MycelPeerInfo* peers, uint16_t count);
MycelIpcErr mycelIpcDecodePeerList(MycelWireReaderPtr r, MycelPeerInfoPtr out_peers, size_t max_peers, size_t* out_count);

MycelIpcErr mycelIpcEncodeSendReq(MycelWireWriterPtr w, const MycelPublicPeerId* dest_id, const uint8_t* payload, size_t payload_len);
MycelIpcErr mycelIpcDecodeSendReq(MycelWireReaderPtr r, MycelPublicPeerIdPtr out_dest_id, const uint8_t** out_payload, size_t* out_payload_len);

MycelIpcErr mycelIpcEncodeIncomingEvent(MycelWireWriterPtr w, const MycelPublicPeerId* sender_id, uint64_t timestamp_ms, const uint8_t* payload, size_t payload_len);
MycelIpcErr mycelIpcDecodeIncomingEvent(MycelWireReaderPtr r, MycelPublicPeerIdPtr out_sender_id, uint64_t* out_timestamp_ms, const uint8_t** out_payload, size_t* out_payload_len);

#pragma endregion

#endif