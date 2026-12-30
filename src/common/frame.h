#pragma once

#ifndef MYCEL_COMMON_FRAME_H
#define MYCEL_COMMON_FRAME_H

#include <stddef.h>
#include <stdint.h>
#include "wire.h"

#pragma region Frame constants definitions

typedef enum mycel_frame_const : uint16_t {
	MYCEL_PROTO_VERSION = 1, // CURRENT VERSION OF THE BINARY FORMAT (4 BITS, ACCEPTED VALUES 1 THROUGH 14)
	MYCEL_PROTO_VERSION_EXT = 15, // ESCAPE VALUE USED IF THE PROTOCOL EXCEEDS 14 VERSIONS
	MYCEL_PEER_ID_SIZE = 32,
	MYCEL_AUTH_TAG_SIZE = 16, // SIZE OF AEAD TAG FOR CHACHA20-POLY1305
	MYCEL_FRAME_BASE_HDR_SIZE = 9, // FIXED MINIMAL HEADER (ver_type, flags, ttl, payload_len (2 bytes) and seq_num (4 bytes))
	MYCEL_FRAME_ADDR_EXT_SIZE = 64, // 32 FOR dest_peer_id AND 32 FOR src_peer_id ABSENT IF MYCEL_FLAG_DIRECT IS ACTIVE
	MYCEL_FRAME_POW_EXT_SIZE = 8, // ANTI-DDOS PROTECTION (pow_nonce) PRESENT ONLY IF MYCEL_FLAG_POW IS SET TO TRUE
	MYCEL_FRAME_MAX_HDR_SIZE = 81,
	MYCEL_FRAME_MIN_SIZE = 9, // DIRECT FRAME WITH NO ENCRYPTION
	MYCEL_FRAME_SAFE_PAYLOAD_MAX = 1120,
	MYCEL_FRAME_HARD_PAYLOAD_MAX = 16384
} MycelFrameConst;

#pragma endregion


#pragma region Frame errors definitions


typedef enum mycel_frame_err : int8_t {
	MYCEL_FRAME_OK = 0,
	MYCEL_FRAME_ERR_NULL = -1,
	MYCEL_FRAME_ERR_WIRE = -2,
	MYCEL_FRAME_ERR_VERSION = -3,
	MYCEL_FRAME_ERR_TYPE = -4, // TYPE CODE UNKNOWN OR NULL
	MYCEL_FRAME_ERR_TTL = -5, // IF ttl == 0 UPON RECEPTION
	MYCEL_FRAME_ERR_PAYLOAD_LEN = -6, // payload_len > MYCEL_FRAME_HARD_PAYLOAD_MAX OR RECEIVED BUFFER SHORTER THAN EXPECTED
	MYCEL_FRAME_ERR_FLAGS = -7 // INVALID OR INCOHERENT FLAG COMBO
} MycelFrameErr;

#pragma endregion

#pragma region Frame types definitions

typedef enum mycel_frame_type : uint8_t {
	MYCEL_FRAME_PING = 0X01,
	MYCEL_FRAME_PONG = 0X02,
	MYCEL_FRAME_COOKIE = 0X03, // STATELESS ANTI-DDOS CHALLENGE
	MYCEL_FRAME_HANDSHAKE_INIT = 0X04, // TO START ML-DSA / ML-KEM HANDSHAKE AND capabilities NEGOCIATIONS
	MYCEL_FRAME_HANDSHAKE_RESP = 0X05, // CRYPTOGRAPHIC RESPONSE AND CHOSEN capabilities
	MYCEL_FRAME_FIND_NODE = 0X06, // S/Kademlia LOOKUP REQUEST
	MYCEL_FRAME_FIND_NODE_RESP = 0X07, // S/Kademlia LOOKUP RESPONSE
	MYCEL_FRAME_DATA = 0X08, // APP OR RELAYED PAYLOAD
	MYCEL_FRAME_ACK = 0X09, // ACK FOR NON-TCP-BASED COMMUNICATIONS
	MYCEL_FRAME_BRIDGE_SYNC = 0X0A, // SPLIT-BRAIN RESORPTION
	MYCEL_FRAME_EXTENDED = 0X0F, // RESERVED EXTENSION TYPE (THE ACTUAL SUBTYPE WILL BE READ IN THE FIRST BYTE OF payload)
} MycelFrameType;

#pragma endregion

#pragma region Frame flags definitions

typedef enum mycel_frame_flag : uint8_t {
	MYCEL_FLAG_NONE = 0X00,
	MYCEL_FLAG_ENCRYPTED = 0X01,
	MYCEL_FLAG_DIRECT = 0X02, // FOR A DIRECT CONNECTION BETWEEN TWO HOSTS
	MYCEL_FLAG_ACK_REQ = 0X04, // SENDER REQUIRES AN ACK FOR THE CURRENT seq_num
	MYCEL_FLAG_POW = 0X08, // THE pow_nonce FIELD (8 BYTES) IS PRESENT IN THE HEADER
	MYCEL_FLAG_BROADCAST = 0X10, // LOCAL DISCOVERY FRAME (INCOMPATIBLE WITH MYCEL_FLAG_DIRECT)
	MYCEL_FLAG_FRAGMENT = 0X20, // INDICATES WHETHER THE PAYLOAD IS A FRAGMENT OF A BIGGER MESSAGE
	MYCEL_FLAG_KNOWN_MASK = 0x3F,

	/*
	...
		BITS 0X40 AND 0X80 ARE RESERVED AND SET TO 0 UPON ENCODING
	*/
} MycelFrameFlag;

#pragma endregion

#pragma region Frame declarations and definitions

typedef struct mycel_peer_id {
	uint8_t bytes[MYCEL_PEER_ID_SIZE];
} MycelPeerId, *MycelPeerIdPtr;

typedef struct mycel_routing_block {
	MycelPeerId dest_peer_id;
	MycelPeerId src_peer_id;
} MycelRoutingBlock, *MycelRoutingBlockPtr;

typedef struct mycel_frame_header {
	uint8_t version;
	MycelFrameType type;
	uint8_t flags;
	uint8_t ttl;
	uint16_t payload_len;
	uint32_t seq_num;
	MycelRoutingBlock addresses; // EMPTIED AND IGNORED IF MYCEL_FLAG_DIRECT IS SET
	uint64_t pow_nonce; // EMPTIED AND IGNORED IF MYCEL_FLAG_POW ISN'T SET
} MycelFrameHeader, *MycelFrameHeaderPtr;

typedef struct mycel_frame {
	MycelFrameHeader header;
	const uint8_t* payload; // ZERO-COPY POINTER TO THE NET/APP BUFFER, nullptr IF payload_len == 0
	uint8_t auth_tag[MYCEL_AUTH_TAG_SIZE]; // USED ONLY IF MYCEL_FLAG_ENCRYPTED IS SET
} MycelFrame, *MycelFramePtr;

#define MYCEL_PEER_ID_STRUCT_SIZE sizeof(MycelPeerId)
#define MYCEL_FRAME_HEADER_STRUCT_SIZE sizeof(MycelFrameHeader)
#define MYCEL_FRAME_STRUCT_SIZE sizeof(MycelFrame)

#pragma endregion

#pragma region Functions declarations

bool mycelPeerIdIsZero(const MycelPeerId* id);
bool mycelPeerIdEquals(const MycelPeerId* a, const MycelPeerId* b);

size_t mycelFrameHeaderWireSize(uint8_t flags);
size_t mycelFrameWireSize(uint8_t flags, uint16_t payload_len);

MycelFrameErr mycelFrameHeaderEncode(MycelWireWriterPtr w, const MycelFrameHeader* hdr);
MycelFrameErr mycelFrameHeaderDecode(MycelWireReaderPtr r, MycelFrameHeader* out_hdr);

MycelFrameErr mycelFrameEncode(const MycelFrame* frame, uint8_t* out_buf, size_t out_cap, size_t* out_written);
MycelFrameErr mycelFrameDecode(const uint8_t* buf, size_t len, MycelFramePtr out_frame);

#pragma endregion

#endif