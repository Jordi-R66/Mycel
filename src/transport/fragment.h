#pragma once

#ifndef MYCEL_TRANSPORT_FRAGMENT_H
#define MYCEL_TRANSPORT_FRAGMENT_H 1

#include <stddef.h>
#include <stdint.h>

#include "common/wire.h"
#include "core/session.h"

#pragma region Fragmentation constants and errors

/// Wire bounds, reassembly table capacity, and timeout defaults for transport-level fragmentation.
typedef enum mycel_frag_const : uint32_t {
	MYCEL_FRAG_HDR_SIZE = 12U,										///< Serialized fragment header size in bytes.
	MYCEL_FRAG_MAX_FRAGS = 32U,										///< Maximum number of fragments per message (matches 32-bit bitmask).
	MYCEL_FRAG_MAX_MSG_SIZE = MYCEL_SESSION_MAX_WIRE_FRAME_SIZE,	///< Maximum reassembled wire frame size in bytes (16481 bytes).
	MYCEL_FRAG_MAX_SLOTS = 32U,										///< Maximum concurrent in-flight reassembly contexts.
	MYCEL_FRAG_DEFAULT_TIMEOUT_MS = 5000U							///< Default expiration timeout (ms) for incomplete fragment sets.
} MycelFragConst;

/// Error codes returned by fragmentation and reassembly operations.
typedef enum mycel_frag_err : int8_t {
	MYCEL_FRAG_OK = 0,												///< Operation succeeded (or fragment buffered, message incomplete).
	MYCEL_FRAG_COMPLETE = 1,										///< Final fragment received; complete reassembled message written to output.
	MYCEL_FRAG_ERR_NULL = -1,										///< A required pointer argument was nullptr.
	MYCEL_FRAG_ERR_INVALID_ARG = -2,								///< Invalid MTU, message length, or fragment bounds.
	MYCEL_FRAG_ERR_WIRE = -3,										///< Fragment header encoding or decoding failed.
	MYCEL_FRAG_ERR_BUFFER = -4,										///< Output buffer too small or fragment exceeds maximum message size.
	MYCEL_FRAG_ERR_TABLE_FULL = -5,									///< All reassembly slots are currently occupied.
	MYCEL_FRAG_ERR_CORRUPT = -6,									///< Inconsistent total_len, overlapping offset, or invalid fragment count.
	MYCEL_FRAG_ERR_EMIT = -7										///< Caller-supplied fragment emission callback returned false.
} MycelFragErr;

#pragma endregion

#pragma region Data structures

/// Decoded 12-byte transport-level fragment header.
typedef struct mycel_frag_header {
	uint32_t msg_id;		///< Sender-chosen message identifier correlating fragments.
	uint8_t frag_index;		///< Zero-based index of this fragment (0 .. frag_count - 1).
	uint8_t frag_count;		///< Total number of fragments composing the original message (1 .. MYCEL_FRAG_MAX_FRAGS).
	uint16_t frag_offset;	///< Byte offset of this fragment's payload inside the original message.
	uint16_t total_len;		///< Total byte length of the complete reassembled message.
	uint16_t payload_len;	///< Byte length of this fragment's payload slice.
} MycelFragHeader, * MycelFragHeaderPtr;

/// Single in-flight reassembly slot bound to a remote sender address hash and message ID.
typedef struct mycel_frag_slot {
	bool active;									///< True while this slot holds an incomplete message.
	uint8_t src_addr_hash[MYCEL_CRYPTO_HASH_SIZE];	///< Sender SHA3-256 address hash isolating msg_id namespaces.
	uint32_t msg_id;								///< Message identifier being reassembled.
	uint8_t frag_count;								///< Expected total number of fragments.
	uint8_t received_count;							///< Number of distinct fragments received so far.
	uint32_t received_mask;							///< 32-bit bitmask tracking received fragment indices.
	uint16_t total_len;								///< Expected total reassembled message length in bytes.
	uint16_t received_bytes;						///< Cumulative unique payload bytes written into data[].
	uint64_t created_ms;							///< Monotonic timestamp (ms) when the first fragment arrived.
	uint8_t data[MYCEL_FRAG_MAX_MSG_SIZE];			///< Reassembly staging buffer.
} MycelFragSlot, * MycelFragSlotPtr;

/// Fixed-capacity transport-level fragment reassembler with timeout eviction.
typedef struct mycel_frag_reassembler {
	MycelFragSlot slots[MYCEL_FRAG_MAX_SLOTS];		///< Pool of concurrent reassembly slots.
	uint64_t timeout_ms;							///< Inactivity timeout (ms) before incomplete slots are evicted.
	size_t active_count;							///< Number of currently occupied slots.
} MycelFragReassembler, * MycelFragReassemblerPtr;

/// Callback invoked by mycelFragSplit() for each encoded fragment wire buffer.
typedef bool (*MycelFragEmitFn)(void* user_ctx, const uint8_t* frag_wire, size_t frag_len);

#define MYCEL_FRAG_HEADER_STRUCT_SIZE sizeof(MycelFragHeader)			///< Size in bytes of MycelFragHeader.
#define MYCEL_FRAG_SLOT_STRUCT_SIZE sizeof(MycelFragSlot)				///< Size in bytes of MycelFragSlot.
#define MYCEL_FRAG_REASSEMBLER_STRUCT_SIZE sizeof(MycelFragReassembler)	///< Size in bytes of MycelFragReassembler.

#pragma endregion

#pragma region Fragmentation and reassembly API

/// Encodes a 12-byte MycelFragHeader into w.
MycelFragErr mycelFragHeaderEncode(MycelWireWriterPtr w, const MycelFragHeader* hdr);

/// Decodes and validates a 12-byte MycelFragHeader from r into out_hdr.
MycelFragErr mycelFragHeaderDecode(MycelWireReaderPtr r, MycelFragHeaderPtr out_hdr);

/// Splits msg (msg_len bytes) into MTU-bounded fragments (each <= max_frag_wire_size bytes)
/// and invokes emit_fn for each encoded fragment.
MycelFragErr mycelFragSplit(
	uint32_t msg_id,
	const uint8_t* msg,
	size_t msg_len,
	size_t max_frag_wire_size,
	MycelFragEmitFn emit_fn,
	void* user_ctx
);

/// Initializes a fragment reassembler with timeout_ms (0 uses MYCEL_FRAG_DEFAULT_TIMEOUT_MS).
MycelFragErr mycelFragReassemblerInit(MycelFragReassemblerPtr reasm, uint64_t timeout_ms);

/// Resets and clears all active reassembly slots in reasm.
void mycelFragReassemblerDestroy(MycelFragReassemblerPtr reasm);

/// Evicts all incomplete reassembly slots older than timeout_ms and returns the number of evicted slots.
size_t mycelFragReassemblerTick(MycelFragReassemblerPtr reasm, uint64_t now_ms);

/// Feeds an incoming fragment wire buffer from src_addr_hash into reasm.
/// Returns MYCEL_FRAG_OK if buffered (incomplete), or MYCEL_FRAG_COMPLETE with the full message in out_msg.
MycelFragErr mycelFragReassemblerFeed(
	MycelFragReassemblerPtr reasm,
	const uint8_t src_addr_hash[MYCEL_CRYPTO_HASH_SIZE],
	const uint8_t* frag_wire,
	size_t frag_len,
	uint64_t now_ms,
	uint8_t* out_msg,
	size_t out_cap,
	size_t* out_msg_len
);

#pragma endregion

#endif