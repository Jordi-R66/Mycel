#include "transport/fragment.h"

#include <string.h>

#pragma region Internal helpers

static bool mycelFragHeaderIsValid(const MycelFragHeader* hdr) {
	bool valid = false;

	if (hdr != nullptr) {
		const bool counts_ok = (hdr->frag_count >= 1U) &&
			(hdr->frag_count <= (uint8_t)MYCEL_FRAG_MAX_FRAGS) &&
			(hdr->frag_index < hdr->frag_count);
		const bool sizes_ok = (hdr->total_len >= 1U) &&
			((size_t)hdr->total_len <= (size_t)MYCEL_FRAG_MAX_MSG_SIZE) &&
			(hdr->payload_len >= 1U) &&
			(((size_t)hdr->frag_offset + (size_t)hdr->payload_len) <= (size_t)hdr->total_len);
		valid = counts_ok && sizes_ok;
	}

	return valid;
}

static MycelFragSlotPtr mycelFragFindSlot(
	MycelFragReassemblerPtr reasm,
	const uint8_t src_addr_hash[MYCEL_CRYPTO_HASH_SIZE],
	uint32_t msg_id
) {
	MycelFragSlotPtr found = nullptr;

	if ((reasm != nullptr) && (src_addr_hash != nullptr)) {
		for (size_t i = 0U; (i < (size_t)MYCEL_FRAG_MAX_SLOTS) && (found == nullptr); i++) {
			MycelFragSlotPtr cand = &reasm->slots[i];
			if (cand->active &&
				(cand->msg_id == msg_id) &&
				(memcmp(cand->src_addr_hash, src_addr_hash, (size_t)MYCEL_CRYPTO_HASH_SIZE) == 0)) {
				found = cand;
			}
		}
	}

	return found;
}

static MycelFragSlotPtr mycelFragAllocSlot(MycelFragReassemblerPtr reasm) {
	MycelFragSlotPtr slot = nullptr;

	if (reasm != nullptr) {
		for (size_t i = 0U; (i < (size_t)MYCEL_FRAG_MAX_SLOTS) && (slot == nullptr); i++) {
			if (!reasm->slots[i].active) {
				slot = &reasm->slots[i];
			}
		}
	}

	return slot;
}

static void mycelFragReleaseSlot(MycelFragReassemblerPtr reasm, MycelFragSlotPtr slot) {
	if ((reasm != nullptr) && (slot != nullptr) && slot->active) {
		memset(slot, 0, sizeof(*slot));
		if (reasm->active_count > 0U) {
			reasm->active_count--;
		}
	}
}

#pragma endregion

#pragma region Fragmentation and reassembly API

MycelFragErr mycelFragHeaderEncode(MycelWireWriterPtr w, const MycelFragHeader* hdr) {
	MycelFragErr output = MYCEL_FRAG_ERR_NULL;

	if ((w != nullptr) && (hdr != nullptr)) {
		output = mycelFragHeaderIsValid(hdr) ? MYCEL_FRAG_OK : MYCEL_FRAG_ERR_INVALID_ARG;

		if (output == MYCEL_FRAG_OK) {
			const bool ok =
				(mycelWireWriteU32(w, hdr->msg_id) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU8(w, hdr->frag_index) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU8(w, hdr->frag_count) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU16(w, hdr->frag_offset) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU16(w, hdr->total_len) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU16(w, hdr->payload_len) == MYCEL_WIRE_OK);
			output = ok ? MYCEL_FRAG_OK : MYCEL_FRAG_ERR_WIRE;
		}
	}

	return output;
}

MycelFragErr mycelFragHeaderDecode(MycelWireReaderPtr r, MycelFragHeaderPtr out_hdr) {
	MycelFragErr output = MYCEL_FRAG_ERR_NULL;

	if ((r != nullptr) && (out_hdr != nullptr)) {
		memset(out_hdr, 0, sizeof(*out_hdr));
		const bool ok =
			(mycelWireReadU32(r, &out_hdr->msg_id) == MYCEL_WIRE_OK) &&
			(mycelWireReadU8(r, &out_hdr->frag_index) == MYCEL_WIRE_OK) &&
			(mycelWireReadU8(r, &out_hdr->frag_count) == MYCEL_WIRE_OK) &&
			(mycelWireReadU16(r, &out_hdr->frag_offset) == MYCEL_WIRE_OK) &&
			(mycelWireReadU16(r, &out_hdr->total_len) == MYCEL_WIRE_OK) &&
			(mycelWireReadU16(r, &out_hdr->payload_len) == MYCEL_WIRE_OK);

		if (ok && mycelFragHeaderIsValid(out_hdr)) {
			output = MYCEL_FRAG_OK;
		} else {
			memset(out_hdr, 0, sizeof(*out_hdr));
			output = ok ? MYCEL_FRAG_ERR_CORRUPT : MYCEL_FRAG_ERR_WIRE;
		}
	}

	return output;
}

MycelFragErr mycelFragSplit(
	uint32_t msg_id,
	const uint8_t* msg,
	size_t msg_len,
	size_t max_frag_wire_size,
	MycelFragEmitFn emit_fn,
	void* user_ctx
) {
	MycelFragErr output = MYCEL_FRAG_ERR_NULL;

	if ((msg != nullptr) && (emit_fn != nullptr)) {
		const bool args_ok = (msg_len >= 1U) &&
			(msg_len <= (size_t)MYCEL_FRAG_MAX_MSG_SIZE) &&
			(max_frag_wire_size > (size_t)MYCEL_FRAG_HDR_SIZE) &&
			(max_frag_wire_size <= (size_t)MYCEL_FRAG_MAX_MSG_SIZE + (size_t)MYCEL_FRAG_HDR_SIZE);
		output = args_ok ? MYCEL_FRAG_OK : MYCEL_FRAG_ERR_INVALID_ARG;

		const size_t max_chunk = (output == MYCEL_FRAG_OK)
			? (max_frag_wire_size - (size_t)MYCEL_FRAG_HDR_SIZE)
			: 1U;
		const size_t frag_count = (output == MYCEL_FRAG_OK)
			? ((msg_len + max_chunk - 1U) / max_chunk)
			: 0U;

		if ((output == MYCEL_FRAG_OK) && ((frag_count == 0U) || (frag_count > (size_t)MYCEL_FRAG_MAX_FRAGS))) {
			output = MYCEL_FRAG_ERR_BUFFER;
		}

		if (output == MYCEL_FRAG_OK) {
			uint8_t frag_buf[(size_t)MYCEL_FRAG_HDR_SIZE + (size_t)MYCEL_FRAG_MAX_MSG_SIZE] = {};
			size_t offset = 0U;

			for (size_t i = 0U; (i < frag_count) && (output == MYCEL_FRAG_OK); i++) {
				const size_t rem = msg_len - offset;
				const size_t chunk = (rem < max_chunk) ? rem : max_chunk;

				const MycelFragHeader hdr = {
					.msg_id = msg_id,
					.frag_index = (uint8_t)i,
					.frag_count = (uint8_t)frag_count,
					.frag_offset = (uint16_t)offset,
					.total_len = (uint16_t)msg_len,
					.payload_len = (uint16_t)chunk
				};
				MycelWireWriter w = {};
				const bool encoded =
					(mycelWireWriterInit(&w, frag_buf, sizeof(frag_buf)) == MYCEL_WIRE_OK) &&
					(mycelFragHeaderEncode(&w, &hdr) == MYCEL_FRAG_OK) &&
					(mycelWireWriteBytes(&w, msg + offset, chunk) == MYCEL_WIRE_OK);

				if (!encoded) {
					output = MYCEL_FRAG_ERR_WIRE;
				} else if (!emit_fn(user_ctx, frag_buf, mycelWireWriterLen(&w))) {
					output = MYCEL_FRAG_ERR_EMIT;
				} else {
					offset += chunk;
				}
			}
		}
	}

	return output;
}

MycelFragErr mycelFragReassemblerInit(MycelFragReassemblerPtr reasm, uint64_t timeout_ms) {
	MycelFragErr output = MYCEL_FRAG_ERR_NULL;

	if (reasm != nullptr) {
		memset(reasm, 0, sizeof(*reasm));
		reasm->timeout_ms = (timeout_ms > 0ULL) ? timeout_ms : (uint64_t)MYCEL_FRAG_DEFAULT_TIMEOUT_MS;
		output = MYCEL_FRAG_OK;
	}

	return output;
}

void mycelFragReassemblerDestroy(MycelFragReassemblerPtr reasm) {
	if (reasm != nullptr) {
		memset(reasm, 0, sizeof(*reasm));
	}
}

size_t mycelFragReassemblerTick(MycelFragReassemblerPtr reasm, uint64_t now_ms) {
	size_t evicted = 0U;

	if (reasm != nullptr) {
		for (size_t i = 0U; i < (size_t)MYCEL_FRAG_MAX_SLOTS; i++) {
			MycelFragSlotPtr slot = &reasm->slots[i];
			if (slot->active &&
				(now_ms >= slot->created_ms) &&
				((now_ms - slot->created_ms) >= reasm->timeout_ms)) {
				mycelFragReleaseSlot(reasm, slot);
				evicted++;
			}
		}
	}

	return evicted;
}

MycelFragErr mycelFragReassemblerFeed(
	MycelFragReassemblerPtr reasm,
	const uint8_t src_addr_hash[MYCEL_CRYPTO_HASH_SIZE],
	const uint8_t* frag_wire,
	size_t frag_len,
	uint64_t now_ms,
	uint8_t* out_msg,
	size_t out_cap,
	size_t* out_msg_len
) {
	MycelFragErr output = MYCEL_FRAG_ERR_NULL;

	if (out_msg_len != nullptr) {
		*out_msg_len = 0U;
	}

	if ((reasm != nullptr) && (src_addr_hash != nullptr) && (frag_wire != nullptr) &&
		(out_msg != nullptr) && (out_msg_len != nullptr)) {
		MycelWireReader r = {};
		MycelFragHeader hdr = {};

		output = (mycelWireReaderInit(&r, frag_wire, frag_len) == MYCEL_WIRE_OK)
			? MYCEL_FRAG_OK
			: MYCEL_FRAG_ERR_WIRE;

		if (output == MYCEL_FRAG_OK) {
			output = mycelFragHeaderDecode(&r, &hdr);
		}

		if ((output == MYCEL_FRAG_OK) && (mycelWireReaderRemaining(&r) != (size_t)hdr.payload_len)) {
			output = MYCEL_FRAG_ERR_CORRUPT;
		}

		if ((output == MYCEL_FRAG_OK) && (hdr.frag_count == 1U)) {
			if (hdr.payload_len != hdr.total_len) {
				output = MYCEL_FRAG_ERR_CORRUPT;
			} else if ((size_t)hdr.total_len > out_cap) {
				output = MYCEL_FRAG_ERR_BUFFER;
			} else {
				memcpy(out_msg, frag_wire + (size_t)MYCEL_FRAG_HDR_SIZE, (size_t)hdr.total_len);
				*out_msg_len = (size_t)hdr.total_len;
				output = MYCEL_FRAG_COMPLETE;
			}
		} else if (output == MYCEL_FRAG_OK) {
			(void)mycelFragReassemblerTick(reasm, now_ms);

			MycelFragSlotPtr slot = mycelFragFindSlot(reasm, src_addr_hash, hdr.msg_id);
			if (slot == nullptr) {
				slot = mycelFragAllocSlot(reasm);
				if (slot != nullptr) {
					memset(slot, 0, sizeof(*slot));
					slot->active = true;
					memcpy(slot->src_addr_hash, src_addr_hash, (size_t)MYCEL_CRYPTO_HASH_SIZE);
					slot->msg_id = hdr.msg_id;
					slot->frag_count = hdr.frag_count;
					slot->total_len = hdr.total_len;
					slot->created_ms = now_ms;
					reasm->active_count++;
				} else {
					output = MYCEL_FRAG_ERR_TABLE_FULL;
				}
			} else if ((slot->frag_count != hdr.frag_count) || (slot->total_len != hdr.total_len)) {
				output = MYCEL_FRAG_ERR_CORRUPT;
			}

			if (output == MYCEL_FRAG_OK) {
				const uint32_t bit = 1U << hdr.frag_index;
				if ((slot->received_mask & bit) == 0U) {
					memcpy(slot->data + hdr.frag_offset, frag_wire + (size_t)MYCEL_FRAG_HDR_SIZE, (size_t)hdr.payload_len);
					slot->received_mask |= bit;
					slot->received_count++;
					slot->received_bytes = (uint16_t)(slot->received_bytes + hdr.payload_len);
				}

				if (slot->received_count == slot->frag_count) {
					if (slot->received_bytes != slot->total_len) {
						mycelFragReleaseSlot(reasm, slot);
						output = MYCEL_FRAG_ERR_CORRUPT;
					} else if ((size_t)slot->total_len > out_cap) {
						mycelFragReleaseSlot(reasm, slot);
						output = MYCEL_FRAG_ERR_BUFFER;
					} else {
						memcpy(out_msg, slot->data, (size_t)slot->total_len);
						*out_msg_len = (size_t)slot->total_len;
						mycelFragReleaseSlot(reasm, slot);
						output = MYCEL_FRAG_COMPLETE;
					}
				}
			}
		}
	}

	return output;
}

#pragma endregion