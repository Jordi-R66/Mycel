#include "common/frame.h"
#include <string.h>

#pragma region Validation helpers

static inline bool mycelFrameVersionIsValid(uint8_t version) {
	return (version == (uint8_t)MYCEL_PROTO_VERSION);
}

static inline bool mycelFrameTypeIsValid(uint8_t raw_type) {
	bool in_contiguous_range = (raw_type >= (uint8_t)MYCEL_FRAME_PING) && (raw_type <= (uint8_t)MYCEL_FRAME_BRIDGE_SYNC);
	bool is_extended = (raw_type == (uint8_t)MYCEL_FRAME_EXTENDED);
	bool output = in_contiguous_range || is_extended;

	return output;
}

static inline bool mycelFrameFlagsAreValid(uint8_t flags) {
	const uint8_t direct_broadcast_mask = (uint8_t)(MYCEL_FLAG_DIRECT | MYCEL_FLAG_BROADCAST);
	const uint8_t ack_broadcast_mask = (uint8_t)(MYCEL_FLAG_ACK_REQ | MYCEL_FLAG_BROADCAST);

	bool has_only_known_bits = ((flags & (uint8_t)(~MYCEL_FLAG_KNOWN_MASK)) == 0U);
	bool no_direct_broadcast = ((flags & direct_broadcast_mask) != direct_broadcast_mask);
	bool no_ack_broadcast = ((flags & ack_broadcast_mask) != ack_broadcast_mask);
	bool output = has_only_known_bits && no_direct_broadcast && no_ack_broadcast;

	return output;
}

static inline bool mycelFrameSemanticsAreValid(MycelFrameType type, uint8_t flags) {
	bool is_ack_with_ack_req = (type == MYCEL_FRAME_ACK) && ((flags & (uint8_t)MYCEL_FLAG_ACK_REQ) != 0U);
	bool is_encrypted_cookie = (type == MYCEL_FRAME_COOKIE) && ((flags & (uint8_t)MYCEL_FLAG_ENCRYPTED) != 0U);
	bool output = (!is_ack_with_ack_req) && (!is_encrypted_cookie);

	return output;
}

static inline bool mycelFramePayloadLengthIsValid(uint16_t payload_len) {
	return payload_len <= (uint16_t)MYCEL_FRAME_HARD_PAYLOAD_MAX;
}

static inline MycelFrameErr mycelFrameHeaderValidate(const MycelFrameHeader* hdr) {
	MycelFrameErr output = MYCEL_FRAME_ERR_NULL;

	if (hdr != nullptr) {
		output = MYCEL_FRAME_OK;

		if (!mycelFrameVersionIsValid(hdr->version)) {
			output = MYCEL_FRAME_ERR_VERSION;
		}

		if ((output == MYCEL_FRAME_OK) && !mycelFrameTypeIsValid((uint8_t)hdr->type)) {
			output = MYCEL_FRAME_ERR_TYPE;
		}

		if ((output == MYCEL_FRAME_OK) && !mycelFrameFlagsAreValid(hdr->flags)) {
			output = MYCEL_FRAME_ERR_FLAGS;
		}

		if ((output == MYCEL_FRAME_OK) && !mycelFrameSemanticsAreValid(hdr->type, hdr->flags)) {
			output = MYCEL_FRAME_ERR_FLAGS;
		}

		if ((output == MYCEL_FRAME_OK) && (hdr->ttl == 0U)) {
			output = MYCEL_FRAME_ERR_TTL;
		}

		if ((output == MYCEL_FRAME_OK) && !mycelFramePayloadLengthIsValid(hdr->payload_len)) {
			output = MYCEL_FRAME_ERR_PAYLOAD_LEN;
		}
	}

	return output;
}

#pragma endregion

#pragma region Functions definitions

bool mycelPeerIdIsZero(const MycelPeerId* id) {
	bool output = false;

	if (id != nullptr) {
		uint8_t acc = 0U;

		for (size_t i = 0; i < (size_t)MYCEL_PEER_ID_SIZE; i++) {
			acc |= id->bytes[i];
		}

		output = (acc == 0U);
	}

	return output;
}

bool mycelPeerIdEquals(const MycelPeerId* a, const MycelPeerId* b) {
	bool output = (a != nullptr) && (b != nullptr);

	if (output) {
		output = (memcmp(a->bytes, b->bytes, (size_t)MYCEL_PEER_ID_SIZE) == 0);
	}

	return output;
}

size_t mycelFrameHeaderWireSize(uint8_t flags) {
	size_t output = (size_t)MYCEL_FRAME_BASE_HDR_SIZE;

	output += (size_t)((flags & (uint8_t)MYCEL_FLAG_DIRECT) == 0U) * (size_t)MYCEL_FRAME_ADDR_EXT_SIZE;
	output += (size_t)((flags & (uint8_t)MYCEL_FLAG_POW) != 0U) * (size_t)MYCEL_FRAME_POW_EXT_SIZE;

	return output;
}

size_t mycelFrameWireSize(uint8_t flags, uint16_t payload_len) {
	size_t output = mycelFrameHeaderWireSize(flags);

	output += (size_t)payload_len;
	output += (size_t)((flags & (uint8_t)MYCEL_FLAG_ENCRYPTED) != 0U) * (size_t)MYCEL_AUTH_TAG_SIZE;

	return output;
}

MycelFrameErr mycelFrameHeaderEncode(MycelWireWriterPtr w, const MycelFrameHeader* hdr) {
	MycelFrameErr output = MYCEL_FRAME_ERR_NULL;

	if ((w != nullptr) && (hdr != nullptr)) {
		output = mycelFrameHeaderValidate(hdr);

		if (output == MYCEL_FRAME_OK) {
			const size_t needed = mycelFrameHeaderWireSize(hdr->flags);
			const size_t avail = (w->cap >= w->offset) ? (w->cap - w->offset) : 0U;

			output = MYCEL_FRAME_ERR_WIRE;

			if (avail >= needed) {
				const uint8_t ver_type = (uint8_t)((hdr->version << 4U) | ((uint8_t)hdr->type & 0x0FU));
				MycelWireErr w_err = mycelWireWriteU8(w, ver_type);

				if (w_err == MYCEL_WIRE_OK) {
					w_err = mycelWireWriteU8(w, hdr->flags);
				}

				if (w_err == MYCEL_WIRE_OK) {
					w_err = mycelWireWriteU8(w, hdr->ttl);
				}

				if (w_err == MYCEL_WIRE_OK) {
					w_err = mycelWireWriteU16(w, hdr->payload_len);
				}

				if (w_err == MYCEL_WIRE_OK) {
					w_err = mycelWireWriteU32(w, hdr->seq_num);
				}

				if ((w_err == MYCEL_WIRE_OK) && ((hdr->flags & (uint8_t)MYCEL_FLAG_DIRECT) == 0U)) {
					w_err = mycelWireWriteBytes(w, hdr->addresses.dest_peer_id.bytes, (size_t)MYCEL_PEER_ID_SIZE);

					if (w_err == MYCEL_WIRE_OK) {
						w_err = mycelWireWriteBytes(w, hdr->addresses.src_peer_id.bytes, (size_t)MYCEL_PEER_ID_SIZE);
					}
				}

				if ((w_err == MYCEL_WIRE_OK) && ((hdr->flags & (uint8_t)MYCEL_FLAG_POW) != 0U)) {
					w_err = mycelWireWriteU64(w, hdr->pow_nonce);
				}

				if (w_err == MYCEL_WIRE_OK) {
					output = MYCEL_FRAME_OK;
				}
			}
		}
	}

	return output;
}

MycelFrameErr mycelFrameHeaderDecode(MycelWireReaderPtr r, MycelFrameHeader* out_hdr) {
	MycelFrameErr output = MYCEL_FRAME_ERR_NULL;

	if ((r != nullptr) && (out_hdr != nullptr)) {
		uint8_t ver_type = 0U;

		memset(out_hdr, 0, sizeof(*out_hdr));
		output = (mycelWireReadU8(r, &ver_type) == MYCEL_WIRE_OK) ? MYCEL_FRAME_OK : MYCEL_FRAME_ERR_WIRE;

		if (output == MYCEL_FRAME_OK) {
			const uint8_t raw_version = (uint8_t)(ver_type >> 4U);
			const uint8_t raw_type = (uint8_t)(ver_type & 0x0FU);

			output = mycelFrameVersionIsValid(raw_version) ? MYCEL_FRAME_OK : MYCEL_FRAME_ERR_VERSION;

			if (output == MYCEL_FRAME_OK) {
				output = mycelFrameTypeIsValid(raw_type) ? MYCEL_FRAME_OK : MYCEL_FRAME_ERR_TYPE;
			}
			if (output == MYCEL_FRAME_OK) {
				out_hdr->version = raw_version;
				out_hdr->type = (MycelFrameType)raw_type;
			}
		}

		if (output == MYCEL_FRAME_OK) {
			output = (mycelWireReadU8(r, &out_hdr->flags) == MYCEL_WIRE_OK) ? MYCEL_FRAME_OK : MYCEL_FRAME_ERR_WIRE;
		}
		if (output == MYCEL_FRAME_OK) {
			const bool flags_ok = mycelFrameFlagsAreValid(out_hdr->flags) &&
				mycelFrameSemanticsAreValid(out_hdr->type, out_hdr->flags);
			output = flags_ok ? MYCEL_FRAME_OK : MYCEL_FRAME_ERR_FLAGS;
		}

		if (output == MYCEL_FRAME_OK) {
			output = (mycelWireReadU8(r, &out_hdr->ttl) == MYCEL_WIRE_OK) ? MYCEL_FRAME_OK : MYCEL_FRAME_ERR_WIRE;
		}
		if ((output == MYCEL_FRAME_OK) && (out_hdr->ttl == 0U)) {
			output = MYCEL_FRAME_ERR_TTL;
		}

		if (output == MYCEL_FRAME_OK) {
			output = (mycelWireReadU16(r, &out_hdr->payload_len) == MYCEL_WIRE_OK) ? MYCEL_FRAME_OK : MYCEL_FRAME_ERR_WIRE;
		}
		if ((output == MYCEL_FRAME_OK) && !mycelFramePayloadLengthIsValid(out_hdr->payload_len)) {
			output = MYCEL_FRAME_ERR_PAYLOAD_LEN;
		}

		if (output == MYCEL_FRAME_OK) {
			output = (mycelWireReadU32(r, &out_hdr->seq_num) == MYCEL_WIRE_OK) ? MYCEL_FRAME_OK : MYCEL_FRAME_ERR_WIRE;
		}

		if ((output == MYCEL_FRAME_OK) && ((out_hdr->flags & (uint8_t)MYCEL_FLAG_DIRECT) == 0)) {
			const bool addr_ok = (mycelWireReadBytes(r, out_hdr->addresses.dest_peer_id.bytes, (size_t)MYCEL_PEER_ID_SIZE) == MYCEL_WIRE_OK) &&
				(mycelWireReadBytes(r, out_hdr->addresses.src_peer_id.bytes, (size_t)MYCEL_PEER_ID_SIZE) == MYCEL_WIRE_OK);
			output = addr_ok ? MYCEL_FRAME_OK : MYCEL_FRAME_ERR_WIRE;
		}

		if ((output == MYCEL_FRAME_OK) && ((out_hdr->flags & (uint8_t)MYCEL_FLAG_POW) != 0)) {
			output = (mycelWireReadU64(r, &out_hdr->pow_nonce) == MYCEL_WIRE_OK) ? MYCEL_FRAME_OK : MYCEL_FRAME_ERR_WIRE;
		}
	}

	return output;
}

MycelFrameErr mycelFrameEncode(const MycelFrame* frame, uint8_t* out_buf, size_t out_cap, size_t* out_written) {
	MycelFrameErr output = MYCEL_FRAME_ERR_NULL;

	if (out_written != nullptr) {
		*out_written = 0U;
	}

	if ((frame != nullptr) && (out_buf != nullptr) && (out_written != nullptr)) {
		const bool has_valid_payload_ptr = (frame->header.payload_len == 0U) || (frame->payload != nullptr);

		if (has_valid_payload_ptr) {
			output = mycelFrameHeaderValidate(&frame->header);

			if (output == MYCEL_FRAME_OK) {
				const size_t total_wire_size = mycelFrameWireSize(frame->header.flags, frame->header.payload_len);
				output = (out_cap >= total_wire_size) ? MYCEL_FRAME_OK : MYCEL_FRAME_ERR_WIRE;
			}

			if (output == MYCEL_FRAME_OK) {
				MycelWireWriter w;
				output = (mycelWireWriterInit(&w, out_buf, out_cap) == MYCEL_WIRE_OK) ? MYCEL_FRAME_OK : MYCEL_FRAME_ERR_WIRE;

				if (output == MYCEL_FRAME_OK) {
					output = mycelFrameHeaderEncode(&w, &frame->header);
				}
				if ((output == MYCEL_FRAME_OK) && (frame->header.payload_len > 0U)) {
					const MycelWireErr w_err = mycelWireWriteBytes(&w, frame->payload, (size_t)frame->header.payload_len);
					output = (w_err == MYCEL_WIRE_OK) ? MYCEL_FRAME_OK : MYCEL_FRAME_ERR_WIRE;
				}
				if ((output == MYCEL_FRAME_OK) && ((frame->header.flags & (uint8_t)MYCEL_FLAG_ENCRYPTED) != 0)) {
					const MycelWireErr w_err = mycelWireWriteBytes(&w, frame->auth_tag, (size_t)MYCEL_AUTH_TAG_SIZE);
					output = (w_err == MYCEL_WIRE_OK) ? MYCEL_FRAME_OK : MYCEL_FRAME_ERR_WIRE;
				}
				if (output == MYCEL_FRAME_OK) {
					*out_written = mycelWireWriterLen(&w);
				}
			}
		}
	}

	return output;
}

MycelFrameErr mycelFrameDecode(const uint8_t* buf, size_t len, MycelFramePtr out_frame) {
	MycelFrameErr output = MYCEL_FRAME_ERR_NULL;

	if ((buf != nullptr) && (out_frame != nullptr)) {
		MycelWireReader r;

		memset(out_frame, 0, sizeof(*out_frame));
		output = (mycelWireReaderInit(&r, buf, len) == MYCEL_WIRE_OK) ? MYCEL_FRAME_OK : MYCEL_FRAME_ERR_WIRE;

		if (output == MYCEL_FRAME_OK) {
			output = mycelFrameHeaderDecode(&r, &out_frame->header);
		}

		if (output == MYCEL_FRAME_OK) {
			const size_t tag_len = ((out_frame->header.flags & (uint8_t)MYCEL_FLAG_ENCRYPTED) != 0) ? (size_t)MYCEL_AUTH_TAG_SIZE : 0U;
			const size_t expected_tail = (size_t)out_frame->header.payload_len + tag_len;
			output = (mycelWireReaderRemaining(&r) >= expected_tail) ? MYCEL_FRAME_OK : MYCEL_FRAME_ERR_PAYLOAD_LEN;
		}

		if ((output == MYCEL_FRAME_OK) && (out_frame->header.payload_len > 0U)) {
			const MycelWireErr r_err = mycelWireReadSlice(&r, &out_frame->payload, (size_t)out_frame->header.payload_len);
			output = (r_err == MYCEL_WIRE_OK) ? MYCEL_FRAME_OK : MYCEL_FRAME_ERR_WIRE;
		}

		if ((output == MYCEL_FRAME_OK) && ((out_frame->header.flags & (uint8_t)MYCEL_FLAG_ENCRYPTED) != 0)) {
			const MycelWireErr r_err = mycelWireReadBytes(&r, out_frame->auth_tag, (size_t)MYCEL_AUTH_TAG_SIZE);
			output = (r_err == MYCEL_WIRE_OK) ? MYCEL_FRAME_OK : MYCEL_FRAME_ERR_WIRE;
		}

		if (output != MYCEL_FRAME_OK) {
			memset(out_frame, 0, sizeof(*out_frame));
		}
	}

	return output;
}

#pragma endregion