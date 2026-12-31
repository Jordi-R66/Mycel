#include "ipc.h"
#include <string.h>

#pragma region Validation helpers

static inline bool mycelIpcMagicIsValid(uint8_t magic) {
	return magic == (uint8_t)MYCEL_IPC_MAGIC;
}

static inline bool mycelIpcVersionIsValid(uint8_t version) {
	return version == (uint8_t)MYCEL_IPC_VERSION;
}

static inline bool mycelIpcOpIsValid(uint8_t raw_op) {
	bool output = (raw_op >= (uint8_t)MYCEL_IPC_OP_HELLO_REQ) &&
		(raw_op <= (uint8_t)MYCEL_IPC_OP_SPEEDTEST_RESP);

	return output;
}

static inline bool mycelIpcPayloadLengthIsValid(uint32_t payload_len) {
	return payload_len <= (uint32_t)MYCEL_IPC_MAX_PAYLOAD_SIZE;
}

static inline MycelIpcErr mycelIpcHeaderValidate(const MycelIpcHeader* hdr) {
	MycelIpcErr output = MYCEL_IPC_ERR_NULL;

	if (hdr != nullptr) {
		output = MYCEL_IPC_OK;

		if (!mycelIpcMagicIsValid(hdr->magic)) {
			output = MYCEL_IPC_ERR_MAGIC;
		}
		if ((output == MYCEL_IPC_OK) && !mycelIpcVersionIsValid(hdr->version)) {
			output = MYCEL_IPC_ERR_VERSION;
		}
		if ((output == MYCEL_IPC_OK) && !mycelIpcOpIsValid((uint8_t)hdr->op)) {
			output = MYCEL_IPC_ERR_OP;
		}
		if ((output == MYCEL_IPC_OK) && !mycelIpcPayloadLengthIsValid(hdr->payload_len)) {
			output = MYCEL_IPC_ERR_PAYLOAD_LEN;
		}
	}

	return output;
}

static inline size_t mycelIpcBoundedStrlen(const char* str, size_t max_len) {
	size_t len = 0U;

	while ((len < max_len) && (str[len] != '\0')) {
		len++;
	}

	return len;
}

#pragma endregion

#pragma region Functions definitions

MycelIpcErr mycelIpcHeaderEncode(MycelWireWriterPtr w, const MycelIpcHeader* hdr) {
	MycelIpcErr output = MYCEL_IPC_ERR_NULL;

	if ((w != nullptr) && (hdr != nullptr)) {
		output = mycelIpcHeaderValidate(hdr);

		if (output == MYCEL_IPC_OK) {
			const size_t avail = (w->cap >= w->offset) ? (w->cap - w->offset) : 0U;
			output = (avail >= (size_t)MYCEL_IPC_HEADER_SIZE) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;
		}

		if (output == MYCEL_IPC_OK) {
			MycelWireErr w_err = mycelWireWriteU8(w, hdr->magic);

			if (w_err == MYCEL_WIRE_OK) {
				w_err = mycelWireWriteU8(w, hdr->version);
			}
			if (w_err == MYCEL_WIRE_OK) {
				w_err = mycelWireWriteU8(w, (uint8_t)hdr->op);
			}
			if (w_err == MYCEL_WIRE_OK) {
				w_err = mycelWireWriteU8(w, (uint8_t)hdr->status);
			}
			if (w_err == MYCEL_WIRE_OK) {
				w_err = mycelWireWriteU32(w, hdr->payload_len);
			}

			output = (w_err == MYCEL_WIRE_OK) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;
		}
	}

	return output;
}

MycelIpcErr mycelIpcHeaderDecode(MycelWireReaderPtr r, MycelIpcHeaderPtr out_hdr) {
	MycelIpcErr output = MYCEL_IPC_ERR_NULL;

	if ((r != nullptr) && (out_hdr != nullptr)) {
		uint8_t raw_op = 0U;
		uint8_t raw_status = 0U;

		memset(out_hdr, 0, sizeof(*out_hdr));
		output = (mycelWireReadU8(r, &out_hdr->magic) == MYCEL_WIRE_OK) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;

		if ((output == MYCEL_IPC_OK) && !mycelIpcMagicIsValid(out_hdr->magic)) {
			output = MYCEL_IPC_ERR_MAGIC;
		}

		if (output == MYCEL_IPC_OK) {
			output = (mycelWireReadU8(r, &out_hdr->version) == MYCEL_WIRE_OK) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;
		}
		if ((output == MYCEL_IPC_OK) && !mycelIpcVersionIsValid(out_hdr->version)) {
			output = MYCEL_IPC_ERR_VERSION;
		}

		if (output == MYCEL_IPC_OK) {
			output = (mycelWireReadU8(r, &raw_op) == MYCEL_WIRE_OK) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;
		}
		if ((output == MYCEL_IPC_OK) && !mycelIpcOpIsValid(raw_op)) {
			output = MYCEL_IPC_ERR_OP;
		}
		if (output == MYCEL_IPC_OK) {
			out_hdr->op = (MycelIpcOp)raw_op;
		}

		if (output == MYCEL_IPC_OK) {
			output = (mycelWireReadU8(r, &raw_status) == MYCEL_WIRE_OK) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;
		}
		if (output == MYCEL_IPC_OK) {
			out_hdr->status = (int8_t)raw_status;
			output = (mycelWireReadU32(r, &out_hdr->payload_len) == MYCEL_WIRE_OK) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;
		}
		if ((output == MYCEL_IPC_OK) && !mycelIpcPayloadLengthIsValid(out_hdr->payload_len)) {
			output = MYCEL_IPC_ERR_PAYLOAD_LEN;
		}

		if (output != MYCEL_IPC_OK) {
			memset(out_hdr, 0, sizeof(*out_hdr));
		}
	}

	return output;
}

MycelIpcErr mycelIpcEncodeNodeStatus(MycelWireWriterPtr w, const MycelNodeStatus* status) {
	MycelIpcErr output = MYCEL_IPC_ERR_NULL;

	if ((w != nullptr) && (status != nullptr)) {
		const size_t wire_size = (size_t)MYCEL_PUBLIC_PEER_ID_SIZE + sizeof(int32_t) + (sizeof(uint32_t) * 2U) + (sizeof(uint64_t) * 2U);
		const size_t avail = (w->cap >= w->offset) ? (w->cap - w->offset) : 0U;

		output = (avail >= wire_size) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;

		if (output == MYCEL_IPC_OK) {
			MycelWireErr w_err = mycelWireWriteBytes(w, status->self_id.bytes, (size_t)MYCEL_PUBLIC_PEER_ID_SIZE);

			if (w_err == MYCEL_WIRE_OK) {
				w_err = mycelWireWriteU32(w, (uint32_t)status->state);
			}
			if (w_err == MYCEL_WIRE_OK) {
				w_err = mycelWireWriteU32(w, status->active_peers);
			}
			if (w_err == MYCEL_WIRE_OK) {
				w_err = mycelWireWriteU32(w, status->known_routes);
			}
			if (w_err == MYCEL_WIRE_OK) {
				w_err = mycelWireWriteU64(w, status->rx_bytes);
			}
			if (w_err == MYCEL_WIRE_OK) {
				w_err = mycelWireWriteU64(w, status->tx_bytes);
			}

			output = (w_err == MYCEL_WIRE_OK) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;
		}
	}

	return output;
}

MycelIpcErr mycelIpcDecodeNodeStatus(MycelWireReaderPtr r, MycelNodeStatusPtr out_status) {
	MycelIpcErr output = MYCEL_IPC_ERR_NULL;

	if ((r != nullptr) && (out_status != nullptr)) {
		uint32_t raw_state = 0U;
		MycelWireErr r_err = MYCEL_WIRE_OK;

		memset(out_status, 0, sizeof(*out_status));
		r_err = mycelWireReadBytes(r, out_status->self_id.bytes, (size_t)MYCEL_PUBLIC_PEER_ID_SIZE);

		if (r_err == MYCEL_WIRE_OK) {
			r_err = mycelWireReadU32(r, &raw_state);
		}
		if (r_err == MYCEL_WIRE_OK) {
			out_status->state = (int32_t)raw_state;
			r_err = mycelWireReadU32(r, &out_status->active_peers);
		}
		if (r_err == MYCEL_WIRE_OK) {
			r_err = mycelWireReadU32(r, &out_status->known_routes);
		}
		if (r_err == MYCEL_WIRE_OK) {
			r_err = mycelWireReadU64(r, &out_status->rx_bytes);
		}
		if (r_err == MYCEL_WIRE_OK) {
			r_err = mycelWireReadU64(r, &out_status->tx_bytes);
		}

		output = (r_err == MYCEL_WIRE_OK) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;

		if (output != MYCEL_IPC_OK) {
			memset(out_status, 0, sizeof(*out_status));
		}
	}

	return output;
}

MycelIpcErr mycelIpcEncodePeerList(MycelWireWriterPtr w, const MycelPeerInfo* peers, uint16_t count) {
	MycelIpcErr output = MYCEL_IPC_ERR_NULL;
	const bool has_valid_peers_ptr = (count == 0U) || (peers != nullptr);

	if ((w != nullptr) && has_valid_peers_ptr) {
		const size_t entry_fixed_size = (size_t)MYCEL_PUBLIC_PEER_ID_SIZE + sizeof(int32_t) + sizeof(uint32_t) + sizeof(uint64_t) + sizeof(uint16_t);
		size_t total_size = sizeof(uint16_t);

		output = MYCEL_IPC_OK;

		for (uint16_t i = 0U; (output == MYCEL_IPC_OK) && (i < count); i++) {
			const size_t ep_len = mycelIpcBoundedStrlen(peers[i].endpoint, (size_t)MYCEL_MAX_ENDPOINT_LEN);
			output = (ep_len < (size_t)MYCEL_MAX_ENDPOINT_LEN) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_PAYLOAD_LEN;
			total_size += entry_fixed_size + ep_len;
		}

		if ((output == MYCEL_IPC_OK) && (total_size > (size_t)MYCEL_IPC_MAX_PAYLOAD_SIZE)) {
			output = MYCEL_IPC_ERR_PAYLOAD_LEN;
		}

		if (output == MYCEL_IPC_OK) {
			const size_t avail = (w->cap >= w->offset) ? (w->cap - w->offset) : 0U;
			output = (avail >= total_size) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;
		}

		if (output == MYCEL_IPC_OK) {
			MycelWireErr w_err = mycelWireWriteU16(w, count);

			for (uint16_t i = 0U; (w_err == MYCEL_WIRE_OK) && (i < count); i++) {
				const uint16_t ep_len = (uint16_t)mycelIpcBoundedStrlen(peers[i].endpoint, (size_t)MYCEL_MAX_ENDPOINT_LEN);

				w_err = mycelWireWriteBytes(w, peers[i].id.bytes, (size_t)MYCEL_PUBLIC_PEER_ID_SIZE);
				if (w_err == MYCEL_WIRE_OK) {
					w_err = mycelWireWriteU32(w, (uint32_t)peers[i].transport);
				}
				if (w_err == MYCEL_WIRE_OK) {
					w_err = mycelWireWriteU32(w, peers[i].rtt_ms);
				}
				if (w_err == MYCEL_WIRE_OK) {
					w_err = mycelWireWriteU64(w, peers[i].last_seen_unix);
				}
				if (w_err == MYCEL_WIRE_OK) {
					w_err = mycelWireWriteVarBytes(w, (const uint8_t*)peers[i].endpoint, ep_len);
				}
			}

			output = (w_err == MYCEL_WIRE_OK) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;
		}
	}

	return output;
}

MycelIpcErr mycelIpcDecodePeerList(MycelWireReaderPtr r, MycelPeerInfoPtr out_peers, size_t max_peers, size_t* out_count) {
	MycelIpcErr output = MYCEL_IPC_ERR_NULL;
	const bool has_valid_out_ptr = (max_peers == 0U) || (out_peers != nullptr);

	if (out_count != nullptr) {
		*out_count = 0U;
	}

	if ((r != nullptr) && (out_count != nullptr) && has_valid_out_ptr) {
		uint16_t count = 0U;
		output = (mycelWireReadU16(r, &count) == MYCEL_WIRE_OK) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;

		if (output == MYCEL_IPC_OK) {
			*out_count = (size_t)count;
			output = ((size_t)count <= max_peers) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_PAYLOAD_LEN;
		}

		for (size_t i = 0U; (output == MYCEL_IPC_OK) && (i < (size_t)count); i++) {
			uint32_t raw_transport = 0U;
			const uint8_t* ep_slice = nullptr;
			uint16_t ep_len = 0U;
			MycelWireErr r_err = MYCEL_WIRE_OK;

			memset(&out_peers[i], 0, sizeof(out_peers[i]));
			r_err = mycelWireReadBytes(r, out_peers[i].id.bytes, (size_t)MYCEL_PUBLIC_PEER_ID_SIZE);

			if (r_err == MYCEL_WIRE_OK) {
				r_err = mycelWireReadU32(r, &raw_transport);
			}
			if (r_err == MYCEL_WIRE_OK) {
				out_peers[i].transport = (int32_t)raw_transport;
				r_err = mycelWireReadU32(r, &out_peers[i].rtt_ms);
			}
			if (r_err == MYCEL_WIRE_OK) {
				r_err = mycelWireReadU64(r, &out_peers[i].last_seen_unix);
			}
			if (r_err == MYCEL_WIRE_OK) {
				r_err = mycelWireReadVarSlice(r, &ep_slice, &ep_len);
			}

			output = (r_err == MYCEL_WIRE_OK) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;

			if ((output == MYCEL_IPC_OK) && ((size_t)ep_len >= (size_t)MYCEL_MAX_ENDPOINT_LEN)) {
				output = MYCEL_IPC_ERR_PAYLOAD_LEN;
			}
			if ((output == MYCEL_IPC_OK) && (ep_len > 0U)) {
				memcpy(out_peers[i].endpoint, ep_slice, (size_t)ep_len);
				out_peers[i].endpoint[ep_len] = '\0';
			}
		}
	}

	return output;
}

MycelIpcErr mycelIpcEncodeSendReq(
	MycelWireWriterPtr w,
	const MycelPublicPeerId* dest_id,
	uint32_t src_port,
	uint32_t dst_port,
	const uint8_t* payload,
	size_t payload_len
) {
	MycelIpcErr output = MYCEL_IPC_ERR_NULL;
	const bool has_valid_payload_ptr = (payload_len == 0U) || (payload != nullptr);

	if ((w != nullptr) && (dest_id != nullptr) && has_valid_payload_ptr) {
		const size_t overhead = (size_t)MYCEL_PUBLIC_PEER_ID_SIZE + (sizeof(uint32_t) * 2U);
		const size_t max_payload = (size_t)MYCEL_IPC_MAX_PAYLOAD_SIZE - overhead;
		output = (payload_len <= max_payload) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_PAYLOAD_LEN;

		if (output == MYCEL_IPC_OK) {
			const size_t total_size = overhead + payload_len;
			const size_t avail = (w->cap >= w->offset) ? (w->cap - w->offset) : 0U;
			output = (avail >= total_size) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;
		}

		if (output == MYCEL_IPC_OK) {
			MycelWireErr w_err = mycelWireWriteBytes(w, dest_id->bytes, (size_t)MYCEL_PUBLIC_PEER_ID_SIZE);

			if (w_err == MYCEL_WIRE_OK) {
				w_err = mycelWireWriteU32(w, src_port);
			}
			if (w_err == MYCEL_WIRE_OK) {
				w_err = mycelWireWriteU32(w, dst_port);
			}
			if ((w_err == MYCEL_WIRE_OK) && (payload_len > 0U)) {
				w_err = mycelWireWriteBytes(w, payload, payload_len);
			}

			output = (w_err == MYCEL_WIRE_OK) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;
		}
	}

	return output;
}

MycelIpcErr mycelIpcDecodeSendReq(
	MycelWireReaderPtr r,
	MycelPublicPeerIdPtr out_dest_id,
	uint32_t* out_src_port,
	uint32_t* out_dst_port,
	const uint8_t** out_payload,
	size_t* out_payload_len
) {
	MycelIpcErr output = MYCEL_IPC_ERR_NULL;

	if (out_src_port != nullptr) {
		*out_src_port = 0U;
	}
	if (out_dst_port != nullptr) {
		*out_dst_port = 0U;
	}
	if (out_payload != nullptr) {
		*out_payload = nullptr;
	}
	if (out_payload_len != nullptr) {
		*out_payload_len = 0U;
	}

	if ((r != nullptr) && (out_dest_id != nullptr) && (out_src_port != nullptr) && (out_dst_port != nullptr) && (out_payload != nullptr) && (out_payload_len != nullptr)) {
		memset(out_dest_id, 0, sizeof(*out_dest_id));
		output = (mycelWireReadBytes(r, out_dest_id->bytes, (size_t)MYCEL_PUBLIC_PEER_ID_SIZE) == MYCEL_WIRE_OK) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;

		if (output == MYCEL_IPC_OK) {
			output = (mycelWireReadU32(r, out_src_port) == MYCEL_WIRE_OK) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;
		}

		if (output == MYCEL_IPC_OK) {
			output = (mycelWireReadU32(r, out_dst_port) == MYCEL_WIRE_OK) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;
		}

		if (output == MYCEL_IPC_OK) {
			const size_t overhead = (size_t)MYCEL_PUBLIC_PEER_ID_SIZE + (sizeof(uint32_t) * 2U);
			const size_t rem = mycelWireReaderRemaining(r);
			const size_t max_payload = (size_t)MYCEL_IPC_MAX_PAYLOAD_SIZE - overhead;

			output = (rem <= max_payload) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_PAYLOAD_LEN;

			if ((output == MYCEL_IPC_OK) && (rem > 0U)) {
				const MycelWireErr r_err = mycelWireReadSlice(r, out_payload, rem);
				output = (r_err == MYCEL_WIRE_OK) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;
			}
			if (output == MYCEL_IPC_OK) {
				*out_payload_len = rem;
			}
		}

		if (output != MYCEL_IPC_OK) {
			memset(out_dest_id, 0, sizeof(*out_dest_id));
			*out_src_port = 0U;
			*out_dst_port = 0U;
			*out_payload = nullptr;
			*out_payload_len = 0U;
		}
	}

	return output;
}

MycelIpcErr mycelIpcEncodeIncomingEvent(
	MycelWireWriterPtr w,
	const MycelPublicPeerId* sender_id,
	uint32_t src_port,
	uint32_t dst_port,
	uint64_t timestamp_ms,
	const uint8_t* payload,
	size_t payload_len
) {
	MycelIpcErr output = MYCEL_IPC_ERR_NULL;
	const bool has_valid_payload_ptr = (payload_len == 0U) || (payload != nullptr);

	if ((w != nullptr) && (sender_id != nullptr) && has_valid_payload_ptr) {
		const size_t overhead = (size_t)MYCEL_PUBLIC_PEER_ID_SIZE + (sizeof(uint32_t) * 2U) + sizeof(uint64_t);
		const size_t max_payload = (size_t)MYCEL_IPC_MAX_PAYLOAD_SIZE - overhead;
		output = (payload_len <= max_payload) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_PAYLOAD_LEN;

		if (output == MYCEL_IPC_OK) {
			const size_t total_size = overhead + payload_len;
			const size_t avail = (w->cap >= w->offset) ? (w->cap - w->offset) : 0U;
			output = (avail >= total_size) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;
		}

		if (output == MYCEL_IPC_OK) {
			MycelWireErr w_err = mycelWireWriteBytes(w, sender_id->bytes, (size_t)MYCEL_PUBLIC_PEER_ID_SIZE);

			if (w_err == MYCEL_WIRE_OK) {
				w_err = mycelWireWriteU32(w, src_port);
			}
			if (w_err == MYCEL_WIRE_OK) {
				w_err = mycelWireWriteU32(w, dst_port);
			}
			if (w_err == MYCEL_WIRE_OK) {
				w_err = mycelWireWriteU64(w, timestamp_ms);
			}
			if ((w_err == MYCEL_WIRE_OK) && (payload_len > 0U)) {
				w_err = mycelWireWriteBytes(w, payload, payload_len);
			}

			output = (w_err == MYCEL_WIRE_OK) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;
		}
	}

	return output;
}

MycelIpcErr mycelIpcDecodeIncomingEvent(
	MycelWireReaderPtr r,
	MycelPublicPeerIdPtr out_sender_id,
	uint32_t* out_src_port,
	uint32_t* out_dst_port,
	uint64_t* out_timestamp_ms,
	const uint8_t** out_payload,
	size_t* out_payload_len
) {
	MycelIpcErr output = MYCEL_IPC_ERR_NULL;

	if (out_src_port != nullptr) {
		*out_src_port = 0U;
	}
	if (out_dst_port != nullptr) {
		*out_dst_port = 0U;
	}
	if (out_timestamp_ms != nullptr) {
		*out_timestamp_ms = 0ULL;
	}
	if (out_payload != nullptr) {
		*out_payload = nullptr;
	}
	if (out_payload_len != nullptr) {
		*out_payload_len = 0U;
	}

	if ((r != nullptr) && (out_sender_id != nullptr) && (out_src_port != nullptr) && (out_dst_port != nullptr) && (out_timestamp_ms != nullptr) && (out_payload != nullptr) && (out_payload_len != nullptr)) {
		memset(out_sender_id, 0, sizeof(*out_sender_id));
		output = (mycelWireReadBytes(r, out_sender_id->bytes, (size_t)MYCEL_PUBLIC_PEER_ID_SIZE) == MYCEL_WIRE_OK) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;

		if (output == MYCEL_IPC_OK) {
			output = (mycelWireReadU32(r, out_src_port) == MYCEL_WIRE_OK) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;
		}

		if (output == MYCEL_IPC_OK) {
			output = (mycelWireReadU32(r, out_dst_port) == MYCEL_WIRE_OK) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;
		}

		if (output == MYCEL_IPC_OK) {
			output = (mycelWireReadU64(r, out_timestamp_ms) == MYCEL_WIRE_OK) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;
		}

		if (output == MYCEL_IPC_OK) {
			const size_t overhead = (size_t)MYCEL_PUBLIC_PEER_ID_SIZE + (sizeof(uint32_t) * 2U) + sizeof(uint64_t);
			const size_t rem = mycelWireReaderRemaining(r);
			const size_t max_payload = (size_t)MYCEL_IPC_MAX_PAYLOAD_SIZE - overhead;

			output = (rem <= max_payload) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_PAYLOAD_LEN;

			if ((output == MYCEL_IPC_OK) && (rem > 0U)) {
				const MycelWireErr r_err = mycelWireReadSlice(r, out_payload, rem);
				output = (r_err == MYCEL_WIRE_OK) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;
			}

			if (output == MYCEL_IPC_OK) {
				*out_payload_len = rem;
			}
		}

		if (output != MYCEL_IPC_OK) {
			memset(out_sender_id, 0, sizeof(*out_sender_id));
			*out_src_port = 0U;
			*out_dst_port = 0U;
			*out_timestamp_ms = 0ULL;
			*out_payload = nullptr;
			*out_payload_len = 0U;
		}
	}

	return output;
}

MycelIpcErr mycelIpcEncodePortReq(MycelWireWriterPtr w, uint32_t port) {
	MycelIpcErr output = MYCEL_IPC_ERR_NULL;

	if (w != nullptr) {
		const size_t avail = (w->cap >= w->offset) ? (w->cap - w->offset) : 0U;
		output = (avail >= sizeof(uint32_t)) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;

		if (output == MYCEL_IPC_OK) {
			output = (mycelWireWriteU32(w, port) == MYCEL_WIRE_OK) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;
		}
	}

	return output;
}

MycelIpcErr mycelIpcDecodePortReq(MycelWireReaderPtr r, uint32_t* out_port) {
	MycelIpcErr output = MYCEL_IPC_ERR_NULL;

	if (out_port != nullptr) {
		*out_port = 0U;
	}

	if ((r != nullptr) && (out_port != nullptr)) {
		output = (mycelWireReadU32(r, out_port) == MYCEL_WIRE_OK) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;

		if ((output == MYCEL_IPC_OK) && (mycelWireReaderRemaining(r) != 0U)) {
			*out_port = 0U;
			output = MYCEL_IPC_ERR_PAYLOAD_LEN;
		}
	}

	return output;
}

MycelIpcErr mycelIpcEncodeSpeedtestReq(
	MycelWireWriterPtr w,
	const MycelPublicPeerId* dest_id,
	uint32_t duration_ms,
	uint64_t max_bytes
) {
	MycelIpcErr output = MYCEL_IPC_ERR_NULL;

	if ((w != nullptr) && (dest_id != nullptr)) {
		const size_t wire_size = (size_t)MYCEL_PUBLIC_PEER_ID_SIZE + sizeof(uint32_t) + sizeof(uint64_t);
		const size_t avail = (w->cap >= w->offset) ? (w->cap - w->offset) : 0U;
		output = (avail >= wire_size) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;

		if (output == MYCEL_IPC_OK) {
			MycelWireErr w_err = mycelWireWriteBytes(w, dest_id->bytes, (size_t)MYCEL_PUBLIC_PEER_ID_SIZE);
			if (w_err == MYCEL_WIRE_OK) {
				w_err = mycelWireWriteU32(w, duration_ms);
			}
			if (w_err == MYCEL_WIRE_OK) {
				w_err = mycelWireWriteU64(w, max_bytes);
			}
			output = (w_err == MYCEL_WIRE_OK) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;
		}
	}

	return output;
}

MycelIpcErr mycelIpcDecodeSpeedtestReq(
	MycelWireReaderPtr r,
	MycelPublicPeerIdPtr out_dest_id,
	uint32_t* out_duration_ms,
	uint64_t* out_max_bytes
) {
	MycelIpcErr output = MYCEL_IPC_ERR_NULL;

	if (out_duration_ms != nullptr) {
		*out_duration_ms = 0U;
	}
	if (out_max_bytes != nullptr) {
		*out_max_bytes = 0ULL;
	}

	if ((r != nullptr) && (out_dest_id != nullptr) && (out_duration_ms != nullptr) && (out_max_bytes != nullptr)) {
		memset(out_dest_id, 0, sizeof(*out_dest_id));
		MycelWireErr r_err = mycelWireReadBytes(r, out_dest_id->bytes, (size_t)MYCEL_PUBLIC_PEER_ID_SIZE);

		if (r_err == MYCEL_WIRE_OK) {
			r_err = mycelWireReadU32(r, out_duration_ms);
		}
		if (r_err == MYCEL_WIRE_OK) {
			r_err = mycelWireReadU64(r, out_max_bytes);
		}

		output = (r_err == MYCEL_WIRE_OK) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;

		if ((output == MYCEL_IPC_OK) && (mycelWireReaderRemaining(r) != 0U)) {
			output = MYCEL_IPC_ERR_PAYLOAD_LEN;
		}

		if (output != MYCEL_IPC_OK) {
			memset(out_dest_id, 0, sizeof(*out_dest_id));
			*out_duration_ms = 0U;
			*out_max_bytes = 0ULL;
		}
	}

	return output;
}

MycelIpcErr mycelIpcEncodeSpeedtestResp(
	MycelWireWriterPtr w,
	const MycelSpeedtestResult* result
) {
	MycelIpcErr output = MYCEL_IPC_ERR_NULL;

	if ((w != nullptr) && (result != nullptr)) {
		const size_t wire_size = 43U;
		const size_t avail = (w->cap >= w->offset) ? (w->cap - w->offset) : 0U;
		output = (avail >= wire_size) ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;

		if (output == MYCEL_IPC_OK) {
			const bool ok =
				(mycelWireWriteU32(w, result->test_id) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU8(w, result->status) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU32(w, result->duration_ms) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU64(w, result->rx_bytes) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU64(w, result->tx_bytes) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU32(w, result->rx_bps) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU32(w, result->tx_bps) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU16(w, result->loss_permille) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU16(w, result->jitter_ms) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU16(w, result->rtt_min_ms) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU16(w, result->rtt_avg_ms) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU16(w, result->rtt_max_ms) == MYCEL_WIRE_OK);
			output = ok ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;
		}
	}

	return output;
}

MycelIpcErr mycelIpcDecodeSpeedtestResp(
	MycelWireReaderPtr r,
	MycelSpeedtestResultPtr out_result
) {
	MycelIpcErr output = MYCEL_IPC_ERR_NULL;

	if ((r != nullptr) && (out_result != nullptr)) {
		memset(out_result, 0, sizeof(*out_result));
		const bool ok =
			(mycelWireReadU32(r, &out_result->test_id) == MYCEL_WIRE_OK) &&
			(mycelWireReadU8(r, &out_result->status) == MYCEL_WIRE_OK) &&
			(mycelWireReadU32(r, &out_result->duration_ms) == MYCEL_WIRE_OK) &&
			(mycelWireReadU64(r, &out_result->rx_bytes) == MYCEL_WIRE_OK) &&
			(mycelWireReadU64(r, &out_result->tx_bytes) == MYCEL_WIRE_OK) &&
			(mycelWireReadU32(r, &out_result->rx_bps) == MYCEL_WIRE_OK) &&
			(mycelWireReadU32(r, &out_result->tx_bps) == MYCEL_WIRE_OK) &&
			(mycelWireReadU16(r, &out_result->loss_permille) == MYCEL_WIRE_OK) &&
			(mycelWireReadU16(r, &out_result->jitter_ms) == MYCEL_WIRE_OK) &&
			(mycelWireReadU16(r, &out_result->rtt_min_ms) == MYCEL_WIRE_OK) &&
			(mycelWireReadU16(r, &out_result->rtt_avg_ms) == MYCEL_WIRE_OK) &&
			(mycelWireReadU16(r, &out_result->rtt_max_ms) == MYCEL_WIRE_OK);

		output = ok ? MYCEL_IPC_OK : MYCEL_IPC_ERR_WIRE;

		if (output != MYCEL_IPC_OK) {
			memset(out_result, 0, sizeof(*out_result));
		}
	}

	return output;
}

#pragma endregion