#include "core/diag.h"

#include <string.h>

#pragma region Internal helpers

static bool mycelDiagDirValid(MycelDiagDir dir) {
	return (dir == MYCEL_DIAG_DIR_TX) ||
		(dir == MYCEL_DIAG_DIR_RX) ||
		(dir == MYCEL_DIAG_DIR_BIDIR);
}

static bool mycelDiagIsPeerAllowed(const MycelDiagPolicy* policy, const MycelPeerId* peer_id) {
	bool allowed = false;

	if ((policy != nullptr) && (peer_id != nullptr) && policy->allow_incoming) {
		if (policy->allowlist_count == 0U) {
			allowed = true;
		} else {
			const size_t limit = (policy->allowlist_count <= (size_t)MYCEL_DIAG_MAX_ALLOWLIST)
				? policy->allowlist_count
				: (size_t)MYCEL_DIAG_MAX_ALLOWLIST;
			for (size_t i = 0U; (i < limit) && (!allowed); i++) {
				if (mycelPeerIdEquals(&policy->allowlist[i], peer_id)) {
					allowed = true;
				}
			}
		}
	}

	return allowed;
}

static bool mycelDiagIsPeerInCooldown(const MycelDiagManager* mgr, const MycelPeerId* peer_id, uint64_t now_ms) {
	bool in_cooldown = false;

	if ((mgr != nullptr) && (peer_id != nullptr)) {
		for (size_t i = 0U; (i < (size_t)MYCEL_DIAG_MAX_COOLDOWNS) && (!in_cooldown); i++) {
			const MycelDiagCooldown* cd = &mgr->cooldowns[i];
			if (cd->active && mycelPeerIdEquals(&cd->peer_id, peer_id) && (now_ms < cd->until_ms)) {
				in_cooldown = true;
			}
		}
	}

	return in_cooldown;
}

static void mycelDiagArmCooldown(MycelDiagManagerPtr mgr, const MycelPeerId* peer_id, uint64_t now_ms) {
	if ((mgr != nullptr) && (peer_id != nullptr) && (!mycelPeerIdIsZero(peer_id))) {
		const uint64_t cd_ms = (mgr->policy.cooldown_ms > 0ULL)
			? mgr->policy.cooldown_ms
			: (uint64_t)MYCEL_DIAG_DEFAULT_COOLDOWN_MS;
		const uint64_t until_ms = (now_ms <= (UINT64_MAX - cd_ms)) ? (now_ms + cd_ms) : UINT64_MAX;

		MycelDiagCooldownPtr target = nullptr;
		MycelDiagCooldownPtr free_slot = nullptr;
		MycelDiagCooldownPtr oldest_slot = &mgr->cooldowns[0];

		for (size_t i = 0U; (i < (size_t)MYCEL_DIAG_MAX_COOLDOWNS) && (target == nullptr); i++) {
			MycelDiagCooldownPtr cd = &mgr->cooldowns[i];
			if (cd->active && mycelPeerIdEquals(&cd->peer_id, peer_id)) {
				target = cd;
			} else if ((!cd->active) && (free_slot == nullptr)) {
				free_slot = cd;
			} else if (cd->active && (cd->until_ms < oldest_slot->until_ms)) {
				oldest_slot = cd;
			}
		}

		if (target == nullptr) {
			target = (free_slot != nullptr) ? free_slot : oldest_slot;
		}

		target->active = true;
		target->peer_id = *peer_id;
		target->until_ms = until_ms;
	}
}

static void mycelDiagApplyDefaultPolicy(MycelDiagPolicyPtr dst, const MycelDiagPolicy* src_opt) {
	if (dst != nullptr) {
		memset(dst, 0, sizeof(*dst));
		if (src_opt != nullptr) {
			*dst = *src_opt;
		}
		if (dst->max_duration_ms == 0U) {
			dst->max_duration_ms = (uint32_t)MYCEL_DIAG_DEFAULT_MAX_DURATION_MS;
		}
		if (dst->max_bytes == 0ULL) {
			dst->max_bytes = (uint64_t)MYCEL_DIAG_DEFAULT_MAX_BYTES;
		}
		if (dst->cooldown_ms == 0ULL) {
			dst->cooldown_ms = (uint64_t)MYCEL_DIAG_DEFAULT_COOLDOWN_MS;
		}
		if (dst->allowlist_count > (size_t)MYCEL_DIAG_MAX_ALLOWLIST) {
			dst->allowlist_count = (size_t)MYCEL_DIAG_MAX_ALLOWLIST;
		}
	}
}

#pragma endregion

#pragma region Wire codecs

MycelDiagErr mycelDiagEncodeReq(MycelWireWriterPtr w, const MycelDiagReq* req) {
	MycelDiagErr output = MYCEL_DIAG_ERR_NULL;

	if ((w != nullptr) && (req != nullptr)) {
		output = mycelDiagDirValid(req->direction) ? MYCEL_DIAG_OK : MYCEL_DIAG_ERR_INVALID_ARG;

		if (output == MYCEL_DIAG_OK) {
			const bool ok =
				(mycelWireWriteU8(w, (uint8_t)MYCEL_EXT_DIAG_SPEEDTEST_REQ) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU32(w, req->test_id) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU8(w, (uint8_t)req->direction) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU32(w, req->duration_ms) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU64(w, req->max_bytes) == MYCEL_WIRE_OK);
			output = ok ? MYCEL_DIAG_OK : MYCEL_DIAG_ERR_WIRE;
		}
	}

	return output;
}

MycelDiagErr mycelDiagDecodeReq(MycelWireReaderPtr r, MycelDiagReqPtr out_req) {
	MycelDiagErr output = MYCEL_DIAG_ERR_NULL;

	if ((r != nullptr) && (out_req != nullptr)) {
		memset(out_req, 0, sizeof(*out_req));
		uint8_t opcode = 0U;
		uint8_t raw_dir = 0U;

		const bool ok =
			(mycelWireReadU8(r, &opcode) == MYCEL_WIRE_OK) &&
			(opcode == (uint8_t)MYCEL_EXT_DIAG_SPEEDTEST_REQ) &&
			(mycelWireReadU32(r, &out_req->test_id) == MYCEL_WIRE_OK) &&
			(mycelWireReadU8(r, &raw_dir) == MYCEL_WIRE_OK) &&
			mycelDiagDirValid((MycelDiagDir)raw_dir) &&
			(mycelWireReadU32(r, &out_req->duration_ms) == MYCEL_WIRE_OK) &&
			(mycelWireReadU64(r, &out_req->max_bytes) == MYCEL_WIRE_OK);

		if (ok) {
			out_req->direction = (MycelDiagDir)raw_dir;
			output = MYCEL_DIAG_OK;
		} else {
			memset(out_req, 0, sizeof(*out_req));
			output = MYCEL_DIAG_ERR_WIRE;
		}
	}

	return output;
}

MycelDiagErr mycelDiagEncodeData(
	MycelWireWriterPtr w,
	const MycelDiagDataHdr* hdr,
	const uint8_t* payload,
	size_t payload_len
) {
	MycelDiagErr output = MYCEL_DIAG_ERR_NULL;
	const bool valid_pt = (payload_len == 0U) || (payload != nullptr);

	if ((w != nullptr) && (hdr != nullptr) && valid_pt) {
		output = (payload_len <= (size_t)MYCEL_DIAG_MAX_DATA_PAYLOAD) ? MYCEL_DIAG_OK : MYCEL_DIAG_ERR_BUFFER;

		if (output == MYCEL_DIAG_OK) {
			const bool ok =
				(mycelWireWriteU8(w, (uint8_t)MYCEL_EXT_DIAG_SPEEDTEST_DATA) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU32(w, hdr->test_id) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU32(w, hdr->seq_num) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU64(w, hdr->sent_ms) == MYCEL_WIRE_OK) &&
				((payload_len == 0U) || (mycelWireWriteBytes(w, payload, payload_len) == MYCEL_WIRE_OK));
			output = ok ? MYCEL_DIAG_OK : MYCEL_DIAG_ERR_WIRE;
		}
	}

	return output;
}

MycelDiagErr mycelDiagDecodeData(
	MycelWireReaderPtr r,
	MycelDiagDataHdrPtr out_hdr,
	const uint8_t** out_payload,
	size_t* out_payload_len
) {
	MycelDiagErr output = MYCEL_DIAG_ERR_NULL;

	if (out_payload != nullptr) {
		*out_payload = nullptr;
	}
	if (out_payload_len != nullptr) {
		*out_payload_len = 0U;
	}

	if ((r != nullptr) && (out_hdr != nullptr) && (out_payload != nullptr) && (out_payload_len != nullptr)) {
		memset(out_hdr, 0, sizeof(*out_hdr));
		uint8_t opcode = 0U;

		const bool ok =
			(mycelWireReadU8(r, &opcode) == MYCEL_WIRE_OK) &&
			(opcode == (uint8_t)MYCEL_EXT_DIAG_SPEEDTEST_DATA) &&
			(mycelWireReadU32(r, &out_hdr->test_id) == MYCEL_WIRE_OK) &&
			(mycelWireReadU32(r, &out_hdr->seq_num) == MYCEL_WIRE_OK) &&
			(mycelWireReadU64(r, &out_hdr->sent_ms) == MYCEL_WIRE_OK);

		if (ok) {
			const size_t rem = mycelWireReaderRemaining(r);
			*out_payload_len = rem;
			*out_payload = (rem > 0U) ? (r->buf + r->offset) : nullptr;
			output = MYCEL_DIAG_OK;
		} else {
			memset(out_hdr, 0, sizeof(*out_hdr));
			output = MYCEL_DIAG_ERR_WIRE;
		}
	}

	return output;
}

MycelDiagErr mycelDiagEncodeResult(MycelWireWriterPtr w, const MycelDiagResult* res) {
	MycelDiagErr output = MYCEL_DIAG_ERR_NULL;

	if ((w != nullptr) && (res != nullptr)) {
		const bool ok =
			(mycelWireWriteU8(w, (uint8_t)MYCEL_EXT_DIAG_SPEEDTEST_RESULT) == MYCEL_WIRE_OK) &&
			(mycelWireWriteU32(w, res->test_id) == MYCEL_WIRE_OK) &&
			(mycelWireWriteU8(w, (uint8_t)res->status) == MYCEL_WIRE_OK) &&
			(mycelWireWriteU32(w, res->duration_ms) == MYCEL_WIRE_OK) &&
			(mycelWireWriteU64(w, res->rx_bytes) == MYCEL_WIRE_OK) &&
			(mycelWireWriteU64(w, res->tx_bytes) == MYCEL_WIRE_OK) &&
			(mycelWireWriteU32(w, res->rx_bps) == MYCEL_WIRE_OK) &&
			(mycelWireWriteU32(w, res->tx_bps) == MYCEL_WIRE_OK) &&
			(mycelWireWriteU16(w, res->loss_permille) == MYCEL_WIRE_OK) &&
			(mycelWireWriteU16(w, res->jitter_ms) == MYCEL_WIRE_OK) &&
			(mycelWireWriteU16(w, res->rtt_min_ms) == MYCEL_WIRE_OK) &&
			(mycelWireWriteU16(w, res->rtt_avg_ms) == MYCEL_WIRE_OK) &&
			(mycelWireWriteU16(w, res->rtt_max_ms) == MYCEL_WIRE_OK);
		output = ok ? MYCEL_DIAG_OK : MYCEL_DIAG_ERR_WIRE;
	}

	return output;
}

MycelDiagErr mycelDiagDecodeResult(MycelWireReaderPtr r, MycelDiagResultPtr out_res) {
	MycelDiagErr output = MYCEL_DIAG_ERR_NULL;

	if ((r != nullptr) && (out_res != nullptr)) {
		memset(out_res, 0, sizeof(*out_res));
		uint8_t opcode = 0U;
		uint8_t raw_status = 0U;

		const bool ok =
			(mycelWireReadU8(r, &opcode) == MYCEL_WIRE_OK) &&
			(opcode == (uint8_t)MYCEL_EXT_DIAG_SPEEDTEST_RESULT) &&
			(mycelWireReadU32(r, &out_res->test_id) == MYCEL_WIRE_OK) &&
			(mycelWireReadU8(r, &raw_status) == MYCEL_WIRE_OK) &&
			(mycelWireReadU32(r, &out_res->duration_ms) == MYCEL_WIRE_OK) &&
			(mycelWireReadU64(r, &out_res->rx_bytes) == MYCEL_WIRE_OK) &&
			(mycelWireReadU64(r, &out_res->tx_bytes) == MYCEL_WIRE_OK) &&
			(mycelWireReadU32(r, &out_res->rx_bps) == MYCEL_WIRE_OK) &&
			(mycelWireReadU32(r, &out_res->tx_bps) == MYCEL_WIRE_OK) &&
			(mycelWireReadU16(r, &out_res->loss_permille) == MYCEL_WIRE_OK) &&
			(mycelWireReadU16(r, &out_res->jitter_ms) == MYCEL_WIRE_OK) &&
			(mycelWireReadU16(r, &out_res->rtt_min_ms) == MYCEL_WIRE_OK) &&
			(mycelWireReadU16(r, &out_res->rtt_avg_ms) == MYCEL_WIRE_OK) &&
			(mycelWireReadU16(r, &out_res->rtt_max_ms) == MYCEL_WIRE_OK);

		if (ok) {
			out_res->status = (MycelDiagStatus)raw_status;
			output = MYCEL_DIAG_OK;
		} else {
			memset(out_res, 0, sizeof(*out_res));
			output = MYCEL_DIAG_ERR_WIRE;
		}
	}

	return output;
}

#pragma endregion

#pragma region Policy and session management API

MycelDiagErr mycelDiagManagerInit(MycelDiagManagerPtr mgr, const MycelDiagPolicy* policy_opt) {
	MycelDiagErr output = MYCEL_DIAG_ERR_NULL;

	if (mgr != nullptr) {
		memset(mgr, 0, sizeof(*mgr));
		mycelDiagApplyDefaultPolicy(&mgr->policy, policy_opt);
		output = MYCEL_DIAG_OK;
	}

	return output;
}

MycelDiagErr mycelDiagManagerUpdatePolicy(MycelDiagManagerPtr mgr, const MycelDiagPolicy* policy) {
	MycelDiagErr output = MYCEL_DIAG_ERR_NULL;

	if ((mgr != nullptr) && (policy != nullptr)) {
		mycelDiagApplyDefaultPolicy(&mgr->policy, policy);
		output = MYCEL_DIAG_OK;
	}

	return output;
}

MycelDiagStatus mycelDiagEvaluateIncomingReq(
	MycelDiagManagerPtr mgr,
	const MycelPeerId* peer_id,
	uint32_t negotiated_caps,
	const MycelDiagReq* req,
	uint64_t now_ms
) {
	MycelDiagStatus status = MYCEL_DIAG_STATUS_INVALID_PARAMS;

	if ((mgr != nullptr) && (peer_id != nullptr) && (req != nullptr) && (!mycelPeerIdIsZero(peer_id))) {
		if ((negotiated_caps & (uint32_t)MYCEL_CAP_DIAG) == 0U) {
			status = MYCEL_DIAG_STATUS_DENIED_CAP;
		} else if (!mycelDiagIsPeerAllowed(&mgr->policy, peer_id)) {
			status = MYCEL_DIAG_STATUS_DENIED_POLICY;
		} else if (mgr->session.active) {
			status = MYCEL_DIAG_STATUS_DENIED_BUSY;
		} else if (mycelDiagIsPeerInCooldown(mgr, peer_id, now_ms)) {
			status = MYCEL_DIAG_STATUS_DENIED_COOLDOWN;
		} else if ((!mycelDiagDirValid(req->direction)) || (req->duration_ms == 0U) || (req->max_bytes == 0ULL)) {
			status = MYCEL_DIAG_STATUS_INVALID_PARAMS;
		} else {
			memset(&mgr->session, 0, sizeof(mgr->session));
			mgr->session.active = true;
			mgr->session.test_id = req->test_id;
			mgr->session.peer_id = *peer_id;
			mgr->session.direction = req->direction;
			mgr->session.started_ms = now_ms;
			mgr->session.max_duration_ms = (req->duration_ms < mgr->policy.max_duration_ms)
				? req->duration_ms
				: mgr->policy.max_duration_ms;
			mgr->session.max_bytes = (req->max_bytes < mgr->policy.max_bytes)
				? req->max_bytes
				: mgr->policy.max_bytes;
			status = MYCEL_DIAG_STATUS_OK;
		}
	}

	return status;
}

MycelDiagErr mycelDiagRecordDataPacket(
	MycelDiagManagerPtr mgr,
	const MycelPeerId* peer_id,
	const MycelDiagDataHdr* hdr,
	size_t payload_len,
	uint32_t rtt_sample_ms,
	uint64_t now_ms,
	bool* out_cap_reached
) {
	MycelDiagErr output = MYCEL_DIAG_ERR_NULL;

	if (out_cap_reached != nullptr) {
		*out_cap_reached = false;
	}

	if ((mgr != nullptr) && (peer_id != nullptr) && (hdr != nullptr)) {
		const bool match = mgr->session.active &&
			(mgr->session.test_id == hdr->test_id) &&
			mycelPeerIdEquals(&mgr->session.peer_id, peer_id);
		output = match ? MYCEL_DIAG_OK : MYCEL_DIAG_ERR_STATE;

		if (output == MYCEL_DIAG_OK) {
			MycelDiagSessionPtr s = &mgr->session;
			s->rx_bytes += (uint64_t)payload_len;
			s->rx_packets++;

			if (!s->seq_initialized) {
				s->seq_initialized = true;
				s->highest_seq = hdr->seq_num;
			} else {
				if (hdr->seq_num > s->highest_seq) {
					s->highest_seq = hdr->seq_num;
				}
				const uint64_t rx_delta = (now_ms >= s->last_rx_ms) ? (now_ms - s->last_rx_ms) : 0ULL;
				const uint64_t tx_delta = (hdr->sent_ms >= s->last_sender_ms) ? (hdr->sent_ms - s->last_sender_ms) : 0ULL;
				const uint64_t diff = (rx_delta >= tx_delta) ? (rx_delta - tx_delta) : (tx_delta - rx_delta);
				const uint32_t diff32 = (diff > (uint64_t)UINT16_MAX) ? (uint32_t)UINT16_MAX : (uint32_t)diff;

				s->jitter_ewma_ms = (uint32_t)(((uint64_t)s->jitter_ewma_ms * 7ULL + (uint64_t)diff32) / 8ULL);
			}

			s->last_rx_ms = now_ms;
			s->last_sender_ms = hdr->sent_ms;

			if (rtt_sample_ms > 0U) {
				if ((s->rtt_samples == 0U) || (rtt_sample_ms < s->rtt_min_ms)) {
					s->rtt_min_ms = rtt_sample_ms;
				}
				if (rtt_sample_ms > s->rtt_max_ms) {
					s->rtt_max_ms = rtt_sample_ms;
				}
				s->rtt_sum_ms += (uint64_t)rtt_sample_ms;
				s->rtt_samples++;
			}

			const bool bytes_capped = (s->rx_bytes + s->tx_bytes) >= s->max_bytes;
			const bool time_capped = (now_ms >= s->started_ms) && ((now_ms - s->started_ms) >= (uint64_t)s->max_duration_ms);
			if (out_cap_reached != nullptr) {
				*out_cap_reached = bytes_capped || time_capped;
			}
		}
	}

	return output;
}

MycelDiagErr mycelDiagFinalizeSession(
	MycelDiagManagerPtr mgr,
	MycelDiagStatus final_status,
	uint64_t now_ms,
	MycelDiagResultPtr out_result
) {
	MycelDiagErr output = MYCEL_DIAG_ERR_NULL;

	if (out_result != nullptr) {
		memset(out_result, 0, sizeof(*out_result));
	}

	if ((mgr != nullptr) && (out_result != nullptr)) {
		output = mgr->session.active ? MYCEL_DIAG_OK : MYCEL_DIAG_ERR_STATE;

		if (output == MYCEL_DIAG_OK) {
			const MycelDiagSession* s = &mgr->session;
			const uint64_t elapsed = (now_ms > s->started_ms) ? (now_ms - s->started_ms) : 1ULL;
			const uint32_t dur_ms = (elapsed > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)elapsed;
			const uint64_t rx_bps64 = (s->rx_bytes * 1000ULL) / elapsed;
			const uint64_t tx_bps64 = (s->tx_bytes * 1000ULL) / elapsed;

			out_result->test_id = s->test_id;
			out_result->status = final_status;
			out_result->duration_ms = dur_ms;
			out_result->rx_bytes = s->rx_bytes;
			out_result->tx_bytes = s->tx_bytes;
			out_result->rx_bps = (rx_bps64 > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)rx_bps64;
			out_result->tx_bps = (tx_bps64 > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)tx_bps64;

			if (s->seq_initialized) {
				const uint64_t expected = (uint64_t)s->highest_seq + 1ULL;
				const uint64_t lost = (expected > (uint64_t)s->rx_packets) ? (expected - (uint64_t)s->rx_packets) : 0ULL;
				const uint64_t permille = (lost * 1000ULL) / expected;
				out_result->loss_permille = (permille > 1000ULL) ? 1000U : (uint16_t)permille;
			}

			out_result->jitter_ms = (s->jitter_ewma_ms > (uint32_t)UINT16_MAX) ? UINT16_MAX : (uint16_t)s->jitter_ewma_ms;

			if (s->rtt_samples > 0U) {
				const uint64_t avg = s->rtt_sum_ms / (uint64_t)s->rtt_samples;
				out_result->rtt_min_ms = (s->rtt_min_ms > (uint32_t)UINT16_MAX) ? UINT16_MAX : (uint16_t)s->rtt_min_ms;
				out_result->rtt_avg_ms = (avg > (uint64_t)UINT16_MAX) ? UINT16_MAX : (uint16_t)avg;
				out_result->rtt_max_ms = (s->rtt_max_ms > (uint32_t)UINT16_MAX) ? UINT16_MAX : (uint16_t)s->rtt_max_ms;
			}

			const MycelPeerId peer_copy = s->peer_id;
			memset(&mgr->session, 0, sizeof(mgr->session));
			mycelDiagArmCooldown(mgr, &peer_copy, now_ms);
		}
	}

	return output;
}

bool mycelDiagTick(MycelDiagManagerPtr mgr, uint64_t now_ms, MycelDiagResultPtr out_result) {
	bool expired = false;

	if ((mgr != nullptr) && mgr->session.active && (now_ms >= mgr->session.started_ms)) {
		if ((now_ms - mgr->session.started_ms) >= (uint64_t)mgr->session.max_duration_ms) {
			if (out_result != nullptr) {
				(void)mycelDiagFinalizeSession(mgr, MYCEL_DIAG_STATUS_TIMEOUT, now_ms, out_result);
			} else {
				MycelDiagResult discarded = {};
				(void)mycelDiagFinalizeSession(mgr, MYCEL_DIAG_STATUS_TIMEOUT, now_ms, &discarded);
			}
			expired = true;
		}
	}

	return expired;
}

#pragma endregion