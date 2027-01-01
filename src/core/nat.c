#include "core/nat.h"

#include <string.h>

#pragma region Internal helpers

static bool mycelNatNotifyIsValid(const MycelNatPunchNotify* notify) {
	bool valid = false;

	if (notify != nullptr) {
		valid = (notify->punch_id != 0U) &&
			(!mycelPeerIdIsZero(&notify->peer_id)) &&
			(notify->transport != (uint8_t)MYCEL_TRANSPORT_UNKNOWN) &&
			(notify->addr_len > 0U) &&
			(notify->addr_len <= (uint8_t)MYCEL_SESSION_MAX_ADDR_LEN);
	}

	return valid;
}

static void mycelNatReleaseSlot(MycelNatManagerPtr mgr, MycelNatSessionPtr slot) {
	if ((mgr != nullptr) && (slot != nullptr) && slot->active) {
		memset(slot, 0, sizeof(*slot));
		if (mgr->active_count > 0U) {
			mgr->active_count--;
		}
	}
}

#pragma endregion

#pragma region Wire codecs

MycelNatErr mycelNatEncodePunchReq(MycelWireWriterPtr w, const MycelNatPunchReq* req) {
	MycelNatErr output = MYCEL_NAT_ERR_NULL;

	if ((w != nullptr) && (req != nullptr)) {
		const bool valid = (!mycelPeerIdIsZero(&req->target_peer_id)) && (req->punch_id != 0U);
		output = valid ? MYCEL_NAT_OK : MYCEL_NAT_ERR_INVALID_ARG;

		if (output == MYCEL_NAT_OK) {
			const bool ok =
				(mycelWireWriteU8(w, (uint8_t)MYCEL_EXT_NAT_PUNCH_REQ) == MYCEL_WIRE_OK) &&
				(mycelWireWriteBytes(w, req->target_peer_id.bytes, (size_t)MYCEL_PEER_ID_SIZE) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU32(w, req->punch_id) == MYCEL_WIRE_OK);
			output = ok ? MYCEL_NAT_OK : MYCEL_NAT_ERR_WIRE;
		}
	}

	return output;
}

MycelNatErr mycelNatDecodePunchReq(MycelWireReaderPtr r, MycelNatPunchReqPtr out_req) {
	MycelNatErr output = MYCEL_NAT_ERR_NULL;

	if ((r != nullptr) && (out_req != nullptr)) {
		memset(out_req, 0, sizeof(*out_req));
		uint8_t opcode = 0U;

		const bool ok =
			(mycelWireReadU8(r, &opcode) == MYCEL_WIRE_OK) &&
			(opcode == (uint8_t)MYCEL_EXT_NAT_PUNCH_REQ) &&
			(mycelWireReadBytes(r, out_req->target_peer_id.bytes, (size_t)MYCEL_PEER_ID_SIZE) == MYCEL_WIRE_OK) &&
			(mycelWireReadU32(r, &out_req->punch_id) == MYCEL_WIRE_OK) &&
			(!mycelPeerIdIsZero(&out_req->target_peer_id)) &&
			(out_req->punch_id != 0U) &&
			(mycelWireReaderRemaining(r) == 0U);

		if (ok) {
			output = MYCEL_NAT_OK;
		} else {
			memset(out_req, 0, sizeof(*out_req));
			output = MYCEL_NAT_ERR_WIRE;
		}
	}

	return output;
}

MycelNatErr mycelNatEncodePunchNotify(MycelWireWriterPtr w, const MycelNatPunchNotify* notify) {
	MycelNatErr output = MYCEL_NAT_ERR_NULL;

	if ((w != nullptr) && (notify != nullptr)) {
		output = mycelNatNotifyIsValid(notify) ? MYCEL_NAT_OK : MYCEL_NAT_ERR_INVALID_ARG;

		if (output == MYCEL_NAT_OK) {
			const bool ok =
				(mycelWireWriteU8(w, (uint8_t)MYCEL_EXT_NAT_PUNCH_NOTIFY) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU32(w, notify->punch_id) == MYCEL_WIRE_OK) &&
				(mycelWireWriteBytes(w, notify->peer_id.bytes, (size_t)MYCEL_PEER_ID_SIZE) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU16(w, notify->start_delay_ms) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU8(w, notify->transport) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU8(w, notify->addr_len) == MYCEL_WIRE_OK) &&
				(mycelWireWriteBytes(w, notify->addr, (size_t)notify->addr_len) == MYCEL_WIRE_OK);
			output = ok ? MYCEL_NAT_OK : MYCEL_NAT_ERR_WIRE;
		}
	}

	return output;
}

MycelNatErr mycelNatDecodePunchNotify(MycelWireReaderPtr r, MycelNatPunchNotifyPtr out_notify) {
	MycelNatErr output = MYCEL_NAT_ERR_NULL;

	if ((r != nullptr) && (out_notify != nullptr)) {
		memset(out_notify, 0, sizeof(*out_notify));
		uint8_t opcode = 0U;

		bool ok =
			(mycelWireReadU8(r, &opcode) == MYCEL_WIRE_OK) &&
			(opcode == (uint8_t)MYCEL_EXT_NAT_PUNCH_NOTIFY) &&
			(mycelWireReadU32(r, &out_notify->punch_id) == MYCEL_WIRE_OK) &&
			(mycelWireReadBytes(r, out_notify->peer_id.bytes, (size_t)MYCEL_PEER_ID_SIZE) == MYCEL_WIRE_OK) &&
			(mycelWireReadU16(r, &out_notify->start_delay_ms) == MYCEL_WIRE_OK) &&
			(mycelWireReadU8(r, &out_notify->transport) == MYCEL_WIRE_OK) &&
			(mycelWireReadU8(r, &out_notify->addr_len) == MYCEL_WIRE_OK) &&
			(out_notify->addr_len > 0U) &&
			(out_notify->addr_len <= (uint8_t)MYCEL_SESSION_MAX_ADDR_LEN);

		if (ok) {
			ok = (mycelWireReadBytes(r, out_notify->addr, (size_t)out_notify->addr_len) == MYCEL_WIRE_OK) &&
				mycelNatNotifyIsValid(out_notify) &&
				(mycelWireReaderRemaining(r) == 0U);
		}

		if (ok) {
			output = MYCEL_NAT_OK;
		} else {
			memset(out_notify, 0, sizeof(*out_notify));
			output = MYCEL_NAT_ERR_WIRE;
		}
	}

	return output;
}

MycelNatErr mycelNatEncodePunchProbe(MycelWireWriterPtr w, const MycelNatPunchProbe* probe) {
	MycelNatErr output = MYCEL_NAT_ERR_NULL;

	if ((w != nullptr) && (probe != nullptr)) {
		output = (probe->punch_id != 0U) ? MYCEL_NAT_OK : MYCEL_NAT_ERR_INVALID_ARG;

		if (output == MYCEL_NAT_OK) {
			const bool ok =
				(mycelWireWriteU8(w, (uint8_t)MYCEL_EXT_NAT_PUNCH_PROBE) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU32(w, probe->punch_id) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU64(w, probe->nonce) == MYCEL_WIRE_OK);
			output = ok ? MYCEL_NAT_OK : MYCEL_NAT_ERR_WIRE;
		}
	}

	return output;
}

MycelNatErr mycelNatDecodePunchProbe(MycelWireReaderPtr r, MycelNatPunchProbePtr out_probe) {
	MycelNatErr output = MYCEL_NAT_ERR_NULL;

	if ((r != nullptr) && (out_probe != nullptr)) {
		memset(out_probe, 0, sizeof(*out_probe));
		uint8_t opcode = 0U;

		const bool ok =
			(mycelWireReadU8(r, &opcode) == MYCEL_WIRE_OK) &&
			(opcode == (uint8_t)MYCEL_EXT_NAT_PUNCH_PROBE) &&
			(mycelWireReadU32(r, &out_probe->punch_id) == MYCEL_WIRE_OK) &&
			(mycelWireReadU64(r, &out_probe->nonce) == MYCEL_WIRE_OK) &&
			(out_probe->punch_id != 0U) &&
			(mycelWireReaderRemaining(r) == 0U);

		if (ok) {
			output = MYCEL_NAT_OK;
		} else {
			memset(out_probe, 0, sizeof(*out_probe));
			output = MYCEL_NAT_ERR_WIRE;
		}
	}

	return output;
}

#pragma endregion

#pragma region NAT punch manager API

MycelNatErr mycelNatManagerInit(MycelNatManagerPtr mgr, uint32_t probe_interval_ms, uint32_t timeout_ms) {
	MycelNatErr output = MYCEL_NAT_ERR_NULL;

	if (mgr != nullptr) {
		memset(mgr, 0, sizeof(*mgr));
		mgr->probe_interval_ms = (probe_interval_ms > 0U)
			? probe_interval_ms
			: (uint32_t)MYCEL_NAT_DEFAULT_PROBE_INTERVAL_MS;
		mgr->timeout_ms = (timeout_ms > 0U)
			? timeout_ms
			: (uint32_t)MYCEL_NAT_DEFAULT_TIMEOUT_MS;
		output = MYCEL_NAT_OK;
	}

	return output;
}

void mycelNatManagerDestroy(MycelNatManagerPtr mgr) {
	if (mgr != nullptr) {
		memset(mgr, 0, sizeof(*mgr));
	}
}

MycelNatErr mycelNatManagerStartPunch(
	MycelNatManagerPtr mgr,
	const MycelNatPunchNotify* notify,
	uint16_t local_iface_id,
	uint64_t now_ms
) {
	MycelNatErr output = MYCEL_NAT_ERR_NULL;

	if ((mgr != nullptr) && (notify != nullptr)) {
		const bool valid = mycelNatNotifyIsValid(notify) && (local_iface_id != 0U);
		output = valid ? MYCEL_NAT_OK : MYCEL_NAT_ERR_INVALID_ARG;

		MycelNatSessionPtr slot = nullptr;

		if (output == MYCEL_NAT_OK) {
			for (size_t i = 0U; (i < (size_t)MYCEL_NAT_MAX_SESSIONS) && (slot == nullptr); i++) {
				if (mgr->sessions[i].active && (mgr->sessions[i].punch_id == notify->punch_id)) {
					slot = &mgr->sessions[i];
				}
			}
			for (size_t i = 0U; (i < (size_t)MYCEL_NAT_MAX_SESSIONS) && (slot == nullptr); i++) {
				if (!mgr->sessions[i].active) {
					slot = &mgr->sessions[i];
					mgr->active_count++;
				}
			}
			output = (slot != nullptr) ? MYCEL_NAT_OK : MYCEL_NAT_ERR_TABLE_FULL;
		}

		if (output == MYCEL_NAT_OK) {
			memset(slot, 0, sizeof(*slot));
			slot->active = true;
			slot->punch_id = notify->punch_id;
			slot->peer_id = notify->peer_id;
			slot->target_endpoint.iface_id = local_iface_id;
			slot->target_endpoint.transport = notify->transport;
			slot->target_endpoint.addr_len = notify->addr_len;
			memcpy(slot->target_endpoint.addr, notify->addr, (size_t)notify->addr_len);
			slot->next_probe_ms = now_ms + (uint64_t)notify->start_delay_ms;
			slot->expires_ms = slot->next_probe_ms + (uint64_t)mgr->timeout_ms;
			slot->probes_sent = 0U;
			slot->max_probes = (uint8_t)MYCEL_NAT_DEFAULT_MAX_PROBES;
		}
	}

	return output;
}

size_t mycelNatManagerTick(
	MycelNatManagerPtr mgr,
	uint64_t now_ms,
	MycelNatEmitProbeFn emit_fn,
	void* user_ctx
) {
	size_t emitted = 0U;

	if (mgr != nullptr) {
		for (size_t i = 0U; i < (size_t)MYCEL_NAT_MAX_SESSIONS; i++) {
			MycelNatSessionPtr slot = &mgr->sessions[i];
			if (slot->active) {
				if ((now_ms >= slot->expires_ms) || (slot->probes_sent >= slot->max_probes)) {
					mycelNatReleaseSlot(mgr, slot);
				} else if (now_ms >= slot->next_probe_ms) {
					slot->probes_sent++;
					slot->next_probe_ms = now_ms + (uint64_t)mgr->probe_interval_ms;

					if (emit_fn != nullptr) {
						const MycelNatPunchProbe probe = {
							.punch_id = slot->punch_id,
							.nonce = (uint64_t)slot->probes_sent
						};
						emit_fn(user_ctx, &slot->target_endpoint, &probe);
					}
					emitted++;
				}
			}
		}
	}

	return emitted;
}

MycelNatErr mycelNatManagerCompletePunch(
	MycelNatManagerPtr mgr,
	uint32_t punch_id,
	MycelPeerIdPtr out_peer_id
) {
	MycelNatErr output = MYCEL_NAT_ERR_NULL;

	if (out_peer_id != nullptr) {
		memset(out_peer_id, 0, sizeof(*out_peer_id));
	}

	if ((mgr != nullptr) && (punch_id != 0U)) {
		output = MYCEL_NAT_ERR_NOT_FOUND;

		for (size_t i = 0U; (i < (size_t)MYCEL_NAT_MAX_SESSIONS) && (output == MYCEL_NAT_ERR_NOT_FOUND); i++) {
			MycelNatSessionPtr slot = &mgr->sessions[i];
			if (slot->active && (slot->punch_id == punch_id)) {
				if (out_peer_id != nullptr) {
					*out_peer_id = slot->peer_id;
				}
				mycelNatReleaseSlot(mgr, slot);
				output = MYCEL_NAT_OK;
			}
		}
	}

	return output;
}

#pragma endregion