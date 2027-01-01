#include "core/node.h"

#include <stdlib.h>
#include <string.h>

#pragma region Internal helpers

static inline void mycelNodeWriteU32Be(uint8_t* dst, uint32_t value) {
	dst[0] = (uint8_t)((value >> 24U) & 0xFFU);
	dst[1] = (uint8_t)((value >> 16U) & 0xFFU);
	dst[2] = (uint8_t)((value >> 8U) & 0xFFU);
	dst[3] = (uint8_t)(value & 0xFFU);
}

static inline uint32_t mycelNodeReadU32Be(const uint8_t* src) {
	return ((uint32_t)src[0] << 24U) |
		((uint32_t)src[1] << 16U) |
		((uint32_t)src[2] << 8U) |
		(uint32_t)src[3];
}

static bool mycelNodeIsOperational(const MycelNode* node) {
	bool ok = false;

	if (node != nullptr) {
		ok = (node->state == MYCEL_STATE_RUNNING) || (node->state == MYCEL_STATE_DEGRADED);
	}

	return ok;
}

static void mycelNodeRefreshState(MycelNodePtr node) {
	if ((node != nullptr) && (node->state != MYCEL_STATE_STOPPED)) {
		node->state = (node->transport.active_count > 0U) ? MYCEL_STATE_RUNNING : MYCEL_STATE_DEGRADED;
	}
}

static MycelNetIfacePtr mycelNodeFindIfaceByProtocol(MycelNodePtr node, uint8_t transport_kind) {
	MycelNetIfacePtr found = nullptr;

	if ((node != nullptr) && (transport_kind != (uint8_t)MYCEL_TRANSPORT_UNKNOWN)) {
		for (size_t i = 0U; (i < (size_t)MYCEL_TRANSPORT_MAX_IFACES) && (found == nullptr); i++) {
			MycelNetIfacePtr candidate = &node->transport.ifaces[i];
			if (candidate->is_open && (candidate->protocol == (MycelTransportKind)transport_kind)) {
				found = candidate;
			}
		}
	}

	return found;
}

static bool mycelNodeBuildE2eEndpoint(const MycelPeerId* peer_id, MycelEndpointPtr out_ep) {
	bool ok = false;

	if ((peer_id != nullptr) && (out_ep != nullptr) && (!mycelPeerIdIsZero(peer_id))) {
		memset(out_ep, 0, sizeof(*out_ep));
		out_ep->iface_id = 0U;
		out_ep->transport = (uint8_t)MYCEL_TRANSPORT_UNKNOWN;
		out_ep->addr_len = (uint8_t)MYCEL_PEER_ID_SIZE;
		memcpy(out_ep->addr, peer_id->bytes, (size_t)MYCEL_PEER_ID_SIZE);
		ok = (mycelTransportComputeAddrHash(out_ep) == MYCEL_TRANSPORT_OK);
	}

	return ok;
}

static void mycelNodeClearPendingE2eSlot(MycelPendingE2ePtr slot) {
	if (slot != nullptr) {
		free(slot->payload);
		memset(slot, 0, sizeof(*slot));
	}
}

static bool mycelNodeHasPendingAckForPeer(const MycelNode* node, const MycelPeerId* peer_id) {
	bool found = false;

	if ((node != nullptr) && (peer_id != nullptr)) {
		for (size_t i = 0U; (i < (size_t)MYCEL_NODE_MAX_PENDING_ACKS) && (!found); i++) {
			if (node->pending_acks[i].active &&
				mycelPeerIdEquals(&node->pending_acks[i].peer_id, peer_id)) {
				found = true;
			}
		}
	}

	return found;
}

static bool mycelNodeTrackPendingAck(
	MycelNodePtr node,
	const MycelPeerId* peer_id,
	uint32_t seq_num,
	uint64_t now_ms
) {
	bool tracked = false;

	if ((node != nullptr) && (peer_id != nullptr)) {
		for (size_t i = 0U; (i < (size_t)MYCEL_NODE_MAX_PENDING_ACKS) && (!tracked); i++) {
			if (!node->pending_acks[i].active) {
				node->pending_acks[i].active = true;
				node->pending_acks[i].peer_id = *peer_id;
				node->pending_acks[i].seq_num = seq_num;
				node->pending_acks[i].sent_ms = now_ms;
				tracked = true;
			}
		}
	}

	return tracked;
}

static void mycelNodeRecordRxBurst(
	MycelNodePtr node,
	const MycelPeerId* peer_id,
	size_t wire_len,
	uint64_t now_ms
) {
	if ((node != nullptr) && (peer_id != nullptr) && (wire_len >= (size_t)MYCEL_NODE_BURST_MIN_FRAME_BYTES)) {
		MycelBurstTrackerPtr tracker = nullptr;
		MycelBurstTrackerPtr free_slot = nullptr;
		MycelBurstTrackerPtr oldest_slot = &node->burst_trackers[0];

		for (size_t i = 0U; (i < (size_t)MYCEL_NODE_MAX_BURST_TRACKERS) && (tracker == nullptr); i++) {
			MycelBurstTrackerPtr cand = &node->burst_trackers[i];
			if (cand->active && mycelPeerIdEquals(&cand->peer_id, peer_id)) {
				tracker = cand;
			} else if ((!cand->active) && (free_slot == nullptr)) {
				free_slot = cand;
			} else if (cand->active && (cand->last_frame_ms < oldest_slot->last_frame_ms)) {
				oldest_slot = cand;
			}
		}

		if (tracker == nullptr) {
			tracker = (free_slot != nullptr) ? free_slot : oldest_slot;
			memset(tracker, 0, sizeof(*tracker));
			tracker->active = true;
			tracker->peer_id = *peer_id;
			tracker->burst_start_ms = now_ms;
			tracker->last_frame_ms = now_ms;
			tracker->burst_bytes = (uint64_t)wire_len;
			tracker->frame_count = 1U;
		} else if ((now_ms >= tracker->last_frame_ms) &&
			((now_ms - tracker->last_frame_ms) <= (uint64_t)MYCEL_NODE_BURST_MAX_GAP_MS)) {
			tracker->burst_bytes += (uint64_t)wire_len;
			tracker->frame_count++;
			tracker->last_frame_ms = now_ms;

			if (tracker->frame_count >= (uint32_t)MYCEL_NODE_BURST_MIN_FRAMES) {
				const uint64_t elapsed_ms = (now_ms > tracker->burst_start_ms)
					? (now_ms - tracker->burst_start_ms)
					: 1ULL;
				const uint64_t bps64 = (tracker->burst_bytes * 1000ULL) / elapsed_ms;
				const uint32_t burst_bps = (bps64 > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)bps64;

				(void)mycelDhtRecordLinkSample(&node->dht, peer_id, 0U, false, false, burst_bps, now_ms);
			}
		} else {
			tracker->burst_start_ms = now_ms;
			tracker->last_frame_ms = now_ms;
			tracker->burst_bytes = (uint64_t)wire_len;
			tracker->frame_count = 1U;
		}
	}
}

static MycelNodeErr mycelNodeQueuePendingE2e(
	MycelNodePtr node,
	const MycelPeerId* dest_id,
	const uint8_t* payload,
	size_t payload_len,
	uint64_t now_ms
) {
	MycelNodeErr output = MYCEL_NODE_ERR_NULL;

	if ((node != nullptr) && (dest_id != nullptr) && ((payload_len == 0U) || (payload != nullptr))) {
		MycelPendingE2ePtr slot = nullptr;

		for (size_t i = 0U; (i < (size_t)MYCEL_NODE_MAX_PENDING_E2E) && (slot == nullptr); i++) {
			if (!node->pending_e2e[i].active) {
				slot = &node->pending_e2e[i];
			}
		}

		output = (slot != nullptr) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_BUFFER;

		uint8_t* copy = nullptr;

		if ((output == MYCEL_NODE_OK) && (payload_len > 0U)) {
			copy = (uint8_t*)malloc(payload_len);
			output = (copy != nullptr) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_NOMEM;
			if (output == MYCEL_NODE_OK) {
				memcpy(copy, payload, payload_len);
			}
		}

		if (output == MYCEL_NODE_OK) {
			slot->active = true;
			slot->dest_id = *dest_id;
			slot->queued_ms = now_ms;
			slot->payload = copy;
			slot->payload_len = payload_len;
		}
	}

	return output;
}

static MycelNodeErr mycelNodeSendWire(
	MycelNodePtr node,
	const MycelEndpoint* dst,
	const MycelPeerId* peer_id_opt,
	const uint8_t* wire,
	size_t wire_len,
	uint64_t now_ms
) {
	MycelNodeErr output = MYCEL_NODE_ERR_NULL;

	if ((node != nullptr) && (dst != nullptr) && (wire != nullptr)) {
		MycelNetIfacePtr iface = mycelTransportFindById(&node->transport, dst->iface_id);
		output = (iface != nullptr) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_TRANSPORT;

		if (output == MYCEL_NODE_OK) {
			size_t sent = 0U;
			const MycelTransportErr tr_err = mycelTransportSend(iface, dst, wire, wire_len, &sent);

			if (tr_err == MYCEL_TRANSPORT_OK) {
				node->tx_bytes += (uint64_t)sent;
			} else if (tr_err == MYCEL_TRANSPORT_ERR_WOULD_BLOCK) {
				if (peer_id_opt != nullptr) {
					(void)mycelDhtRecordLinkSample(&node->dht, peer_id_opt, 0U, false, true, 0U, now_ms);
				}
				output = MYCEL_NODE_ERR_WOULD_BLOCK;
			} else {
				output = MYCEL_NODE_ERR_TRANSPORT;
			}
		}
	}

	return output;
}

static MycelNodeErr mycelNodeSealAndSend(
	MycelNodePtr node,
	MycelSessionPtr session,
	MycelFrameType type,
	uint8_t flags,
	uint8_t ttl,
	const MycelRoutingBlock* routes,
	const uint8_t* payload,
	size_t payload_len,
	uint64_t now_ms
) {
	MycelNodeErr output = MYCEL_NODE_ERR_NULL;

	if ((node != nullptr) && (session != nullptr)) {
		uint8_t wire_buf[MYCEL_SESSION_MAX_WIRE_FRAME_SIZE] = {};
		size_t wire_len = 0U;

		const MycelSessionErr s_err = mycelSessionSealFrame(
			session,
			type,
			flags,
			ttl,
			routes,
			payload,
			payload_len,
			wire_buf,
			sizeof(wire_buf),
			&wire_len
		);

		if (s_err == MYCEL_SESSION_OK) {
			const uint32_t sent_seq = (uint32_t)(session->tx_seq - 1U);
			output = mycelNodeSendWire(
				node,
				&session->remote_endpoint,
				&session->remote_peer_id,
				wire_buf,
				wire_len,
				now_ms
			);

			if ((output == MYCEL_NODE_OK) &&
				((flags & (uint8_t)MYCEL_FLAG_ACK_REQ) != 0U) &&
				(type != MYCEL_FRAME_ACK)) {
				(void)mycelNodeTrackPendingAck(node, &session->remote_peer_id, sent_seq, now_ms);
			}
		} else if (s_err == MYCEL_SESSION_ERR_BUFFER) {
			output = MYCEL_NODE_ERR_MSG_TOO_LARGE;
		} else {
			output = MYCEL_NODE_ERR_SESSION;
		}
	}

	return output;
}

static void mycelNodeSendDiagResultFrame(
	MycelNodePtr node,
	MycelSessionPtr session,
	const MycelDiagResult* result,
	uint64_t now_ms
) {
	if ((node != nullptr) && (session != nullptr) && (result != nullptr)) {
		uint8_t payload[MYCEL_DIAG_RESULT_WIRE_SIZE] = {};
		MycelWireWriter w = {};

		if ((mycelWireWriterInit(&w, payload, sizeof(payload)) == MYCEL_WIRE_OK) &&
			(mycelDiagEncodeResult(&w, result) == MYCEL_DIAG_OK)) {
			(void)mycelNodeSealAndSend(
				node,
				session,
				MYCEL_FRAME_EXTENDED,
				(uint8_t)MYCEL_FLAG_DIRECT,
				1U,
				nullptr,
				payload,
				mycelWireWriterLen(&w),
				now_ms
			);
		}
	}
}

static void mycelNodeRegisterEstablishedPeer(
	MycelNodePtr node,
	const MycelSession* session,
	uint64_t now_ms,
	bool fire_callback
) {
	if ((node != nullptr) && (session != nullptr) && (session->state == MYCEL_SESSION_ESTABLISHED)) {
		MycelDhtEntry evict_cand = {};
		const MycelDhtErr d_err = mycelDhtUpsert(
			&node->dht,
			&session->remote_peer_id,
			&session->remote_endpoint,
			now_ms,
			0U,
			&evict_cand
		);

		if ((d_err == MYCEL_DHT_ERR_BUCKET_FULL) && evict_cand.active) {
			(void)mycelNodeSendPing(node, &evict_cand.peer_id, now_ms);
		}

		if (fire_callback && (node->callbacks.on_peer_connected != nullptr)) {
			node->callbacks.on_peer_connected(
				node->callbacks.user_ctx,
				&session->remote_peer_id,
				&session->remote_endpoint
			);
		}
	}
}

static MycelSessionPtr mycelNodeSelectNextHop(
	MycelNodePtr node,
	const MycelPeerId* dest_id,
	const MycelPeerId* exclude_peer_id,
	uint64_t now_ms
) {
	MycelSessionPtr selected = nullptr;

	if ((node != nullptr) && (dest_id != nullptr) && (!mycelPeerIdIsZero(dest_id))) {
		MycelSessionPtr direct = mycelSessionFindByPeerId(&node->sessions, dest_id);
		const bool direct_excluded = (exclude_peer_id != nullptr) && mycelPeerIdEquals(dest_id, exclude_peer_id);

		if ((direct != nullptr) && (direct->state == MYCEL_SESSION_ESTABLISHED) && (!direct_excluded)) {
			selected = direct;
		} else {
			MycelPeerId local_dist = {};
			MycelDhtEntry candidates[MYCEL_NODE_RELAY_CANDIDATE_POOL] = {};
			size_t cand_count = 0U;

			const bool has_candidates =
				(mycelDhtXorDistance(&node->sessions.local_identity.peer_id, dest_id, &local_dist) == MYCEL_DHT_OK) &&
				(mycelDhtFindClosest(
					&node->dht,
					dest_id,
					exclude_peer_id,
					candidates,
					(size_t)MYCEL_NODE_RELAY_CANDIDATE_POOL,
					&cand_count
				) == MYCEL_DHT_OK);

			if (has_candidates) {
				uint32_t best_cost = (uint32_t)MYCEL_DHT_COST_UNREACHABLE;
				uint32_t best_fallback_cost = (uint32_t)MYCEL_DHT_COST_UNREACHABLE;
				MycelSessionPtr fallback = nullptr;
				const bool allow_origin_fallback = (exclude_peer_id == nullptr);

				for (size_t i = 0U; i < cand_count; i++) {
					const MycelDhtEntry* cand = &candidates[i];
					MycelPeerId cand_dist = {};

					if (mycelDhtXorDistance(&cand->peer_id, dest_id, &cand_dist) == MYCEL_DHT_OK) {
						MycelSessionPtr sess = mycelSessionFindByPeerId(&node->sessions, &cand->peer_id);
						const bool can_relay = (sess != nullptr) &&
							(sess->state == MYCEL_SESSION_ESTABLISHED) &&
							((sess->negotiated_caps & (uint32_t)MYCEL_CAP_RELAY) != 0U);

						if (can_relay) {
							const uint32_t cost = mycelDhtComputeLinkCost(cand, now_ms);
							const bool makes_progress = mycelDhtCompareDistance(&cand_dist, &local_dist) < 0;

							if (makes_progress && (cost < best_cost)) {
								best_cost = cost;
								selected = sess;
							} else if (allow_origin_fallback && (cost < best_fallback_cost)) {
								best_fallback_cost = cost;
								fallback = sess;
							}
						}
					}
				}

				if (selected == nullptr) {
					selected = fallback;
				}
			}
		}
	}

	return selected;
}

static MycelNodeErr mycelNodeSendOuterData(
	MycelNodePtr node,
	const MycelPeerId* dest_id,
	const uint8_t* inner_wire,
	size_t inner_len,
	uint64_t now_ms
) {
	MycelNodeErr output = MYCEL_NODE_ERR_NULL;

	if ((node != nullptr) && (dest_id != nullptr) && (inner_wire != nullptr)) {
		MycelSessionPtr next_hop = mycelNodeSelectNextHop(node, dest_id, nullptr, now_ms);
		output = (next_hop != nullptr) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_NO_ROUTE;

		if (output == MYCEL_NODE_OK) {
			const bool is_direct = mycelPeerIdEquals(&next_hop->remote_peer_id, dest_id);
			const uint8_t ack_flag = mycelNodeHasPendingAckForPeer(node, &next_hop->remote_peer_id)
				? (uint8_t)MYCEL_FLAG_NONE
				: (uint8_t)MYCEL_FLAG_ACK_REQ;

			if (is_direct) {
				output = mycelNodeSealAndSend(
					node,
					next_hop,
					MYCEL_FRAME_DATA,
					(uint8_t)((uint8_t)MYCEL_FLAG_DIRECT | ack_flag),
					1U,
					nullptr,
					inner_wire,
					inner_len,
					now_ms
				);
			} else {
				const MycelRoutingBlock routes = {
					.dest_peer_id = *dest_id,
					.src_peer_id = node->sessions.local_identity.peer_id
				};
				output = mycelNodeSealAndSend(
					node,
					next_hop,
					MYCEL_FRAME_DATA,
					ack_flag,
					(uint8_t)MYCEL_NODE_DEFAULT_TTL,
					&routes,
					inner_wire,
					inner_len,
					now_ms
				);
			}
		}
	}

	return output;
}

static MycelNodeErr mycelNodeSealAndSendE2e(
	MycelNodePtr node,
	MycelSessionPtr e2e_session,
	const MycelPeerId* dest_id,
	const uint8_t* payload,
	size_t payload_len,
	uint64_t now_ms
) {
	MycelNodeErr output = MYCEL_NODE_ERR_NULL;

	if ((node != nullptr) && (e2e_session != nullptr) && (dest_id != nullptr)) {
		uint8_t inner_wire[MYCEL_FRAME_HARD_PAYLOAD_MAX] = {};
		size_t inner_len = 0U;

		const MycelSessionErr s_err = mycelSessionSealFrame(
			e2e_session,
			MYCEL_FRAME_DATA,
			(uint8_t)MYCEL_FLAG_DIRECT,
			1U,
			nullptr,
			payload,
			payload_len,
			inner_wire,
			sizeof(inner_wire),
			&inner_len
		);

		if (s_err == MYCEL_SESSION_OK) {
			output = mycelNodeSendOuterData(node, dest_id, inner_wire, inner_len, now_ms);
		} else if (s_err == MYCEL_SESSION_ERR_BUFFER) {
			output = MYCEL_NODE_ERR_MSG_TOO_LARGE;
		} else {
			output = MYCEL_NODE_ERR_SESSION;
		}
	}

	return output;
}

static void mycelNodeFlushPendingE2e(
	MycelNodePtr node,
	MycelSessionPtr e2e_session,
	uint64_t now_ms
) {
	if ((node != nullptr) && (e2e_session != nullptr) && (e2e_session->state == MYCEL_SESSION_ESTABLISHED)) {
		for (size_t i = 0U; i < (size_t)MYCEL_NODE_MAX_PENDING_E2E; i++) {
			MycelPendingE2ePtr slot = &node->pending_e2e[i];
			if (slot->active && mycelPeerIdEquals(&slot->dest_id, &e2e_session->remote_peer_id)) {
				const MycelNodeErr send_err = mycelNodeSealAndSendE2e(
					node,
					e2e_session,
					&slot->dest_id,
					slot->payload,
					slot->payload_len,
					now_ms
				);
				if (send_err != MYCEL_NODE_OK) {
					node->dropped_frames++;
				}
				mycelNodeClearPendingE2eSlot(slot);
			}
		}
	}
}

static void mycelNodeHandlePingFrame(
	MycelNodePtr node,
	MycelSessionPtr session,
	const MycelFrame* frame,
	uint64_t now_ms
) {
	if ((node != nullptr) && (session != nullptr) && (frame != nullptr)) {
		if ((frame->header.payload_len == (uint16_t)MYCEL_NODE_PING_PAYLOAD_SIZE) && (frame->payload != nullptr)) {
			(void)mycelNodeSealAndSend(
				node,
				session,
				MYCEL_FRAME_PONG,
				(uint8_t)MYCEL_FLAG_DIRECT,
				1U,
				nullptr,
				frame->payload,
				(size_t)MYCEL_NODE_PING_PAYLOAD_SIZE,
				now_ms
			);
		} else {
			node->dropped_frames++;
		}
	}
}

static void mycelNodeHandlePongFrame(
	MycelNodePtr node,
	const MycelSession* session,
	const MycelFrame* frame,
	uint64_t now_ms
) {
	if ((node != nullptr) && (session != nullptr) && (frame != nullptr)) {
		if ((frame->header.payload_len == (uint16_t)MYCEL_NODE_PING_PAYLOAD_SIZE) && (frame->payload != nullptr)) {
			bool matched = false;

			for (size_t i = 0U; (i < (size_t)MYCEL_NODE_MAX_PENDING_PINGS) && (!matched); i++) {
				MycelPendingPingPtr ping = &node->pending_pings[i];
				if (ping->active &&
					mycelPeerIdEquals(&ping->peer_id, &session->remote_peer_id) &&
					(memcmp(ping->token, frame->payload, (size_t)MYCEL_NODE_PING_PAYLOAD_SIZE) == 0)) {
					const uint64_t delta = (now_ms > ping->sent_ms) ? (now_ms - ping->sent_ms) : 1ULL;
					const uint32_t rtt_ms = (delta > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)delta;

					(void)mycelDhtRecordLinkSample(
						&node->dht,
						&session->remote_peer_id,
						rtt_ms,
						false,
						false,
						0U,
						now_ms
					);
					memset(ping, 0, sizeof(*ping));
					matched = true;
				}
			}

			if (!matched) {
				node->dropped_frames++;
			}
		} else {
			node->dropped_frames++;
		}
	}
}

static void mycelNodeHandleAckFrame(
	MycelNodePtr node,
	const MycelSession* session,
	const MycelFrame* frame,
	uint64_t now_ms
) {
	if ((node != nullptr) && (session != nullptr) && (frame != nullptr)) {
		if ((frame->header.payload_len == (uint16_t)MYCEL_NODE_ACK_PAYLOAD_SIZE) && (frame->payload != nullptr)) {
			const uint32_t acked_seq = mycelNodeReadU32Be(frame->payload);
			bool matched = false;

			for (size_t i = 0U; (i < (size_t)MYCEL_NODE_MAX_PENDING_ACKS) && (!matched); i++) {
				MycelPendingAckPtr pending = &node->pending_acks[i];
				if (pending->active &&
					(pending->seq_num == acked_seq) &&
					mycelPeerIdEquals(&pending->peer_id, &session->remote_peer_id)) {
					const uint64_t delta = (now_ms > pending->sent_ms) ? (now_ms - pending->sent_ms) : 1ULL;
					const uint32_t rtt_ms = (delta > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)delta;

					(void)mycelDhtRecordLinkSample(
						&node->dht,
						&session->remote_peer_id,
						rtt_ms,
						false,
						false,
						0U,
						now_ms
					);
					memset(pending, 0, sizeof(*pending));
					matched = true;
				}
			}
		} else {
			node->dropped_frames++;
		}
	}
}

static void mycelNodeHandleFindNodeFrame(
	MycelNodePtr node,
	MycelSessionPtr session,
	const MycelFrame* frame,
	uint64_t now_ms
) {
	if ((node != nullptr) && (session != nullptr) && (frame != nullptr)) {
		const bool dht_allowed = ((session->negotiated_caps & (uint32_t)MYCEL_CAP_DHT) != 0U) &&
			(frame->payload != nullptr);
		bool handled = false;

		if (dht_allowed) {
			MycelWireReader r = {};
			MycelPeerId target_id = {};

			if ((mycelWireReaderInit(&r, frame->payload, (size_t)frame->header.payload_len) == MYCEL_WIRE_OK) &&
				(mycelDhtDecodeFindNode(&r, &target_id) == MYCEL_DHT_OK)) {
				MycelDhtEntry closest[MYCEL_DHT_K] = {};
				MycelDhtContact contacts[MYCEL_DHT_K] = {};
				size_t closest_count = 0U;
				size_t contact_count = 0U;

				if (mycelDhtFindClosest(
					&node->dht,
					&target_id,
					&session->remote_peer_id,
					closest,
					(size_t)MYCEL_DHT_K,
					&closest_count
				) == MYCEL_DHT_OK) {
					for (size_t i = 0U; i < closest_count; i++) {
						if (mycelDhtEntryToContact(&closest[i], &contacts[contact_count]) == MYCEL_DHT_OK) {
							contact_count++;
						}
					}

					uint8_t resp_payload[MYCEL_DHT_MAX_FIND_RESP_PAYLOAD_SIZE] = {};
					MycelWireWriter w = {};

					if ((mycelWireWriterInit(&w, resp_payload, sizeof(resp_payload)) == MYCEL_WIRE_OK) &&
						(mycelDhtEncodeFindNodeResp(&w, &target_id, contacts, contact_count) == MYCEL_DHT_OK)) {
						(void)mycelNodeSealAndSend(
							node,
							session,
							MYCEL_FRAME_FIND_NODE_RESP,
							(uint8_t)MYCEL_FLAG_DIRECT,
							1U,
							nullptr,
							resp_payload,
							mycelWireWriterLen(&w),
							now_ms
						);
						handled = true;
					}
				}
			}
		}

		if (!handled) {
			node->dropped_frames++;
		}
	}
}

static void mycelNodeHandleFindNodeRespFrame(
	MycelNodePtr node,
	const MycelSession* session,
	const MycelFrame* frame,
	uint64_t now_ms
) {
	if ((node != nullptr) && (session != nullptr) && (frame != nullptr)) {
		const bool dht_allowed = ((session->negotiated_caps & (uint32_t)MYCEL_CAP_DHT) != 0U) &&
			(frame->payload != nullptr);
		bool handled = false;

		if (dht_allowed) {
			MycelWireReader r = {};
			MycelPeerId target_id = {};
			MycelDhtContact contacts[MYCEL_DHT_K] = {};
			size_t contact_count = 0U;

			if ((mycelWireReaderInit(&r, frame->payload, (size_t)frame->header.payload_len) == MYCEL_WIRE_OK) &&
				(mycelDhtDecodeFindNodeResp(&r, &target_id, contacts, (size_t)MYCEL_DHT_K, &contact_count) == MYCEL_DHT_OK)) {
				for (size_t i = 0U; i < contact_count; i++) {
					const MycelDhtContact* c = &contacts[i];
					const bool is_self = mycelPeerIdEquals(&c->peer_id, &node->sessions.local_identity.peer_id);
					const bool already_known = (mycelDhtFindExact(&node->dht, &c->peer_id) != nullptr) ||
						(mycelSessionFindByPeerId(&node->sessions, &c->peer_id) != nullptr);

					if ((!is_self) && (!already_known)) {
						MycelNetIfacePtr compat_iface = mycelNodeFindIfaceByProtocol(node, c->transport);
						if (compat_iface != nullptr) {
							MycelEndpoint ep = {};
							ep.iface_id = compat_iface->iface_id;
							ep.transport = c->transport;
							ep.addr_len = c->addr_len;
							memcpy(ep.addr, c->addr, (size_t)c->addr_len);

							if (mycelTransportComputeAddrHash(&ep) == MYCEL_TRANSPORT_OK) {
								(void)mycelDhtUpsert(&node->dht, &c->peer_id, &ep, now_ms, 0U, nullptr);
							}
						}
					}
				}
				handled = true;
			}
		}

		if (!handled) {
			node->dropped_frames++;
		}
	}
}

static void mycelNodeHandleExtendedFrame(
	MycelNodePtr node,
	MycelSessionPtr session,
	const MycelFrame* frame,
	uint64_t now_ms
) {
	if ((node != nullptr) && (session != nullptr) && (frame != nullptr)) {
		bool handled = false;

		if ((frame->payload != nullptr) && (frame->header.payload_len > 0U)) {
			const uint8_t opcode = frame->payload[0];
			MycelWireReader r = {};

			if (mycelWireReaderInit(&r, frame->payload, (size_t)frame->header.payload_len) == MYCEL_WIRE_OK) {
				if (opcode == (uint8_t)MYCEL_EXT_DIAG_SPEEDTEST_REQ) {
					MycelDiagReq req = {};
					if (mycelDiagDecodeReq(&r, &req) == MYCEL_DIAG_OK) {
						const MycelDiagStatus st = mycelDiagEvaluateIncomingReq(
							&node->diag,
							&session->remote_peer_id,
							session->negotiated_caps,
							&req,
							now_ms
						);
						if (st != MYCEL_DIAG_STATUS_OK) {
							const MycelDiagResult denial = {
								.test_id = req.test_id,
								.status = st
							};
							mycelNodeSendDiagResultFrame(node, session, &denial, now_ms);
						}
						handled = true;
					}
				} else if (opcode == (uint8_t)MYCEL_EXT_DIAG_SPEEDTEST_DATA) {
					MycelDiagDataHdr hdr = {};
					const uint8_t* test_payload = nullptr;
					size_t test_len = 0U;

					if (mycelDiagDecodeData(&r, &hdr, &test_payload, &test_len) == MYCEL_DIAG_OK) {
						const MycelDhtEntry* dht_entry = mycelDhtFindExact(&node->dht, &session->remote_peer_id);
						const uint32_t rtt_ms = (dht_entry != nullptr) ? dht_entry->metrics.rtt_ewma_ms : 0U;
						bool cap_reached = false;

						if (mycelDiagRecordDataPacket(
							&node->diag,
							&session->remote_peer_id,
							&hdr,
							test_len,
							rtt_ms,
							now_ms,
							&cap_reached
						) == MYCEL_DIAG_OK) {
							if (cap_reached) {
								MycelDiagResult res = {};
								if (mycelDiagFinalizeSession(&node->diag, MYCEL_DIAG_STATUS_OK, now_ms, &res) == MYCEL_DIAG_OK) {
									mycelNodeSendDiagResultFrame(node, session, &res, now_ms);
								}
							}
							handled = true;
						}
					}
				} else if (opcode == (uint8_t)MYCEL_EXT_DIAG_SPEEDTEST_RESULT) {
					MycelDiagResult res = {};
					if (mycelDiagDecodeResult(&r, &res) == MYCEL_DIAG_OK) {
						if (node->callbacks.on_diag_result != nullptr) {
							node->callbacks.on_diag_result(
								node->callbacks.user_ctx,
								&session->remote_peer_id,
								&res
							);
						}
						handled = true;
					}
				}
			}
		}

		if (!handled) {
			node->dropped_frames++;
		}
	}
}

static void mycelNodeHandleDataFrame(
	MycelNodePtr node,
	MycelSessionPtr session,
	const MycelFrame* frame,
	uint64_t now_ms
) {
	if ((node != nullptr) && (session != nullptr) && (frame != nullptr)) {
		const bool is_direct = ((frame->header.flags & (uint8_t)MYCEL_FLAG_DIRECT) != 0U);
		const bool is_local_dest =
			is_direct ||
			mycelPeerIdEquals(&frame->header.addresses.dest_peer_id, &node->sessions.local_identity.peer_id);

		if (is_local_dest) {
			const MycelPeerId* src_id = is_direct ? &session->remote_peer_id : &frame->header.addresses.src_peer_id;
			MycelEndpoint virt_ep = {};

			if ((frame->payload != nullptr) &&
				(frame->header.payload_len > 0U) &&
				mycelNodeBuildE2eEndpoint(src_id, &virt_ep)) {
				uint8_t inner_buf[MYCEL_FRAME_HARD_PAYLOAD_MAX] = {};
				uint8_t reply_buf[MYCEL_FRAME_HARD_PAYLOAD_MAX] = {};
				MycelSessionRxResult e2e_res = {};

				memcpy(inner_buf, frame->payload, (size_t)frame->header.payload_len);

				const MycelSessionErr s_err = mycelSessionProcessIncoming(
					&node->e2e_sessions,
					&virt_ep,
					inner_buf,
					(size_t)frame->header.payload_len,
					now_ms,
					reply_buf,
					sizeof(reply_buf),
					&e2e_res
				);

				if (s_err != MYCEL_SESSION_OK) {
					node->dropped_frames++;
				} else if (e2e_res.action == MYCEL_SESSION_ACTION_SEND_REPLY) {
					MycelNodeErr reply_err = mycelNodeSendOuterData(node, src_id, reply_buf, e2e_res.reply_len, now_ms);

					if ((reply_err == MYCEL_NODE_ERR_NO_ROUTE) && (!is_direct)) {
						const MycelRoutingBlock rev_routes = {
							.dest_peer_id = *src_id,
							.src_peer_id = node->sessions.local_identity.peer_id
						};
						reply_err = mycelNodeSealAndSend(
							node,
							session,
							MYCEL_FRAME_DATA,
							(uint8_t)MYCEL_FLAG_NONE,
							(uint8_t)MYCEL_NODE_DEFAULT_TTL,
							&rev_routes,
							reply_buf,
							e2e_res.reply_len,
							now_ms
						);
					}

					if ((reply_err == MYCEL_NODE_OK) &&
						(e2e_res.session != nullptr) &&
						(e2e_res.session->state == MYCEL_SESSION_ESTABLISHED)) {
						mycelNodeFlushPendingE2e(node, e2e_res.session, now_ms);
					}
				} else if (e2e_res.action == MYCEL_SESSION_ACTION_HANDSHAKE_ESTABLISHED) {
					mycelNodeFlushPendingE2e(node, e2e_res.session, now_ms);
				} else if (e2e_res.action == MYCEL_SESSION_ACTION_DELIVER_FRAME) {
					const bool auth_src_ok = (e2e_res.session != nullptr) &&
						mycelPeerIdEquals(&e2e_res.session->remote_peer_id, src_id) &&
						(e2e_res.frame.header.type == MYCEL_FRAME_DATA);

					if (auth_src_ok) {
						if (node->callbacks.on_local_data != nullptr) {
							MycelIncomingMsg msg = {};
							memcpy(msg.sender_id.bytes, e2e_res.session->remote_peer_id.bytes, (size_t)MYCEL_PUBLIC_PEER_ID_SIZE);
							msg.payload = e2e_res.frame.payload;
							msg.payload_len = (size_t)e2e_res.frame.header.payload_len;
							msg.timestamp_ms = now_ms;
							node->callbacks.on_local_data(node->callbacks.user_ctx, &msg);
						}
					} else {
						node->dropped_frames++;
					}
				}
			} else {
				node->dropped_frames++;
			}
		} else {
			const bool can_relay =
				((node->sessions.local_caps & (uint32_t)MYCEL_CAP_RELAY) != 0U) &&
				((session->negotiated_caps & (uint32_t)MYCEL_CAP_RELAY) != 0U) &&
				(frame->header.ttl > 1U) &&
				(!mycelPeerIdIsZero(&frame->header.addresses.src_peer_id)) &&
				(!mycelPeerIdIsZero(&frame->header.addresses.dest_peer_id)) &&
				(!mycelPeerIdEquals(&frame->header.addresses.dest_peer_id, &session->remote_peer_id));

			if (can_relay) {
				MycelSessionPtr next_hop = mycelNodeSelectNextHop(
					node,
					&frame->header.addresses.dest_peer_id,
					&session->remote_peer_id,
					now_ms
				);

				if (next_hop != nullptr) {
					const uint8_t fwd_flags = (uint8_t)(frame->header.flags &
						(uint8_t)(~((uint8_t)MYCEL_FLAG_DIRECT |
							(uint8_t)MYCEL_FLAG_ACK_REQ)));
					const MycelNodeErr send_err = mycelNodeSealAndSend(
						node,
						next_hop,
						MYCEL_FRAME_DATA,
						fwd_flags,
						(uint8_t)(frame->header.ttl - 1U),
						&frame->header.addresses,
						frame->payload,
						(size_t)frame->header.payload_len,
						now_ms
					);

					if (send_err == MYCEL_NODE_OK) {
						node->relayed_frames++;
					} else {
						node->dropped_frames++;
					}
				} else {
					node->dropped_frames++;
				}
			} else {
				node->dropped_frames++;
			}
		}
	}
}

static void mycelNodeHandleDeliveredFrame(
	MycelNodePtr node,
	MycelSessionPtr session,
	const MycelFrame* frame,
	uint64_t now_ms
) {
	if ((node != nullptr) && (session != nullptr) && (frame != nullptr)) {
		mycelNodeRegisterEstablishedPeer(node, session, now_ms, false);

		if (((frame->header.flags & (uint8_t)MYCEL_FLAG_ACK_REQ) != 0U) &&
			(frame->header.type != MYCEL_FRAME_ACK)) {
			uint8_t ack_payload[MYCEL_NODE_ACK_PAYLOAD_SIZE] = {};
			mycelNodeWriteU32Be(ack_payload, frame->header.seq_num);
			(void)mycelNodeSealAndSend(
				node,
				session,
				MYCEL_FRAME_ACK,
				(uint8_t)MYCEL_FLAG_DIRECT,
				1U,
				nullptr,
				ack_payload,
				sizeof(ack_payload),
				now_ms
			);
		}

		switch (frame->header.type) {
		case MYCEL_FRAME_PING:
			mycelNodeHandlePingFrame(node, session, frame, now_ms);
			break;
		case MYCEL_FRAME_PONG:
			mycelNodeHandlePongFrame(node, session, frame, now_ms);
			break;
		case MYCEL_FRAME_FIND_NODE:
			mycelNodeHandleFindNodeFrame(node, session, frame, now_ms);
			break;
		case MYCEL_FRAME_FIND_NODE_RESP:
			mycelNodeHandleFindNodeRespFrame(node, session, frame, now_ms);
			break;
		case MYCEL_FRAME_DATA:
			mycelNodeHandleDataFrame(node, session, frame, now_ms);
			break;
		case MYCEL_FRAME_ACK:
			mycelNodeHandleAckFrame(node, session, frame, now_ms);
			break;
		case MYCEL_FRAME_EXTENDED:
			mycelNodeHandleExtendedFrame(node, session, frame, now_ms);
			break;
		default:
			node->dropped_frames++;
			break;
		}
	}
}

#pragma endregion

#pragma region Node lifecycle and interface management

MycelNodeErr mycelNodeInit(
	MycelNodePtr node,
	const MycelIdentityKeyPair* local_identity,
	const MycelNodeConfig* cfg,
	uint64_t now_ms
) {
	MycelNodeErr output = MYCEL_NODE_ERR_NULL;

	if ((node != nullptr) && (local_identity != nullptr)) {
		memset(node, 0, sizeof(*node));
		node->state = MYCEL_STATE_STARTING;

		const uint32_t caps = ((cfg != nullptr) && (cfg->local_caps != 0U))
			? cfg->local_caps
			: (uint32_t)(MYCEL_CAP_RELAY | MYCEL_CAP_DHT);
		const size_t max_sessions = (cfg != nullptr) ? cfg->max_sessions : 0U;
		const uint64_t stale_ms = (cfg != nullptr) ? cfg->dht_stale_timeout_ms : 0ULL;
		node->ping_timeout_ms = ((cfg != nullptr) && (cfg->ping_timeout_ms > 0ULL))
			? cfg->ping_timeout_ms
			: (uint64_t)MYCEL_NODE_DEFAULT_PING_TIMEOUT_MS;
		node->ack_timeout_ms = (uint64_t)MYCEL_NODE_DEFAULT_ACK_TIMEOUT_MS;
		node->e2e_queue_timeout_ms = (uint64_t)MYCEL_NODE_DEFAULT_E2E_QUEUE_TIMEOUT_MS;
		if (cfg != nullptr) {
			node->callbacks = cfg->callbacks;
		}

		const MycelSessionErr s_err = mycelSessionManagerInit(
			&node->sessions,
			local_identity,
			caps,
			max_sessions,
			now_ms
		);
		output = (s_err == MYCEL_SESSION_OK) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_SESSION;

		if (output == MYCEL_NODE_OK) {
			const MycelSessionErr e2e_err = mycelSessionManagerInit(
				&node->e2e_sessions,
				local_identity,
				caps,
				max_sessions,
				now_ms
			);
			output = (e2e_err == MYCEL_SESSION_OK) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_SESSION;
		}

		if (output == MYCEL_NODE_OK) {
			const MycelDhtErr d_err = mycelDhtInit(&node->dht, &local_identity->peer_id, stale_ms);
			output = (d_err == MYCEL_DHT_OK) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_DHT;
		}

		if (output == MYCEL_NODE_OK) {
			const MycelDiagPolicy* diag_policy_opt = (cfg != nullptr) ? &cfg->diag_policy : nullptr;
			const MycelDiagErr diag_err = mycelDiagManagerInit(&node->diag, diag_policy_opt);
			output = (diag_err == MYCEL_DIAG_OK) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_STATE;
		}

		if (output == MYCEL_NODE_OK) {
			const MycelTransportErr tr_err = mycelTransportManagerInit(&node->transport);
			output = (tr_err == MYCEL_TRANSPORT_OK) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_TRANSPORT;
		}

		if (output == MYCEL_NODE_OK) {
			node->state = MYCEL_STATE_DEGRADED;
		} else {
			mycelTransportManagerDestroy(&node->transport);
			mycelDhtDestroy(&node->dht);
			mycelSessionManagerDestroy(&node->e2e_sessions);
			mycelSessionManagerDestroy(&node->sessions);
			memset(node, 0, sizeof(*node));
			node->state = MYCEL_STATE_STOPPED;
		}
	}

	return output;
}

void mycelNodeDestroy(MycelNodePtr node) {
	if (node != nullptr) {
		for (size_t i = 0U; i < (size_t)MYCEL_NODE_MAX_PENDING_E2E; i++) {
			mycelNodeClearPendingE2eSlot(&node->pending_e2e[i]);
		}
		mycelTransportManagerDestroy(&node->transport);
		mycelDhtDestroy(&node->dht);
		mycelSessionManagerDestroy(&node->e2e_sessions);
		mycelSessionManagerDestroy(&node->sessions);
		memset(node, 0, sizeof(*node));
		node->state = MYCEL_STATE_STOPPED;
	}
}

MycelNodeErr mycelNodeAddIface(
	MycelNodePtr node,
	const MycelIfaceConfig* cfg,
	MycelNetIfacePtr* out_iface
) {
	MycelNodeErr output = MYCEL_NODE_ERR_NULL;

	if (out_iface != nullptr) {
		*out_iface = nullptr;
	}

	if ((node != nullptr) && (cfg != nullptr)) {
		output = mycelNodeIsOperational(node) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_STATE;

		if (output == MYCEL_NODE_OK) {
			const MycelTransportErr tr_err = mycelTransportAddIface(&node->transport, cfg, out_iface);
			if (tr_err == MYCEL_TRANSPORT_OK) {
				mycelNodeRefreshState(node);
			} else if (tr_err == MYCEL_TRANSPORT_ERR_INVALID_ARG) {
				output = MYCEL_NODE_ERR_INVALID_ARG;
			} else if (tr_err == MYCEL_TRANSPORT_ERR_NOMEM) {
				output = MYCEL_NODE_ERR_NOMEM;
			} else {
				output = MYCEL_NODE_ERR_TRANSPORT;
			}
		}
	}

	return output;
}

MycelNodeErr mycelNodeRemoveIface(MycelNodePtr node, uint16_t iface_id) {
	MycelNodeErr output = MYCEL_NODE_ERR_NULL;

	if (node != nullptr) {
		output = mycelNodeIsOperational(node) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_STATE;

		if (output == MYCEL_NODE_OK) {
			const MycelTransportErr tr_err = mycelTransportRemoveIface(&node->transport, iface_id);
			if (tr_err == MYCEL_TRANSPORT_OK) {
				mycelNodeRefreshState(node);
			} else if (tr_err == MYCEL_TRANSPORT_ERR_INVALID_ARG) {
				output = MYCEL_NODE_ERR_INVALID_ARG;
			} else {
				output = MYCEL_NODE_ERR_TRANSPORT;
			}
		}
	}

	return output;
}

MycelNodeErr mycelNodeUpdateDiagPolicy(MycelNodePtr node, const MycelDiagPolicy* policy) {
	MycelNodeErr output = MYCEL_NODE_ERR_NULL;

	if ((node != nullptr) && (policy != nullptr)) {
		output = mycelNodeIsOperational(node) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_STATE;

		if (output == MYCEL_NODE_OK) {
			const MycelDiagErr d_err = mycelDiagManagerUpdatePolicy(&node->diag, policy);
			output = (d_err == MYCEL_DIAG_OK) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_INVALID_ARG;
		}
	}

	return output;
}

#pragma endregion

#pragma region Peer operations, routing and event processing

MycelNodeErr mycelNodeConnectEndpoint(
	MycelNodePtr node,
	uint16_t iface_id,
	const char* endpoint_str,
	uint64_t now_ms
) {
	MycelNodeErr output = MYCEL_NODE_ERR_NULL;

	if ((node != nullptr) && (endpoint_str != nullptr)) {
		output = mycelNodeIsOperational(node) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_STATE;

		MycelNetIfacePtr iface = nullptr;

		if (output == MYCEL_NODE_OK) {
			iface = mycelTransportFindById(&node->transport, iface_id);
			output = (iface != nullptr) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_TRANSPORT;
		}

		MycelEndpoint remote = {};

		if (output == MYCEL_NODE_OK) {
			const MycelTransportErr p_err = mycelTransportParseEndpoint(iface, endpoint_str, &remote);
			output = (p_err == MYCEL_TRANSPORT_OK) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_INVALID_ARG;
		}

		uint8_t wire_buf[MYCEL_SESSION_MAX_WIRE_FRAME_SIZE] = {};
		size_t wire_len = 0U;

		if (output == MYCEL_NODE_OK) {
			const MycelSessionErr s_err = mycelSessionInitiate(
				&node->sessions,
				&remote,
				now_ms,
				wire_buf,
				sizeof(wire_buf),
				&wire_len
			);
			output = (s_err == MYCEL_SESSION_OK) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_SESSION;
		}

		if (output == MYCEL_NODE_OK) {
			output = mycelNodeSendWire(node, &remote, nullptr, wire_buf, wire_len, now_ms);
		}
	}

	return output;
}

MycelNodeErr mycelNodeDisconnectPeer(MycelNodePtr node, const MycelPeerId* peer_id) {
	MycelNodeErr output = MYCEL_NODE_ERR_NULL;

	if ((node != nullptr) && (peer_id != nullptr)) {
		output = mycelNodeIsOperational(node) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_STATE;

		MycelSessionPtr session = nullptr;

		if (output == MYCEL_NODE_OK) {
			session = mycelSessionFindByPeerId(&node->sessions, peer_id);
			output = (session != nullptr) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_NO_ROUTE;
		}

		if (output == MYCEL_NODE_OK) {
			const bool was_established = (session->state == MYCEL_SESSION_ESTABLISHED);
			const MycelPeerId disconnected_id = session->remote_peer_id;

			for (size_t i = 0U; i < (size_t)MYCEL_NODE_MAX_PENDING_PINGS; i++) {
				if (node->pending_pings[i].active &&
					mycelPeerIdEquals(&node->pending_pings[i].peer_id, &disconnected_id)) {
					memset(&node->pending_pings[i], 0, sizeof(node->pending_pings[i]));
				}
			}

			for (size_t i = 0U; i < (size_t)MYCEL_NODE_MAX_PENDING_ACKS; i++) {
				if (node->pending_acks[i].active &&
					mycelPeerIdEquals(&node->pending_acks[i].peer_id, &disconnected_id)) {
					memset(&node->pending_acks[i], 0, sizeof(node->pending_acks[i]));
				}
			}

			for (size_t i = 0U; i < (size_t)MYCEL_NODE_MAX_BURST_TRACKERS; i++) {
				if (node->burst_trackers[i].active &&
					mycelPeerIdEquals(&node->burst_trackers[i].peer_id, &disconnected_id)) {
					memset(&node->burst_trackers[i], 0, sizeof(node->burst_trackers[i]));
				}
			}

			mycelSessionClose(&node->sessions, session);

			if (was_established && (node->callbacks.on_peer_disconnected != nullptr)) {
				node->callbacks.on_peer_disconnected(node->callbacks.user_ctx, &disconnected_id);
			}
		}
	}

	return output;
}

MycelNodeErr mycelNodeSendData(
	MycelNodePtr node,
	const MycelPeerId* dest_id,
	const uint8_t* payload,
	size_t payload_len,
	uint64_t now_ms
) {
	MycelNodeErr output = MYCEL_NODE_ERR_NULL;
	const bool valid_payload = (payload_len == 0U) || (payload != nullptr);

	if ((node != nullptr) && (dest_id != nullptr) && valid_payload) {
		output = mycelNodeIsOperational(node) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_STATE;

		if ((output == MYCEL_NODE_OK) && mycelPeerIdIsZero(dest_id)) {
			output = MYCEL_NODE_ERR_INVALID_ARG;
		}

		if ((output == MYCEL_NODE_OK) && mycelPeerIdEquals(dest_id, &node->sessions.local_identity.peer_id)) {
			output = MYCEL_NODE_ERR_SELF_PEER;
		}

		if ((output == MYCEL_NODE_OK) && (payload_len > (size_t)MYCEL_NODE_E2E_MAX_PAYLOAD_SIZE)) {
			output = MYCEL_NODE_ERR_MSG_TOO_LARGE;
		}

		if (output == MYCEL_NODE_OK) {
			MycelSessionPtr next_hop = mycelNodeSelectNextHop(node, dest_id, nullptr, now_ms);
			output = (next_hop != nullptr) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_NO_ROUTE;
		}

		if (output == MYCEL_NODE_OK) {
			MycelSessionPtr e2e = mycelSessionFindByPeerId(&node->e2e_sessions, dest_id);

			if ((e2e != nullptr) && (e2e->state == MYCEL_SESSION_ESTABLISHED)) {
				output = mycelNodeSealAndSendE2e(node, e2e, dest_id, payload, payload_len, now_ms);
			} else {
				MycelEndpoint virt_ep = {};
				const bool ep_ok = mycelNodeBuildE2eEndpoint(dest_id, &virt_ep);
				output = ep_ok ? MYCEL_NODE_OK : MYCEL_NODE_ERR_CRYPTO;

				if (output == MYCEL_NODE_OK) {
					MycelSessionPtr pending_hs = mycelSessionFindByEndpoint(&node->e2e_sessions, &virt_ep);

					if (pending_hs == nullptr) {
						uint8_t hs_wire[MYCEL_FRAME_HARD_PAYLOAD_MAX] = {};
						size_t hs_len = 0U;
						const MycelSessionErr s_err = mycelSessionInitiate(
							&node->e2e_sessions,
							&virt_ep,
							now_ms,
							hs_wire,
							sizeof(hs_wire),
							&hs_len
						);
						output = (s_err == MYCEL_SESSION_OK) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_SESSION;

						if (output == MYCEL_NODE_OK) {
							output = mycelNodeSendOuterData(node, dest_id, hs_wire, hs_len, now_ms);
						}
					}
				}

				if (output == MYCEL_NODE_OK) {
					output = mycelNodeQueuePendingE2e(node, dest_id, payload, payload_len, now_ms);
				}
			}
		}
	}

	return output;
}

MycelNodeErr mycelNodeSendPing(MycelNodePtr node, const MycelPeerId* peer_id, uint64_t now_ms) {
	MycelNodeErr output = MYCEL_NODE_ERR_NULL;

	if ((node != nullptr) && (peer_id != nullptr)) {
		output = mycelNodeIsOperational(node) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_STATE;

		MycelSessionPtr session = nullptr;

		if (output == MYCEL_NODE_OK) {
			session = mycelSessionFindByPeerId(&node->sessions, peer_id);
			output = ((session != nullptr) && (session->state == MYCEL_SESSION_ESTABLISHED))
				? MYCEL_NODE_OK
				: MYCEL_NODE_ERR_NO_ROUTE;
		}

		MycelPendingPingPtr slot = nullptr;

		if (output == MYCEL_NODE_OK) {
			for (size_t i = 0U; (i < (size_t)MYCEL_NODE_MAX_PENDING_PINGS) && (slot == nullptr); i++) {
				if (!node->pending_pings[i].active) {
					slot = &node->pending_pings[i];
				}
			}
			output = (slot != nullptr) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_BUFFER;
		}

		uint8_t token[MYCEL_NODE_PING_PAYLOAD_SIZE] = {};

		if (output == MYCEL_NODE_OK) {
			const MycelCryptoErr c_err = mycelCryptoRandomBytes(token, sizeof(token));
			output = (c_err == MYCEL_CRYPTO_OK) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_CRYPTO;
		}

		if (output == MYCEL_NODE_OK) {
			output = mycelNodeSealAndSend(
				node,
				session,
				MYCEL_FRAME_PING,
				(uint8_t)MYCEL_FLAG_DIRECT,
				1U,
				nullptr,
				token,
				sizeof(token),
				now_ms
			);

			if (output == MYCEL_NODE_OK) {
				slot->active = true;
				slot->peer_id = session->remote_peer_id;
				memcpy(slot->token, token, sizeof(token));
				slot->sent_ms = now_ms;
			}
		}
	}

	return output;
}

MycelNodeErr mycelNodeSendFindNode(
	MycelNodePtr node,
	const MycelPeerId* peer_id,
	const MycelPeerId* target_id,
	uint64_t now_ms
) {
	MycelNodeErr output = MYCEL_NODE_ERR_NULL;

	if ((node != nullptr) && (peer_id != nullptr) && (target_id != nullptr)) {
		output = mycelNodeIsOperational(node) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_STATE;

		if ((output == MYCEL_NODE_OK) && mycelPeerIdIsZero(target_id)) {
			output = MYCEL_NODE_ERR_INVALID_ARG;
		}

		MycelSessionPtr session = nullptr;

		if (output == MYCEL_NODE_OK) {
			session = mycelSessionFindByPeerId(&node->sessions, peer_id);
			const bool valid_sess = (session != nullptr) &&
				(session->state == MYCEL_SESSION_ESTABLISHED) &&
				((session->negotiated_caps & (uint32_t)MYCEL_CAP_DHT) != 0U);
			output = valid_sess ? MYCEL_NODE_OK : MYCEL_NODE_ERR_NO_ROUTE;
		}

		uint8_t payload[MYCEL_DHT_FIND_NODE_PAYLOAD_SIZE] = {};
		MycelWireWriter w = {};

		if (output == MYCEL_NODE_OK) {
			const bool encoded = (mycelWireWriterInit(&w, payload, sizeof(payload)) == MYCEL_WIRE_OK) &&
				(mycelDhtEncodeFindNode(&w, target_id) == MYCEL_DHT_OK);
			output = encoded ? MYCEL_NODE_OK : MYCEL_NODE_ERR_DHT;
		}

		if (output == MYCEL_NODE_OK) {
			output = mycelNodeSealAndSend(
				node,
				session,
				MYCEL_FRAME_FIND_NODE,
				(uint8_t)MYCEL_FLAG_DIRECT,
				1U,
				nullptr,
				payload,
				mycelWireWriterLen(&w),
				now_ms
			);
		}
	}

	return output;
}

MycelNodeErr mycelNodeSendDiagReq(
	MycelNodePtr node,
	const MycelPeerId* peer_id,
	const MycelDiagReq* req,
	uint64_t now_ms
) {
	MycelNodeErr output = MYCEL_NODE_ERR_NULL;

	if ((node != nullptr) && (peer_id != nullptr) && (req != nullptr)) {
		output = mycelNodeIsOperational(node) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_STATE;

		MycelSessionPtr session = nullptr;

		if (output == MYCEL_NODE_OK) {
			session = mycelSessionFindByPeerId(&node->sessions, peer_id);
			const bool valid_sess = (session != nullptr) &&
				(session->state == MYCEL_SESSION_ESTABLISHED) &&
				((session->negotiated_caps & (uint32_t)MYCEL_CAP_DIAG) != 0U);
			output = valid_sess ? MYCEL_NODE_OK : MYCEL_NODE_ERR_NO_ROUTE;
		}

		uint8_t payload[MYCEL_DIAG_REQ_WIRE_SIZE] = {};
		MycelWireWriter w = {};

		if (output == MYCEL_NODE_OK) {
			const bool encoded = (mycelWireWriterInit(&w, payload, sizeof(payload)) == MYCEL_WIRE_OK) &&
				(mycelDiagEncodeReq(&w, req) == MYCEL_DIAG_OK);
			output = encoded ? MYCEL_NODE_OK : MYCEL_NODE_ERR_INVALID_ARG;
		}

		if (output == MYCEL_NODE_OK) {
			output = mycelNodeSealAndSend(
				node,
				session,
				MYCEL_FRAME_EXTENDED,
				(uint8_t)MYCEL_FLAG_DIRECT,
				1U,
				nullptr,
				payload,
				mycelWireWriterLen(&w),
				now_ms
			);
		}
	}

	return output;
}

MycelNodeErr mycelNodeSendDiagData(
	MycelNodePtr node,
	const MycelPeerId* peer_id,
	const MycelDiagDataHdr* hdr,
	const uint8_t* payload,
	size_t payload_len,
	uint64_t now_ms
) {
	MycelNodeErr output = MYCEL_NODE_ERR_NULL;
	const bool valid_pt = (payload_len == 0U) || (payload != nullptr);

	if ((node != nullptr) && (peer_id != nullptr) && (hdr != nullptr) && valid_pt) {
		output = mycelNodeIsOperational(node) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_STATE;

		MycelSessionPtr session = nullptr;

		if (output == MYCEL_NODE_OK) {
			session = mycelSessionFindByPeerId(&node->sessions, peer_id);
			const bool valid_sess = (session != nullptr) &&
				(session->state == MYCEL_SESSION_ESTABLISHED) &&
				((session->negotiated_caps & (uint32_t)MYCEL_CAP_DIAG) != 0U);
			output = valid_sess ? MYCEL_NODE_OK : MYCEL_NODE_ERR_NO_ROUTE;
		}

		uint8_t wire_payload[MYCEL_FRAME_SAFE_PAYLOAD_MAX] = {};
		MycelWireWriter w = {};

		if (output == MYCEL_NODE_OK) {
			const bool encoded = (mycelWireWriterInit(&w, wire_payload, sizeof(wire_payload)) == MYCEL_WIRE_OK) &&
				(mycelDiagEncodeData(&w, hdr, payload, payload_len) == MYCEL_DIAG_OK);
			output = encoded ? MYCEL_NODE_OK : MYCEL_NODE_ERR_MSG_TOO_LARGE;
		}

		if (output == MYCEL_NODE_OK) {
			output = mycelNodeSealAndSend(
				node,
				session,
				MYCEL_FRAME_EXTENDED,
				(uint8_t)MYCEL_FLAG_DIRECT,
				1U,
				nullptr,
				wire_payload,
				mycelWireWriterLen(&w),
				now_ms
			);
		}
	}

	return output;
}

MycelNodeErr mycelNodePollIface(
	MycelNodePtr node,
	uint16_t iface_id,
	uint64_t now_ms,
	size_t* out_processed
) {
	MycelNodeErr output = MYCEL_NODE_ERR_NULL;

	if (out_processed != nullptr) {
		*out_processed = 0U;
	}

	if (node != nullptr) {
		output = mycelNodeIsOperational(node) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_STATE;

		MycelNetIfacePtr iface = nullptr;

		if (output == MYCEL_NODE_OK) {
			iface = mycelTransportFindById(&node->transport, iface_id);
			output = (iface != nullptr) ? MYCEL_NODE_OK : MYCEL_NODE_ERR_TRANSPORT;
		}

		if (output == MYCEL_NODE_OK) {
			uint8_t rx_buf[MYCEL_SESSION_MAX_WIRE_FRAME_SIZE] = {};
			uint8_t reply_buf[MYCEL_SESSION_MAX_WIRE_FRAME_SIZE] = {};
			size_t processed = 0U;
			bool stop = false;

			while ((!stop) && (processed < (size_t)MYCEL_NODE_MAX_POLL_BATCH)) {
				size_t rx_len = 0U;
				MycelEndpoint src_ep = {};
				const MycelTransportErr tr_err = mycelTransportRecv(
					iface,
					rx_buf,
					sizeof(rx_buf),
					&rx_len,
					&src_ep
				);

				if (tr_err == MYCEL_TRANSPORT_ERR_WOULD_BLOCK) {
					stop = true;
				} else if (tr_err == MYCEL_TRANSPORT_ERR_BUFFER) {
					node->dropped_frames++;
					processed++;
				} else if (tr_err != MYCEL_TRANSPORT_OK) {
					output = MYCEL_NODE_ERR_TRANSPORT;
					stop = true;
				} else {
					node->rx_bytes += (uint64_t)rx_len;
					processed++;

					MycelSessionRxResult rx_res = {};
					const MycelSessionErr s_err = mycelSessionProcessIncoming(
						&node->sessions,
						&src_ep,
						rx_buf,
						rx_len,
						now_ms,
						reply_buf,
						sizeof(reply_buf),
						&rx_res
					);

					if (s_err != MYCEL_SESSION_OK) {
						node->dropped_frames++;
					} else if (rx_res.action == MYCEL_SESSION_ACTION_SEND_REPLY) {
						const MycelPeerId* reply_peer =
							((rx_res.session != nullptr) &&
								(rx_res.session->state == MYCEL_SESSION_ESTABLISHED))
							? &rx_res.session->remote_peer_id
							: nullptr;
						const MycelNodeErr send_err = mycelNodeSendWire(
							node,
							&src_ep,
							reply_peer,
							reply_buf,
							rx_res.reply_len,
							now_ms
						);

						if ((send_err == MYCEL_NODE_OK) && (reply_peer != nullptr)) {
							mycelNodeRegisterEstablishedPeer(node, rx_res.session, now_ms, true);
						}
					} else if (rx_res.action == MYCEL_SESSION_ACTION_HANDSHAKE_ESTABLISHED) {
						mycelNodeRegisterEstablishedPeer(node, rx_res.session, now_ms, true);
					} else if (rx_res.action == MYCEL_SESSION_ACTION_DELIVER_FRAME) {
						if (rx_res.session != nullptr) {
							mycelNodeRecordRxBurst(node, &rx_res.session->remote_peer_id, rx_len, now_ms);
						}
						mycelNodeHandleDeliveredFrame(node, rx_res.session, &rx_res.frame, now_ms);
					}
				}
			}

			if (out_processed != nullptr) {
				*out_processed = processed;
			}
		}
	}

	return output;
}

void mycelNodeTick(MycelNodePtr node, uint64_t now_ms) {
	if (mycelNodeIsOperational(node)) {
		mycelSessionManagerTick(&node->sessions, now_ms);
		mycelSessionManagerTick(&node->e2e_sessions, now_ms);
		(void)mycelDhtEvictStale(&node->dht, now_ms);

		if (node->diag.session.active) {
			const MycelPeerId diag_peer = node->diag.session.peer_id;
			MycelDiagResult diag_res = {};
			if (mycelDiagTick(&node->diag, now_ms, &diag_res)) {
				MycelSessionPtr sess = mycelSessionFindByPeerId(&node->sessions, &diag_peer);
				if ((sess != nullptr) && (sess->state == MYCEL_SESSION_ESTABLISHED)) {
					mycelNodeSendDiagResultFrame(node, sess, &diag_res, now_ms);
				}
			}
		}

		for (size_t i = 0U; i < (size_t)MYCEL_NODE_MAX_PENDING_E2E; i++) {
			MycelPendingE2ePtr slot = &node->pending_e2e[i];
			if (slot->active &&
				(now_ms >= slot->queued_ms) &&
				((now_ms - slot->queued_ms) >= node->e2e_queue_timeout_ms)) {
				mycelNodeClearPendingE2eSlot(slot);
				node->dropped_frames++;
			}
		}

		for (size_t i = 0U; i < (size_t)MYCEL_NODE_MAX_PENDING_ACKS; i++) {
			MycelPendingAckPtr ack = &node->pending_acks[i];
			if (ack->active &&
				(now_ms >= ack->sent_ms) &&
				((now_ms - ack->sent_ms) >= node->ack_timeout_ms)) {
				const MycelPeerId timed_out_peer = ack->peer_id;
				memset(ack, 0, sizeof(*ack));
				(void)mycelDhtRecordLinkSample(&node->dht, &timed_out_peer, 0U, true, false, 0U, now_ms);
			}
		}

		for (size_t i = 0U; i < (size_t)MYCEL_NODE_MAX_BURST_TRACKERS; i++) {
			MycelBurstTrackerPtr bt = &node->burst_trackers[i];
			if (bt->active &&
				(now_ms >= bt->last_frame_ms) &&
				((now_ms - bt->last_frame_ms) > (uint64_t)MYCEL_NODE_BURST_MAX_GAP_MS)) {
				memset(bt, 0, sizeof(*bt));
			}
		}

		for (size_t i = 0U; i < (size_t)MYCEL_NODE_MAX_PENDING_PINGS; i++) {
			MycelPendingPingPtr ping = &node->pending_pings[i];
			if (ping->active &&
				(now_ms >= ping->sent_ms) &&
				((now_ms - ping->sent_ms) >= node->ping_timeout_ms)) {
				const MycelPeerId timed_out_peer = ping->peer_id;
				bool evicted = false;

				memset(ping, 0, sizeof(*ping));
				(void)mycelDhtRecordLinkSample(&node->dht, &timed_out_peer, 0U, true, false, 0U, now_ms);
				(void)mycelDhtMarkFailed(&node->dht, &timed_out_peer, &evicted);

				if (evicted) {
					(void)mycelNodeDisconnectPeer(node, &timed_out_peer);
				}
			}
		}

		mycelNodeRefreshState(node);
	}
}

#pragma endregion

#pragma region Status and IPC inspection helpers

MycelNodeErr mycelNodeGetStatus(const MycelNode* node, MycelNodeStatusPtr out_status) {
	MycelNodeErr output = MYCEL_NODE_ERR_NULL;

	if (out_status != nullptr) {
		memset(out_status, 0, sizeof(*out_status));
	}

	if ((node != nullptr) && (out_status != nullptr)) {
		uint32_t established = 0U;

		if (node->sessions.sessions != nullptr) {
			for (size_t i = 0U; i < node->sessions.max_sessions; i++) {
				if (node->sessions.sessions[i].state == MYCEL_SESSION_ESTABLISHED) {
					established++;
				}
			}
		}

		memcpy(
			out_status->self_id.bytes,
			node->sessions.local_identity.peer_id.bytes,
			(size_t)MYCEL_PUBLIC_PEER_ID_SIZE
		);
		out_status->state = (int32_t)node->state;
		out_status->active_peers = established;
		out_status->known_routes = (uint32_t)mycelDhtCount(&node->dht);
		out_status->rx_bytes = node->rx_bytes;
		out_status->tx_bytes = node->tx_bytes;
		output = MYCEL_NODE_OK;
	}

	return output;
}

MycelNodeErr mycelNodeExportPeers(
	const MycelNode* node,
	MycelPeerInfoPtr out_peers,
	size_t max_peers,
	size_t* out_count
) {
	MycelNodeErr output = MYCEL_NODE_ERR_NULL;

	if (out_count != nullptr) {
		*out_count = 0U;
	}

	if ((node != nullptr) && (out_count != nullptr) && ((max_peers == 0U) || (out_peers != nullptr))) {
		size_t count = 0U;

		if (node->sessions.sessions != nullptr) {
			for (size_t i = 0U; (i < node->sessions.max_sessions) && (count < max_peers); i++) {
				const MycelSession* sess = &node->sessions.sessions[i];

				if (sess->state == MYCEL_SESSION_ESTABLISHED) {
					char formatted_ep[MYCEL_MAX_ENDPOINT_LEN] = {};
					const MycelDhtEntry* dht_entry = mycelDhtFindExact(&node->dht, &sess->remote_peer_id);
					const uint32_t rtt_ms = (dht_entry != nullptr) ? dht_entry->metrics.rtt_ewma_ms : 0U;

					(void)mycelTransportFormatEndpoint(&sess->remote_endpoint, formatted_ep, sizeof(formatted_ep));

					if (mycelSessionExportPeerInfo(sess, formatted_ep, rtt_ms, &out_peers[count]) == MYCEL_SESSION_OK) {
						count++;
					}
				}
			}
		}

		*out_count = count;
		output = MYCEL_NODE_OK;
	}

	return output;
}

#pragma endregion