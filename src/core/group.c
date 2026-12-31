#include "core/group.h"

#include <string.h>

#pragma region Internal helpers

static bool mycelGroupArchValid(MycelGroupArch arch) {
	return (arch == MYCEL_GROUP_ARCH_SENDER_KEYS) ||
		(arch == MYCEL_GROUP_ARCH_SHARED_KEY) ||
		(arch == MYCEL_GROUP_ARCH_E2E_FANOUT);
}

static bool mycelGroupMaskValid(MycelSenderMaskPolicy policy) {
	return (policy == MYCEL_MASK_NONE) ||
		(policy == MYCEL_MASK_GROUP_ALIAS) ||
		(policy == MYCEL_MASK_EXIT_RELAY);
}

static MycelGroupMemberPtr mycelGroupFindMember(MycelGroupPtr group, const MycelPeerId* peer_id) {
	MycelGroupMemberPtr found = nullptr;

	if ((group != nullptr) && (peer_id != nullptr) && (!mycelPeerIdIsZero(peer_id))) {
		for (size_t i = 0U; (i < (size_t)MYCEL_GROUP_MAX_MEMBERS) && (found == nullptr); i++) {
			if (group->members[i].active && mycelPeerIdEquals(&group->members[i].peer_id, peer_id)) {
				found = &group->members[i];
			}
		}
	}

	return found;
}

static bool mycelGroupMemberReplayCheck(const MycelGroupMember* member, uint64_t seq) {
	bool accepted = false;

	if (member != nullptr) {
		if ((!member->rx_seq_initialized) || (seq > member->rx_max_seq)) {
			accepted = true;
		} else {
			const uint64_t diff = member->rx_max_seq - seq;
			if (diff < (uint64_t)MYCEL_GROUP_REPLAY_WINDOW_SIZE) {
				accepted = (((member->rx_replay_bitmap >> diff) & 1ULL) == 0ULL);
			}
		}
	}

	return accepted;
}

static void mycelGroupMemberReplayAccept(MycelGroupMemberPtr member, uint64_t seq) {
	if (member != nullptr) {
		if (!member->rx_seq_initialized) {
			member->rx_seq_initialized = true;
			member->rx_max_seq = seq;
			member->rx_replay_bitmap = 1ULL;
		} else if (seq > member->rx_max_seq) {
			const uint64_t shift = seq - member->rx_max_seq;
			if (shift >= (uint64_t)MYCEL_GROUP_REPLAY_WINDOW_SIZE) {
				member->rx_replay_bitmap = 1ULL;
			} else {
				member->rx_replay_bitmap = (member->rx_replay_bitmap << shift) | 1ULL;
			}
			member->rx_max_seq = seq;
		} else {
			const uint64_t diff = member->rx_max_seq - seq;
			if (diff < (uint64_t)MYCEL_GROUP_REPLAY_WINDOW_SIZE) {
				member->rx_replay_bitmap |= (1ULL << diff);
			}
		}
	}
}

static MycelGroupErr mycelGroupEncodeHeader(
	const MycelGroupMsgHeader* hdr,
	uint8_t* out_buf,
	size_t out_cap
) {
	MycelGroupErr output = MYCEL_GROUP_ERR_NULL;

	if ((hdr != nullptr) && (out_buf != nullptr)) {
		MycelWireWriter w = {};
		const bool init_ok = (out_cap >= (size_t)MYCEL_GROUP_MSG_HDR_SIZE) &&
			(mycelWireWriterInit(&w, out_buf, out_cap) == MYCEL_WIRE_OK);
		output = init_ok ? MYCEL_GROUP_OK : MYCEL_GROUP_ERR_BUFFER;

		if (output == MYCEL_GROUP_OK) {
			const bool encoded =
				(mycelWireWriteU8(&w, hdr->version) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU8(&w, (uint8_t)hdr->arch) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU8(&w, (uint8_t)hdr->mask_policy) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU8(&w, hdr->flags) == MYCEL_WIRE_OK) &&
				(mycelWireWriteBytes(&w, hdr->group_id.bytes, (size_t)MYCEL_GROUP_ID_SIZE) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU32(&w, hdr->epoch) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU64(&w, hdr->seq_num) == MYCEL_WIRE_OK) &&
				(mycelWireWriteBytes(&w, hdr->nonce_salt, (size_t)MYCEL_CRYPTO_NONCE_SALT_SIZE) == MYCEL_WIRE_OK) &&
				(mycelWireWriteBytes(&w, hdr->attributed_id.bytes, (size_t)MYCEL_PEER_ID_SIZE) == MYCEL_WIRE_OK) &&
				(mycelWireWriterLen(&w) == (size_t)MYCEL_GROUP_MSG_HDR_SIZE);
			output = encoded ? MYCEL_GROUP_OK : MYCEL_GROUP_ERR_WIRE;
		}
	}

	return output;
}

static MycelGroupErr mycelGroupDecodeHeader(
	const uint8_t* wire_buf,
	size_t wire_len,
	MycelGroupMsgHeaderPtr out_hdr
) {
	MycelGroupErr output = MYCEL_GROUP_ERR_NULL;

	if ((wire_buf != nullptr) && (out_hdr != nullptr)) {
		memset(out_hdr, 0, sizeof(*out_hdr));
		MycelWireReader r = {};
		const bool init_ok = (wire_len >= (size_t)MYCEL_GROUP_MSG_HDR_SIZE) &&
			(mycelWireReaderInit(&r, wire_buf, (size_t)MYCEL_GROUP_MSG_HDR_SIZE) == MYCEL_WIRE_OK);
		output = init_ok ? MYCEL_GROUP_OK : MYCEL_GROUP_ERR_WIRE;

		if (output == MYCEL_GROUP_OK) {
			uint8_t raw_arch = 0U;
			uint8_t raw_mask = 0U;
			const bool decoded =
				(mycelWireReadU8(&r, &out_hdr->version) == MYCEL_WIRE_OK) &&
				(mycelWireReadU8(&r, &raw_arch) == MYCEL_WIRE_OK) &&
				(mycelWireReadU8(&r, &raw_mask) == MYCEL_WIRE_OK) &&
				(mycelWireReadU8(&r, &out_hdr->flags) == MYCEL_WIRE_OK) &&
				(mycelWireReadBytes(&r, out_hdr->group_id.bytes, (size_t)MYCEL_GROUP_ID_SIZE) == MYCEL_WIRE_OK) &&
				(mycelWireReadU32(&r, &out_hdr->epoch) == MYCEL_WIRE_OK) &&
				(mycelWireReadU64(&r, &out_hdr->seq_num) == MYCEL_WIRE_OK) &&
				(mycelWireReadBytes(&r, out_hdr->nonce_salt, (size_t)MYCEL_CRYPTO_NONCE_SALT_SIZE) == MYCEL_WIRE_OK) &&
				(mycelWireReadBytes(&r, out_hdr->attributed_id.bytes, (size_t)MYCEL_PEER_ID_SIZE) == MYCEL_WIRE_OK);

			if (decoded &&
				(out_hdr->version == (uint8_t)MYCEL_GROUP_WIRE_VERSION) &&
				mycelGroupArchValid((MycelGroupArch)raw_arch) &&
				mycelGroupMaskValid((MycelSenderMaskPolicy)raw_mask)) {
				out_hdr->arch = (MycelGroupArch)raw_arch;
				out_hdr->mask_policy = (MycelSenderMaskPolicy)raw_mask;
			} else {
				memset(out_hdr, 0, sizeof(*out_hdr));
				output = MYCEL_GROUP_ERR_WIRE;
			}
		}
	}

	return output;
}

#pragma endregion

#pragma region Group lifecycle, membership and rotation API

bool mycelGroupIdIsZero(const MycelGroupId* group_id) {
	bool is_zero = true;

	if (group_id != nullptr) {
		uint8_t acc = 0U;
		for (size_t i = 0U; i < (size_t)MYCEL_GROUP_ID_SIZE; i++) {
			acc |= group_id->bytes[i];
		}
		is_zero = (acc == 0U);
	}

	return is_zero;
}

bool mycelGroupIdEquals(const MycelGroupId* a, const MycelGroupId* b) {
	bool equal = false;

	if ((a != nullptr) && (b != nullptr)) {
		uint8_t diff = 0U;
		for (size_t i = 0U; i < (size_t)MYCEL_GROUP_ID_SIZE; i++) {
			diff |= (uint8_t)(a->bytes[i] ^ b->bytes[i]);
		}
		equal = (diff == 0U);
	}

	return equal;
}

MycelGroupErr mycelGroupInit(MycelGroupPtr group, const MycelGroupConfig* cfg) {
	MycelGroupErr output = MYCEL_GROUP_ERR_NULL;

	if ((group != nullptr) && (cfg != nullptr)) {
		memset(group, 0, sizeof(*group));

		const bool valid_cfg = mycelGroupArchValid(cfg->arch) &&
			mycelGroupMaskValid(cfg->mask_policy) &&
			(!mycelPeerIdIsZero(&cfg->local_peer_id)) &&
			((cfg->mask_policy != MYCEL_MASK_EXIT_RELAY) || (!mycelPeerIdIsZero(&cfg->coordinator_id)));
		output = valid_cfg ? MYCEL_GROUP_OK : MYCEL_GROUP_ERR_INVALID_ARG;

		if (output == MYCEL_GROUP_OK) {
			if (mycelGroupIdIsZero(&cfg->group_id)) {
				const MycelCryptoErr r_err = mycelCryptoRandomBytes(group->group_id.bytes, (size_t)MYCEL_GROUP_ID_SIZE);
				output = (r_err == MYCEL_CRYPTO_OK) ? MYCEL_GROUP_OK : MYCEL_GROUP_ERR_CRYPTO;
			} else {
				group->group_id = cfg->group_id;
			}
		}

		if (output == MYCEL_GROUP_OK) {
			const MycelCryptoErr s_err = mycelCryptoRandomBytes(group->local_tx_salt, sizeof(group->local_tx_salt));
			output = (s_err == MYCEL_CRYPTO_OK) ? MYCEL_GROUP_OK : MYCEL_GROUP_ERR_CRYPTO;
		}

		if ((output == MYCEL_GROUP_OK) && (cfg->arch == MYCEL_GROUP_ARCH_SHARED_KEY)) {
			const MycelCryptoErr k_err = mycelCryptoRandomBytes(group->shared_key, sizeof(group->shared_key));
			output = (k_err == MYCEL_CRYPTO_OK) ? MYCEL_GROUP_OK : MYCEL_GROUP_ERR_CRYPTO;
		}

		if ((output == MYCEL_GROUP_OK) && (cfg->arch == MYCEL_GROUP_ARCH_SENDER_KEYS)) {
			const MycelCryptoErr k_err = mycelCryptoRandomBytes(group->local_sender_key, sizeof(group->local_sender_key));
			output = (k_err == MYCEL_CRYPTO_OK) ? MYCEL_GROUP_OK : MYCEL_GROUP_ERR_CRYPTO;
		}

		if (output == MYCEL_GROUP_OK) {
			group->arch = cfg->arch;
			group->mask_policy = cfg->mask_policy;
			group->local_peer_id = cfg->local_peer_id;
			group->coordinator_id = cfg->coordinator_id;
			group->epoch = 1U;
			group->local_tx_seq = 0ULL;
			group->initialized = true;
		} else {
			mycelGroupDestroy(group);
		}
	}

	return output;
}

void mycelGroupDestroy(MycelGroupPtr group) {
	if (group != nullptr) {
		mycelCryptoSecureZero(group, sizeof(*group));
	}
}

MycelGroupErr mycelGroupAddMember(
	MycelGroupPtr group,
	const MycelPeerId* peer_id,
	const uint8_t* sender_key_opt
) {
	MycelGroupErr output = MYCEL_GROUP_ERR_NULL;

	if ((group != nullptr) && (peer_id != nullptr)) {
		const bool valid = group->initialized &&
			(!mycelPeerIdIsZero(peer_id)) &&
			(!mycelPeerIdEquals(peer_id, &group->local_peer_id));
		output = valid ? MYCEL_GROUP_OK : MYCEL_GROUP_ERR_INVALID_ARG;

		if ((output == MYCEL_GROUP_OK) && (mycelGroupFindMember(group, peer_id) != nullptr)) {
			output = MYCEL_GROUP_ERR_EXISTS;
		}

		MycelGroupMemberPtr slot = nullptr;
		if (output == MYCEL_GROUP_OK) {
			for (size_t i = 0U; (i < (size_t)MYCEL_GROUP_MAX_MEMBERS) && (slot == nullptr); i++) {
				if (!group->members[i].active) {
					slot = &group->members[i];
				}
			}
			output = (slot != nullptr) ? MYCEL_GROUP_OK : MYCEL_GROUP_ERR_FULL;
		}

		if (output == MYCEL_GROUP_OK) {
			memset(slot, 0, sizeof(*slot));
			slot->active = true;
			slot->peer_id = *peer_id;
			if (sender_key_opt != nullptr) {
				memcpy(slot->sender_key, sender_key_opt, (size_t)MYCEL_CRYPTO_AEAD_KEY_SIZE);
				slot->has_sender_key = true;
			}
			group->member_count++;
		}
	}

	return output;
}

MycelGroupErr mycelGroupRemoveMember(MycelGroupPtr group, const MycelPeerId* peer_id) {
	MycelGroupErr output = MYCEL_GROUP_ERR_NULL;

	if ((group != nullptr) && (peer_id != nullptr)) {
		MycelGroupMemberPtr member = group->initialized ? mycelGroupFindMember(group, peer_id) : nullptr;
		if (!group->initialized) {
			output = MYCEL_GROUP_ERR_INVALID_ARG;
		} else if (member == nullptr) {
			output = MYCEL_GROUP_ERR_NOT_FOUND;
		} else {
			mycelCryptoSecureZero(member, sizeof(*member));
			if (group->member_count > 0U) {
				group->member_count--;
			}
			output = MYCEL_GROUP_OK;
		}
	}

	return output;
}

MycelGroupErr mycelGroupSetMemberSenderKey(
	MycelGroupPtr group,
	const MycelPeerId* peer_id,
	const uint8_t* sender_key
) {
	MycelGroupErr output = MYCEL_GROUP_ERR_NULL;

	if ((group != nullptr) && (peer_id != nullptr) && (sender_key != nullptr)) {
		MycelGroupMemberPtr member = group->initialized ? mycelGroupFindMember(group, peer_id) : nullptr;
		if (!group->initialized) {
			output = MYCEL_GROUP_ERR_INVALID_ARG;
		} else if (member == nullptr) {
			output = MYCEL_GROUP_ERR_NOT_FOUND;
		} else {
			memcpy(member->sender_key, sender_key, (size_t)MYCEL_CRYPTO_AEAD_KEY_SIZE);
			member->has_sender_key = true;
			member->rx_seq_initialized = false;
			member->rx_max_seq = 0ULL;
			member->rx_replay_bitmap = 0ULL;
			output = MYCEL_GROUP_OK;
		}
	}

	return output;
}

MycelGroupErr mycelGroupRotateEpoch(MycelGroupPtr group, const uint8_t* next_key_opt) {
	MycelGroupErr output = MYCEL_GROUP_ERR_NULL;

	if (group != nullptr) {
		output = (group->initialized && (group->epoch < UINT32_MAX))
			? MYCEL_GROUP_OK
			: MYCEL_GROUP_ERR_INVALID_ARG;

		uint8_t next_salt[MYCEL_CRYPTO_NONCE_SALT_SIZE] = {};
		uint8_t next_key[MYCEL_CRYPTO_AEAD_KEY_SIZE] = {};

		if (output == MYCEL_GROUP_OK) {
			const MycelCryptoErr s_err = mycelCryptoRandomBytes(next_salt, sizeof(next_salt));
			output = (s_err == MYCEL_CRYPTO_OK) ? MYCEL_GROUP_OK : MYCEL_GROUP_ERR_CRYPTO;
		}

		if ((output == MYCEL_GROUP_OK) && (group->arch != MYCEL_GROUP_ARCH_E2E_FANOUT)) {
			if (next_key_opt != nullptr) {
				memcpy(next_key, next_key_opt, sizeof(next_key));
			} else {
				const MycelCryptoErr k_err = mycelCryptoRandomBytes(next_key, sizeof(next_key));
				output = (k_err == MYCEL_CRYPTO_OK) ? MYCEL_GROUP_OK : MYCEL_GROUP_ERR_CRYPTO;
			}
		}

		if (output == MYCEL_GROUP_OK) {
			group->epoch++;
			group->local_tx_seq = 0ULL;
			memcpy(group->local_tx_salt, next_salt, sizeof(group->local_tx_salt));

			if (group->arch == MYCEL_GROUP_ARCH_SHARED_KEY) {
				mycelCryptoSecureZero(group->shared_key, sizeof(group->shared_key));
				memcpy(group->shared_key, next_key, sizeof(group->shared_key));
			} else if (group->arch == MYCEL_GROUP_ARCH_SENDER_KEYS) {
				mycelCryptoSecureZero(group->local_sender_key, sizeof(group->local_sender_key));
				memcpy(group->local_sender_key, next_key, sizeof(group->local_sender_key));
			}

			for (size_t i = 0U; i < (size_t)MYCEL_GROUP_MAX_MEMBERS; i++) {
				if (group->members[i].active) {
					group->members[i].rx_seq_initialized = false;
					group->members[i].rx_max_seq = 0ULL;
					group->members[i].rx_replay_bitmap = 0ULL;
				}
			}
		}

		mycelCryptoSecureZero(next_key, sizeof(next_key));
		mycelCryptoSecureZero(next_salt, sizeof(next_salt));
	}

	return output;
}

MycelGroupErr mycelGroupCollectFanoutTargets(
	const MycelGroup* group,
	MycelPeerIdPtr out_targets,
	size_t max_targets,
	size_t* out_count
) {
	MycelGroupErr output = MYCEL_GROUP_ERR_NULL;

	if (out_count != nullptr) {
		*out_count = 0U;
	}

	if ((group != nullptr) && (out_count != nullptr) && ((max_targets == 0U) || (out_targets != nullptr))) {
		output = group->initialized ? MYCEL_GROUP_OK : MYCEL_GROUP_ERR_INVALID_ARG;

		if (output == MYCEL_GROUP_OK) {
			const bool route_via_coordinator = (!mycelPeerIdIsZero(&group->coordinator_id)) &&
				(!mycelPeerIdEquals(&group->coordinator_id, &group->local_peer_id));

			if (route_via_coordinator) {
				if (max_targets >= 1U) {
					out_targets[0] = group->coordinator_id;
					*out_count = 1U;
				} else {
					output = MYCEL_GROUP_ERR_BUFFER;
				}
			} else {
				size_t count = 0U;
				for (size_t i = 0U; (i < (size_t)MYCEL_GROUP_MAX_MEMBERS) && (output == MYCEL_GROUP_OK); i++) {
					if (group->members[i].active) {
						if (count < max_targets) {
							out_targets[count] = group->members[i].peer_id;
							count++;
						} else {
							output = MYCEL_GROUP_ERR_BUFFER;
						}
					}
				}
				if (output == MYCEL_GROUP_OK) {
					*out_count = count;
				}
			}
		}
	}

	return output;
}

#pragma endregion

#pragma region Group envelope protection API

MycelGroupErr mycelGroupSealMessage(
	MycelGroupPtr group,
	const uint8_t* plaintext,
	size_t plaintext_len,
	uint8_t* out_wire,
	size_t out_cap,
	size_t* out_written
) {
	MycelGroupErr output = MYCEL_GROUP_ERR_NULL;
	const bool valid_pt = (plaintext_len == 0U) || (plaintext != nullptr);

	if (out_written != nullptr) {
		*out_written = 0U;
	}

	if ((group != nullptr) && (out_wire != nullptr) && (out_written != nullptr) && valid_pt) {
		const bool can_seal = group->initialized && (group->arch != MYCEL_GROUP_ARCH_E2E_FANOUT);
		output = can_seal ? MYCEL_GROUP_OK : MYCEL_GROUP_ERR_INVALID_ARG;

		const size_t total_len = (size_t)MYCEL_GROUP_MSG_HDR_SIZE + plaintext_len + (size_t)MYCEL_AUTH_TAG_SIZE;

		if ((output == MYCEL_GROUP_OK) &&
			((plaintext_len > (size_t)MYCEL_GROUP_MAX_PAYLOAD_SIZE) || (total_len > out_cap))) {
			output = MYCEL_GROUP_ERR_BUFFER;
		}

		MycelGroupMsgHeader hdr = {};
		if (output == MYCEL_GROUP_OK) {
			hdr.version = (uint8_t)MYCEL_GROUP_WIRE_VERSION;
			hdr.arch = group->arch;
			hdr.mask_policy = group->mask_policy;
			hdr.flags = 0U;
			hdr.group_id = group->group_id;
			hdr.epoch = group->epoch;
			hdr.seq_num = group->local_tx_seq;
			memcpy(hdr.nonce_salt, group->local_tx_salt, sizeof(hdr.nonce_salt));

			if (group->mask_policy == MYCEL_MASK_NONE) {
				hdr.attributed_id = group->local_peer_id;
			} else if (group->mask_policy == MYCEL_MASK_GROUP_ALIAS) {
				memcpy(hdr.attributed_id.bytes, group->group_id.bytes, (size_t)MYCEL_PEER_ID_SIZE);
			} else {
				hdr.attributed_id = group->coordinator_id;
			}

			output = mycelGroupEncodeHeader(&hdr, out_wire, out_cap);
		}

		uint8_t nonce[MYCEL_CRYPTO_AEAD_NONCE_SIZE] = {};
		if (output == MYCEL_GROUP_OK) {
			const MycelCryptoErr n_err = mycelCryptoBuildNonce(hdr.nonce_salt, hdr.seq_num, nonce);
			output = (n_err == MYCEL_CRYPTO_OK) ? MYCEL_GROUP_OK : MYCEL_GROUP_ERR_CRYPTO;
		}

		if (output == MYCEL_GROUP_OK) {
			const uint8_t* key = (group->arch == MYCEL_GROUP_ARCH_SHARED_KEY)
				? group->shared_key
				: group->local_sender_key;
			uint8_t* ct_dst = (plaintext_len > 0U) ? (out_wire + (size_t)MYCEL_GROUP_MSG_HDR_SIZE) : nullptr;
			uint8_t* tag_dst = out_wire + (size_t)MYCEL_GROUP_MSG_HDR_SIZE + plaintext_len;

			const MycelCryptoErr s_err = mycelCryptoSeal(
				key,
				nonce,
				out_wire,
				(size_t)MYCEL_GROUP_MSG_HDR_SIZE,
				plaintext,
				plaintext_len,
				ct_dst,
				tag_dst
			);
			output = (s_err == MYCEL_CRYPTO_OK) ? MYCEL_GROUP_OK : MYCEL_GROUP_ERR_CRYPTO;
		}

		if (output == MYCEL_GROUP_OK) {
			group->local_tx_seq++;
			*out_written = total_len;
		}

		mycelCryptoSecureZero(nonce, sizeof(nonce));
	}

	return output;
}

MycelGroupErr mycelGroupOpenMessage(
	MycelGroupPtr group,
	const MycelPeerId* sender_hint_opt,
	const uint8_t* wire_buf,
	size_t wire_len,
	MycelGroupMsgHeaderPtr out_hdr,
	uint8_t* out_plaintext,
	size_t out_cap,
	size_t* out_plaintext_len
) {
	MycelGroupErr output = MYCEL_GROUP_ERR_NULL;

	if (out_plaintext_len != nullptr) {
		*out_plaintext_len = 0U;
	}

	if ((group != nullptr) && (wire_buf != nullptr) && (out_hdr != nullptr) && (out_plaintext_len != nullptr)) {
		const size_t min_wire = (size_t)MYCEL_GROUP_MSG_HDR_SIZE + (size_t)MYCEL_AUTH_TAG_SIZE;
		const bool valid = group->initialized && (group->arch != MYCEL_GROUP_ARCH_E2E_FANOUT);
		output = valid ? MYCEL_GROUP_OK : MYCEL_GROUP_ERR_INVALID_ARG;

		if ((output == MYCEL_GROUP_OK) && (wire_len < min_wire)) {
			output = MYCEL_GROUP_ERR_WIRE;
		}

		if (output == MYCEL_GROUP_OK) {
			output = mycelGroupDecodeHeader(wire_buf, wire_len, out_hdr);
		}

		if (output == MYCEL_GROUP_OK) {
			const bool hdr_match = mycelGroupIdEquals(&out_hdr->group_id, &group->group_id) &&
				(out_hdr->arch == group->arch) &&
				(out_hdr->epoch == group->epoch);
			output = hdr_match ? MYCEL_GROUP_OK : MYCEL_GROUP_ERR_AUTH;
		}

		const size_t ct_len = (output == MYCEL_GROUP_OK) ? (wire_len - min_wire) : 0U;

		if ((output == MYCEL_GROUP_OK) && (ct_len > 0U) && ((out_plaintext == nullptr) || (ct_len > out_cap))) {
			output = MYCEL_GROUP_ERR_BUFFER;
		}

		MycelGroupMemberPtr member = nullptr;
		const uint8_t* dec_key = nullptr;

		if (output == MYCEL_GROUP_OK) {
			const MycelPeerId* lookup_id = (sender_hint_opt != nullptr)
				? sender_hint_opt
				: ((out_hdr->mask_policy == MYCEL_MASK_NONE) ? &out_hdr->attributed_id : nullptr);

			if (lookup_id != nullptr) {
				member = mycelGroupFindMember(group, lookup_id);
			}

			if (group->arch == MYCEL_GROUP_ARCH_SENDER_KEYS) {
				if ((member != nullptr) && member->has_sender_key) {
					dec_key = member->sender_key;
				} else {
					output = MYCEL_GROUP_ERR_NOT_FOUND;
				}
			} else {
				dec_key = group->shared_key;
			}
		}

		if ((output == MYCEL_GROUP_OK) && (member != nullptr)) {
			output = mycelGroupMemberReplayCheck(member, out_hdr->seq_num)
				? MYCEL_GROUP_OK
				: MYCEL_GROUP_ERR_REPLAY;
		}

		uint8_t nonce[MYCEL_CRYPTO_AEAD_NONCE_SIZE] = {};
		if (output == MYCEL_GROUP_OK) {
			const MycelCryptoErr n_err = mycelCryptoBuildNonce(out_hdr->nonce_salt, out_hdr->seq_num, nonce);
			output = (n_err == MYCEL_CRYPTO_OK) ? MYCEL_GROUP_OK : MYCEL_GROUP_ERR_CRYPTO;
		}

		if (output == MYCEL_GROUP_OK) {
			const uint8_t* ct_src = (ct_len > 0U) ? (wire_buf + (size_t)MYCEL_GROUP_MSG_HDR_SIZE) : nullptr;
			const uint8_t* tag_src = wire_buf + (size_t)MYCEL_GROUP_MSG_HDR_SIZE + ct_len;
			const MycelCryptoErr o_err = mycelCryptoOpen(
				dec_key,
				nonce,
				wire_buf,
				(size_t)MYCEL_GROUP_MSG_HDR_SIZE,
				ct_src,
				ct_len,
				tag_src,
				out_plaintext
			);

			if (o_err == MYCEL_CRYPTO_ERR_AUTH_TAG) {
				output = MYCEL_GROUP_ERR_AUTH;
			} else if (o_err != MYCEL_CRYPTO_OK) {
				output = MYCEL_GROUP_ERR_CRYPTO;
			}
		}

		if (output == MYCEL_GROUP_OK) {
			if (member != nullptr) {
				mycelGroupMemberReplayAccept(member, out_hdr->seq_num);
			}
			*out_plaintext_len = ct_len;
		} else {
			memset(out_hdr, 0, sizeof(*out_hdr));
		}

		mycelCryptoSecureZero(nonce, sizeof(nonce));
	}

	return output;
}

#pragma endregion