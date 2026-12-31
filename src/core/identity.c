#include "core/identity.h"

#include <stdlib.h>
#include <string.h>

#pragma region Internal constants and helpers

typedef enum mycel_identity_domain : size_t {
	MYCEL_IDENTITY_DOMAIN_LEN = 16U
} MycelIdentityDomain;

static const uint8_t MYCEL_DELEG_DOMAIN[MYCEL_IDENTITY_DOMAIN_LEN] = {
	'm', 'y', 'c', 'e', 'l', '-', 'v', '1', '-', 'k', 'e', 'y', '-', 'd', 'e', 'l'
};

static MycelIdentityErr mycelIdentitySerializeSignedBody(
	const MycelKeyDelegation* deleg,
	uint8_t* out_buf,
	size_t out_cap
) {
	MycelIdentityErr output = MYCEL_IDENTITY_ERR_NULL;

	if ((deleg != nullptr) && (out_buf != nullptr)) {
		MycelWireWriter w = {};
		const bool init_ok = (out_cap >= (size_t)MYCEL_IDENTITY_DELEG_SIGNED_SIZE) &&
			(mycelWireWriterInit(&w, out_buf, out_cap) == MYCEL_WIRE_OK);
		output = init_ok ? MYCEL_IDENTITY_OK : MYCEL_IDENTITY_ERR_WIRE;

		if (output == MYCEL_IDENTITY_OK) {
			const bool encoded =
				(mycelWireWriteU8(&w, deleg->version) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU8(&w, deleg->flags) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU64(&w, deleg->seq_num) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU64(&w, deleg->valid_from_sec) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU64(&w, deleg->valid_until_sec) == MYCEL_WIRE_OK) &&
				(mycelWireWriteU32(&w, deleg->grace_sec) == MYCEL_WIRE_OK) &&
				(mycelWireWriteBytes(&w, deleg->root_pub_key, (size_t)MYCEL_CRYPTO_DSA_PUBKEY_SIZE) == MYCEL_WIRE_OK) &&
				(mycelWireWriteBytes(&w, deleg->op_pub_key, (size_t)MYCEL_CRYPTO_DSA_PUBKEY_SIZE) == MYCEL_WIRE_OK) &&
				(mycelWireWriterLen(&w) == (size_t)MYCEL_IDENTITY_DELEG_SIGNED_SIZE);
			output = encoded ? MYCEL_IDENTITY_OK : MYCEL_IDENTITY_ERR_WIRE;
		}
	}

	return output;
}

static MycelPeerIdentityRecordPtr mycelIdentityCacheFindSlot(
	MycelIdentityCachePtr cache,
	const MycelPeerId* peer_id
) {
	MycelPeerIdentityRecordPtr found = nullptr;

	if ((cache != nullptr) && (cache->records != nullptr) && (peer_id != nullptr)) {
		for (size_t i = 0U; (i < cache->capacity) && (found == nullptr); i++) {
			if (cache->records[i].active && mycelPeerIdEquals(&cache->records[i].peer_id, peer_id)) {
				found = &cache->records[i];
			}
		}
	}

	return found;
}

static MycelPeerIdentityRecordPtr mycelIdentityCacheAllocSlot(MycelIdentityCachePtr cache) {
	MycelPeerIdentityRecordPtr slot = nullptr;

	if ((cache != nullptr) && (cache->records != nullptr)) {
		for (size_t i = 0U; (i < cache->capacity) && (slot == nullptr); i++) {
			if (!cache->records[i].active) {
				slot = &cache->records[i];
			}
		}
	}

	return slot;
}

#pragma endregion

#pragma region Local identity lifecycle and rotation API

MycelIdentityErr mycelIdentityGenerateLocal(
	MycelLocalIdentityPtr out_id,
	uint64_t now_sec,
	uint64_t ttl_sec,
	uint32_t grace_sec
) {
	MycelIdentityErr output = MYCEL_IDENTITY_ERR_NULL;

	if (out_id != nullptr) {
		memset(out_id, 0, sizeof(*out_id));
		output = ((ttl_sec > 0ULL) && (now_sec <= (UINT64_MAX - ttl_sec)))
			? MYCEL_IDENTITY_OK
			: MYCEL_IDENTITY_ERR_INVALID_ARG;

		if (output == MYCEL_IDENTITY_OK) {
			const MycelCryptoErr r_err = mycelCryptoIdentityGenerate(&out_id->root_kp);
			output = (r_err == MYCEL_CRYPTO_OK) ? MYCEL_IDENTITY_OK : MYCEL_IDENTITY_ERR_CRYPTO;
		}

		if (output == MYCEL_IDENTITY_OK) {
			const MycelCryptoErr o_err = mycelCryptoIdentityGenerate(&out_id->op_kp);
			output = (o_err == MYCEL_CRYPTO_OK) ? MYCEL_IDENTITY_OK : MYCEL_IDENTITY_ERR_CRYPTO;
		}

		if (output == MYCEL_IDENTITY_OK) {
			const uint32_t eff_grace = (grace_sec > 0U) ? grace_sec : (uint32_t)MYCEL_IDENTITY_DEFAULT_GRACE_SEC;
			output = mycelIdentitySignDelegation(
				&out_id->root_kp,
				out_id->op_kp.pub_key,
				1ULL,
				now_sec,
				now_sec + ttl_sec,
				eff_grace,
				(uint8_t)MYCEL_DELEG_FLAG_NONE,
				&out_id->active_deleg
			);
		}

		if (output != MYCEL_IDENTITY_OK) {
			mycelIdentityDestroyLocal(out_id);
		}
	}

	return output;
}

MycelIdentityErr mycelIdentityRotateOperationalKey(
	MycelLocalIdentityPtr local_id,
	uint64_t now_sec,
	uint64_t ttl_sec,
	uint32_t grace_sec,
	uint8_t flags
) {
	MycelIdentityErr output = MYCEL_IDENTITY_ERR_NULL;

	if (local_id != nullptr) {
		const bool valid_args = (ttl_sec > 0ULL) &&
			(now_sec <= (UINT64_MAX - ttl_sec)) &&
			(local_id->active_deleg.seq_num < UINT64_MAX) &&
			(!mycelPeerIdIsZero(&local_id->root_kp.peer_id));
		output = valid_args ? MYCEL_IDENTITY_OK : MYCEL_IDENTITY_ERR_INVALID_ARG;

		MycelIdentityKeyPair next_op = {};
		MycelKeyDelegation next_deleg = {};

		if (output == MYCEL_IDENTITY_OK) {
			const MycelCryptoErr g_err = mycelCryptoIdentityGenerate(&next_op);
			output = (g_err == MYCEL_CRYPTO_OK) ? MYCEL_IDENTITY_OK : MYCEL_IDENTITY_ERR_CRYPTO;
		}

		if (output == MYCEL_IDENTITY_OK) {
			const uint32_t eff_grace = ((flags & (uint8_t)MYCEL_DELEG_FLAG_EMERGENCY_REVOKE) != 0U)
				? 0U
				: ((grace_sec > 0U) ? grace_sec : (uint32_t)MYCEL_IDENTITY_DEFAULT_GRACE_SEC);
			output = mycelIdentitySignDelegation(
				&local_id->root_kp,
				next_op.pub_key,
				local_id->active_deleg.seq_num + 1ULL,
				now_sec,
				now_sec + ttl_sec,
				eff_grace,
				flags,
				&next_deleg
			);
		}

		if (output == MYCEL_IDENTITY_OK) {
			mycelCryptoSecureZero(&local_id->op_kp, sizeof(local_id->op_kp));
			local_id->op_kp = next_op;
			local_id->active_deleg = next_deleg;
		}

		mycelCryptoSecureZero(&next_op, sizeof(next_op));
		mycelCryptoSecureZero(&next_deleg, sizeof(next_deleg));
	}

	return output;
}

void mycelIdentityDestroyLocal(MycelLocalIdentityPtr local_id) {
	if (local_id != nullptr) {
		mycelCryptoSecureZero(local_id, sizeof(*local_id));
	}
}

#pragma endregion

#pragma region Delegation signing, verification and wire codecs

MycelIdentityErr mycelIdentitySignDelegation(
	const MycelIdentityKeyPair* root_kp,
	const uint8_t* op_pub_key,
	uint64_t seq_num,
	uint64_t valid_from_sec,
	uint64_t valid_until_sec,
	uint32_t grace_sec,
	uint8_t flags,
	MycelKeyDelegationPtr out_deleg
) {
	MycelIdentityErr output = MYCEL_IDENTITY_ERR_NULL;

	if ((root_kp != nullptr) && (op_pub_key != nullptr) && (out_deleg != nullptr)) {
		memset(out_deleg, 0, sizeof(*out_deleg));
		const bool valid_args = (seq_num > 0ULL) && (valid_until_sec > valid_from_sec);
		output = valid_args ? MYCEL_IDENTITY_OK : MYCEL_IDENTITY_ERR_INVALID_ARG;

		if (output == MYCEL_IDENTITY_OK) {
			out_deleg->version = (uint8_t)MYCEL_IDENTITY_DELEG_VERSION;
			out_deleg->flags = flags;
			out_deleg->seq_num = seq_num;
			out_deleg->valid_from_sec = valid_from_sec;
			out_deleg->valid_until_sec = valid_until_sec;
			out_deleg->grace_sec = grace_sec;
			memcpy(out_deleg->root_pub_key, root_kp->pub_key, (size_t)MYCEL_CRYPTO_DSA_PUBKEY_SIZE);
			memcpy(out_deleg->op_pub_key, op_pub_key, (size_t)MYCEL_CRYPTO_DSA_PUBKEY_SIZE);

			uint8_t sign_input[(size_t)MYCEL_IDENTITY_DOMAIN_LEN + (size_t)MYCEL_IDENTITY_DELEG_SIGNED_SIZE] = {};
			memcpy(sign_input, MYCEL_DELEG_DOMAIN, (size_t)MYCEL_IDENTITY_DOMAIN_LEN);

			output = mycelIdentitySerializeSignedBody(
				out_deleg,
				&sign_input[MYCEL_IDENTITY_DOMAIN_LEN],
				(size_t)MYCEL_IDENTITY_DELEG_SIGNED_SIZE
			);

			if (output == MYCEL_IDENTITY_OK) {
				const MycelCryptoErr s_err = mycelCryptoIdentitySign(
					root_kp,
					sign_input,
					sizeof(sign_input),
					out_deleg->root_sig
				);
				output = (s_err == MYCEL_CRYPTO_OK) ? MYCEL_IDENTITY_OK : MYCEL_IDENTITY_ERR_CRYPTO;
			}

			mycelCryptoSecureZero(sign_input, sizeof(sign_input));
		}

		if (output != MYCEL_IDENTITY_OK) {
			mycelCryptoSecureZero(out_deleg, sizeof(*out_deleg));
		}
	}

	return output;
}

MycelIdentityErr mycelIdentityVerifyDelegation(
	const MycelKeyDelegation* deleg,
	uint64_t now_sec,
	MycelPeerIdPtr out_peer_id
) {
	MycelIdentityErr output = MYCEL_IDENTITY_ERR_NULL;

	if (out_peer_id != nullptr) {
		memset(out_peer_id, 0, sizeof(*out_peer_id));
	}

	if ((deleg != nullptr) && (out_peer_id != nullptr)) {
		if ((deleg->version != (uint8_t)MYCEL_IDENTITY_DELEG_VERSION) || (deleg->seq_num == 0ULL)) {
			output = MYCEL_IDENTITY_ERR_VERIFY;
		} else if ((deleg->valid_until_sec <= deleg->valid_from_sec) ||
			(now_sec < deleg->valid_from_sec) ||
			(now_sec >= deleg->valid_until_sec)) {
			output = MYCEL_IDENTITY_ERR_EXPIRED;
		} else {
			uint8_t sign_input[(size_t)MYCEL_IDENTITY_DOMAIN_LEN + (size_t)MYCEL_IDENTITY_DELEG_SIGNED_SIZE] = {};
			memcpy(sign_input, MYCEL_DELEG_DOMAIN, (size_t)MYCEL_IDENTITY_DOMAIN_LEN);

			output = mycelIdentitySerializeSignedBody(
				deleg,
				&sign_input[MYCEL_IDENTITY_DOMAIN_LEN],
				(size_t)MYCEL_IDENTITY_DELEG_SIGNED_SIZE
			);

			if (output == MYCEL_IDENTITY_OK) {
				const MycelCryptoErr v_err = mycelCryptoIdentityVerify(
					deleg->root_pub_key,
					sign_input,
					sizeof(sign_input),
					deleg->root_sig
				);
				if (v_err == MYCEL_CRYPTO_ERR_VERIFY) {
					output = MYCEL_IDENTITY_ERR_VERIFY;
				} else if (v_err != MYCEL_CRYPTO_OK) {
					output = MYCEL_IDENTITY_ERR_CRYPTO;
				}
			}

			if (output == MYCEL_IDENTITY_OK) {
				const MycelCryptoErr p_err = mycelCryptoDerivePeerId(deleg->root_pub_key, out_peer_id);
				output = (p_err == MYCEL_CRYPTO_OK) ? MYCEL_IDENTITY_OK : MYCEL_IDENTITY_ERR_CRYPTO;
			}

			mycelCryptoSecureZero(sign_input, sizeof(sign_input));
		}
	}

	return output;
}

MycelIdentityErr mycelIdentityEncodeDelegation(MycelWireWriterPtr w, const MycelKeyDelegation* deleg) {
	MycelIdentityErr output = MYCEL_IDENTITY_ERR_NULL;

	if ((w != nullptr) && (deleg != nullptr)) {
		const bool encoded =
			(mycelWireWriteU8(w, deleg->version) == MYCEL_WIRE_OK) &&
			(mycelWireWriteU8(w, deleg->flags) == MYCEL_WIRE_OK) &&
			(mycelWireWriteU64(w, deleg->seq_num) == MYCEL_WIRE_OK) &&
			(mycelWireWriteU64(w, deleg->valid_from_sec) == MYCEL_WIRE_OK) &&
			(mycelWireWriteU64(w, deleg->valid_until_sec) == MYCEL_WIRE_OK) &&
			(mycelWireWriteU32(w, deleg->grace_sec) == MYCEL_WIRE_OK) &&
			(mycelWireWriteBytes(w, deleg->root_pub_key, (size_t)MYCEL_CRYPTO_DSA_PUBKEY_SIZE) == MYCEL_WIRE_OK) &&
			(mycelWireWriteBytes(w, deleg->op_pub_key, (size_t)MYCEL_CRYPTO_DSA_PUBKEY_SIZE) == MYCEL_WIRE_OK) &&
			(mycelWireWriteBytes(w, deleg->root_sig, (size_t)MYCEL_CRYPTO_DSA_SIG_SIZE) == MYCEL_WIRE_OK);
		output = encoded ? MYCEL_IDENTITY_OK : MYCEL_IDENTITY_ERR_WIRE;
	}

	return output;
}

MycelIdentityErr mycelIdentityDecodeDelegation(MycelWireReaderPtr r, MycelKeyDelegationPtr out_deleg) {
	MycelIdentityErr output = MYCEL_IDENTITY_ERR_NULL;

	if ((r != nullptr) && (out_deleg != nullptr)) {
		memset(out_deleg, 0, sizeof(*out_deleg));
		const bool decoded =
			(mycelWireReadU8(r, &out_deleg->version) == MYCEL_WIRE_OK) &&
			(mycelWireReadU8(r, &out_deleg->flags) == MYCEL_WIRE_OK) &&
			(mycelWireReadU64(r, &out_deleg->seq_num) == MYCEL_WIRE_OK) &&
			(mycelWireReadU64(r, &out_deleg->valid_from_sec) == MYCEL_WIRE_OK) &&
			(mycelWireReadU64(r, &out_deleg->valid_until_sec) == MYCEL_WIRE_OK) &&
			(mycelWireReadU32(r, &out_deleg->grace_sec) == MYCEL_WIRE_OK) &&
			(mycelWireReadBytes(r, out_deleg->root_pub_key, (size_t)MYCEL_CRYPTO_DSA_PUBKEY_SIZE) == MYCEL_WIRE_OK) &&
			(mycelWireReadBytes(r, out_deleg->op_pub_key, (size_t)MYCEL_CRYPTO_DSA_PUBKEY_SIZE) == MYCEL_WIRE_OK) &&
			(mycelWireReadBytes(r, out_deleg->root_sig, (size_t)MYCEL_CRYPTO_DSA_SIG_SIZE) == MYCEL_WIRE_OK);
		output = decoded ? MYCEL_IDENTITY_OK : MYCEL_IDENTITY_ERR_WIRE;

		if (output != MYCEL_IDENTITY_OK) {
			memset(out_deleg, 0, sizeof(*out_deleg));
		}
	}

	return output;
}

#pragma endregion

#pragma region Anti-rollback cache API

MycelIdentityErr mycelIdentityCacheInit(MycelIdentityCachePtr cache, size_t capacity) {
	MycelIdentityErr output = MYCEL_IDENTITY_ERR_NULL;

	if (cache != nullptr) {
		memset(cache, 0, sizeof(*cache));
		const size_t cap = (capacity > 0U) ? capacity : (size_t)MYCEL_IDENTITY_DEFAULT_CACHE_CAP;
		cache->records = (MycelPeerIdentityRecordPtr)calloc(cap, sizeof(MycelPeerIdentityRecord));
		if (cache->records != nullptr) {
			cache->capacity = cap;
			output = MYCEL_IDENTITY_OK;
		} else {
			output = MYCEL_IDENTITY_ERR_NOMEM;
		}
	}

	return output;
}

void mycelIdentityCacheDestroy(MycelIdentityCachePtr cache) {
	if (cache != nullptr) {
		if (cache->records != nullptr) {
			mycelCryptoSecureZero(cache->records, cache->capacity * sizeof(MycelPeerIdentityRecord));
			free(cache->records);
		}
		memset(cache, 0, sizeof(*cache));
	}
}

MycelIdentityErr mycelIdentityCacheVerifyAndUpdate(
	MycelIdentityCachePtr cache,
	const MycelKeyDelegation* deleg,
	uint64_t now_sec,
	MycelPeerIdPtr out_peer_id
) {
	MycelIdentityErr output = MYCEL_IDENTITY_ERR_NULL;

	if ((cache != nullptr) && (cache->records != nullptr) && (deleg != nullptr) && (out_peer_id != nullptr)) {
		MycelPeerId derived_id = {};
		output = mycelIdentityVerifyDelegation(deleg, now_sec, &derived_id);

		if (output == MYCEL_IDENTITY_OK) {
			MycelPeerIdentityRecordPtr rec = mycelIdentityCacheFindSlot(cache, &derived_id);

			if (rec == nullptr) {
				rec = mycelIdentityCacheAllocSlot(cache);
				if (rec != nullptr) {
					rec->active = true;
					rec->peer_id = derived_id;
					rec->highest_seq = deleg->seq_num;
					rec->valid_until_sec = deleg->valid_until_sec;
					memcpy(rec->active_op_pub_key, deleg->op_pub_key, (size_t)MYCEL_CRYPTO_DSA_PUBKEY_SIZE);
					rec->has_prev_key = false;
					rec->prev_grace_until_sec = 0ULL;
					cache->active_count++;
					*out_peer_id = derived_id;
				} else {
					output = MYCEL_IDENTITY_ERR_CACHE_FULL;
				}
			} else if (deleg->seq_num < rec->highest_seq) {
				output = MYCEL_IDENTITY_ERR_ROLLBACK;
			} else if (deleg->seq_num == rec->highest_seq) {
				if (memcmp(rec->active_op_pub_key, deleg->op_pub_key, (size_t)MYCEL_CRYPTO_DSA_PUBKEY_SIZE) == 0) {
					*out_peer_id = derived_id;
				} else {
					output = MYCEL_IDENTITY_ERR_ROLLBACK;
				}
			} else {
				const bool emergency = ((deleg->flags & (uint8_t)MYCEL_DELEG_FLAG_EMERGENCY_REVOKE) != 0U);
				if ((!emergency) && (deleg->grace_sec > 0U)) {
					memcpy(rec->prev_op_pub_key, rec->active_op_pub_key, (size_t)MYCEL_CRYPTO_DSA_PUBKEY_SIZE);
					rec->has_prev_key = true;
					rec->prev_grace_until_sec = (now_sec <= (UINT64_MAX - (uint64_t)deleg->grace_sec))
						? (now_sec + (uint64_t)deleg->grace_sec)
						: UINT64_MAX;
				} else {
					rec->has_prev_key = false;
					rec->prev_grace_until_sec = 0ULL;
					mycelCryptoSecureZero(rec->prev_op_pub_key, sizeof(rec->prev_op_pub_key));
				}

				rec->highest_seq = deleg->seq_num;
				rec->valid_until_sec = deleg->valid_until_sec;
				memcpy(rec->active_op_pub_key, deleg->op_pub_key, (size_t)MYCEL_CRYPTO_DSA_PUBKEY_SIZE);
				*out_peer_id = derived_id;
			}
		}
	}

	return output;
}

bool mycelIdentityCacheIsKeyAuthorized(
	const MycelIdentityCache* cache,
	const MycelPeerId* peer_id,
	const uint8_t* op_pub_key,
	uint64_t now_sec
) {
	bool authorized = false;

	if ((cache != nullptr) && (cache->records != nullptr) && (peer_id != nullptr) && (op_pub_key != nullptr)) {
		for (size_t i = 0U; (i < cache->capacity) && (!authorized); i++) {
			const MycelPeerIdentityRecord* rec = &cache->records[i];
			if (rec->active && mycelPeerIdEquals(&rec->peer_id, peer_id)) {
				if ((now_sec < rec->valid_until_sec) &&
					(memcmp(rec->active_op_pub_key, op_pub_key, (size_t)MYCEL_CRYPTO_DSA_PUBKEY_SIZE) == 0)) {
					authorized = true;
				} else if (rec->has_prev_key &&
					(now_sec < rec->prev_grace_until_sec) &&
					(memcmp(rec->prev_op_pub_key, op_pub_key, (size_t)MYCEL_CRYPTO_DSA_PUBKEY_SIZE) == 0)) {
					authorized = true;
				}
			}
		}
	}

	return authorized;
}

#pragma endregion