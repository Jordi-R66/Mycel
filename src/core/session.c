#include "core/session.h"

#include <stdlib.h>
#include <string.h>

#pragma region Internal layout constants

typedef enum mycel_hs_offset : size_t {
	MYCEL_HS_DOMAIN_LEN = 16U,

	MYCEL_COOKIE_OFF_TOKEN = 0U,
	MYCEL_COOKIE_OFF_NONCE = (size_t)MYCEL_CRYPTO_COOKIE_SIZE,

	MYCEL_HS_INIT_OFF_CAPS = 0U,
	MYCEL_HS_INIT_OFF_NONCE = 4U,
	MYCEL_HS_INIT_OFF_COOKIE = 4U + (size_t)MYCEL_CRYPTO_HASH_SIZE,
	MYCEL_HS_INIT_OFF_DSA_PUB = 4U + (size_t)MYCEL_CRYPTO_HASH_SIZE + (size_t)MYCEL_CRYPTO_COOKIE_SIZE,
	MYCEL_HS_INIT_OFF_KEM_PUB = 4U + (size_t)MYCEL_CRYPTO_HASH_SIZE + (size_t)MYCEL_CRYPTO_COOKIE_SIZE + (size_t)MYCEL_CRYPTO_DSA_PUBKEY_SIZE,
	MYCEL_HS_INIT_SIGNED_LEN = 4U + (size_t)MYCEL_CRYPTO_HASH_SIZE + (size_t)MYCEL_CRYPTO_COOKIE_SIZE + (size_t)MYCEL_CRYPTO_DSA_PUBKEY_SIZE + (size_t)MYCEL_CRYPTO_KEM_PUBKEY_SIZE,
	MYCEL_HS_INIT_OFF_SIG = MYCEL_HS_INIT_SIGNED_LEN,

	MYCEL_HS_INIT_DELEG_OFF_DELEG = MYCEL_HS_INIT_OFF_DSA_PUB,
	MYCEL_HS_INIT_DELEG_OFF_KEM_PUB = MYCEL_HS_INIT_OFF_DSA_PUB + (size_t)MYCEL_IDENTITY_DELEG_WIRE_SIZE,
	MYCEL_HS_INIT_DELEG_SIGNED_LEN = MYCEL_HS_INIT_OFF_DSA_PUB + (size_t)MYCEL_IDENTITY_DELEG_WIRE_SIZE + (size_t)MYCEL_CRYPTO_KEM_PUBKEY_SIZE,
	MYCEL_HS_INIT_DELEG_OFF_SIG = MYCEL_HS_INIT_DELEG_SIGNED_LEN,

	MYCEL_HS_RESP_OFF_CAPS = 0U,
	MYCEL_HS_RESP_OFF_NONCE = 4U,
	MYCEL_HS_RESP_OFF_DSA_PUB = 4U + (size_t)MYCEL_CRYPTO_HASH_SIZE,
	MYCEL_HS_RESP_OFF_KEM_CT = 4U + (size_t)MYCEL_CRYPTO_HASH_SIZE + (size_t)MYCEL_CRYPTO_DSA_PUBKEY_SIZE,
	MYCEL_HS_RESP_SIGNED_LEN = 4U + (size_t)MYCEL_CRYPTO_HASH_SIZE + (size_t)MYCEL_CRYPTO_DSA_PUBKEY_SIZE + (size_t)MYCEL_CRYPTO_KEM_CT_SIZE,
	MYCEL_HS_RESP_OFF_SIG = MYCEL_HS_RESP_SIGNED_LEN,

	MYCEL_HS_RESP_DELEG_OFF_DELEG = MYCEL_HS_RESP_OFF_DSA_PUB,
	MYCEL_HS_RESP_DELEG_OFF_KEM_CT = MYCEL_HS_RESP_OFF_DSA_PUB + (size_t)MYCEL_IDENTITY_DELEG_WIRE_SIZE,
	MYCEL_HS_RESP_DELEG_SIGNED_LEN = MYCEL_HS_RESP_OFF_DSA_PUB + (size_t)MYCEL_IDENTITY_DELEG_WIRE_SIZE + (size_t)MYCEL_CRYPTO_KEM_CT_SIZE,
	MYCEL_HS_RESP_DELEG_OFF_SIG = MYCEL_HS_RESP_DELEG_SIGNED_LEN
} MycelHsOffset;

static_assert(
	(MYCEL_COOKIE_OFF_NONCE + (size_t)MYCEL_CRYPTO_HASH_SIZE) == (size_t)MYCEL_SESSION_COOKIE_PAYLOAD_SIZE,
	"Cookie payload size mismatch"
);
static_assert(
	(MYCEL_HS_INIT_OFF_SIG + (size_t)MYCEL_CRYPTO_DSA_SIG_SIZE) == (size_t)MYCEL_SESSION_HS_INIT_PAYLOAD_SIZE,
	"Handshake init payload size mismatch"
);
static_assert(
	(MYCEL_HS_RESP_OFF_SIG + (size_t)MYCEL_CRYPTO_DSA_SIG_SIZE) == (size_t)MYCEL_SESSION_HS_RESP_PAYLOAD_SIZE,
	"Handshake resp payload size mismatch"
);
static_assert(
	(MYCEL_HS_INIT_DELEG_OFF_SIG + (size_t)MYCEL_CRYPTO_DSA_SIG_SIZE) == (size_t)MYCEL_SESSION_HS_INIT_DELEG_PAYLOAD_SIZE,
	"Delegated handshake init payload size mismatch"
);
static_assert(
	(MYCEL_HS_RESP_DELEG_OFF_SIG + (size_t)MYCEL_CRYPTO_DSA_SIG_SIZE) == (size_t)MYCEL_SESSION_HS_RESP_DELEG_PAYLOAD_SIZE,
	"Delegated handshake resp payload size mismatch"
);
static_assert(
	(size_t)MYCEL_PEER_ID_SIZE == (size_t)MYCEL_PUBLIC_PEER_ID_SIZE,
	"Peer ID ABI size mismatch"
);

static const uint8_t MYCEL_HS_INIT_DOMAIN[MYCEL_HS_DOMAIN_LEN] = {
	'm', 'y', 'c', 'e', 'l', '-', 'v', '1', '-', 'h', 's', '-', 'i', 'n', 'i', 't'
};

static const uint8_t MYCEL_HS_RESP_DOMAIN[MYCEL_HS_DOMAIN_LEN] = {
	'm', 'y', 'c', 'e', 'l', '-', 'v', '1', '-', 'h', 's', '-', 'r', 'e', 's', 'p'
};

#pragma endregion

#pragma region Internal helpers

static inline void mycelSessionWriteU32Be(uint8_t* dst, uint32_t value) {
	dst[0] = (uint8_t)((value >> 24U) & 0xFFU);
	dst[1] = (uint8_t)((value >> 16U) & 0xFFU);
	dst[2] = (uint8_t)((value >> 8U) & 0xFFU);
	dst[3] = (uint8_t)(value & 0xFFU);
}

static inline uint32_t mycelSessionReadU32Be(const uint8_t* src) {
	return ((uint32_t)src[0] << 24U) |
		((uint32_t)src[1] << 16U) |
		((uint32_t)src[2] << 8U) |
		(uint32_t)src[3];
}

static MycelSessionPtr mycelSessionAllocSlot(MycelSessionManagerPtr mgr) {
	MycelSessionPtr slot = nullptr;

	if ((mgr != nullptr) && (mgr->sessions != nullptr)) {
		for (size_t i = 0U; (i < mgr->max_sessions) && (slot == nullptr); i++) {
			if (mgr->sessions[i].state == MYCEL_SESSION_CLOSED) {
				slot = &mgr->sessions[i];
			}
		}
	}

	return slot;
}

static bool mycelSessionReplayCheck(const MycelSession* session, uint64_t seq) {
	bool accepted = false;

	if (session != nullptr) {
		if ((!session->rx_seq_initialized) || (seq > session->rx_max_seq)) {
			accepted = true;
		} else {
			const uint64_t diff = session->rx_max_seq - seq;
			if (diff < (uint64_t)MYCEL_SESSION_REPLAY_WINDOW_SIZE) {
				accepted = (((session->rx_replay_bitmap >> diff) & 1ULL) == 0ULL);
			}
		}
	}

	return accepted;
}

static void mycelSessionReplayAccept(MycelSessionPtr session, uint64_t seq) {
	if (session != nullptr) {
		if (!session->rx_seq_initialized) {
			session->rx_seq_initialized = true;
			session->rx_max_seq = seq;
			session->rx_replay_bitmap = 1ULL;
		} else if (seq > session->rx_max_seq) {
			const uint64_t shift = seq - session->rx_max_seq;
			if (shift >= (uint64_t)MYCEL_SESSION_REPLAY_WINDOW_SIZE) {
				session->rx_replay_bitmap = 1ULL;
			} else {
				session->rx_replay_bitmap = (session->rx_replay_bitmap << shift) | 1ULL;
			}
			session->rx_max_seq = seq;
		} else {
			const uint64_t diff = session->rx_max_seq - seq;
			if (diff < (uint64_t)MYCEL_SESSION_REPLAY_WINDOW_SIZE) {
				session->rx_replay_bitmap |= (1ULL << diff);
			}
		}
	}
}

static MycelSessionErr mycelSessionVerifyRemoteIdentity(
	MycelSessionManagerPtr mgr,
	bool is_delegated,
	const uint8_t* id_bytes,
	uint64_t now_ms,
	MycelPeerIdPtr out_peer_id,
	uint8_t* out_op_dsa_pub
) {
	MycelSessionErr output = MYCEL_SESSION_ERR_NULL;

	if ((mgr != nullptr) && (id_bytes != nullptr) && (out_peer_id != nullptr) && (out_op_dsa_pub != nullptr)) {
		if (is_delegated) {
			MycelWireReader r = {};
			MycelKeyDelegation deleg = {};
			const bool decoded =
				(mycelWireReaderInit(&r, id_bytes, (size_t)MYCEL_IDENTITY_DELEG_WIRE_SIZE) == MYCEL_WIRE_OK) &&
				(mycelIdentityDecodeDelegation(&r, &deleg) == MYCEL_IDENTITY_OK);
			output = decoded ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_FRAME;

			if (output == MYCEL_SESSION_OK) {
				const MycelIdentityErr v_err = mycelIdentityCacheVerifyAndUpdate(
					&mgr->identity_cache,
					&deleg,
					now_ms / 1000ULL,
					out_peer_id
				);
				if (v_err == MYCEL_IDENTITY_OK) {
					memcpy(out_op_dsa_pub, deleg.op_pub_key, (size_t)MYCEL_CRYPTO_DSA_PUBKEY_SIZE);
				} else if ((v_err == MYCEL_IDENTITY_ERR_VERIFY) ||
					(v_err == MYCEL_IDENTITY_ERR_EXPIRED) ||
					(v_err == MYCEL_IDENTITY_ERR_ROLLBACK)) {
					output = MYCEL_SESSION_ERR_AUTH;
				} else {
					output = MYCEL_SESSION_ERR_CRYPTO;
				}
			}
		} else {
			const MycelCryptoErr pid_err = mycelCryptoDerivePeerId(id_bytes, out_peer_id);
			output = (pid_err == MYCEL_CRYPTO_OK) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_CRYPTO;
			if (output == MYCEL_SESSION_OK) {
				memcpy(out_op_dsa_pub, id_bytes, (size_t)MYCEL_CRYPTO_DSA_PUBKEY_SIZE);
			}
		}
	}

	return output;
}

static MycelSessionErr mycelSessionEncodeHandshakeInit(
	const MycelSessionManager* mgr,
	MycelSessionPtr session,
	uint8_t* out_wire_buf,
	size_t out_cap,
	size_t* out_written
) {
	MycelSessionErr output = MYCEL_SESSION_ERR_NULL;

	if (out_written != nullptr) {
		*out_written = 0U;
	}

	if ((mgr != nullptr) && (session != nullptr) && (out_wire_buf != nullptr) && (out_written != nullptr)) {
		uint8_t payload[MYCEL_SESSION_HS_INIT_DELEG_PAYLOAD_SIZE] = { 0 };
		uint8_t sign_input[(size_t)MYCEL_HS_DOMAIN_LEN + (size_t)MYCEL_HS_INIT_DELEG_SIGNED_LEN] = { 0 };
		uint8_t init_hash[MYCEL_CRYPTO_HASH_SIZE] = { 0 };

		const bool use_deleg = mgr->has_delegation;
		const size_t payload_len = use_deleg
			? (size_t)MYCEL_SESSION_HS_INIT_DELEG_PAYLOAD_SIZE
			: (size_t)MYCEL_SESSION_HS_INIT_PAYLOAD_SIZE;
		const size_t signed_len = use_deleg
			? (size_t)MYCEL_HS_INIT_DELEG_SIGNED_LEN
			: (size_t)MYCEL_HS_INIT_SIGNED_LEN;
		const size_t kem_off = use_deleg
			? (size_t)MYCEL_HS_INIT_DELEG_OFF_KEM_PUB
			: (size_t)MYCEL_HS_INIT_OFF_KEM_PUB;
		const size_t sig_off = use_deleg
			? (size_t)MYCEL_HS_INIT_DELEG_OFF_SIG
			: (size_t)MYCEL_HS_INIT_OFF_SIG;
		const MycelIdentityKeyPair* sign_kp = use_deleg ? &mgr->op_identity : &mgr->local_identity;

		mycelSessionWriteU32Be(&payload[MYCEL_HS_INIT_OFF_CAPS], session->offered_caps);
		memcpy(&payload[MYCEL_HS_INIT_OFF_NONCE], session->local_nonce, (size_t)MYCEL_CRYPTO_HASH_SIZE);
		memcpy(&payload[MYCEL_HS_INIT_OFF_COOKIE], session->cookie, (size_t)MYCEL_CRYPTO_COOKIE_SIZE);

		output = MYCEL_SESSION_OK;

		if (use_deleg) {
			MycelWireWriter dw = {};
			const bool encoded =
				(mycelWireWriterInit(&dw, &payload[MYCEL_HS_INIT_DELEG_OFF_DELEG], (size_t)MYCEL_IDENTITY_DELEG_WIRE_SIZE) == MYCEL_WIRE_OK) &&
				(mycelIdentityEncodeDelegation(&dw, &mgr->local_delegation) == MYCEL_IDENTITY_OK);
			output = encoded ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_FRAME;
		} else {
			memcpy(&payload[MYCEL_HS_INIT_OFF_DSA_PUB], mgr->local_identity.pub_key, (size_t)MYCEL_CRYPTO_DSA_PUBKEY_SIZE);
		}

		if (output == MYCEL_SESSION_OK) {
			memcpy(&payload[kem_off], session->ephemeral_kem.pub_key, (size_t)MYCEL_CRYPTO_KEM_PUBKEY_SIZE);
			memcpy(sign_input, MYCEL_HS_INIT_DOMAIN, (size_t)MYCEL_HS_DOMAIN_LEN);
			memcpy(&sign_input[MYCEL_HS_DOMAIN_LEN], payload, signed_len);

			const MycelCryptoErr sig_err = mycelCryptoIdentitySign(
				sign_kp,
				sign_input,
				(size_t)MYCEL_HS_DOMAIN_LEN + signed_len,
				&payload[sig_off]
			);
			output = (sig_err == MYCEL_CRYPTO_OK) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_CRYPTO;
		}

		if (output == MYCEL_SESSION_OK) {
			const MycelCryptoErr hash_err = mycelCryptoHash(payload, payload_len, init_hash);
			output = (hash_err == MYCEL_CRYPTO_OK) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_CRYPTO;
		}

		if (output == MYCEL_SESSION_OK) {
			const size_t required = mycelFrameWireSize((uint8_t)MYCEL_FLAG_DIRECT, (uint16_t)payload_len);
			output = ((required > 0U) && (required <= out_cap)) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_BUFFER;
		}

		if (output == MYCEL_SESSION_OK) {
			const MycelFrame frame = {
				.header = {
					.version = (uint8_t)MYCEL_PROTO_VERSION,
					.type = MYCEL_FRAME_HANDSHAKE_INIT,
					.flags = (uint8_t)MYCEL_FLAG_DIRECT,
					.ttl = 1U,
					.payload_len = (uint16_t)payload_len,
					.seq_num = 0U,
					.addresses = {},
					.pow_nonce = 0ULL
				},
				.payload = payload,
				.auth_tag = { 0 }
			};
			const MycelFrameErr f_err = mycelFrameEncode(&frame, out_wire_buf, out_cap, out_written);
			output = (f_err == MYCEL_FRAME_OK) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_FRAME;
		}

		if (output == MYCEL_SESSION_OK) {
			memcpy(session->init_transcript_hash, init_hash, sizeof(session->init_transcript_hash));
		}

		mycelCryptoSecureZero(sign_input, sizeof(sign_input));
		mycelCryptoSecureZero(init_hash, sizeof(init_hash));
		mycelCryptoSecureZero(payload, sizeof(payload));
	}

	return output;
}

static MycelSessionErr mycelSessionHandleHandshakeInit(
	MycelSessionManagerPtr mgr,
	const MycelEndpoint* remote,
	const uint8_t* payload,
	bool is_delegated,
	uint64_t now_ms,
	uint8_t* out_reply_buf,
	size_t reply_cap,
	MycelSessionRxResultPtr out_result
) {
	MycelSessionErr output = MYCEL_SESSION_ERR_NULL;

	if ((mgr != nullptr) && (remote != nullptr) && (payload != nullptr) && (out_result != nullptr)) {
		const size_t init_payload_len = is_delegated
			? (size_t)MYCEL_SESSION_HS_INIT_DELEG_PAYLOAD_SIZE
			: (size_t)MYCEL_SESSION_HS_INIT_PAYLOAD_SIZE;
		const size_t init_signed_len = is_delegated
			? (size_t)MYCEL_HS_INIT_DELEG_SIGNED_LEN
			: (size_t)MYCEL_HS_INIT_SIGNED_LEN;
		const uint32_t offered_caps = mycelSessionReadU32Be(&payload[MYCEL_HS_INIT_OFF_CAPS]);
		const uint8_t* client_nonce = &payload[MYCEL_HS_INIT_OFF_NONCE];
		const uint8_t* received_cookie = &payload[MYCEL_HS_INIT_OFF_COOKIE];
		const uint8_t* remote_id_bytes = &payload[MYCEL_HS_INIT_OFF_DSA_PUB];
		const uint8_t* remote_kem_pub = is_delegated
			? &payload[MYCEL_HS_INIT_DELEG_OFF_KEM_PUB]
			: &payload[MYCEL_HS_INIT_OFF_KEM_PUB];
		const uint8_t* remote_sig = is_delegated
			? &payload[MYCEL_HS_INIT_DELEG_OFF_SIG]
			: &payload[MYCEL_HS_INIT_OFF_SIG];

		const MycelCryptoErr cookie_err = mycelCryptoCookieVerify(
			&mgr->cookie_secret,
			remote->addr_hash,
			received_cookie
		);

		if (cookie_err == MYCEL_CRYPTO_ERR_AUTH_TAG) {
			uint8_t cookie_payload[MYCEL_SESSION_COOKIE_PAYLOAD_SIZE] = { 0 };
			const size_t required = mycelFrameWireSize((uint8_t)MYCEL_FLAG_DIRECT, (uint16_t)sizeof(cookie_payload));

			output = ((out_reply_buf != nullptr) && (required > 0U) && (required <= reply_cap))
				? MYCEL_SESSION_OK
				: MYCEL_SESSION_ERR_BUFFER;

			if (output == MYCEL_SESSION_OK) {
				const MycelCryptoErr gen_err = mycelCryptoCookieCompute(
					&mgr->cookie_secret,
					mgr->cookie_secret.epoch,
					remote->addr_hash,
					&cookie_payload[MYCEL_COOKIE_OFF_TOKEN]
				);
				output = (gen_err == MYCEL_CRYPTO_OK) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_CRYPTO;
			}

			if (output == MYCEL_SESSION_OK) {
				memcpy(&cookie_payload[MYCEL_COOKIE_OFF_NONCE], client_nonce, (size_t)MYCEL_CRYPTO_HASH_SIZE);

				const MycelFrame reply_frame = {
					.header = {
						.version = (uint8_t)MYCEL_PROTO_VERSION,
						.type = MYCEL_FRAME_COOKIE,
						.flags = (uint8_t)MYCEL_FLAG_DIRECT,
						.ttl = 1U,
						.payload_len = (uint16_t)sizeof(cookie_payload),
						.seq_num = 0U,
						.addresses = {},
						.pow_nonce = 0ULL
					},
					.payload = cookie_payload,
					.auth_tag = { 0 }
				};
				size_t written = 0U;
				const MycelFrameErr f_err = mycelFrameEncode(&reply_frame, out_reply_buf, reply_cap, &written);
				output = (f_err == MYCEL_FRAME_OK) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_FRAME;

				if (output == MYCEL_SESSION_OK) {
					out_result->action = MYCEL_SESSION_ACTION_SEND_REPLY;
					out_result->session = nullptr;
					out_result->reply_len = written;
				}
			}

			mycelCryptoSecureZero(cookie_payload, sizeof(cookie_payload));
		} else if (cookie_err != MYCEL_CRYPTO_OK) {
			output = MYCEL_SESSION_ERR_CRYPTO;
		} else {
			MycelPeerId remote_peer_id = { 0 };
			uint8_t remote_dsa_pub[MYCEL_CRYPTO_DSA_PUBKEY_SIZE] = { 0 };
			uint8_t init_sign_input[(size_t)MYCEL_HS_DOMAIN_LEN + (size_t)MYCEL_HS_INIT_DELEG_SIGNED_LEN] = { 0 };
			uint8_t init_hash[MYCEL_CRYPTO_HASH_SIZE] = { 0 };
			uint8_t shared_secret[MYCEL_CRYPTO_KEM_SECRET_SIZE] = { 0 };
			uint8_t resp_payload[MYCEL_SESSION_HS_RESP_DELEG_PAYLOAD_SIZE] = { 0 };
			uint8_t resp_sign_input[(size_t)MYCEL_HS_DOMAIN_LEN + (size_t)MYCEL_CRYPTO_HASH_SIZE + (size_t)MYCEL_HS_RESP_DELEG_SIGNED_LEN] = { 0 };
			uint8_t transcript_input[(size_t)MYCEL_CRYPTO_HASH_SIZE + (size_t)MYCEL_SESSION_HS_RESP_DELEG_PAYLOAD_SIZE] = { 0 };
			uint8_t transcript_hash[MYCEL_CRYPTO_HASH_SIZE] = { 0 };
			MycelSessionKeys derived_keys = { 0 };
			const uint32_t selected_caps = mgr->local_caps & offered_caps;
			const bool resp_deleg = mgr->has_delegation;
			const size_t resp_payload_len = resp_deleg
				? (size_t)MYCEL_SESSION_HS_RESP_DELEG_PAYLOAD_SIZE
				: (size_t)MYCEL_SESSION_HS_RESP_PAYLOAD_SIZE;
			const size_t resp_signed_len = resp_deleg
				? (size_t)MYCEL_HS_RESP_DELEG_SIGNED_LEN
				: (size_t)MYCEL_HS_RESP_SIGNED_LEN;
			const size_t resp_kem_off = resp_deleg
				? (size_t)MYCEL_HS_RESP_DELEG_OFF_KEM_CT
				: (size_t)MYCEL_HS_RESP_OFF_KEM_CT;
			const size_t resp_sig_off = resp_deleg
				? (size_t)MYCEL_HS_RESP_DELEG_OFF_SIG
				: (size_t)MYCEL_HS_RESP_OFF_SIG;
			const MycelIdentityKeyPair* resp_sign_kp = resp_deleg ? &mgr->op_identity : &mgr->local_identity;
			size_t written = 0U;

			output = mycelSessionVerifyRemoteIdentity(
				mgr,
				is_delegated,
				remote_id_bytes,
				now_ms,
				&remote_peer_id,
				remote_dsa_pub
			);

			if ((output == MYCEL_SESSION_OK) && mycelPeerIdEquals(&remote_peer_id, &mgr->local_identity.peer_id)) {
				output = MYCEL_SESSION_ERR_SELF_PEER;
			}

			if (output == MYCEL_SESSION_OK) {
				memcpy(init_sign_input, MYCEL_HS_INIT_DOMAIN, (size_t)MYCEL_HS_DOMAIN_LEN);
				memcpy(&init_sign_input[MYCEL_HS_DOMAIN_LEN], payload, init_signed_len);

				const MycelCryptoErr ver_err = mycelCryptoIdentityVerify(
					remote_dsa_pub,
					init_sign_input,
					(size_t)MYCEL_HS_DOMAIN_LEN + init_signed_len,
					remote_sig
				);
				if (ver_err == MYCEL_CRYPTO_ERR_VERIFY) {
					output = MYCEL_SESSION_ERR_AUTH;
				} else if (ver_err != MYCEL_CRYPTO_OK) {
					output = MYCEL_SESSION_ERR_CRYPTO;
				}
			}

			if (output == MYCEL_SESSION_OK) {
				const size_t required = mycelFrameWireSize((uint8_t)MYCEL_FLAG_DIRECT, (uint16_t)resp_payload_len);
				output = ((out_reply_buf != nullptr) && (required > 0U) && (required <= reply_cap))
					? MYCEL_SESSION_OK
					: MYCEL_SESSION_ERR_BUFFER;
			}

			if (output == MYCEL_SESSION_OK) {
				const MycelCryptoErr h_err = mycelCryptoHash(payload, init_payload_len, init_hash);
				output = (h_err == MYCEL_CRYPTO_OK) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_CRYPTO;
			}

			if (output == MYCEL_SESSION_OK) {
				const MycelCryptoErr rng_err = mycelCryptoRandomBytes(
					&resp_payload[MYCEL_HS_RESP_OFF_NONCE],
					(size_t)MYCEL_CRYPTO_HASH_SIZE
				);
				output = (rng_err == MYCEL_CRYPTO_OK) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_CRYPTO;
			}

			if (output == MYCEL_SESSION_OK) {
				const MycelCryptoErr kem_err = mycelCryptoKemEncapsulate(
					remote_kem_pub,
					&resp_payload[resp_kem_off],
					shared_secret
				);
				output = (kem_err == MYCEL_CRYPTO_OK) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_CRYPTO;
			}

			if (output == MYCEL_SESSION_OK) {
				mycelSessionWriteU32Be(&resp_payload[MYCEL_HS_RESP_OFF_CAPS], selected_caps);
				if (resp_deleg) {
					MycelWireWriter dw = {};
					const bool encoded =
						(mycelWireWriterInit(&dw, &resp_payload[MYCEL_HS_RESP_DELEG_OFF_DELEG], (size_t)MYCEL_IDENTITY_DELEG_WIRE_SIZE) == MYCEL_WIRE_OK) &&
						(mycelIdentityEncodeDelegation(&dw, &mgr->local_delegation) == MYCEL_IDENTITY_OK);
					output = encoded ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_FRAME;
				} else {
					memcpy(&resp_payload[MYCEL_HS_RESP_OFF_DSA_PUB], mgr->local_identity.pub_key, (size_t)MYCEL_CRYPTO_DSA_PUBKEY_SIZE);
				}
			}

			if (output == MYCEL_SESSION_OK) {
				memcpy(resp_sign_input, MYCEL_HS_RESP_DOMAIN, (size_t)MYCEL_HS_DOMAIN_LEN);
				memcpy(&resp_sign_input[MYCEL_HS_DOMAIN_LEN], init_hash, (size_t)MYCEL_CRYPTO_HASH_SIZE);
				memcpy(
					&resp_sign_input[(size_t)MYCEL_HS_DOMAIN_LEN + (size_t)MYCEL_CRYPTO_HASH_SIZE],
					resp_payload,
					resp_signed_len
				);

				const MycelCryptoErr sig_err = mycelCryptoIdentitySign(
					resp_sign_kp,
					resp_sign_input,
					(size_t)MYCEL_HS_DOMAIN_LEN + (size_t)MYCEL_CRYPTO_HASH_SIZE + resp_signed_len,
					&resp_payload[resp_sig_off]
				);
				output = (sig_err == MYCEL_CRYPTO_OK) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_CRYPTO;
			}

			if (output == MYCEL_SESSION_OK) {
				memcpy(transcript_input, init_hash, (size_t)MYCEL_CRYPTO_HASH_SIZE);
				memcpy(&transcript_input[MYCEL_CRYPTO_HASH_SIZE], resp_payload, resp_payload_len);

				const MycelCryptoErr th_err = mycelCryptoHash(
					transcript_input,
					(size_t)MYCEL_CRYPTO_HASH_SIZE + resp_payload_len,
					transcript_hash
				);
				output = (th_err == MYCEL_CRYPTO_OK) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_CRYPTO;
			}

			if (output == MYCEL_SESSION_OK) {
				const MycelCryptoErr kdf_err = mycelCryptoDeriveSessionKeys(
					shared_secret,
					transcript_hash,
					false,
					&derived_keys
				);
				output = (kdf_err == MYCEL_CRYPTO_OK) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_CRYPTO;
			}

			MycelSessionPtr slot = nullptr;
			bool newly_allocated = false;

			if (output == MYCEL_SESSION_OK) {
				slot = mycelSessionFindByPeerId(mgr, &remote_peer_id);
				if (slot == nullptr) {
					slot = mycelSessionAllocSlot(mgr);
					newly_allocated = (slot != nullptr);
				}
				output = (slot != nullptr) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_TABLE_FULL;
			}

			if (output == MYCEL_SESSION_OK) {
				const MycelFrame reply_frame = {
					.header = {
						.version = (uint8_t)MYCEL_PROTO_VERSION,
						.type = MYCEL_FRAME_HANDSHAKE_RESP,
						.flags = (uint8_t)MYCEL_FLAG_DIRECT,
						.ttl = 1U,
						.payload_len = (uint16_t)resp_payload_len,
						.seq_num = 0U,
						.addresses = {},
						.pow_nonce = 0ULL
					},
					.payload = resp_payload,
					.auth_tag = { 0 }
				};
				const MycelFrameErr f_err = mycelFrameEncode(&reply_frame, out_reply_buf, reply_cap, &written);
				output = (f_err == MYCEL_FRAME_OK) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_FRAME;
			}

			if (output == MYCEL_SESSION_OK) {
				MycelSessionPtr ep_dup = mycelSessionFindByEndpoint(mgr, remote);
				if ((ep_dup != nullptr) && (ep_dup != slot)) {
					mycelSessionClose(mgr, ep_dup);
				}

				mycelCryptoSecureZero(slot, sizeof(*slot));
				slot->state = MYCEL_SESSION_ESTABLISHED;
				slot->is_initiator = false;
				slot->rx_seq_initialized = false;
				slot->offered_caps = offered_caps;
				slot->negotiated_caps = selected_caps;
				slot->remote_peer_id = remote_peer_id;
				memcpy(slot->remote_dsa_pub_key, remote_dsa_pub, (size_t)MYCEL_CRYPTO_DSA_PUBKEY_SIZE);
				slot->remote_endpoint = *remote;
				slot->created_ms = now_ms;
				slot->last_activity_ms = now_ms;
				slot->tx_seq = 0ULL;
				slot->rx_max_seq = 0ULL;
				slot->rx_replay_bitmap = 0ULL;
				slot->keys = derived_keys;

				if (newly_allocated) {
					mgr->active_count++;
				}

				out_result->action = MYCEL_SESSION_ACTION_SEND_REPLY;
				out_result->session = slot;
				out_result->reply_len = written;
			}

			mycelCryptoSecureZero(&derived_keys, sizeof(derived_keys));
			mycelCryptoSecureZero(shared_secret, sizeof(shared_secret));
			mycelCryptoSecureZero(transcript_hash, sizeof(transcript_hash));
			mycelCryptoSecureZero(transcript_input, sizeof(transcript_input));
			mycelCryptoSecureZero(resp_sign_input, sizeof(resp_sign_input));
			mycelCryptoSecureZero(resp_payload, sizeof(resp_payload));
			mycelCryptoSecureZero(init_hash, sizeof(init_hash));
			mycelCryptoSecureZero(init_sign_input, sizeof(init_sign_input));
		}
	}

	return output;
}

static MycelSessionErr mycelSessionHandleCookie(
	MycelSessionManagerPtr mgr,
	const MycelEndpoint* remote,
	const uint8_t* payload,
	uint64_t now_ms,
	uint8_t* out_reply_buf,
	size_t reply_cap,
	MycelSessionRxResultPtr out_result
) {
	MycelSessionErr output = MYCEL_SESSION_ERR_NULL;

	if ((mgr != nullptr) && (remote != nullptr) && (payload != nullptr) && (out_result != nullptr)) {
		MycelSessionPtr session = mycelSessionFindByEndpoint(mgr, remote);
		output = (session != nullptr) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_NOT_FOUND;

		if (output == MYCEL_SESSION_OK) {
			const bool valid_state = session->is_initiator &&
				((session->state == MYCEL_SESSION_INIT_SENT) ||
					(session->state == MYCEL_SESSION_COOKIE_WAIT));
			output = valid_state ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_STATE;
		}

		if (output == MYCEL_SESSION_OK) {
			const uint8_t* echo_nonce = &payload[MYCEL_COOKIE_OFF_NONCE];
			output = (memcmp(echo_nonce, session->local_nonce, (size_t)MYCEL_CRYPTO_HASH_SIZE) == 0)
				? MYCEL_SESSION_OK
				: MYCEL_SESSION_ERR_AUTH;
		}

		if (output == MYCEL_SESSION_OK) {
			output = (out_reply_buf != nullptr) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_BUFFER;
		}

		if (output == MYCEL_SESSION_OK) {
			uint8_t saved_cookie[MYCEL_CRYPTO_COOKIE_SIZE] = { 0 };
			size_t written = 0U;

			memcpy(saved_cookie, session->cookie, sizeof(saved_cookie));
			memcpy(session->cookie, &payload[MYCEL_COOKIE_OFF_TOKEN], (size_t)MYCEL_CRYPTO_COOKIE_SIZE);

			output = mycelSessionEncodeHandshakeInit(mgr, session, out_reply_buf, reply_cap, &written);

			if (output == MYCEL_SESSION_OK) {
				session->state = MYCEL_SESSION_COOKIE_WAIT;
				session->last_activity_ms = now_ms;
				out_result->action = MYCEL_SESSION_ACTION_SEND_REPLY;
				out_result->session = session;
				out_result->reply_len = written;
			} else {
				memcpy(session->cookie, saved_cookie, sizeof(saved_cookie));
			}

			mycelCryptoSecureZero(saved_cookie, sizeof(saved_cookie));
		}
	}

	return output;
}

static MycelSessionErr mycelSessionHandleHandshakeResp(
	MycelSessionManagerPtr mgr,
	const MycelEndpoint* remote,
	const uint8_t* payload,
	bool is_delegated,
	uint64_t now_ms,
	MycelSessionRxResultPtr out_result
) {
	MycelSessionErr output = MYCEL_SESSION_ERR_NULL;

	if ((mgr != nullptr) && (remote != nullptr) && (payload != nullptr) && (out_result != nullptr)) {
		MycelSessionPtr session = mycelSessionFindByEndpoint(mgr, remote);
		output = (session != nullptr) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_NOT_FOUND;

		if (output == MYCEL_SESSION_OK) {
			const bool valid_state = session->is_initiator &&
				((session->state == MYCEL_SESSION_INIT_SENT) ||
					(session->state == MYCEL_SESSION_COOKIE_WAIT));
			output = valid_state ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_STATE;
		}

		const size_t resp_payload_len = is_delegated
			? (size_t)MYCEL_SESSION_HS_RESP_DELEG_PAYLOAD_SIZE
			: (size_t)MYCEL_SESSION_HS_RESP_PAYLOAD_SIZE;
		const size_t resp_signed_len = is_delegated
			? (size_t)MYCEL_HS_RESP_DELEG_SIGNED_LEN
			: (size_t)MYCEL_HS_RESP_SIGNED_LEN;
		const uint32_t selected_caps = mycelSessionReadU32Be(&payload[MYCEL_HS_RESP_OFF_CAPS]);
		const uint8_t* remote_id_bytes = &payload[MYCEL_HS_RESP_OFF_DSA_PUB];
		const uint8_t* kem_ct = is_delegated
			? &payload[MYCEL_HS_RESP_DELEG_OFF_KEM_CT]
			: &payload[MYCEL_HS_RESP_OFF_KEM_CT];
		const uint8_t* remote_sig = is_delegated
			? &payload[MYCEL_HS_RESP_DELEG_OFF_SIG]
			: &payload[MYCEL_HS_RESP_OFF_SIG];

		MycelPeerId remote_peer_id = { 0 };
		uint8_t remote_dsa_pub[MYCEL_CRYPTO_DSA_PUBKEY_SIZE] = { 0 };
		uint8_t resp_sign_input[(size_t)MYCEL_HS_DOMAIN_LEN + (size_t)MYCEL_CRYPTO_HASH_SIZE + (size_t)MYCEL_HS_RESP_DELEG_SIGNED_LEN] = { 0 };
		uint8_t shared_secret[MYCEL_CRYPTO_KEM_SECRET_SIZE] = { 0 };
		uint8_t transcript_input[(size_t)MYCEL_CRYPTO_HASH_SIZE + (size_t)MYCEL_SESSION_HS_RESP_DELEG_PAYLOAD_SIZE] = { 0 };
		uint8_t transcript_hash[MYCEL_CRYPTO_HASH_SIZE] = { 0 };
		MycelSessionKeys derived_keys = { 0 };

		if (output == MYCEL_SESSION_OK) {
			output = ((selected_caps & (~session->offered_caps)) == 0U) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_FRAME;
		}

		if (output == MYCEL_SESSION_OK) {
			output = mycelSessionVerifyRemoteIdentity(
				mgr,
				is_delegated,
				remote_id_bytes,
				now_ms,
				&remote_peer_id,
				remote_dsa_pub
			);
		}

		if ((output == MYCEL_SESSION_OK) && mycelPeerIdEquals(&remote_peer_id, &mgr->local_identity.peer_id)) {
			output = MYCEL_SESSION_ERR_SELF_PEER;
		}

		if (output == MYCEL_SESSION_OK) {
			memcpy(resp_sign_input, MYCEL_HS_RESP_DOMAIN, (size_t)MYCEL_HS_DOMAIN_LEN);
			memcpy(&resp_sign_input[MYCEL_HS_DOMAIN_LEN], session->init_transcript_hash, (size_t)MYCEL_CRYPTO_HASH_SIZE);
			memcpy(
				&resp_sign_input[(size_t)MYCEL_HS_DOMAIN_LEN + (size_t)MYCEL_CRYPTO_HASH_SIZE],
				payload,
				resp_signed_len
			);

			const MycelCryptoErr ver_err = mycelCryptoIdentityVerify(
				remote_dsa_pub,
				resp_sign_input,
				(size_t)MYCEL_HS_DOMAIN_LEN + (size_t)MYCEL_CRYPTO_HASH_SIZE + resp_signed_len,
				remote_sig
			);
			if (ver_err == MYCEL_CRYPTO_ERR_VERIFY) {
				output = MYCEL_SESSION_ERR_AUTH;
			} else if (ver_err != MYCEL_CRYPTO_OK) {
				output = MYCEL_SESSION_ERR_CRYPTO;
			}
		}

		if (output == MYCEL_SESSION_OK) {
			const MycelCryptoErr decap_err = mycelCryptoKemDecapsulate(&session->ephemeral_kem, kem_ct, shared_secret);
			output = (decap_err == MYCEL_CRYPTO_OK) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_CRYPTO;
		}

		if (output == MYCEL_SESSION_OK) {
			memcpy(transcript_input, session->init_transcript_hash, (size_t)MYCEL_CRYPTO_HASH_SIZE);
			memcpy(&transcript_input[MYCEL_CRYPTO_HASH_SIZE], payload, resp_payload_len);

			const MycelCryptoErr th_err = mycelCryptoHash(
				transcript_input,
				(size_t)MYCEL_CRYPTO_HASH_SIZE + resp_payload_len,
				transcript_hash
			);
			output = (th_err == MYCEL_CRYPTO_OK) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_CRYPTO;
		}

		if (output == MYCEL_SESSION_OK) {
			const MycelCryptoErr kdf_err = mycelCryptoDeriveSessionKeys(
				shared_secret,
				transcript_hash,
				true,
				&derived_keys
			);
			output = (kdf_err == MYCEL_CRYPTO_OK) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_CRYPTO;
		}

		if (output == MYCEL_SESSION_OK) {
			MycelSessionPtr existing_peer = mycelSessionFindByPeerId(mgr, &remote_peer_id);
			if ((existing_peer != nullptr) && (existing_peer != session)) {
				mycelSessionClose(mgr, existing_peer);
			}

			mycelCryptoSecureZero(&session->ephemeral_kem, sizeof(session->ephemeral_kem));
			mycelCryptoSecureZero(session->local_nonce, sizeof(session->local_nonce));
			mycelCryptoSecureZero(session->cookie, sizeof(session->cookie));
			mycelCryptoSecureZero(session->init_transcript_hash, sizeof(session->init_transcript_hash));

			session->state = MYCEL_SESSION_ESTABLISHED;
			session->rx_seq_initialized = false;
			session->negotiated_caps = selected_caps;
			session->remote_peer_id = remote_peer_id;
			memcpy(session->remote_dsa_pub_key, remote_dsa_pub, (size_t)MYCEL_CRYPTO_DSA_PUBKEY_SIZE);
			session->last_activity_ms = now_ms;
			session->tx_seq = 0ULL;
			session->rx_max_seq = 0ULL;
			session->rx_replay_bitmap = 0ULL;
			session->keys = derived_keys;

			out_result->action = MYCEL_SESSION_ACTION_HANDSHAKE_ESTABLISHED;
			out_result->session = session;
			out_result->reply_len = 0U;
		}

		mycelCryptoSecureZero(&derived_keys, sizeof(derived_keys));
		mycelCryptoSecureZero(shared_secret, sizeof(shared_secret));
		mycelCryptoSecureZero(transcript_hash, sizeof(transcript_hash));
		mycelCryptoSecureZero(transcript_input, sizeof(transcript_input));
		mycelCryptoSecureZero(resp_sign_input, sizeof(resp_sign_input));
	}

	return output;
}

#pragma endregion

#pragma region Manager lifecycle

MycelSessionErr mycelSessionManagerInit(
	MycelSessionManagerPtr mgr,
	const MycelIdentityKeyPair* local_identity,
	uint32_t local_caps,
	size_t max_sessions,
	uint64_t now_ms
) {
	MycelSessionErr output = MYCEL_SESSION_ERR_NULL;

	if ((mgr != nullptr) && (local_identity != nullptr)) {
		const size_t capacity = (max_sessions > 0U) ? max_sessions : (size_t)MYCEL_SESSION_DEFAULT_MAX_PEERS;
		memset(mgr, 0, sizeof(*mgr));

		mgr->local_identity = *local_identity;
		mgr->has_delegation = false;
		mgr->local_caps = local_caps;
		mgr->handshake_timeout_ms = (uint64_t)MYCEL_SESSION_DEFAULT_HS_TIMEOUT_MS;
		mgr->cookie_epoch_interval_ms = (uint64_t)MYCEL_SESSION_DEFAULT_COOKIE_EPOCH_MS;
		mgr->last_cookie_rotate_ms = now_ms;
		mgr->max_sessions = capacity;
		mgr->active_count = 0U;

		const MycelCryptoErr c_err = mycelCryptoCookieSecretInit(&mgr->cookie_secret, 1ULL);
		output = (c_err == MYCEL_CRYPTO_OK) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_CRYPTO;

		if (output == MYCEL_SESSION_OK) {
			const MycelIdentityErr ic_err = mycelIdentityCacheInit(&mgr->identity_cache, capacity);
			output = (ic_err == MYCEL_IDENTITY_OK) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_NOMEM;
		}

		if (output == MYCEL_SESSION_OK) {
			mgr->sessions = (MycelSessionPtr)calloc(capacity, sizeof(MycelSession));
			output = (mgr->sessions != nullptr) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_NOMEM;
		}

		if (output != MYCEL_SESSION_OK) {
			mycelIdentityCacheDestroy(&mgr->identity_cache);
			mycelCryptoSecureZero(mgr, sizeof(*mgr));
		}
	}

	return output;
}

MycelSessionErr mycelSessionManagerSetLocalIdentity(
	MycelSessionManagerPtr mgr,
	const MycelLocalIdentity* local_id
) {
	MycelSessionErr output = MYCEL_SESSION_ERR_NULL;

	if ((mgr != nullptr) && (local_id != nullptr)) {
		output = mycelPeerIdEquals(&mgr->local_identity.peer_id, &local_id->root_kp.peer_id)
			? MYCEL_SESSION_OK
			: MYCEL_SESSION_ERR_AUTH;

		if (output == MYCEL_SESSION_OK) {
			mgr->op_identity = local_id->op_kp;
			mgr->local_delegation = local_id->active_deleg;
			mgr->has_delegation = true;
		}
	}

	return output;
}

MycelSessionErr mycelSessionManagerRotateLocalKey(
	MycelSessionManagerPtr mgr,
	uint64_t now_sec,
	uint64_t ttl_sec,
	uint32_t grace_sec,
	uint8_t flags
) {
	MycelSessionErr output = MYCEL_SESSION_ERR_NULL;

	if (mgr != nullptr) {
		MycelLocalIdentity temp = {};
		temp.root_kp = mgr->local_identity;
		if (mgr->has_delegation) {
			temp.op_kp = mgr->op_identity;
			temp.active_deleg = mgr->local_delegation;
		}

		const MycelIdentityErr r_err = mycelIdentityRotateOperationalKey(
			&temp,
			now_sec,
			ttl_sec,
			grace_sec,
			flags
		);

		if (r_err == MYCEL_IDENTITY_OK) {
			mycelCryptoSecureZero(&mgr->op_identity, sizeof(mgr->op_identity));
			mgr->op_identity = temp.op_kp;
			mgr->local_delegation = temp.active_deleg;
			mgr->has_delegation = true;
			output = MYCEL_SESSION_OK;
		} else {
			output = MYCEL_SESSION_ERR_CRYPTO;
		}

		mycelIdentityDestroyLocal(&temp);
	}

	return output;
}

void mycelSessionManagerDestroy(MycelSessionManagerPtr mgr) {
	if (mgr != nullptr) {
		mycelIdentityCacheDestroy(&mgr->identity_cache);
		if (mgr->sessions != nullptr) {
			mycelCryptoSecureZero(mgr->sessions, mgr->max_sessions * sizeof(MycelSession));
			free(mgr->sessions);
			mgr->sessions = nullptr;
		}
		mycelCryptoSecureZero(mgr, sizeof(*mgr));
	}
}

void mycelSessionManagerTick(MycelSessionManagerPtr mgr, uint64_t now_ms) {
	if (mgr != nullptr) {
		if ((mgr->cookie_epoch_interval_ms > 0ULL) &&
			(now_ms >= mgr->last_cookie_rotate_ms) &&
			((now_ms - mgr->last_cookie_rotate_ms) >= mgr->cookie_epoch_interval_ms)) {
			if (mycelCryptoCookieSecretRotate(&mgr->cookie_secret, mgr->cookie_secret.epoch + 1ULL) == MYCEL_CRYPTO_OK) {
				mgr->last_cookie_rotate_ms = now_ms;
			}
		}

		if (mgr->sessions != nullptr) {
			for (size_t i = 0U; i < mgr->max_sessions; i++) {
				MycelSessionPtr s = &mgr->sessions[i];
				const bool is_handshaking = (s->state == MYCEL_SESSION_INIT_SENT) ||
					(s->state == MYCEL_SESSION_COOKIE_WAIT);

				if (is_handshaking &&
					(now_ms >= s->created_ms) &&
					((now_ms - s->created_ms) >= mgr->handshake_timeout_ms)) {
					mycelSessionClose(mgr, s);
				}
			}
		}
	}
}

#pragma endregion

#pragma region Lookup, closure and IPC export

bool mycelEndpointEquals(const MycelEndpoint* a, const MycelEndpoint* b) {
	bool equal = false;

	if ((a != nullptr) && (b != nullptr)) {
		const bool meta_match = (a->iface_id == b->iface_id) &&
			(a->transport == b->transport) &&
			(a->addr_len == b->addr_len) &&
			(a->addr_len <= (uint8_t)MYCEL_SESSION_MAX_ADDR_LEN);

		if (meta_match) {
			equal = (a->addr_len == 0U) || (memcmp(a->addr, b->addr, (size_t)a->addr_len) == 0);
		}
	}

	return equal;
}

MycelSessionPtr mycelSessionFindByPeerId(MycelSessionManagerPtr mgr, const MycelPeerId* peer_id) {
	MycelSessionPtr found = nullptr;

	if ((mgr != nullptr) && (mgr->sessions != nullptr) && (peer_id != nullptr) && (!mycelPeerIdIsZero(peer_id))) {
		for (size_t i = 0U; (i < mgr->max_sessions) && (found == nullptr); i++) {
			MycelSessionPtr s = &mgr->sessions[i];
			if ((s->state != MYCEL_SESSION_CLOSED) && mycelPeerIdEquals(&s->remote_peer_id, peer_id)) {
				found = s;
			}
		}
	}

	return found;
}

MycelSessionPtr mycelSessionFindByEndpoint(MycelSessionManagerPtr mgr, const MycelEndpoint* endpoint) {
	MycelSessionPtr found = nullptr;

	if ((mgr != nullptr) && (mgr->sessions != nullptr) && (endpoint != nullptr)) {
		for (size_t i = 0U; (i < mgr->max_sessions) && (found == nullptr); i++) {
			MycelSessionPtr s = &mgr->sessions[i];
			if ((s->state != MYCEL_SESSION_CLOSED) && mycelEndpointEquals(&s->remote_endpoint, endpoint)) {
				found = s;
			}
		}
	}

	return found;
}

void mycelSessionClose(MycelSessionManagerPtr mgr, MycelSessionPtr session) {
	if ((mgr != nullptr) && (mgr->sessions != nullptr) && (session != nullptr)) {
		bool owned = false;

		for (size_t i = 0U; (i < mgr->max_sessions) && (!owned); i++) {
			if (&mgr->sessions[i] == session) {
				owned = true;
			}
		}

		if (owned && (session->state != MYCEL_SESSION_CLOSED)) {
			mycelCryptoSecureZero(session, sizeof(*session));
			if (mgr->active_count > 0U) {
				mgr->active_count--;
			}
		}
	}
}

MycelSessionErr mycelSessionExportPeerInfo(
	const MycelSession* session,
	const char* formatted_endpoint,
	uint32_t rtt_ms,
	MycelPeerInfoPtr out_info
) {
	MycelSessionErr output = MYCEL_SESSION_ERR_NULL;

	if (out_info != nullptr) {
		memset(out_info, 0, sizeof(*out_info));
	}

	if ((session != nullptr) && (out_info != nullptr)) {
		output = (session->state == MYCEL_SESSION_ESTABLISHED) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_STATE;

		if (output == MYCEL_SESSION_OK) {
			memcpy(out_info->id.bytes, session->remote_peer_id.bytes, (size_t)MYCEL_PUBLIC_PEER_ID_SIZE);
			out_info->transport = (int32_t)session->remote_endpoint.transport;
			out_info->rtt_ms = rtt_ms;
			out_info->last_seen_unix = session->last_activity_ms / 1000ULL;

			if (formatted_endpoint != nullptr) {
				const size_t ep_len = strlen(formatted_endpoint);
				const size_t max_copy = (size_t)MYCEL_MAX_ENDPOINT_LEN - 1U;
				const size_t copy_len = (ep_len < max_copy) ? ep_len : max_copy;
				memcpy(out_info->endpoint, formatted_endpoint, copy_len);
				out_info->endpoint[copy_len] = '\0';
			}
		}
	}

	return output;
}

#pragma endregion

#pragma region Handshake and incoming frame dispatch

MycelSessionErr mycelSessionInitiate(
	MycelSessionManagerPtr mgr,
	const MycelEndpoint* remote,
	uint64_t now_ms,
	uint8_t* out_wire_buf,
	size_t out_cap,
	size_t* out_written
) {
	MycelSessionErr output = MYCEL_SESSION_ERR_NULL;

	if (out_written != nullptr) {
		*out_written = 0U;
	}

	if ((mgr != nullptr) && (remote != nullptr) && (out_wire_buf != nullptr) && (out_written != nullptr)) {
		output = (remote->addr_len <= (uint8_t)MYCEL_SESSION_MAX_ADDR_LEN) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_BUFFER;

		MycelSessionPtr slot = nullptr;
		bool reused = false;

		if (output == MYCEL_SESSION_OK) {
			slot = mycelSessionFindByEndpoint(mgr, remote);
			if (slot != nullptr) {
				reused = true;
			} else {
				slot = mycelSessionAllocSlot(mgr);
			}
			output = (slot != nullptr) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_TABLE_FULL;
		}

		if (output == MYCEL_SESSION_OK) {
			MycelSession staging = { 0 };
			staging.is_initiator = true;
			staging.offered_caps = mgr->local_caps;
			staging.remote_endpoint = *remote;
			staging.created_ms = now_ms;
			staging.last_activity_ms = now_ms;

			const MycelCryptoErr kem_err = mycelCryptoKemKeygen(&staging.ephemeral_kem);
			output = (kem_err == MYCEL_CRYPTO_OK) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_CRYPTO;

			if (output == MYCEL_SESSION_OK) {
				const MycelCryptoErr rng_err = mycelCryptoRandomBytes(staging.local_nonce, sizeof(staging.local_nonce));
				output = (rng_err == MYCEL_CRYPTO_OK) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_CRYPTO;
			}

			if (output == MYCEL_SESSION_OK) {
				output = mycelSessionEncodeHandshakeInit(mgr, &staging, out_wire_buf, out_cap, out_written);
			}

			if (output == MYCEL_SESSION_OK) {
				if (reused) {
					mycelCryptoSecureZero(slot, sizeof(*slot));
				} else {
					mgr->active_count++;
				}
				staging.state = MYCEL_SESSION_INIT_SENT;
				*slot = staging;
			}

			mycelCryptoSecureZero(&staging, sizeof(staging));
		}
	}

	return output;
}

MycelSessionErr mycelSessionProcessIncoming(
	MycelSessionManagerPtr mgr,
	const MycelEndpoint* remote,
	uint8_t* wire_buf,
	size_t wire_len,
	uint64_t now_ms,
	uint8_t* out_reply_buf,
	size_t reply_cap,
	MycelSessionRxResultPtr out_result
) {
	MycelSessionErr output = MYCEL_SESSION_ERR_NULL;

	if (out_result != nullptr) {
		memset(out_result, 0, sizeof(*out_result));
		out_result->action = MYCEL_SESSION_ACTION_DROPPED;
	}

	if ((mgr != nullptr) && (remote != nullptr) && (wire_buf != nullptr) && (out_result != nullptr)) {
		output = (remote->addr_len <= (uint8_t)MYCEL_SESSION_MAX_ADDR_LEN) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_BUFFER;

		MycelFrame decoded = { 0 };

		if (output == MYCEL_SESSION_OK) {
			const MycelFrameErr f_err = mycelFrameDecode(wire_buf, wire_len, &decoded);
			output = (f_err == MYCEL_FRAME_OK) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_FRAME;
		}

		if (output == MYCEL_SESSION_OK) {
			const bool is_encrypted = ((decoded.header.flags & (uint8_t)MYCEL_FLAG_ENCRYPTED) != 0U);
			const bool is_direct = ((decoded.header.flags & (uint8_t)MYCEL_FLAG_DIRECT) != 0U);

			if (is_encrypted) {
				MycelSessionPtr session = mycelSessionFindByEndpoint(mgr, remote);

				if ((session == nullptr) && (!is_direct)) {
					session = mycelSessionFindByPeerId(mgr, &decoded.header.addresses.src_peer_id);
				}

				output = (session != nullptr) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_NOT_FOUND;

				if (output == MYCEL_SESSION_OK) {
					output = mycelSessionOpenFrame(session, wire_buf, wire_len, now_ms, &out_result->frame);
				}

				if (output == MYCEL_SESSION_OK) {
					if (!mycelEndpointEquals(&session->remote_endpoint, remote)) {
						session->remote_endpoint = *remote;
					}
					out_result->action = MYCEL_SESSION_ACTION_DELIVER_FRAME;
					out_result->session = session;
				}
			} else if (is_direct &&
				(decoded.header.type == MYCEL_FRAME_HANDSHAKE_INIT) &&
				((decoded.header.payload_len == (uint16_t)MYCEL_SESSION_HS_INIT_PAYLOAD_SIZE) ||
					(decoded.header.payload_len == (uint16_t)MYCEL_SESSION_HS_INIT_DELEG_PAYLOAD_SIZE)) &&
				(decoded.payload != nullptr)) {
				const bool is_deleg = (decoded.header.payload_len == (uint16_t)MYCEL_SESSION_HS_INIT_DELEG_PAYLOAD_SIZE);
				output = mycelSessionHandleHandshakeInit(
					mgr,
					remote,
					decoded.payload,
					is_deleg,
					now_ms,
					out_reply_buf,
					reply_cap,
					out_result
				);
			} else if (is_direct &&
				(decoded.header.type == MYCEL_FRAME_COOKIE) &&
				(decoded.header.payload_len == (uint16_t)MYCEL_SESSION_COOKIE_PAYLOAD_SIZE) &&
				(decoded.payload != nullptr)) {
				output = mycelSessionHandleCookie(
					mgr,
					remote,
					decoded.payload,
					now_ms,
					out_reply_buf,
					reply_cap,
					out_result
				);
			} else if (is_direct &&
				(decoded.header.type == MYCEL_FRAME_HANDSHAKE_RESP) &&
				((decoded.header.payload_len == (uint16_t)MYCEL_SESSION_HS_RESP_PAYLOAD_SIZE) ||
					(decoded.header.payload_len == (uint16_t)MYCEL_SESSION_HS_RESP_DELEG_PAYLOAD_SIZE)) &&
				(decoded.payload != nullptr)) {
				const bool is_deleg = (decoded.header.payload_len == (uint16_t)MYCEL_SESSION_HS_RESP_DELEG_PAYLOAD_SIZE);
				output = mycelSessionHandleHandshakeResp(
					mgr,
					remote,
					decoded.payload,
					is_deleg,
					now_ms,
					out_result
				);
			} else {
				output = MYCEL_SESSION_ERR_STATE;
			}
		}

		if (output != MYCEL_SESSION_OK) {
			out_result->action = MYCEL_SESSION_ACTION_DROPPED;
			out_result->reply_len = 0U;
			memset(&out_result->frame, 0, sizeof(out_result->frame));
		}
	}

	return output;
}

#pragma endregion

#pragma region Authenticated frame protection

MycelSessionErr mycelSessionSealFrame(
	MycelSessionPtr session,
	MycelFrameType type,
	uint8_t flags,
	uint8_t ttl,
	const MycelRoutingBlock* routes,
	const uint8_t* plaintext,
	size_t plaintext_len,
	uint8_t* out_wire_buf,
	size_t out_cap,
	size_t* out_written
) {
	MycelSessionErr output = MYCEL_SESSION_ERR_NULL;
	const bool has_valid_pt = (plaintext_len == 0U) || (plaintext != nullptr);

	if (out_written != nullptr) {
		*out_written = 0U;
	}

	if ((session != nullptr) && (out_wire_buf != nullptr) && (out_written != nullptr) && has_valid_pt) {
		output = (session->state == MYCEL_SESSION_ESTABLISHED) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_STATE;

		if (output == MYCEL_SESSION_OK) {
			output = (session->tx_seq < (uint64_t)MYCEL_SESSION_REKEY_SEQ_LIMIT)
				? MYCEL_SESSION_OK
				: MYCEL_SESSION_ERR_REKEY_REQUIRED;
		}

		if (output == MYCEL_SESSION_OK) {
			output = (plaintext_len <= (size_t)MYCEL_FRAME_HARD_PAYLOAD_MAX)
				? MYCEL_SESSION_OK
				: MYCEL_SESSION_ERR_BUFFER;
		}

		const uint8_t wire_flags = (uint8_t)(flags | (uint8_t)MYCEL_FLAG_ENCRYPTED);
		const bool is_direct = ((wire_flags & (uint8_t)MYCEL_FLAG_DIRECT) != 0U);

		if ((output == MYCEL_SESSION_OK) && (!is_direct) && (routes == nullptr)) {
			output = MYCEL_SESSION_ERR_NULL;
		}

		size_t total_len = 0U;

		if (output == MYCEL_SESSION_OK) {
			total_len = mycelFrameWireSize(wire_flags, (uint16_t)plaintext_len);
			output = ((total_len > 0U) && (total_len <= out_cap)) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_BUFFER;
		}

		size_t hdr_len = 0U;

		if (output == MYCEL_SESSION_OK) {
			MycelFrameHeader hdr = {
				.version = (uint8_t)MYCEL_PROTO_VERSION,
				.type = type,
				.flags = wire_flags,
				.ttl = ttl,
				.payload_len = (uint16_t)plaintext_len,
				.seq_num = (uint32_t)session->tx_seq,
				.addresses = {},
				.pow_nonce = 0ULL
			};
			if (!is_direct) {
				hdr.addresses = *routes;
			}

			MycelWireWriter w = { 0 };
			const MycelWireErr w_err = mycelWireWriterInit(&w, out_wire_buf, out_cap);
			const MycelFrameErr f_err = (w_err == MYCEL_WIRE_OK) ? mycelFrameHeaderEncode(&w, &hdr) : MYCEL_FRAME_ERR_WIRE;
			output = (f_err == MYCEL_FRAME_OK) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_FRAME;
			hdr_len = mycelWireWriterLen(&w);
		}

		uint8_t nonce[MYCEL_CRYPTO_AEAD_NONCE_SIZE] = { 0 };

		if (output == MYCEL_SESSION_OK) {
			const MycelCryptoErr n_err = mycelCryptoBuildNonce(session->keys.tx_salt, session->tx_seq, nonce);
			output = (n_err == MYCEL_CRYPTO_OK) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_CRYPTO;
		}

		if (output == MYCEL_SESSION_OK) {
			uint8_t* ct_dst = (plaintext_len > 0U) ? (out_wire_buf + hdr_len) : nullptr;
			uint8_t* tag_dst = out_wire_buf + hdr_len + plaintext_len;
			const MycelCryptoErr s_err = mycelCryptoSeal(
				session->keys.tx_key,
				nonce,
				out_wire_buf,
				hdr_len,
				plaintext,
				plaintext_len,
				ct_dst,
				tag_dst
			);
			output = (s_err == MYCEL_CRYPTO_OK) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_CRYPTO;
		}

		if (output == MYCEL_SESSION_OK) {
			session->tx_seq++;
			*out_written = hdr_len + plaintext_len + (size_t)MYCEL_AUTH_TAG_SIZE;
		}

		mycelCryptoSecureZero(nonce, sizeof(nonce));
	}

	return output;
}

MycelSessionErr mycelSessionOpenFrame(
	MycelSessionPtr session,
	uint8_t* wire_buf,
	size_t wire_len,
	uint64_t now_ms,
	MycelFramePtr out_frame
) {
	MycelSessionErr output = MYCEL_SESSION_ERR_NULL;

	if (out_frame != nullptr) {
		memset(out_frame, 0, sizeof(*out_frame));
	}

	if ((session != nullptr) && (wire_buf != nullptr) && (out_frame != nullptr)) {
		output = (session->state == MYCEL_SESSION_ESTABLISHED) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_STATE;

		if (output == MYCEL_SESSION_OK) {
			const MycelFrameErr f_err = mycelFrameDecode(wire_buf, wire_len, out_frame);
			output = (f_err == MYCEL_FRAME_OK) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_FRAME;
		}

		if (output == MYCEL_SESSION_OK) {
			const bool is_encrypted = ((out_frame->header.flags & (uint8_t)MYCEL_FLAG_ENCRYPTED) != 0U);
			output = is_encrypted ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_FRAME;
		}

		const uint64_t seq = (uint64_t)out_frame->header.seq_num;

		if (output == MYCEL_SESSION_OK) {
			output = mycelSessionReplayCheck(session, seq) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_REPLAY;
		}

		size_t hdr_len = 0U;

		if (output == MYCEL_SESSION_OK) {
			hdr_len = mycelFrameHeaderWireSize(out_frame->header.flags);
			const size_t expected_len = hdr_len + (size_t)out_frame->header.payload_len + (size_t)MYCEL_AUTH_TAG_SIZE;
			output = ((hdr_len > 0U) && (expected_len == wire_len)) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_FRAME;
		}

		uint8_t nonce[MYCEL_CRYPTO_AEAD_NONCE_SIZE] = { 0 };

		if (output == MYCEL_SESSION_OK) {
			const MycelCryptoErr n_err = mycelCryptoBuildNonce(session->keys.rx_salt, seq, nonce);
			output = (n_err == MYCEL_CRYPTO_OK) ? MYCEL_SESSION_OK : MYCEL_SESSION_ERR_CRYPTO;
		}

		uint8_t* payload_mut = nullptr;

		if (output == MYCEL_SESSION_OK) {
			const size_t ct_len = (size_t)out_frame->header.payload_len;
			payload_mut = (ct_len > 0U) ? (wire_buf + hdr_len) : nullptr;
			const MycelCryptoErr o_err = mycelCryptoOpen(
				session->keys.rx_key,
				nonce,
				wire_buf,
				hdr_len,
				payload_mut,
				ct_len,
				out_frame->auth_tag,
				payload_mut
			);

			if (o_err == MYCEL_CRYPTO_ERR_AUTH_TAG) {
				output = MYCEL_SESSION_ERR_AUTH;
			} else if (o_err != MYCEL_CRYPTO_OK) {
				output = MYCEL_SESSION_ERR_CRYPTO;
			}
		}

		if (output == MYCEL_SESSION_OK) {
			mycelSessionReplayAccept(session, seq);
			session->last_activity_ms = now_ms;
			out_frame->payload = payload_mut;
		} else {
			memset(out_frame, 0, sizeof(*out_frame));
		}

		mycelCryptoSecureZero(nonce, sizeof(nonce));
	}

	return output;
}

#pragma endregion