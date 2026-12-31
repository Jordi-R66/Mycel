#include "crypto.h"

#include <limits.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#pragma region Functions declarations

static EVP_PKEY* mycelCryptoImportPkey(const char* alg_name, int selection, const uint8_t* pub_key, size_t pub_len, const uint8_t* priv_key, size_t priv_len) {
	EVP_PKEY* pkey = nullptr;
	const bool is_pub_only = (selection == EVP_PKEY_PUBLIC_KEY);
	const bool is_keypair = (selection == EVP_PKEY_KEYPAIR);
	const bool has_pub = (alg_name != nullptr) && (pub_key != nullptr) && (pub_len > 0U);
	const bool has_priv = (!is_keypair) || ((priv_key != nullptr) && (priv_len > 0U));

	if ((is_pub_only || is_keypair) && has_pub && has_priv) {
		OSSL_PARAM params[3];
		size_t param_idx = 0U;

		params[param_idx++] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void*)pub_key, pub_len);
		if (is_keypair) {
			params[param_idx++] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, (void*)priv_key, priv_len);
		}
		params[param_idx] = OSSL_PARAM_construct_end();

		EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, alg_name, nullptr);
		if ((ctx != nullptr) && (EVP_PKEY_fromdata_init(ctx) == 1)) {
			if (EVP_PKEY_fromdata(ctx, &pkey, selection, params) != 1) {
				pkey = nullptr;
			}
		}
		EVP_PKEY_CTX_free(ctx);
	}

	return pkey;
}

static MycelCryptoErr mycelCryptoComputeCookieHmac(const uint8_t* secret_key, uint64_t epoch, const uint8_t* addr_hash, uint8_t* out_cookie) {
	MycelCryptoErr output = MYCEL_CRYPTO_ERR_NULL;

	if ((secret_key != nullptr) && (addr_hash != nullptr) && (out_cookie != nullptr)) {
		uint8_t msg[sizeof(uint64_t) + (size_t)MYCEL_CRYPTO_HASH_SIZE];
		size_t mac_len = 0U;

		msg[0] = (uint8_t)((epoch >> 56U) & 0xFFU);
		msg[1] = (uint8_t)((epoch >> 48U) & 0xFFU);
		msg[2] = (uint8_t)((epoch >> 40U) & 0xFFU);
		msg[3] = (uint8_t)((epoch >> 32U) & 0xFFU);
		msg[4] = (uint8_t)((epoch >> 24U) & 0xFFU);
		msg[5] = (uint8_t)((epoch >> 16U) & 0xFFU);
		msg[6] = (uint8_t)((epoch >> 8U) & 0xFFU);
		msg[7] = (uint8_t)(epoch & 0xFFU);
		memcpy(&msg[sizeof(uint64_t)], addr_hash, (size_t)MYCEL_CRYPTO_HASH_SIZE);

		unsigned char* res = EVP_Q_mac(
			nullptr,
			"HMAC",
			nullptr,
			"SHA256",
			nullptr,
			secret_key,
			(size_t)MYCEL_CRYPTO_COOKIE_SECRET_SIZE,
			msg,
			sizeof(msg),
			out_cookie,
			(size_t)MYCEL_CRYPTO_COOKIE_SIZE,
			&mac_len
		);

		output = ((res != nullptr) && (mac_len == (size_t)MYCEL_CRYPTO_COOKIE_SIZE)) ? MYCEL_CRYPTO_OK : MYCEL_CRYPTO_ERR_INIT;
		mycelCryptoSecureZero(msg, sizeof(msg));
	}

	return output;
}

#pragma region Helpers

MycelCryptoErr mycelCryptoHash(const uint8_t* data, size_t len, uint8_t* out_hash) {
	MycelCryptoErr output = MYCEL_CRYPTO_ERR_NULL;
	const bool has_valid_data = (len == 0U) || (data != nullptr);

	if ((out_hash != nullptr) && has_valid_data) {
		const uint8_t empty_byte = 0U;
		const uint8_t* safe_data = (data != nullptr) ? data : &empty_byte;
		size_t md_len = 0U;
		const int ok = EVP_Q_digest(
			nullptr,
			"SHA3-256",
			nullptr,
			safe_data,
			len,
			out_hash,
			&md_len
		);

		output = ((ok == 1) && (md_len == (size_t)MYCEL_CRYPTO_HASH_SIZE)) ? MYCEL_CRYPTO_OK : MYCEL_CRYPTO_ERR_INIT;
	}

	return output;
}

MycelCryptoErr mycelCryptoRandomBytes(uint8_t* out_buf, size_t len) {
	MycelCryptoErr output = MYCEL_CRYPTO_ERR_NULL;

	if (out_buf != nullptr) {
		output = (len <= (size_t)INT_MAX) ? MYCEL_CRYPTO_OK : MYCEL_CRYPTO_ERR_BUFFER;

		if ((output == MYCEL_CRYPTO_OK) && (len > 0U)) {
			output = (RAND_bytes(out_buf, (int)len) == 1) ? MYCEL_CRYPTO_OK : MYCEL_CRYPTO_ERR_RNG;
		}
	}

	return output;
}

void mycelCryptoSecureZero(void* ptr, size_t len) {
	if ((ptr != nullptr) && (len > 0U)) {
		OPENSSL_cleanse(ptr, len);
	}
}

#pragma endregion

#pragma region Identity and Signature

MycelCryptoErr mycelCryptoDerivePeerId(const uint8_t* pub_key, MycelPeerIdPtr out_peer_id) {
	MycelCryptoErr output = MYCEL_CRYPTO_ERR_NULL;

	if ((pub_key != nullptr) && (out_peer_id != nullptr)) {
		size_t md_len = 0U;
		const int ok = EVP_Q_digest(
			nullptr,
			"SHA3-256",
			nullptr,
			pub_key,
			(size_t)MYCEL_CRYPTO_DSA_PUBKEY_SIZE,
			out_peer_id->bytes,
			&md_len
		);

		output = ((ok == 1) && (md_len == (size_t)MYCEL_PEER_ID_SIZE)) ? MYCEL_CRYPTO_OK : MYCEL_CRYPTO_ERR_INIT;
	}

	return output;
}

MycelCryptoErr mycelCryptoIdentityGenerate(MycelIdentityKeyPairPtr out_kp) {
	MycelCryptoErr output = MYCEL_CRYPTO_ERR_NULL;

	if (out_kp != nullptr) {
		output = MYCEL_CRYPTO_ERR_KEYGEN;
		memset(out_kp, 0, sizeof(*out_kp));

		EVP_PKEY* pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-65");

		if (pkey != nullptr) {
			size_t pub_len = 0U;
			size_t priv_len = 0U;

			const int pub_ok = EVP_PKEY_get_octet_string_param(
				pkey,
				OSSL_PKEY_PARAM_PUB_KEY,
				out_kp->pub_key,
				sizeof(out_kp->pub_key),
				&pub_len
			);
			const int priv_ok = EVP_PKEY_get_octet_string_param(
				pkey,
				OSSL_PKEY_PARAM_PRIV_KEY,
				out_kp->priv_key,
				sizeof(out_kp->priv_key),
				&priv_len
			);

			if ((pub_ok == 1) && (priv_ok == 1) &&
				(pub_len == sizeof(out_kp->pub_key)) &&
				(priv_len == sizeof(out_kp->priv_key))) {
				output = mycelCryptoDerivePeerId(out_kp->pub_key, &out_kp->peer_id);
			}

			EVP_PKEY_free(pkey);
		}

		if (output != MYCEL_CRYPTO_OK) {
			mycelCryptoSecureZero(out_kp, sizeof(*out_kp));
		}
	}

	return output;
}

MycelCryptoErr mycelCryptoIdentitySign(const MycelIdentityKeyPair* kp, const uint8_t* msg, size_t msg_len, uint8_t* out_sig) {
	MycelCryptoErr output = MYCEL_CRYPTO_ERR_NULL;
	const bool has_valid_msg = (msg_len == 0U) || (msg != nullptr);

	if ((kp != nullptr) && (out_sig != nullptr) && has_valid_msg) {
		output = MYCEL_CRYPTO_ERR_INIT;

		EVP_PKEY* pkey = mycelCryptoImportPkey(
			"ML-DSA-65",
			EVP_PKEY_KEYPAIR,
			kp->pub_key,
			sizeof(kp->pub_key),
			kp->priv_key,
			sizeof(kp->priv_key)
		);
		EVP_SIGNATURE* sig_alg = (pkey != nullptr) ? EVP_SIGNATURE_fetch(nullptr, "ML-DSA-65", nullptr) : nullptr;
		EVP_PKEY_CTX* sctx = (sig_alg != nullptr) ? EVP_PKEY_CTX_new_from_pkey(nullptr, pkey, nullptr) : nullptr;

		if ((sctx != nullptr) && (EVP_PKEY_sign_message_init(sctx, sig_alg, nullptr) == 1)) {
			const uint8_t empty_byte = 0U;
			const uint8_t* safe_msg = (msg != nullptr) ? msg : &empty_byte;
			size_t sig_len = (size_t)MYCEL_CRYPTO_DSA_SIG_SIZE;
			const int sign_ok = EVP_PKEY_sign(sctx, out_sig, &sig_len, safe_msg, msg_len);

			output = ((sign_ok == 1) && (sig_len == (size_t)MYCEL_CRYPTO_DSA_SIG_SIZE))
				? MYCEL_CRYPTO_OK
				: MYCEL_CRYPTO_ERR_SIGN;
		}

		EVP_PKEY_CTX_free(sctx);
		EVP_SIGNATURE_free(sig_alg);
		EVP_PKEY_free(pkey);
	}

	return output;
}

MycelCryptoErr mycelCryptoIdentityVerify(const uint8_t* pub_key, const uint8_t* msg, size_t msg_len, const uint8_t* sig) {
	MycelCryptoErr output = MYCEL_CRYPTO_ERR_NULL;
	const bool has_valid_msg = (msg_len == 0U) || (msg != nullptr);

	if ((pub_key != nullptr) && (sig != nullptr) && has_valid_msg) {
		output = MYCEL_CRYPTO_ERR_INIT;

		EVP_PKEY* pkey = mycelCryptoImportPkey(
			"ML-DSA-65",
			EVP_PKEY_PUBLIC_KEY,
			pub_key,
			(size_t)MYCEL_CRYPTO_DSA_PUBKEY_SIZE,
			nullptr,
			0U
		);
		EVP_SIGNATURE* sig_alg = (pkey != nullptr) ? EVP_SIGNATURE_fetch(nullptr, "ML-DSA-65", nullptr) : nullptr;
		EVP_PKEY_CTX* vctx = (sig_alg != nullptr) ? EVP_PKEY_CTX_new_from_pkey(nullptr, pkey, nullptr) : nullptr;

		if ((vctx != nullptr) && (EVP_PKEY_verify_message_init(vctx, sig_alg, nullptr) == 1)) {
			const uint8_t empty_byte = 0U;
			const uint8_t* safe_msg = (msg != nullptr) ? msg : &empty_byte;
			const int rc = EVP_PKEY_verify(vctx, sig, (size_t)MYCEL_CRYPTO_DSA_SIG_SIZE, safe_msg, msg_len);

			if (rc == 1) {
				output = MYCEL_CRYPTO_OK;
			}
			if (rc == 0) {
				output = MYCEL_CRYPTO_ERR_VERIFY;
			}
		}

		EVP_PKEY_CTX_free(vctx);
		EVP_SIGNATURE_free(sig_alg);
		EVP_PKEY_free(pkey);
	}

	return output;
}

#pragma endregion

#pragma region Key Exchange

MycelCryptoErr mycelCryptoKemKeygen(MycelKemKeyPairPtr out_kp) {
	MycelCryptoErr output = MYCEL_CRYPTO_ERR_NULL;

	if (out_kp != nullptr) {
		output = MYCEL_CRYPTO_ERR_KEYGEN;
		memset(out_kp, 0, sizeof(*out_kp));

		EVP_PKEY* pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-KEM-768");

		if (pkey != nullptr) {
			size_t pub_len = 0U;
			size_t priv_len = 0U;

			const int pub_ok = EVP_PKEY_get_octet_string_param(
				pkey,
				OSSL_PKEY_PARAM_PUB_KEY,
				out_kp->pub_key,
				sizeof(out_kp->pub_key),
				&pub_len
			);
			const int priv_ok = EVP_PKEY_get_octet_string_param(
				pkey,
				OSSL_PKEY_PARAM_PRIV_KEY,
				out_kp->priv_key,
				sizeof(out_kp->priv_key),
				&priv_len
			);

			if ((pub_ok == 1) && (priv_ok == 1) &&
				(pub_len == sizeof(out_kp->pub_key)) &&
				(priv_len == sizeof(out_kp->priv_key))) {
				output = MYCEL_CRYPTO_OK;
			}

			EVP_PKEY_free(pkey);
		}

		if (output != MYCEL_CRYPTO_OK) {
			mycelCryptoSecureZero(out_kp, sizeof(*out_kp));
		}
	}

	return output;
}

MycelCryptoErr mycelCryptoKemEncapsulate(const uint8_t* peer_pub_key, uint8_t* out_ct, uint8_t* out_shared_secret) {
	MycelCryptoErr output = MYCEL_CRYPTO_ERR_NULL;

	if ((peer_pub_key != nullptr) && (out_ct != nullptr) && (out_shared_secret != nullptr)) {
		output = MYCEL_CRYPTO_ERR_INIT;

		EVP_PKEY* pkey = mycelCryptoImportPkey(
			"ML-KEM-768",
			EVP_PKEY_PUBLIC_KEY,
			peer_pub_key,
			(size_t)MYCEL_CRYPTO_KEM_PUBKEY_SIZE,
			nullptr,
			0U
		);
		EVP_PKEY_CTX* ectx = (pkey != nullptr) ? EVP_PKEY_CTX_new_from_pkey(nullptr, pkey, nullptr) : nullptr;

		if ((ectx != nullptr) && (EVP_PKEY_encapsulate_init(ectx, nullptr) == 1)) {
			size_t ct_len = (size_t)MYCEL_CRYPTO_KEM_CT_SIZE;
			size_t ss_len = (size_t)MYCEL_CRYPTO_KEM_SECRET_SIZE;
			const int enc_ok = EVP_PKEY_encapsulate(ectx, out_ct, &ct_len, out_shared_secret, &ss_len);

			output = ((enc_ok == 1) &&
				(ct_len == (size_t)MYCEL_CRYPTO_KEM_CT_SIZE) &&
				(ss_len == (size_t)MYCEL_CRYPTO_KEM_SECRET_SIZE))
				? MYCEL_CRYPTO_OK
				: MYCEL_CRYPTO_ERR_KEM;
		}

		EVP_PKEY_CTX_free(ectx);
		EVP_PKEY_free(pkey);
	}

	return output;
}

MycelCryptoErr mycelCryptoKemDecapsulate(const MycelKemKeyPair* kp, const uint8_t* ct, uint8_t* out_shared_secret) {
	MycelCryptoErr output = MYCEL_CRYPTO_ERR_NULL;

	if ((kp != nullptr) && (ct != nullptr) && (out_shared_secret != nullptr)) {
		output = MYCEL_CRYPTO_ERR_INIT;

		EVP_PKEY* pkey = mycelCryptoImportPkey(
			"ML-KEM-768",
			EVP_PKEY_KEYPAIR,
			kp->pub_key,
			sizeof(kp->pub_key),
			kp->priv_key,
			sizeof(kp->priv_key)
		);
		EVP_PKEY_CTX* dctx = (pkey != nullptr) ? EVP_PKEY_CTX_new_from_pkey(nullptr, pkey, nullptr) : nullptr;

		if ((dctx != nullptr) && (EVP_PKEY_decapsulate_init(dctx, nullptr) == 1)) {
			size_t ss_len = (size_t)MYCEL_CRYPTO_KEM_SECRET_SIZE;
			const int dec_ok = EVP_PKEY_decapsulate(
				dctx,
				out_shared_secret,
				&ss_len,
				ct,
				(size_t)MYCEL_CRYPTO_KEM_CT_SIZE
			);

			output = ((dec_ok == 1) && (ss_len == (size_t)MYCEL_CRYPTO_KEM_SECRET_SIZE))
				? MYCEL_CRYPTO_OK
				: MYCEL_CRYPTO_ERR_KEM;
		}

		EVP_PKEY_CTX_free(dctx);
		EVP_PKEY_free(pkey);
	}

	return output;
}

#pragma endregion

#pragma region Session Key Derivation

MycelCryptoErr mycelCryptoDeriveSessionKeys(const uint8_t* shared_secret, const uint8_t* transcript_hash, bool is_initiator, MycelSessionKeysPtr out_keys) {
	MycelCryptoErr output = MYCEL_CRYPTO_ERR_NULL;

	if ((shared_secret != nullptr) && (transcript_hash != nullptr) && (out_keys != nullptr)) {
		static const char info_label[] = "mycel-v1-session-keys";
		uint8_t okm[((size_t)MYCEL_CRYPTO_AEAD_KEY_SIZE * 2U) + ((size_t)MYCEL_CRYPTO_NONCE_SALT_SIZE * 2U)] = { 0 };

		OSSL_PARAM params[] = {
			OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char*)"SHA256", 0U),
			OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void*)shared_secret, (size_t)MYCEL_CRYPTO_KEM_SECRET_SIZE),
			OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void*)transcript_hash, (size_t)MYCEL_CRYPTO_HASH_SIZE),
			OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void*)info_label, sizeof(info_label) - 1U),
			OSSL_PARAM_construct_end()
		};

		output = MYCEL_CRYPTO_ERR_INIT;
		EVP_KDF* kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
		EVP_KDF_CTX* kctx = (kdf != nullptr) ? EVP_KDF_CTX_new(kdf) : nullptr;

		if (kctx != nullptr) {
			output = (EVP_KDF_derive(kctx, okm, sizeof(okm), params) == 1) ? MYCEL_CRYPTO_OK : MYCEL_CRYPTO_ERR_KDF;
		}

		if (output == MYCEL_CRYPTO_OK) {
			const size_t key_sz = (size_t)MYCEL_CRYPTO_AEAD_KEY_SIZE;
			const size_t salt_sz = (size_t)MYCEL_CRYPTO_NONCE_SALT_SIZE;
			const uint8_t* i2r_key = &okm[0];
			const uint8_t* r2i_key = &okm[key_sz];
			const uint8_t* i2r_salt = &okm[key_sz * 2U];
			const uint8_t* r2i_salt = &okm[(key_sz * 2U) + salt_sz];

			memcpy(out_keys->tx_key, is_initiator ? i2r_key : r2i_key, key_sz);
			memcpy(out_keys->rx_key, is_initiator ? r2i_key : i2r_key, key_sz);
			memcpy(out_keys->tx_salt, is_initiator ? i2r_salt : r2i_salt, salt_sz);
			memcpy(out_keys->rx_salt, is_initiator ? r2i_salt : i2r_salt, salt_sz);
		}

		mycelCryptoSecureZero(okm, sizeof(okm));
		EVP_KDF_CTX_free(kctx);
		EVP_KDF_free(kdf);
	}

	return output;
}

#pragma endregion

#pragma region Authenticated Frame Encryption

MycelCryptoErr mycelCryptoBuildNonce(const uint8_t* salt, uint64_t seq_num, uint8_t* out_nonce) {
	MycelCryptoErr output = MYCEL_CRYPTO_ERR_NULL;

	if ((salt != nullptr) && (out_nonce != nullptr)) {
		memcpy(out_nonce, salt, (size_t)MYCEL_CRYPTO_NONCE_SALT_SIZE);
		out_nonce[4] = (uint8_t)((seq_num >> 56U) & 0xFFU);
		out_nonce[5] = (uint8_t)((seq_num >> 48U) & 0xFFU);
		out_nonce[6] = (uint8_t)((seq_num >> 40U) & 0xFFU);
		out_nonce[7] = (uint8_t)((seq_num >> 32U) & 0xFFU);
		out_nonce[8] = (uint8_t)((seq_num >> 24U) & 0xFFU);
		out_nonce[9] = (uint8_t)((seq_num >> 16U) & 0xFFU);
		out_nonce[10] = (uint8_t)((seq_num >> 8U) & 0xFFU);
		out_nonce[11] = (uint8_t)(seq_num & 0xFFU);
		output = MYCEL_CRYPTO_OK;
	}

	return output;
}

MycelCryptoErr mycelCryptoSeal(const uint8_t* key, const uint8_t* nonce, const uint8_t* aad, size_t aad_len, const uint8_t* plaintext, size_t plaintext_len, uint8_t* out_ciphertext, uint8_t* out_tag) {
	MycelCryptoErr output = MYCEL_CRYPTO_ERR_NULL;
	const bool has_valid_aad = (aad_len == 0U) || (aad != nullptr);
	const bool has_valid_pt = (plaintext_len == 0U) || ((plaintext != nullptr) && (out_ciphertext != nullptr));

	if ((key != nullptr) && (nonce != nullptr) && (out_tag != nullptr) && has_valid_aad && has_valid_pt) {
		output = ((aad_len <= (size_t)INT_MAX) && (plaintext_len <= (size_t)INT_MAX))
			? MYCEL_CRYPTO_OK
			: MYCEL_CRYPTO_ERR_BUFFER;

		EVP_CIPHER_CTX* ctx = nullptr;

		if (output == MYCEL_CRYPTO_OK) {
			ctx = EVP_CIPHER_CTX_new();
			const bool init_ok = (ctx != nullptr) &&
				(EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), nullptr, nullptr, nullptr) == 1) &&
				(EVP_EncryptInit_ex(ctx, nullptr, nullptr, key, nonce) == 1);
			output = init_ok ? MYCEL_CRYPTO_OK : MYCEL_CRYPTO_ERR_INIT;
		}

		if ((output == MYCEL_CRYPTO_OK) && (aad_len > 0U)) {
			int aad_outl = 0;
			output = (EVP_EncryptUpdate(ctx, nullptr, &aad_outl, aad, (int)aad_len) == 1)
				? MYCEL_CRYPTO_OK
				: MYCEL_CRYPTO_ERR_AEAD;
		}

		if ((output == MYCEL_CRYPTO_OK) && (plaintext_len > 0U)) {
			int ct_outl = 0;
			output = (EVP_EncryptUpdate(ctx, out_ciphertext, &ct_outl, plaintext, (int)plaintext_len) == 1)
				? MYCEL_CRYPTO_OK
				: MYCEL_CRYPTO_ERR_AEAD;
		}

		if (output == MYCEL_CRYPTO_OK) {
			uint8_t fin_buf[16] = { 0 };
			int finl = 0;
			const bool fin_ok = (EVP_EncryptFinal_ex(ctx, fin_buf, &finl) == 1) &&
				(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, (int)MYCEL_AUTH_TAG_SIZE, out_tag) == 1);
			output = fin_ok ? MYCEL_CRYPTO_OK : MYCEL_CRYPTO_ERR_AEAD;
		}

		EVP_CIPHER_CTX_free(ctx);
	}

	return output;
}

MycelCryptoErr mycelCryptoOpen(const uint8_t* key, const uint8_t* nonce, const uint8_t* aad, size_t aad_len, const uint8_t* ciphertext, size_t ciphertext_len, const uint8_t* tag, uint8_t* out_plaintext) {
	MycelCryptoErr output = MYCEL_CRYPTO_ERR_NULL;
	const bool has_valid_aad = (aad_len == 0U) || (aad != nullptr);
	const bool has_valid_ct = (ciphertext_len == 0U) || ((ciphertext != nullptr) && (out_plaintext != nullptr));

	if ((key != nullptr) && (nonce != nullptr) && (tag != nullptr) && has_valid_aad && has_valid_ct) {
		output = ((aad_len <= (size_t)INT_MAX) && (ciphertext_len <= (size_t)INT_MAX))
			? MYCEL_CRYPTO_OK
			: MYCEL_CRYPTO_ERR_BUFFER;

		EVP_CIPHER_CTX* ctx = nullptr;

		if (output == MYCEL_CRYPTO_OK) {
			ctx = EVP_CIPHER_CTX_new();
			const bool init_ok = (ctx != nullptr) &&
				(EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), nullptr, nullptr, nullptr) == 1) &&
				(EVP_DecryptInit_ex(ctx, nullptr, nullptr, key, nonce) == 1) &&
				(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, (int)MYCEL_AUTH_TAG_SIZE, (void*)tag) == 1);
			output = init_ok ? MYCEL_CRYPTO_OK : MYCEL_CRYPTO_ERR_INIT;
		}

		if ((output == MYCEL_CRYPTO_OK) && (aad_len > 0U)) {
			int aad_outl = 0;
			output = (EVP_DecryptUpdate(ctx, nullptr, &aad_outl, aad, (int)aad_len) == 1)
				? MYCEL_CRYPTO_OK
				: MYCEL_CRYPTO_ERR_AEAD;
		}

		if ((output == MYCEL_CRYPTO_OK) && (ciphertext_len > 0U)) {
			int pt_outl = 0;
			output = (EVP_DecryptUpdate(ctx, out_plaintext, &pt_outl, ciphertext, (int)ciphertext_len) == 1)
				? MYCEL_CRYPTO_OK
				: MYCEL_CRYPTO_ERR_AEAD;
		}

		if (output == MYCEL_CRYPTO_OK) {
			uint8_t fin_buf[16] = { 0 };
			int finl = 0;
			output = (EVP_DecryptFinal_ex(ctx, fin_buf, &finl) == 1)
				? MYCEL_CRYPTO_OK
				: MYCEL_CRYPTO_ERR_AUTH_TAG;
		}

		if ((output != MYCEL_CRYPTO_OK) && (out_plaintext != nullptr) && (ciphertext_len > 0U)) {
			mycelCryptoSecureZero(out_plaintext, ciphertext_len);
		}

		EVP_CIPHER_CTX_free(ctx);
	}

	return output;
}

#pragma endregion

#pragma region Anti-DoS Stateless Cookies

MycelCryptoErr mycelCryptoCookieSecretInit(MycelCookieSecretPtr out_secret, uint64_t initial_epoch) {
	MycelCryptoErr output = MYCEL_CRYPTO_ERR_NULL;

	if (out_secret != nullptr) {
		memset(out_secret, 0, sizeof(*out_secret));
		output = mycelCryptoRandomBytes(out_secret->current_secret, sizeof(out_secret->current_secret));

		if (output == MYCEL_CRYPTO_OK) {
			output = mycelCryptoRandomBytes(out_secret->prev_secret, sizeof(out_secret->prev_secret));
		}

		if (output == MYCEL_CRYPTO_OK) {
			out_secret->epoch = initial_epoch;
		}

		if (output != MYCEL_CRYPTO_OK) {
			mycelCryptoSecureZero(out_secret, sizeof(*out_secret));
		}
	}

	return output;
}

MycelCryptoErr mycelCryptoCookieSecretRotate(MycelCookieSecretPtr secret, uint64_t new_epoch) {
	MycelCryptoErr output = MYCEL_CRYPTO_ERR_NULL;

	if (secret != nullptr) {
		uint8_t next_secret[MYCEL_CRYPTO_COOKIE_SECRET_SIZE] = { 0 };
		output = mycelCryptoRandomBytes(next_secret, sizeof(next_secret));

		if (output == MYCEL_CRYPTO_OK) {
			memcpy(secret->prev_secret, secret->current_secret, sizeof(secret->prev_secret));
			memcpy(secret->current_secret, next_secret, sizeof(secret->current_secret));
			secret->epoch = new_epoch;
		}

		mycelCryptoSecureZero(next_secret, sizeof(next_secret));
	}

	return output;
}

MycelCryptoErr mycelCryptoCookieCompute(const MycelCookieSecret* secret, uint64_t epoch, const uint8_t* addr_hash, uint8_t* out_cookie) {
	MycelCryptoErr output = MYCEL_CRYPTO_ERR_NULL;

	if ((secret != nullptr) && (addr_hash != nullptr) && (out_cookie != nullptr)) {
		const uint8_t* selected_key = nullptr;

		if (epoch == secret->epoch) {
			selected_key = secret->current_secret;
		}
		if ((selected_key == nullptr) && (secret->epoch > 0ULL) && (epoch == (secret->epoch - 1ULL))) {
			selected_key = secret->prev_secret;
		}

		output = (selected_key != nullptr)
			? mycelCryptoComputeCookieHmac(selected_key, epoch, addr_hash, out_cookie)
			: MYCEL_CRYPTO_ERR_BUFFER;
	}

	return output;
}

MycelCryptoErr mycelCryptoCookieVerify(const MycelCookieSecret* secret, const uint8_t* addr_hash, const uint8_t* cookie) {
	MycelCryptoErr output = MYCEL_CRYPTO_ERR_NULL;

	if ((secret != nullptr) && (addr_hash != nullptr) && (cookie != nullptr)) {
		uint8_t expected[MYCEL_CRYPTO_COOKIE_SIZE] = { 0 };
		bool matched = false;

		output = mycelCryptoComputeCookieHmac(secret->current_secret, secret->epoch, addr_hash, expected);

		if ((output == MYCEL_CRYPTO_OK) && (CRYPTO_memcmp(expected, cookie, sizeof(expected)) == 0)) {
			matched = true;
		}

		if ((output == MYCEL_CRYPTO_OK) && (!matched) && (secret->epoch > 0ULL)) {
			output = mycelCryptoComputeCookieHmac(secret->prev_secret, secret->epoch - 1ULL, addr_hash, expected);

			if ((output == MYCEL_CRYPTO_OK) && (CRYPTO_memcmp(expected, cookie, sizeof(expected)) == 0)) {
				matched = true;
			}
		}

		if (output == MYCEL_CRYPTO_OK) {
			output = matched ? MYCEL_CRYPTO_OK : MYCEL_CRYPTO_ERR_AUTH_TAG;
		}

		mycelCryptoSecureZero(expected, sizeof(expected));
	}

	return output;
}

#pragma endregion

#pragma endregion
