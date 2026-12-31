#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <cmocka.h>
#include <string.h>

#include "core/crypto.h"

#pragma region Crypto unit tests

static void testCryptoRandomAndZero(void** state) {
	(void)state;

	uint8_t buf[32] = { 0 };
	uint8_t zeros[32] = { 0 };

	assert_int_equal((int)mycelCryptoRandomBytes(nullptr, sizeof(buf)), (int)MYCEL_CRYPTO_ERR_NULL);
	assert_int_equal((int)mycelCryptoRandomBytes(buf, 0U), (int)MYCEL_CRYPTO_OK);
	assert_int_equal((int)mycelCryptoRandomBytes(buf, sizeof(buf)), (int)MYCEL_CRYPTO_OK);
	assert_true(memcmp(buf, zeros, sizeof(buf)) != 0);

	mycelCryptoSecureZero(nullptr, sizeof(buf));
	mycelCryptoSecureZero(buf, 0U);
	assert_true(memcmp(buf, zeros, sizeof(buf)) != 0);

	mycelCryptoSecureZero(buf, sizeof(buf));
	assert_memory_equal(buf, zeros, sizeof(buf));
}

static void testCryptoIdentitySignAndVerify(void** state) {
	(void)state;

	MycelIdentityKeyPair kp = { 0 };
	MycelPeerId derived_id = { 0 };
	uint8_t sig[MYCEL_CRYPTO_DSA_SIG_SIZE] = { 0 };
	uint8_t msg[32] = { 0 };

	memset(msg, 0x5AU, sizeof(msg));

	assert_int_equal((int)mycelCryptoIdentityGenerate(nullptr), (int)MYCEL_CRYPTO_ERR_NULL);
	assert_int_equal((int)mycelCryptoDerivePeerId(nullptr, &derived_id), (int)MYCEL_CRYPTO_ERR_NULL);
	assert_int_equal((int)mycelCryptoDerivePeerId(kp.pub_key, nullptr), (int)MYCEL_CRYPTO_ERR_NULL);

	assert_int_equal((int)mycelCryptoIdentityGenerate(&kp), (int)MYCEL_CRYPTO_OK);
	assert_int_equal((int)mycelCryptoDerivePeerId(kp.pub_key, &derived_id), (int)MYCEL_CRYPTO_OK);
	assert_memory_equal(kp.peer_id.bytes, derived_id.bytes, sizeof(kp.peer_id.bytes));

	assert_int_equal((int)mycelCryptoIdentitySign(nullptr, msg, sizeof(msg), sig), (int)MYCEL_CRYPTO_ERR_NULL);
	assert_int_equal((int)mycelCryptoIdentitySign(&kp, msg, sizeof(msg), nullptr), (int)MYCEL_CRYPTO_ERR_NULL);
	assert_int_equal((int)mycelCryptoIdentitySign(&kp, nullptr, sizeof(msg), sig), (int)MYCEL_CRYPTO_ERR_NULL);

	assert_int_equal((int)mycelCryptoIdentitySign(&kp, msg, sizeof(msg), sig), (int)MYCEL_CRYPTO_OK);
	assert_int_equal((int)mycelCryptoIdentityVerify(kp.pub_key, msg, sizeof(msg), sig), (int)MYCEL_CRYPTO_OK);

	assert_int_equal((int)mycelCryptoIdentitySign(&kp, nullptr, 0U, sig), (int)MYCEL_CRYPTO_OK);
	assert_int_equal((int)mycelCryptoIdentityVerify(kp.pub_key, nullptr, 0U, sig), (int)MYCEL_CRYPTO_OK);

	assert_int_equal((int)mycelCryptoIdentitySign(&kp, msg, sizeof(msg), sig), (int)MYCEL_CRYPTO_OK);
	msg[0] ^= 0x01U;
	assert_int_equal((int)mycelCryptoIdentityVerify(kp.pub_key, msg, sizeof(msg), sig), (int)MYCEL_CRYPTO_ERR_VERIFY);
	msg[0] ^= 0x01U;
	assert_int_equal((int)mycelCryptoIdentityVerify(kp.pub_key, msg, sizeof(msg), sig), (int)MYCEL_CRYPTO_OK);

	sig[10] ^= 0x80U;
	assert_int_equal((int)mycelCryptoIdentityVerify(kp.pub_key, msg, sizeof(msg), sig), (int)MYCEL_CRYPTO_ERR_VERIFY);

	mycelCryptoSecureZero(&kp, sizeof(kp));
}

static void testCryptoKemKeyExchange(void** state) {
	(void)state;

	MycelKemKeyPair kp = { 0 };
	uint8_t ct[MYCEL_CRYPTO_KEM_CT_SIZE] = { 0 };
	uint8_t ss_sender[MYCEL_CRYPTO_KEM_SECRET_SIZE] = { 0 };
	uint8_t ss_receiver[MYCEL_CRYPTO_KEM_SECRET_SIZE] = { 0 };
	uint8_t ss_tampered[MYCEL_CRYPTO_KEM_SECRET_SIZE] = { 0 };

	assert_int_equal((int)mycelCryptoKemKeygen(nullptr), (int)MYCEL_CRYPTO_ERR_NULL);
	assert_int_equal((int)mycelCryptoKemKeygen(&kp), (int)MYCEL_CRYPTO_OK);

	assert_int_equal((int)mycelCryptoKemEncapsulate(nullptr, ct, ss_sender), (int)MYCEL_CRYPTO_ERR_NULL);
	assert_int_equal((int)mycelCryptoKemEncapsulate(kp.pub_key, nullptr, ss_sender), (int)MYCEL_CRYPTO_ERR_NULL);
	assert_int_equal((int)mycelCryptoKemEncapsulate(kp.pub_key, ct, nullptr), (int)MYCEL_CRYPTO_ERR_NULL);

	assert_int_equal((int)mycelCryptoKemEncapsulate(kp.pub_key, ct, ss_sender), (int)MYCEL_CRYPTO_OK);

	assert_int_equal((int)mycelCryptoKemDecapsulate(nullptr, ct, ss_receiver), (int)MYCEL_CRYPTO_ERR_NULL);
	assert_int_equal((int)mycelCryptoKemDecapsulate(&kp, nullptr, ss_receiver), (int)MYCEL_CRYPTO_ERR_NULL);
	assert_int_equal((int)mycelCryptoKemDecapsulate(&kp, ct, nullptr), (int)MYCEL_CRYPTO_ERR_NULL);

	assert_int_equal((int)mycelCryptoKemDecapsulate(&kp, ct, ss_receiver), (int)MYCEL_CRYPTO_OK);
	assert_memory_equal(ss_sender, ss_receiver, sizeof(ss_sender));

	ct[0] ^= 0xFFU;
	const MycelCryptoErr tamper_rc = mycelCryptoKemDecapsulate(&kp, ct, ss_tampered);
	if (tamper_rc == MYCEL_CRYPTO_OK) {
		assert_true(memcmp(ss_sender, ss_tampered, sizeof(ss_sender)) != 0);
	} else {
		assert_int_equal((int)tamper_rc, (int)MYCEL_CRYPTO_ERR_KEM);
	}

	mycelCryptoSecureZero(&kp, sizeof(kp));
	mycelCryptoSecureZero(ss_sender, sizeof(ss_sender));
	mycelCryptoSecureZero(ss_receiver, sizeof(ss_receiver));
	mycelCryptoSecureZero(ss_tampered, sizeof(ss_tampered));
}

static void testCryptoDeriveSessionKeys(void** state) {
	(void)state;

	uint8_t shared_secret[MYCEL_CRYPTO_KEM_SECRET_SIZE] = { 0 };
	uint8_t transcript_a[MYCEL_CRYPTO_HASH_SIZE] = { 0 };
	uint8_t transcript_b[MYCEL_CRYPTO_HASH_SIZE] = { 0 };
	MycelSessionKeys init_keys = { 0 };
	MycelSessionKeys resp_keys = { 0 };
	MycelSessionKeys alt_keys = { 0 };

	memset(shared_secret, 0x19U, sizeof(shared_secret));
	memset(transcript_a, 0xA4U, sizeof(transcript_a));
	memset(transcript_b, 0xA4U, sizeof(transcript_b));
	transcript_b[31] ^= 0x01U;

	assert_int_equal((int)mycelCryptoDeriveSessionKeys(nullptr, transcript_a, true, &init_keys), (int)MYCEL_CRYPTO_ERR_NULL);
	assert_int_equal((int)mycelCryptoDeriveSessionKeys(shared_secret, nullptr, true, &init_keys), (int)MYCEL_CRYPTO_ERR_NULL);
	assert_int_equal((int)mycelCryptoDeriveSessionKeys(shared_secret, transcript_a, true, nullptr), (int)MYCEL_CRYPTO_ERR_NULL);

	assert_int_equal((int)mycelCryptoDeriveSessionKeys(shared_secret, transcript_a, true, &init_keys), (int)MYCEL_CRYPTO_OK);
	assert_int_equal((int)mycelCryptoDeriveSessionKeys(shared_secret, transcript_a, false, &resp_keys), (int)MYCEL_CRYPTO_OK);

	assert_memory_equal(init_keys.tx_key, resp_keys.rx_key, (size_t)MYCEL_CRYPTO_AEAD_KEY_SIZE);
	assert_memory_equal(init_keys.rx_key, resp_keys.tx_key, (size_t)MYCEL_CRYPTO_AEAD_KEY_SIZE);
	assert_memory_equal(init_keys.tx_salt, resp_keys.rx_salt, (size_t)MYCEL_CRYPTO_NONCE_SALT_SIZE);
	assert_memory_equal(init_keys.rx_salt, resp_keys.tx_salt, (size_t)MYCEL_CRYPTO_NONCE_SALT_SIZE);
	assert_true(memcmp(init_keys.tx_key, init_keys.rx_key, (size_t)MYCEL_CRYPTO_AEAD_KEY_SIZE) != 0);

	assert_int_equal((int)mycelCryptoDeriveSessionKeys(shared_secret, transcript_b, true, &alt_keys), (int)MYCEL_CRYPTO_OK);
	assert_true(memcmp(init_keys.tx_key, alt_keys.tx_key, (size_t)MYCEL_CRYPTO_AEAD_KEY_SIZE) != 0);

	mycelCryptoSecureZero(&init_keys, sizeof(init_keys));
	mycelCryptoSecureZero(&resp_keys, sizeof(resp_keys));
	mycelCryptoSecureZero(&alt_keys, sizeof(alt_keys));
}

static void testCryptoAeadBuildNonceSealAndOpen(void** state) {
	(void)state;

	const uint8_t salt[MYCEL_CRYPTO_NONCE_SALT_SIZE] = { 0xAAU, 0xBBU, 0xCCU, 0xDDU };
	const uint8_t expected_nonce[MYCEL_CRYPTO_AEAD_NONCE_SIZE] = {
		0xAAU, 0xBBU, 0xCCU, 0xDDU,
		0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U, 0x08U
	};
	uint8_t nonce[MYCEL_CRYPTO_AEAD_NONCE_SIZE] = { 0 };
	uint8_t key[MYCEL_CRYPTO_AEAD_KEY_SIZE] = { 0 };
	uint8_t aad[16] = { 0 };
	uint8_t plaintext[24] = { 0 };
	uint8_t ciphertext[24] = { 0 };
	uint8_t decrypted[24] = { 0 };
	uint8_t inplace_buf[24] = { 0 };
	uint8_t zeros[24] = { 0 };
	uint8_t tag[MYCEL_AUTH_TAG_SIZE] = { 0 };

	memset(key, 0x42U, sizeof(key));
	memset(aad, 0x11U, sizeof(aad));
	for (size_t i = 0U; i < sizeof(plaintext); i++) {
		plaintext[i] = (uint8_t)(i + 1U);
	}

	assert_int_equal((int)mycelCryptoBuildNonce(nullptr, 1ULL, nonce), (int)MYCEL_CRYPTO_ERR_NULL);
	assert_int_equal((int)mycelCryptoBuildNonce(salt, 1ULL, nullptr), (int)MYCEL_CRYPTO_ERR_NULL);
	assert_int_equal((int)mycelCryptoBuildNonce(salt, 0x0102030405060708ULL, nonce), (int)MYCEL_CRYPTO_OK);
	assert_memory_equal(nonce, expected_nonce, sizeof(expected_nonce));

	assert_int_equal((int)mycelCryptoSeal(nullptr, nonce, aad, sizeof(aad), plaintext, sizeof(plaintext), ciphertext, tag), (int)MYCEL_CRYPTO_ERR_NULL);
	assert_int_equal((int)mycelCryptoSeal(key, nonce, aad, sizeof(aad), plaintext, sizeof(plaintext), ciphertext, tag), (int)MYCEL_CRYPTO_OK);
	assert_true(memcmp(ciphertext, plaintext, sizeof(plaintext)) != 0);

	assert_int_equal((int)mycelCryptoOpen(key, nonce, aad, sizeof(aad), ciphertext, sizeof(ciphertext), tag, decrypted), (int)MYCEL_CRYPTO_OK);
	assert_memory_equal(decrypted, plaintext, sizeof(plaintext));

	aad[0] ^= 0x01U;
	assert_int_equal((int)mycelCryptoOpen(key, nonce, aad, sizeof(aad), ciphertext, sizeof(ciphertext), tag, decrypted), (int)MYCEL_CRYPTO_ERR_AUTH_TAG);
	assert_memory_equal(decrypted, zeros, sizeof(decrypted));
	aad[0] ^= 0x01U;

	memset(decrypted, 0xFFU, sizeof(decrypted));
	ciphertext[5] ^= 0x02U;
	assert_int_equal((int)mycelCryptoOpen(key, nonce, aad, sizeof(aad), ciphertext, sizeof(ciphertext), tag, decrypted), (int)MYCEL_CRYPTO_ERR_AUTH_TAG);
	assert_memory_equal(decrypted, zeros, sizeof(decrypted));
	ciphertext[5] ^= 0x02U;

	memset(decrypted, 0xFFU, sizeof(decrypted));
	tag[0] ^= 0x04U;
	assert_int_equal((int)mycelCryptoOpen(key, nonce, aad, sizeof(aad), ciphertext, sizeof(ciphertext), tag, decrypted), (int)MYCEL_CRYPTO_ERR_AUTH_TAG);
	assert_memory_equal(decrypted, zeros, sizeof(decrypted));
	tag[0] ^= 0x04U;

	memcpy(inplace_buf, plaintext, sizeof(plaintext));
	assert_int_equal((int)mycelCryptoSeal(key, nonce, aad, sizeof(aad), inplace_buf, sizeof(inplace_buf), inplace_buf, tag), (int)MYCEL_CRYPTO_OK);
	assert_int_equal((int)mycelCryptoOpen(key, nonce, aad, sizeof(aad), inplace_buf, sizeof(inplace_buf), tag, inplace_buf), (int)MYCEL_CRYPTO_OK);
	assert_memory_equal(inplace_buf, plaintext, sizeof(plaintext));

	assert_int_equal((int)mycelCryptoSeal(key, nonce, aad, sizeof(aad), nullptr, 0U, nullptr, tag), (int)MYCEL_CRYPTO_OK);
	assert_int_equal((int)mycelCryptoOpen(key, nonce, aad, sizeof(aad), nullptr, 0U, tag, nullptr), (int)MYCEL_CRYPTO_OK);
	aad[0] ^= 0x80U;
	assert_int_equal((int)mycelCryptoOpen(key, nonce, aad, sizeof(aad), nullptr, 0U, tag, nullptr), (int)MYCEL_CRYPTO_ERR_AUTH_TAG);
}

static void testCryptoStatelessCookies(void** state) {
	(void)state;

	MycelCookieSecret secret = { 0 };
	uint8_t addr_a[MYCEL_CRYPTO_HASH_SIZE] = { 0 };
	uint8_t addr_b[MYCEL_CRYPTO_HASH_SIZE] = { 0 };
	uint8_t cookie_e100[MYCEL_CRYPTO_COOKIE_SIZE] = { 0 };
	uint8_t cookie_e101[MYCEL_CRYPTO_COOKIE_SIZE] = { 0 };

	memset(addr_a, 0x31U, sizeof(addr_a));
	memset(addr_b, 0x32U, sizeof(addr_b));

	assert_int_equal((int)mycelCryptoCookieSecretInit(nullptr, 100ULL), (int)MYCEL_CRYPTO_ERR_NULL);
	assert_int_equal((int)mycelCryptoCookieSecretInit(&secret, 100ULL), (int)MYCEL_CRYPTO_OK);
	assert_int_equal((uintmax_t)secret.epoch, (uintmax_t)100ULL);

	assert_int_equal((int)mycelCryptoCookieCompute(nullptr, 100ULL, addr_a, cookie_e100), (int)MYCEL_CRYPTO_ERR_NULL);
	assert_int_equal((int)mycelCryptoCookieCompute(&secret, 98ULL, addr_a, cookie_e100), (int)MYCEL_CRYPTO_ERR_BUFFER);
	assert_int_equal((int)mycelCryptoCookieCompute(&secret, 101ULL, addr_a, cookie_e100), (int)MYCEL_CRYPTO_ERR_BUFFER);

	assert_int_equal((int)mycelCryptoCookieCompute(&secret, 100ULL, addr_a, cookie_e100), (int)MYCEL_CRYPTO_OK);
	assert_int_equal((int)mycelCryptoCookieVerify(&secret, addr_a, cookie_e100), (int)MYCEL_CRYPTO_OK);
	assert_int_equal((int)mycelCryptoCookieVerify(&secret, addr_b, cookie_e100), (int)MYCEL_CRYPTO_ERR_AUTH_TAG);

	assert_int_equal((int)mycelCryptoCookieSecretRotate(&secret, 101ULL), (int)MYCEL_CRYPTO_OK);
	assert_int_equal((uintmax_t)secret.epoch, (uintmax_t)101ULL);
	assert_int_equal((int)mycelCryptoCookieVerify(&secret, addr_a, cookie_e100), (int)MYCEL_CRYPTO_OK);

	assert_int_equal((int)mycelCryptoCookieCompute(&secret, 101ULL, addr_a, cookie_e101), (int)MYCEL_CRYPTO_OK);
	assert_int_equal((int)mycelCryptoCookieVerify(&secret, addr_a, cookie_e101), (int)MYCEL_CRYPTO_OK);

	assert_int_equal((int)mycelCryptoCookieSecretRotate(&secret, 102ULL), (int)MYCEL_CRYPTO_OK);
	assert_int_equal((int)mycelCryptoCookieVerify(&secret, addr_a, cookie_e100), (int)MYCEL_CRYPTO_ERR_AUTH_TAG);
	assert_int_equal((int)mycelCryptoCookieVerify(&secret, addr_a, cookie_e101), (int)MYCEL_CRYPTO_OK);

	mycelCryptoSecureZero(&secret, sizeof(secret));
}

#pragma endregion

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(testCryptoRandomAndZero),
		cmocka_unit_test(testCryptoIdentitySignAndVerify),
		cmocka_unit_test(testCryptoKemKeyExchange),
		cmocka_unit_test(testCryptoDeriveSessionKeys),
		cmocka_unit_test(testCryptoAeadBuildNonceSealAndOpen),
		cmocka_unit_test(testCryptoStatelessCookies),
	};

	return cmocka_run_group_tests(tests, nullptr, nullptr);
}