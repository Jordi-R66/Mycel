#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <cmocka.h>

#include "common/wire.h"
#include "core/identity.h"

#pragma region Identity unit tests

static void test_identity_generate_and_verify(void** state) {
	(void)state;

	MycelLocalIdentity id = {};
	const uint64_t now_sec = 1000000ULL;
	const uint64_t ttl_sec = 3600ULL;

	assert_int_equal(
		mycelIdentityGenerateLocal(&id, now_sec, ttl_sec, 300U),
		MYCEL_IDENTITY_OK
	);
	assert_false(mycelPeerIdIsZero(&id.root_kp.peer_id));
	assert_int_equal(id.active_deleg.version, MYCEL_IDENTITY_DELEG_VERSION);
	assert_int_equal(id.active_deleg.seq_num, 1ULL);
	assert_int_equal(id.active_deleg.valid_from_sec, now_sec);
	assert_int_equal(id.active_deleg.valid_until_sec, now_sec + ttl_sec);
	assert_int_equal(id.active_deleg.grace_sec, 300U);

	MycelPeerId verified_id = {};
	assert_int_equal(
		mycelIdentityVerifyDelegation(&id.active_deleg, now_sec + 10ULL, &verified_id),
		MYCEL_IDENTITY_OK
	);
	assert_true(mycelPeerIdEquals(&verified_id, &id.root_kp.peer_id));

	assert_int_equal(
		mycelIdentityVerifyDelegation(&id.active_deleg, now_sec - 1ULL, &verified_id),
		MYCEL_IDENTITY_ERR_EXPIRED
	);
	assert_int_equal(
		mycelIdentityVerifyDelegation(&id.active_deleg, now_sec + ttl_sec, &verified_id),
		MYCEL_IDENTITY_ERR_EXPIRED
	);

	id.active_deleg.op_pub_key[0] ^= 0xFFU;
	assert_int_equal(
		mycelIdentityVerifyDelegation(&id.active_deleg, now_sec + 10ULL, &verified_id),
		MYCEL_IDENTITY_ERR_VERIFY
	);

	mycelIdentityDestroyLocal(&id);
}

static void test_identity_wire_roundtrip(void** state) {
	(void)state;

	MycelLocalIdentity id = {};
	assert_int_equal(mycelIdentityGenerateLocal(&id, 5000ULL, 7200ULL, 120U), MYCEL_IDENTITY_OK);

	uint8_t wire_buf[MYCEL_IDENTITY_DELEG_WIRE_SIZE] = {};
	MycelWireWriter w = {};
	assert_int_equal(mycelWireWriterInit(&w, wire_buf, sizeof(wire_buf)), MYCEL_WIRE_OK);
	assert_int_equal(mycelIdentityEncodeDelegation(&w, &id.active_deleg), MYCEL_IDENTITY_OK);
	assert_int_equal(mycelWireWriterLen(&w), MYCEL_IDENTITY_DELEG_WIRE_SIZE);

	MycelWireReader r = {};
	MycelKeyDelegation decoded = {};
	assert_int_equal(mycelWireReaderInit(&r, wire_buf, sizeof(wire_buf)), MYCEL_WIRE_OK);
	assert_int_equal(mycelIdentityDecodeDelegation(&r, &decoded), MYCEL_IDENTITY_OK);
	assert_memory_equal(&decoded, &id.active_deleg, sizeof(decoded));

	MycelPeerId peer_id = {};
	assert_int_equal(mycelIdentityVerifyDelegation(&decoded, 5001ULL, &peer_id), MYCEL_IDENTITY_OK);
	assert_true(mycelPeerIdEquals(&peer_id, &id.root_kp.peer_id));

	mycelIdentityDestroyLocal(&id);
}

static void test_identity_rotation_grace_and_anti_rollback(void** state) {
	(void)state;

	MycelLocalIdentity id = {};
	MycelIdentityCache cache = {};
	MycelPeerId peer_id = {};

	const uint64_t t0 = 10000ULL;
	const uint64_t ttl = 3600ULL;
	const uint32_t grace = 300U;

	assert_int_equal(mycelIdentityGenerateLocal(&id, t0, ttl, grace), MYCEL_IDENTITY_OK);
	assert_int_equal(mycelIdentityCacheInit(&cache, 16U), MYCEL_IDENTITY_OK);

	const MycelPeerId original_peer_id = id.root_kp.peer_id;
	MycelKeyDelegation deleg_v1 = id.active_deleg;
	uint8_t op_key_v1[MYCEL_CRYPTO_DSA_PUBKEY_SIZE] = {};
	memcpy(op_key_v1, id.op_kp.pub_key, sizeof(op_key_v1));

	assert_int_equal(mycelIdentityCacheVerifyAndUpdate(&cache, &deleg_v1, t0 + 10ULL, &peer_id), MYCEL_IDENTITY_OK);
	assert_true(mycelPeerIdEquals(&peer_id, &original_peer_id));
	assert_true(mycelIdentityCacheIsKeyAuthorized(&cache, &original_peer_id, op_key_v1, t0 + 10ULL));

	const uint64_t t1 = t0 + 100ULL;
	assert_int_equal(
		mycelIdentityRotateOperationalKey(&id, t1, ttl, grace, (uint8_t)MYCEL_DELEG_FLAG_NONE),
		MYCEL_IDENTITY_OK
	);
	assert_true(mycelPeerIdEquals(&id.root_kp.peer_id, &original_peer_id));
	assert_int_equal(id.active_deleg.seq_num, 2ULL);
	assert_int_not_equal(memcmp(op_key_v1, id.op_kp.pub_key, sizeof(op_key_v1)), 0);

	MycelKeyDelegation deleg_v2 = id.active_deleg;
	uint8_t op_key_v2[MYCEL_CRYPTO_DSA_PUBKEY_SIZE] = {};
	memcpy(op_key_v2, id.op_kp.pub_key, sizeof(op_key_v2));

	assert_int_equal(mycelIdentityCacheVerifyAndUpdate(&cache, &deleg_v2, t1 + 5ULL, &peer_id), MYCEL_IDENTITY_OK);
	assert_true(mycelPeerIdEquals(&peer_id, &original_peer_id));

	assert_true(mycelIdentityCacheIsKeyAuthorized(&cache, &original_peer_id, op_key_v2, t1 + 5ULL));
	assert_true(mycelIdentityCacheIsKeyAuthorized(&cache, &original_peer_id, op_key_v1, t1 + 5ULL + grace - 1ULL));
	assert_false(mycelIdentityCacheIsKeyAuthorized(&cache, &original_peer_id, op_key_v1, t1 + 5ULL + grace));

	assert_int_equal(
		mycelIdentityCacheVerifyAndUpdate(&cache, &deleg_v1, t1 + 20ULL, &peer_id),
		MYCEL_IDENTITY_ERR_ROLLBACK
	);

	const uint64_t t2 = t1 + 50ULL;
	assert_int_equal(
		mycelIdentityRotateOperationalKey(&id, t2, ttl, grace, (uint8_t)MYCEL_DELEG_FLAG_EMERGENCY_REVOKE),
		MYCEL_IDENTITY_OK
	);
	assert_int_equal(id.active_deleg.seq_num, 3ULL);
	assert_int_equal(id.active_deleg.grace_sec, 0U);

	assert_int_equal(
		mycelIdentityCacheVerifyAndUpdate(&cache, &id.active_deleg, t2 + 1ULL, &peer_id),
		MYCEL_IDENTITY_OK
	);
	assert_true(mycelIdentityCacheIsKeyAuthorized(&cache, &original_peer_id, id.op_kp.pub_key, t2 + 1ULL));
	assert_false(mycelIdentityCacheIsKeyAuthorized(&cache, &original_peer_id, op_key_v2, t2 + 1ULL));

	mycelIdentityCacheDestroy(&cache);
	mycelIdentityDestroyLocal(&id);
}

static void test_identity_null_and_invalid_args(void** state) {
	(void)state;

	MycelPeerId peer_id = {};
	MycelLocalIdentity id = {};

	assert_int_equal(mycelIdentityGenerateLocal(nullptr, 100ULL, 100ULL, 0U), MYCEL_IDENTITY_ERR_NULL);
	assert_int_equal(mycelIdentityGenerateLocal(&id, 100ULL, 0ULL, 0U), MYCEL_IDENTITY_ERR_INVALID_ARG);
	assert_int_equal(mycelIdentityVerifyDelegation(nullptr, 100ULL, &peer_id), MYCEL_IDENTITY_ERR_NULL);
	assert_int_equal(mycelIdentityCacheInit(nullptr, 8U), MYCEL_IDENTITY_ERR_NULL);
}

#pragma endregion

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_identity_generate_and_verify),
		cmocka_unit_test(test_identity_wire_roundtrip),
		cmocka_unit_test(test_identity_rotation_grace_and_anti_rollback),
		cmocka_unit_test(test_identity_null_and_invalid_args)
	};

	return cmocka_run_group_tests(tests, nullptr, nullptr);
}