#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <cmocka.h>

#include "core/group.h"

#pragma region Helpers

static MycelPeerId makeTestPeerId(uint8_t tag) {
	MycelPeerId id = {};
	memset(id.bytes, (int)tag, sizeof(id.bytes));
	return id;
}

#pragma endregion

#pragma region Group unit tests

static void test_group_sender_keys_and_replay(void** state) {
	(void)state;

	const MycelPeerId alice_id = makeTestPeerId(0xA1U);
	const MycelPeerId bob_id = makeTestPeerId(0xB2U);

	MycelGroup alice_grp = {};
	MycelGroup bob_grp = {};

	const MycelGroupConfig alice_cfg = {
		.group_id = {},
		.arch = MYCEL_GROUP_ARCH_SENDER_KEYS,
		.mask_policy = MYCEL_MASK_NONE,
		.local_peer_id = alice_id,
		.coordinator_id = {}
	};
	assert_int_equal(mycelGroupInit(&alice_grp, &alice_cfg), MYCEL_GROUP_OK);
	assert_false(mycelGroupIdIsZero(&alice_grp.group_id));
	assert_int_equal(alice_grp.epoch, 1U);

	const MycelGroupConfig bob_cfg = {
		.group_id = alice_grp.group_id,
		.arch = MYCEL_GROUP_ARCH_SENDER_KEYS,
		.mask_policy = MYCEL_MASK_NONE,
		.local_peer_id = bob_id,
		.coordinator_id = {}
	};
	assert_int_equal(mycelGroupInit(&bob_grp, &bob_cfg), MYCEL_GROUP_OK);
	assert_int_equal(mycelGroupAddMember(&bob_grp, &alice_id, alice_grp.local_sender_key), MYCEL_GROUP_OK);

	const char msg[] = "hello sender-keys mesh";
	uint8_t wire[512] = {};
	size_t wire_len = 0U;

	assert_int_equal(
		mycelGroupSealMessage(&alice_grp, (const uint8_t*)msg, sizeof(msg), wire, sizeof(wire), &wire_len),
		MYCEL_GROUP_OK
	);

	MycelGroupMsgHeader hdr = {};
	uint8_t out_pt[512] = {};
	size_t out_len = 0U;

	assert_int_equal(
		mycelGroupOpenMessage(&bob_grp, nullptr, wire, wire_len, &hdr, out_pt, sizeof(out_pt), &out_len),
		MYCEL_GROUP_OK
	);
	assert_int_equal(out_len, sizeof(msg));
	assert_memory_equal(out_pt, msg, sizeof(msg));
	assert_true(mycelPeerIdEquals(&hdr.attributed_id, &alice_id));
	assert_int_equal(hdr.epoch, 1U);
	assert_int_equal(hdr.seq_num, 0ULL);

	assert_int_equal(
		mycelGroupOpenMessage(&bob_grp, nullptr, wire, wire_len, &hdr, out_pt, sizeof(out_pt), &out_len),
		MYCEL_GROUP_ERR_REPLAY
	);

	wire[MYCEL_GROUP_MSG_HDR_SIZE] ^= 0x01U;
	assert_int_equal(
		mycelGroupSealMessage(&alice_grp, (const uint8_t*)msg, sizeof(msg), wire, sizeof(wire), &wire_len),
		MYCEL_GROUP_OK
	);
	wire[MYCEL_GROUP_MSG_HDR_SIZE] ^= 0x01U;
	assert_int_equal(
		mycelGroupOpenMessage(&bob_grp, nullptr, wire, wire_len, &hdr, out_pt, sizeof(out_pt), &out_len),
		MYCEL_GROUP_ERR_AUTH
	);

	mycelGroupDestroy(&bob_grp);
	mycelGroupDestroy(&alice_grp);
}

static void test_group_shared_key_rotation_and_masking(void** state) {
	(void)state;

	const MycelPeerId alice_id = makeTestPeerId(0x11U);
	const MycelPeerId bob_id = makeTestPeerId(0x22U);
	const MycelPeerId exit_id = makeTestPeerId(0xEEU);

	MycelGroup alice_grp = {};
	MycelGroup bob_grp = {};

	const MycelGroupConfig alice_cfg = {
		.group_id = {},
		.arch = MYCEL_GROUP_ARCH_SHARED_KEY,
		.mask_policy = MYCEL_MASK_GROUP_ALIAS,
		.local_peer_id = alice_id,
		.coordinator_id = exit_id
	};
	assert_int_equal(mycelGroupInit(&alice_grp, &alice_cfg), MYCEL_GROUP_OK);

	const MycelGroupId invariant_gid = alice_grp.group_id;

	const MycelGroupConfig bob_cfg = {
		.group_id = invariant_gid,
		.arch = MYCEL_GROUP_ARCH_SHARED_KEY,
		.mask_policy = MYCEL_MASK_EXIT_RELAY,
		.local_peer_id = bob_id,
		.coordinator_id = exit_id
	};
	assert_int_equal(mycelGroupInit(&bob_grp, &bob_cfg), MYCEL_GROUP_OK);
	memcpy(bob_grp.shared_key, alice_grp.shared_key, sizeof(bob_grp.shared_key));

	const char msg1[] = "masked under group alias";
	uint8_t wire1[512] = {};
	size_t wire1_len = 0U;

	assert_int_equal(
		mycelGroupSealMessage(&alice_grp, (const uint8_t*)msg1, sizeof(msg1), wire1, sizeof(wire1), &wire1_len),
		MYCEL_GROUP_OK
	);

	MycelGroupMsgHeader hdr = {};
	uint8_t out_pt[512] = {};
	size_t out_len = 0U;

	assert_int_equal(
		mycelGroupOpenMessage(&bob_grp, nullptr, wire1, wire1_len, &hdr, out_pt, sizeof(out_pt), &out_len),
		MYCEL_GROUP_OK
	);
	assert_int_equal(out_len, sizeof(msg1));
	assert_memory_equal(out_pt, msg1, sizeof(msg1));
	assert_memory_equal(hdr.attributed_id.bytes, invariant_gid.bytes, MYCEL_GROUP_ID_SIZE);
	assert_false(mycelPeerIdEquals(&hdr.attributed_id, &alice_id));

	uint8_t epoch2_key[MYCEL_CRYPTO_AEAD_KEY_SIZE] = {};
	assert_int_equal(mycelCryptoRandomBytes(epoch2_key, sizeof(epoch2_key)), MYCEL_CRYPTO_OK);

	assert_int_equal(mycelGroupRotateEpoch(&alice_grp, epoch2_key), MYCEL_GROUP_OK);
	assert_int_equal(mycelGroupRotateEpoch(&bob_grp, epoch2_key), MYCEL_GROUP_OK);
	assert_true(mycelGroupIdEquals(&alice_grp.group_id, &invariant_gid));
	assert_int_equal(alice_grp.epoch, 2U);

	assert_int_equal(
		mycelGroupOpenMessage(&bob_grp, nullptr, wire1, wire1_len, &hdr, out_pt, sizeof(out_pt), &out_len),
		MYCEL_GROUP_ERR_AUTH
	);

	const char msg2[] = "masked under exit relay";
	uint8_t wire2[512] = {};
	size_t wire2_len = 0U;

	assert_int_equal(
		mycelGroupSealMessage(&bob_grp, (const uint8_t*)msg2, sizeof(msg2), wire2, sizeof(wire2), &wire2_len),
		MYCEL_GROUP_OK
	);
	assert_int_equal(
		mycelGroupOpenMessage(&alice_grp, nullptr, wire2, wire2_len, &hdr, out_pt, sizeof(out_pt), &out_len),
		MYCEL_GROUP_OK
	);
	assert_int_equal(hdr.epoch, 2U);
	assert_true(mycelPeerIdEquals(&hdr.attributed_id, &exit_id));
	assert_memory_equal(out_pt, msg2, sizeof(msg2));

	mycelGroupDestroy(&bob_grp);
	mycelGroupDestroy(&alice_grp);
}

static void test_group_e2e_fanout_targets(void** state) {
	(void)state;

	const MycelPeerId local_id = makeTestPeerId(0x01U);
	const MycelPeerId peer_a = makeTestPeerId(0x02U);
	const MycelPeerId peer_b = makeTestPeerId(0x03U);
	const MycelPeerId coord_id = makeTestPeerId(0x09U);

	MycelGroup direct_grp = {};
	const MycelGroupConfig direct_cfg = {
		.group_id = {},
		.arch = MYCEL_GROUP_ARCH_E2E_FANOUT,
		.mask_policy = MYCEL_MASK_NONE,
		.local_peer_id = local_id,
		.coordinator_id = {}
	};
	assert_int_equal(mycelGroupInit(&direct_grp, &direct_cfg), MYCEL_GROUP_OK);
	assert_int_equal(mycelGroupAddMember(&direct_grp, &peer_a, nullptr), MYCEL_GROUP_OK);
	assert_int_equal(mycelGroupAddMember(&direct_grp, &peer_b, nullptr), MYCEL_GROUP_OK);

	MycelPeerId targets[8] = {};
	size_t target_count = 0U;
	assert_int_equal(mycelGroupCollectFanoutTargets(&direct_grp, targets, 8U, &target_count), MYCEL_GROUP_OK);
	assert_int_equal(target_count, 2U);

	uint8_t dummy_wire[256] = {};
	size_t dummy_len = 0U;
	assert_int_equal(
		mycelGroupSealMessage(&direct_grp, (const uint8_t*)"x", 1U, dummy_wire, sizeof(dummy_wire), &dummy_len),
		MYCEL_GROUP_ERR_INVALID_ARG
	);

	MycelGroup coord_grp = {};
	const MycelGroupConfig coord_cfg = {
		.group_id = {},
		.arch = MYCEL_GROUP_ARCH_E2E_FANOUT,
		.mask_policy = MYCEL_MASK_EXIT_RELAY,
		.local_peer_id = local_id,
		.coordinator_id = coord_id
	};
	assert_int_equal(mycelGroupInit(&coord_grp, &coord_cfg), MYCEL_GROUP_OK);
	assert_int_equal(mycelGroupAddMember(&coord_grp, &peer_a, nullptr), MYCEL_GROUP_OK);
	assert_int_equal(mycelGroupAddMember(&coord_grp, &peer_b, nullptr), MYCEL_GROUP_OK);

	assert_int_equal(mycelGroupCollectFanoutTargets(&coord_grp, targets, 8U, &target_count), MYCEL_GROUP_OK);
	assert_int_equal(target_count, 1U);
	assert_true(mycelPeerIdEquals(&targets[0], &coord_id));

	mycelGroupDestroy(&coord_grp);
	mycelGroupDestroy(&direct_grp);
}

static void test_group_membership_and_validation(void** state) {
	(void)state;

	const MycelPeerId local_id = makeTestPeerId(0x42U);
	const MycelPeerId peer_a = makeTestPeerId(0x43U);

	MycelGroup grp = {};
	const MycelGroupConfig bad_cfg = {
		.group_id = {},
		.arch = MYCEL_GROUP_ARCH_SHARED_KEY,
		.mask_policy = MYCEL_MASK_EXIT_RELAY,
		.local_peer_id = local_id,
		.coordinator_id = {}
	};
	assert_int_equal(mycelGroupInit(&grp, &bad_cfg), MYCEL_GROUP_ERR_INVALID_ARG);

	const MycelGroupConfig ok_cfg = {
		.group_id = {},
		.arch = MYCEL_GROUP_ARCH_SENDER_KEYS,
		.mask_policy = MYCEL_MASK_NONE,
		.local_peer_id = local_id,
		.coordinator_id = {}
	};
	assert_int_equal(mycelGroupInit(&grp, &ok_cfg), MYCEL_GROUP_OK);
	assert_int_equal(mycelGroupAddMember(&grp, &local_id, nullptr), MYCEL_GROUP_ERR_INVALID_ARG);
	assert_int_equal(mycelGroupAddMember(&grp, &peer_a, nullptr), MYCEL_GROUP_OK);
	assert_int_equal(mycelGroupAddMember(&grp, &peer_a, nullptr), MYCEL_GROUP_ERR_EXISTS);
	assert_int_equal(mycelGroupRemoveMember(&grp, &peer_a), MYCEL_GROUP_OK);
	assert_int_equal(mycelGroupRemoveMember(&grp, &peer_a), MYCEL_GROUP_ERR_NOT_FOUND);

	mycelGroupDestroy(&grp);
}

#pragma endregion

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_group_sender_keys_and_replay),
		cmocka_unit_test(test_group_shared_key_rotation_and_masking),
		cmocka_unit_test(test_group_e2e_fanout_targets),
		cmocka_unit_test(test_group_membership_and_validation)
	};

	return cmocka_run_group_tests(tests, nullptr, nullptr);
}