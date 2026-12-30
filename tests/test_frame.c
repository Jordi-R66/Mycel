#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <cmocka.h>
#include <string.h>

#include "common/frame.h"

#pragma region Frame unit tests

static void testFramePeerIdHelpers(void** state) {
	(void)state;

	MycelPeerId zero_id = { 0 };
	MycelPeerId id_a = { 0 };
	MycelPeerId id_b = { 0 };

	assert_false(mycelPeerIdIsZero(nullptr));
	assert_true(mycelPeerIdIsZero(&zero_id));

	id_a.bytes[MYCEL_PEER_ID_SIZE - 1U] = 0x01U;
	assert_false(mycelPeerIdIsZero(&id_a));

	assert_false(mycelPeerIdEquals(nullptr, &id_a));
	assert_false(mycelPeerIdEquals(&id_a, nullptr));
	assert_false(mycelPeerIdEquals(&zero_id, &id_a));

	id_b.bytes[MYCEL_PEER_ID_SIZE - 1U] = 0x01U;
	assert_true(mycelPeerIdEquals(&id_a, &id_b));
}

static void testFrameWireSizeCalculations(void** state) {
	(void)state;

	const uint8_t direct_plain = (uint8_t)MYCEL_FLAG_DIRECT;
	const uint8_t direct_enc = (uint8_t)(MYCEL_FLAG_DIRECT | MYCEL_FLAG_ENCRYPTED);
	const uint8_t routed_plain = (uint8_t)MYCEL_FLAG_NONE;
	const uint8_t routed_full = (uint8_t)(MYCEL_FLAG_POW | MYCEL_FLAG_ENCRYPTED);

	assert_int_equal((uintmax_t)mycelFrameHeaderWireSize(direct_plain), (uintmax_t)9U);
	assert_int_equal((uintmax_t)mycelFrameHeaderWireSize(direct_enc), (uintmax_t)9U);
	assert_int_equal((uintmax_t)mycelFrameHeaderWireSize(routed_plain), (uintmax_t)73U);
	assert_int_equal((uintmax_t)mycelFrameHeaderWireSize(routed_full), (uintmax_t)81U);

	assert_int_equal((uintmax_t)mycelFrameWireSize(direct_plain, 0U), (uintmax_t)9U);
	assert_int_equal((uintmax_t)mycelFrameWireSize(direct_enc, 100U), (uintmax_t)125U);
	assert_int_equal((uintmax_t)mycelFrameWireSize(routed_plain, 50U), (uintmax_t)123U);
	assert_int_equal((uintmax_t)mycelFrameWireSize(routed_full, 100U), (uintmax_t)197U);
}

static void testFrameDirectMinimalRoundtrip(void** state) {
	(void)state;

	uint8_t wire_buf[64] = { 0 };
	size_t written = 0U;
	MycelFrame tx = { 0 };
	MycelFrame rx = { 0 };

	tx.header.version = (uint8_t)MYCEL_PROTO_VERSION;
	tx.header.type = MYCEL_FRAME_PING;
	tx.header.flags = (uint8_t)MYCEL_FLAG_DIRECT;
	tx.header.ttl = 1U;
	tx.header.payload_len = 0U;
	tx.header.seq_num = 42U;
	memset(tx.header.addresses.dest_peer_id.bytes, 0xFF, (size_t)MYCEL_PEER_ID_SIZE);
	tx.header.pow_nonce = 0xDEADBEEFCAFEBABEULL;

	assert_int_equal((int)mycelFrameEncode(&tx, wire_buf, sizeof(wire_buf), &written), (int)MYCEL_FRAME_OK);
	assert_int_equal((uintmax_t)written, (uintmax_t)9U);
	assert_int_equal((uintmax_t)wire_buf[0], (uintmax_t)0x11U);
	assert_int_equal((uintmax_t)wire_buf[1], (uintmax_t)MYCEL_FLAG_DIRECT);
	assert_int_equal((uintmax_t)wire_buf[2], (uintmax_t)1U);

	assert_int_equal((int)mycelFrameDecode(wire_buf, written, &rx), (int)MYCEL_FRAME_OK);
	assert_int_equal((uintmax_t)rx.header.version, (uintmax_t)MYCEL_PROTO_VERSION);
	assert_int_equal((int)rx.header.type, (int)MYCEL_FRAME_PING);
	assert_int_equal((uintmax_t)rx.header.flags, (uintmax_t)MYCEL_FLAG_DIRECT);
	assert_int_equal((uintmax_t)rx.header.ttl, (uintmax_t)1U);
	assert_int_equal((uintmax_t)rx.header.payload_len, (uintmax_t)0U);
	assert_int_equal((uintmax_t)rx.header.seq_num, (uintmax_t)42U);
	assert_true(mycelPeerIdIsZero(&rx.header.addresses.dest_peer_id));
	assert_true(mycelPeerIdIsZero(&rx.header.addresses.src_peer_id));
	assert_int_equal((uintmax_t)rx.header.pow_nonce, (uintmax_t)0ULL);
	assert_null(rx.payload);
}

static void testFrameRoutedEncryptedPowRoundtrip(void** state) {
	(void)state;

	uint8_t wire_buf[256] = { 0 };
	const uint8_t payload_data[12] = { 'h', 'e', 'l', 'l', 'o', '_', 'm', 'y', 'c', 'e', 'l', '!' };
	size_t written = 0U;
	MycelFrame tx = { 0 };
	MycelFrame rx = { 0 };

	tx.header.version = (uint8_t)MYCEL_PROTO_VERSION;
	tx.header.type = MYCEL_FRAME_DATA;
	tx.header.flags = (uint8_t)(MYCEL_FLAG_ENCRYPTED | MYCEL_FLAG_POW | MYCEL_FLAG_ACK_REQ);
	tx.header.ttl = 12U;
	tx.header.payload_len = (uint16_t)sizeof(payload_data);
	tx.header.seq_num = 0x01020304U;
	memset(tx.header.addresses.dest_peer_id.bytes, 0xAA, (size_t)MYCEL_PEER_ID_SIZE);
	memset(tx.header.addresses.src_peer_id.bytes, 0x55, (size_t)MYCEL_PEER_ID_SIZE);
	tx.header.pow_nonce = 0x1122334455667788ULL;
	tx.payload = payload_data;
	memset(tx.auth_tag, 0xCC, (size_t)MYCEL_AUTH_TAG_SIZE);

	assert_int_equal((int)mycelFrameEncode(&tx, wire_buf, sizeof(wire_buf), &written), (int)MYCEL_FRAME_OK);
	assert_int_equal((uintmax_t)written, (uintmax_t)(81U + 12U + 16U));

	assert_int_equal((int)mycelFrameDecode(wire_buf, written, &rx), (int)MYCEL_FRAME_OK);
	assert_int_equal((uintmax_t)rx.header.version, (uintmax_t)MYCEL_PROTO_VERSION);
	assert_int_equal((int)rx.header.type, (int)MYCEL_FRAME_DATA);
	assert_int_equal((uintmax_t)rx.header.flags, (uintmax_t)tx.header.flags);
	assert_int_equal((uintmax_t)rx.header.ttl, (uintmax_t)12U);
	assert_int_equal((uintmax_t)rx.header.payload_len, (uintmax_t)12U);
	assert_int_equal((uintmax_t)rx.header.seq_num, (uintmax_t)0x01020304U);
	assert_true(mycelPeerIdEquals(&rx.header.addresses.dest_peer_id, &tx.header.addresses.dest_peer_id));
	assert_true(mycelPeerIdEquals(&rx.header.addresses.src_peer_id, &tx.header.addresses.src_peer_id));
	assert_int_equal((uintmax_t)rx.header.pow_nonce, (uintmax_t)0x1122334455667788ULL);
	assert_ptr_equal(rx.payload, &wire_buf[81]);
	assert_memory_equal(rx.payload, payload_data, sizeof(payload_data));
	assert_memory_equal(rx.auth_tag, tx.auth_tag, (size_t)MYCEL_AUTH_TAG_SIZE);
}

static void testFrameEthernetPaddingTolerance(void** state) {
	(void)state;

	uint8_t eth_padded_buf[64] = { 0 };
	size_t written = 0U;
	MycelFrame tx = { 0 };
	MycelFrame rx = { 0 };

	memset(eth_padded_buf, 0xEE, sizeof(eth_padded_buf));
	tx.header.version = (uint8_t)MYCEL_PROTO_VERSION;
	tx.header.type = MYCEL_FRAME_PONG;
	tx.header.flags = (uint8_t)MYCEL_FLAG_DIRECT;
	tx.header.ttl = 1U;
	tx.header.payload_len = 0U;
	tx.header.seq_num = 7U;

	assert_int_equal((int)mycelFrameEncode(&tx, eth_padded_buf, sizeof(eth_padded_buf), &written), (int)MYCEL_FRAME_OK);
	assert_int_equal((uintmax_t)written, (uintmax_t)9U);

	assert_int_equal((int)mycelFrameDecode(eth_padded_buf, sizeof(eth_padded_buf), &rx), (int)MYCEL_FRAME_OK);
	assert_int_equal((int)rx.header.type, (int)MYCEL_FRAME_PONG);
	assert_int_equal((uintmax_t)rx.header.seq_num, (uintmax_t)7U);
	assert_null(rx.payload);
}

static void testFrameValidationErrors(void** state) {
	(void)state;

	uint8_t wire_buf[128] = { 0 };
	const uint8_t dummy_payload[4] = { 1U, 2U, 3U, 4U };
	size_t written = 0U;
	MycelFrame frame = { 0 };
	MycelFrame decoded = { 0 };

	assert_int_equal((int)mycelFrameEncode(nullptr, wire_buf, sizeof(wire_buf), &written), (int)MYCEL_FRAME_ERR_NULL);
	assert_int_equal((int)mycelFrameDecode(nullptr, 10U, &decoded), (int)MYCEL_FRAME_ERR_NULL);

	frame.header.version = 2U;
	frame.header.type = MYCEL_FRAME_PING;
	frame.header.flags = (uint8_t)MYCEL_FLAG_DIRECT;
	frame.header.ttl = 1U;
	assert_int_equal((int)mycelFrameEncode(&frame, wire_buf, sizeof(wire_buf), &written), (int)MYCEL_FRAME_ERR_VERSION);

	frame.header.version = (uint8_t)MYCEL_PROTO_VERSION;
	frame.header.type = (MycelFrameType)0x0BU;
	assert_int_equal((int)mycelFrameEncode(&frame, wire_buf, sizeof(wire_buf), &written), (int)MYCEL_FRAME_ERR_TYPE);

	frame.header.type = MYCEL_FRAME_PING;
	frame.header.flags = (uint8_t)(MYCEL_FLAG_DIRECT | MYCEL_FLAG_BROADCAST);
	assert_int_equal((int)mycelFrameEncode(&frame, wire_buf, sizeof(wire_buf), &written), (int)MYCEL_FRAME_ERR_FLAGS);

	frame.header.type = MYCEL_FRAME_ACK;
	frame.header.flags = (uint8_t)(MYCEL_FLAG_DIRECT | MYCEL_FLAG_ACK_REQ);
	assert_int_equal((int)mycelFrameEncode(&frame, wire_buf, sizeof(wire_buf), &written), (int)MYCEL_FRAME_ERR_FLAGS);

	frame.header.type = MYCEL_FRAME_COOKIE;
	frame.header.flags = (uint8_t)(MYCEL_FLAG_DIRECT | MYCEL_FLAG_ENCRYPTED);
	assert_int_equal((int)mycelFrameEncode(&frame, wire_buf, sizeof(wire_buf), &written), (int)MYCEL_FRAME_ERR_FLAGS);

	frame.header.type = MYCEL_FRAME_PING;
	frame.header.flags = (uint8_t)MYCEL_FLAG_DIRECT;
	frame.header.ttl = 0U;
	assert_int_equal((int)mycelFrameEncode(&frame, wire_buf, sizeof(wire_buf), &written), (int)MYCEL_FRAME_ERR_TTL);

	frame.header.ttl = 4U;
	frame.header.payload_len = (uint16_t)(MYCEL_FRAME_HARD_PAYLOAD_MAX + 1U);
	frame.payload = dummy_payload;
	assert_int_equal((int)mycelFrameEncode(&frame, wire_buf, sizeof(wire_buf), &written), (int)MYCEL_FRAME_ERR_PAYLOAD_LEN);

	frame.header.payload_len = (uint16_t)sizeof(dummy_payload);
	assert_int_equal((int)mycelFrameEncode(&frame, wire_buf, sizeof(wire_buf), &written), (int)MYCEL_FRAME_OK);
	assert_int_equal((int)mycelFrameDecode(wire_buf, written - 1U, &decoded), (int)MYCEL_FRAME_ERR_PAYLOAD_LEN);
	assert_int_equal((uintmax_t)decoded.header.version, (uintmax_t)0U);
	assert_int_equal((uintmax_t)decoded.header.ttl, (uintmax_t)0U);
}

#pragma endregion

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(testFramePeerIdHelpers),
		cmocka_unit_test(testFrameWireSizeCalculations),
		cmocka_unit_test(testFrameDirectMinimalRoundtrip),
		cmocka_unit_test(testFrameRoutedEncryptedPowRoundtrip),
		cmocka_unit_test(testFrameEthernetPaddingTolerance),
		cmocka_unit_test(testFrameValidationErrors),
	};

	return cmocka_run_group_tests(tests, nullptr, nullptr);
}