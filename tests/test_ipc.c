#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <cmocka.h>
#include <string.h>

#include "common/ipc.h"

#pragma region IPC unit tests

static void testIpcHeaderRoundtripAndWireFormat(void** state) {
	(void)state;

	uint8_t buf[16] = { 0 };
	const uint8_t expected_wire[8] = {
		0x4DU,
		0x01U,
		0x04U,
		0xFAU,
		0x00U, 0x01U, 0x02U, 0x03U
	};
	MycelWireWriter w;
	MycelWireReader r;
	MycelIpcHeader tx = {
		.magic = (uint8_t)MYCEL_IPC_MAGIC,
		.version = (uint8_t)MYCEL_IPC_VERSION,
		.op = MYCEL_IPC_OP_STATUS_RESP,
		.status = (int8_t)MYCEL_ERR_PEER_NOT_FOUND,
		.payload_len = 0x00010203U
	};
	MycelIpcHeader rx = { 0 };

	assert_int_equal((int)mycelWireWriterInit(&w, buf, sizeof(buf)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcHeaderEncode(&w, &tx), (int)MYCEL_IPC_OK);
	assert_int_equal((uintmax_t)mycelWireWriterLen(&w), (uintmax_t)MYCEL_IPC_HEADER_SIZE);
	assert_memory_equal(buf, expected_wire, sizeof(expected_wire));

	assert_int_equal((int)mycelWireReaderInit(&r, buf, mycelWireWriterLen(&w)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcHeaderDecode(&r, &rx), (int)MYCEL_IPC_OK);
	assert_int_equal((uintmax_t)rx.magic, (uintmax_t)MYCEL_IPC_MAGIC);
	assert_int_equal((uintmax_t)rx.version, (uintmax_t)MYCEL_IPC_VERSION);
	assert_int_equal((int)rx.op, (int)MYCEL_IPC_OP_STATUS_RESP);
	assert_int_equal((int)rx.status, (int)MYCEL_ERR_PEER_NOT_FOUND);
	assert_int_equal((uintmax_t)rx.payload_len, (uintmax_t)0x00010203U);
	assert_int_equal((uintmax_t)mycelWireReaderRemaining(&r), (uintmax_t)0U);
}

static void testIpcHeaderValidationErrors(void** state) {
	(void)state;

	uint8_t small_buf[4] = { 0 };
	uint8_t wire_buf[16] = { 0 };
	MycelWireWriter w;
	MycelWireReader r;
	MycelIpcHeader hdr = {
		.magic = (uint8_t)MYCEL_IPC_MAGIC,
		.version = (uint8_t)MYCEL_IPC_VERSION,
		.op = MYCEL_IPC_OP_HELLO_REQ,
		.status = 0,
		.payload_len = 0U
	};
	MycelIpcHeader out_hdr = { 0 };

	assert_int_equal((int)mycelIpcHeaderEncode(nullptr, &hdr), (int)MYCEL_IPC_ERR_NULL);
	assert_int_equal((int)mycelIpcHeaderDecode(nullptr, &out_hdr), (int)MYCEL_IPC_ERR_NULL);

	assert_int_equal((int)mycelWireWriterInit(&w, small_buf, sizeof(small_buf)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcHeaderEncode(&w, &hdr), (int)MYCEL_IPC_ERR_WIRE);

	hdr.magic = 0x00U;
	assert_int_equal((int)mycelWireWriterInit(&w, wire_buf, sizeof(wire_buf)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcHeaderEncode(&w, &hdr), (int)MYCEL_IPC_ERR_MAGIC);

	hdr.magic = (uint8_t)MYCEL_IPC_MAGIC;
	hdr.version = 2U;
	assert_int_equal((int)mycelIpcHeaderEncode(&w, &hdr), (int)MYCEL_IPC_ERR_VERSION);

	hdr.version = (uint8_t)MYCEL_IPC_VERSION;
	hdr.op = (MycelIpcOp)0x10U;
	assert_int_equal((int)mycelIpcHeaderEncode(&w, &hdr), (int)MYCEL_IPC_ERR_OP);

	hdr.op = MYCEL_IPC_OP_HELLO_REQ;
	hdr.payload_len = (uint32_t)MYCEL_IPC_MAX_PAYLOAD_SIZE + 1U;
	assert_int_equal((int)mycelIpcHeaderEncode(&w, &hdr), (int)MYCEL_IPC_ERR_PAYLOAD_LEN);

	hdr.payload_len = 16U;
	assert_int_equal((int)mycelIpcHeaderEncode(&w, &hdr), (int)MYCEL_IPC_OK);

	wire_buf[0] = 0xFFU;
	assert_int_equal((int)mycelWireReaderInit(&r, wire_buf, 8U), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcHeaderDecode(&r, &out_hdr), (int)MYCEL_IPC_ERR_MAGIC);
	assert_int_equal((uintmax_t)out_hdr.magic, (uintmax_t)0U);

	wire_buf[0] = (uint8_t)MYCEL_IPC_MAGIC;
	wire_buf[2] = 0x00U;
	assert_int_equal((int)mycelWireReaderInit(&r, wire_buf, 8U), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcHeaderDecode(&r, &out_hdr), (int)MYCEL_IPC_ERR_OP);

	wire_buf[2] = (uint8_t)MYCEL_IPC_OP_HELLO_REQ;
	assert_int_equal((int)mycelWireReaderInit(&r, wire_buf, 7U), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcHeaderDecode(&r, &out_hdr), (int)MYCEL_IPC_ERR_WIRE);
}

static void testIpcSendReqAndIncomingEventZeroCopy(void** state) {
	(void)state;

	uint8_t buf[128] = { 0 };
	const uint8_t msg[6] = { 'p', 'a', 'c', 'k', 'e', 't' };
	MycelWireWriter w;
	MycelWireReader r;
	MycelPublicPeerId tx_id = { 0 };
	MycelPublicPeerId rx_id = { 0 };
	uint32_t rx_src_port = 0U;
	uint32_t rx_dst_port = 0U;
	const uint8_t* rx_payload = nullptr;
	size_t rx_payload_len = 0U;
	uint64_t rx_ts = 0ULL;

	memset(tx_id.bytes, 0x7AU, (size_t)MYCEL_PUBLIC_PEER_ID_SIZE);

	assert_int_equal((int)mycelWireWriterInit(&w, buf, sizeof(buf)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcEncodeSendReq(&w, &tx_id, 1024U, 80800U, msg, sizeof(msg)), (int)MYCEL_IPC_OK);
	assert_int_equal((uintmax_t)mycelWireWriterLen(&w), (uintmax_t)46U);

	assert_int_equal((int)mycelWireReaderInit(&r, buf, mycelWireWriterLen(&w)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcDecodeSendReq(&r, &rx_id, &rx_src_port, &rx_dst_port, &rx_payload, &rx_payload_len), (int)MYCEL_IPC_OK);
	assert_memory_equal(rx_id.bytes, tx_id.bytes, (size_t)MYCEL_PUBLIC_PEER_ID_SIZE);
	assert_int_equal((uintmax_t)rx_src_port, (uintmax_t)1024U);
	assert_int_equal((uintmax_t)rx_dst_port, (uintmax_t)80800U);
	assert_int_equal((uintmax_t)rx_payload_len, (uintmax_t)sizeof(msg));
	assert_ptr_equal(rx_payload, &buf[40]);
	assert_memory_equal(rx_payload, msg, sizeof(msg));

	assert_int_equal((int)mycelWireWriterInit(&w, buf, sizeof(buf)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcEncodeIncomingEvent(&w, &tx_id, 1024U, 80800U, 1798760580999ULL, msg, sizeof(msg)), (int)MYCEL_IPC_OK);
	assert_int_equal((uintmax_t)mycelWireWriterLen(&w), (uintmax_t)54U);

	assert_int_equal((int)mycelWireReaderInit(&r, buf, mycelWireWriterLen(&w)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcDecodeIncomingEvent(&r, &rx_id, &rx_src_port, &rx_dst_port, &rx_ts, &rx_payload, &rx_payload_len), (int)MYCEL_IPC_OK);
	assert_memory_equal(rx_id.bytes, tx_id.bytes, (size_t)MYCEL_PUBLIC_PEER_ID_SIZE);
	assert_int_equal((uintmax_t)rx_src_port, (uintmax_t)1024U);
	assert_int_equal((uintmax_t)rx_dst_port, (uintmax_t)80800U);
	assert_int_equal((uintmax_t)rx_ts, (uintmax_t)1798760580999ULL);
	assert_int_equal((uintmax_t)rx_payload_len, (uintmax_t)sizeof(msg));
	assert_ptr_equal(rx_payload, &buf[48]);
	assert_memory_equal(rx_payload, msg, sizeof(msg));

	assert_int_equal((int)mycelWireWriterInit(&w, buf, sizeof(buf)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcEncodeIncomingEvent(&w, &tx_id, 0U, 500U, 42ULL, nullptr, 0U), (int)MYCEL_IPC_OK);
	assert_int_equal((int)mycelWireReaderInit(&r, buf, mycelWireWriterLen(&w)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcDecodeIncomingEvent(&r, &rx_id, &rx_src_port, &rx_dst_port, &rx_ts, &rx_payload, &rx_payload_len), (int)MYCEL_IPC_OK);
	assert_null(rx_payload);
	assert_int_equal((uintmax_t)rx_payload_len, (uintmax_t)0U);
	assert_int_equal((uintmax_t)rx_src_port, (uintmax_t)0U);
	assert_int_equal((uintmax_t)rx_dst_port, (uintmax_t)500U);
	assert_int_equal((uintmax_t)rx_ts, (uintmax_t)42ULL);
}

static void testIpcPortReqRoundtripAndBounds(void** state) {
	(void)state;

	uint8_t small_buf[3] = { 0 };
	uint8_t buf[8] = { 0 };
	MycelWireWriter w;
	MycelWireReader r;
	uint32_t rx_port = 0U;

	assert_int_equal((int)mycelIpcEncodePortReq(nullptr, 4200U), (int)MYCEL_IPC_ERR_NULL);
	assert_int_equal((int)mycelIpcDecodePortReq(nullptr, &rx_port), (int)MYCEL_IPC_ERR_NULL);

	assert_int_equal((int)mycelWireWriterInit(&w, small_buf, sizeof(small_buf)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcEncodePortReq(&w, 4200U), (int)MYCEL_IPC_ERR_WIRE);

	assert_int_equal((int)mycelWireWriterInit(&w, buf, sizeof(buf)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcEncodePortReq(&w, 0x00123456U), (int)MYCEL_IPC_OK);
	assert_int_equal((uintmax_t)mycelWireWriterLen(&w), (uintmax_t)4U);

	assert_int_equal((int)mycelWireReaderInit(&r, buf, 4U), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcDecodePortReq(&r, &rx_port), (int)MYCEL_IPC_OK);
	assert_int_equal((uintmax_t)rx_port, (uintmax_t)0x00123456U);

	assert_int_equal((int)mycelWireReaderInit(&r, buf, 5U), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcDecodePortReq(&r, &rx_port), (int)MYCEL_IPC_ERR_PAYLOAD_LEN);
	assert_int_equal((uintmax_t)rx_port, (uintmax_t)0U);
}

static void testIpcNodeStatusRoundtrip(void** state) {
	(void)state;

	uint8_t buf[128] = { 0 };
	MycelWireWriter w;
	MycelWireReader r;
	MycelNodeStatus tx = { 0 };
	MycelNodeStatus rx = { 0 };

	memset(tx.self_id.bytes, 0x3CU, (size_t)MYCEL_PUBLIC_PEER_ID_SIZE);
	tx.state = (int32_t)MYCEL_STATE_RUNNING;
	tx.active_peers = 14U;
	tx.known_routes = 128U;
	tx.rx_bytes = 0x0102030405060708ULL;
	tx.tx_bytes = 0xFEDCBA9876543210ULL;

	assert_int_equal((int)mycelIpcEncodeNodeStatus(nullptr, &tx), (int)MYCEL_IPC_ERR_NULL);
	assert_int_equal((int)mycelIpcDecodeNodeStatus(nullptr, &rx), (int)MYCEL_IPC_ERR_NULL);

	assert_int_equal((int)mycelWireWriterInit(&w, buf, 59U), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcEncodeNodeStatus(&w, &tx), (int)MYCEL_IPC_ERR_WIRE);

	assert_int_equal((int)mycelWireWriterInit(&w, buf, sizeof(buf)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcEncodeNodeStatus(&w, &tx), (int)MYCEL_IPC_OK);
	assert_int_equal((uintmax_t)mycelWireWriterLen(&w), (uintmax_t)60U);

	assert_int_equal((int)mycelWireReaderInit(&r, buf, 59U), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcDecodeNodeStatus(&r, &rx), (int)MYCEL_IPC_ERR_WIRE);
	assert_int_equal((uintmax_t)rx.active_peers, (uintmax_t)0U);

	assert_int_equal((int)mycelWireReaderInit(&r, buf, mycelWireWriterLen(&w)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcDecodeNodeStatus(&r, &rx), (int)MYCEL_IPC_OK);
	assert_memory_equal(rx.self_id.bytes, tx.self_id.bytes, (size_t)MYCEL_PUBLIC_PEER_ID_SIZE);
	assert_int_equal((int)rx.state, (int)MYCEL_STATE_RUNNING);
	assert_int_equal((uintmax_t)rx.active_peers, (uintmax_t)14U);
	assert_int_equal((uintmax_t)rx.known_routes, (uintmax_t)128U);
	assert_int_equal((uintmax_t)rx.rx_bytes, (uintmax_t)0x0102030405060708ULL);
	assert_int_equal((uintmax_t)rx.tx_bytes, (uintmax_t)0xFEDCBA9876543210ULL);
}

static void testIpcPeerListRoundtripAndBounds(void** state) {
	(void)state;

	uint8_t buf[512] = { 0 };
	MycelWireWriter w;
	MycelWireReader r;
	MycelPeerInfo tx_peers[2] = { 0 };
	MycelPeerInfo rx_peers[2] = { 0 };
	MycelPeerInfo bad_peer = { 0 };
	size_t out_count = 99U;

	assert_int_equal((int)mycelWireWriterInit(&w, buf, sizeof(buf)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcEncodePeerList(&w, nullptr, 0U), (int)MYCEL_IPC_OK);
	assert_int_equal((uintmax_t)mycelWireWriterLen(&w), (uintmax_t)2U);

	assert_int_equal((int)mycelWireReaderInit(&r, buf, mycelWireWriterLen(&w)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcDecodePeerList(&r, nullptr, 0U, &out_count), (int)MYCEL_IPC_OK);
	assert_int_equal((uintmax_t)out_count, (uintmax_t)0U);

	memset(tx_peers[0].id.bytes, 0x11U, (size_t)MYCEL_PUBLIC_PEER_ID_SIZE);
	tx_peers[0].transport = (int32_t)MYCEL_TRANSPORT_UDP;
	tx_peers[0].rtt_ms = 23U;
	tx_peers[0].last_seen_unix = 1798760580ULL;
	memcpy(tx_peers[0].endpoint, "udp://[2001:db8::1]:7777", 25U);

	memset(tx_peers[1].id.bytes, 0x22U, (size_t)MYCEL_PUBLIC_PEER_ID_SIZE);
	tx_peers[1].transport = (int32_t)MYCEL_TRANSPORT_ETHERNET_L2;
	tx_peers[1].rtt_ms = 1U;
	tx_peers[1].last_seen_unix = 1798760585ULL;
	tx_peers[1].endpoint[0] = '\0';

	assert_int_equal((int)mycelWireWriterInit(&w, buf, sizeof(buf)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcEncodePeerList(&w, tx_peers, 2U), (int)MYCEL_IPC_OK);

	assert_int_equal((int)mycelWireReaderInit(&r, buf, mycelWireWriterLen(&w)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcDecodePeerList(&r, rx_peers, 1U, &out_count), (int)MYCEL_IPC_ERR_PAYLOAD_LEN);
	assert_int_equal((uintmax_t)out_count, (uintmax_t)2U);

	assert_int_equal((int)mycelWireReaderInit(&r, buf, mycelWireWriterLen(&w)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcDecodePeerList(&r, rx_peers, 2U, &out_count), (int)MYCEL_IPC_OK);
	assert_int_equal((uintmax_t)out_count, (uintmax_t)2U);
	assert_memory_equal(rx_peers[0].id.bytes, tx_peers[0].id.bytes, (size_t)MYCEL_PUBLIC_PEER_ID_SIZE);
	assert_int_equal((int)rx_peers[0].transport, (int)MYCEL_TRANSPORT_UDP);
	assert_int_equal((uintmax_t)rx_peers[0].rtt_ms, (uintmax_t)23U);
	assert_int_equal((uintmax_t)rx_peers[0].last_seen_unix, (uintmax_t)1798760580ULL);
	assert_string_equal(rx_peers[0].endpoint, "udp://[2001:db8::1]:7777");
	assert_string_equal(rx_peers[1].endpoint, "");

	memset(bad_peer.endpoint, 'x', (size_t)MYCEL_MAX_ENDPOINT_LEN);
	assert_int_equal((int)mycelWireWriterInit(&w, buf, sizeof(buf)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelIpcEncodePeerList(&w, &bad_peer, 1U), (int)MYCEL_IPC_ERR_PAYLOAD_LEN);
}

#pragma endregion

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(testIpcHeaderRoundtripAndWireFormat),
		cmocka_unit_test(testIpcHeaderValidationErrors),
		cmocka_unit_test(testIpcNodeStatusRoundtrip),
		cmocka_unit_test(testIpcPeerListRoundtripAndBounds),
		cmocka_unit_test(testIpcSendReqAndIncomingEventZeroCopy),
		cmocka_unit_test(testIpcPortReqRoundtripAndBounds),
	};

	return cmocka_run_group_tests(tests, nullptr, nullptr);
}