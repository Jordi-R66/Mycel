#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <cmocka.h>

#include "common/wire.h"
#include "core/diag.h"

#pragma region Helpers

static MycelPeerId makeDiagPeerId(uint8_t tag) {
	MycelPeerId id = {};
	memset(id.bytes, (int)tag, sizeof(id.bytes));
	return id;
}

#pragma endregion

#pragma region Diagnostic unit tests

static void test_diag_wire_roundtrip(void** state) {
	(void)state;

	uint8_t buf[256] = {};
	MycelWireWriter w = {};
	MycelWireReader r = {};

	const MycelDiagReq req_in = {
		.test_id = 0x12345678U,
		.direction = MYCEL_DIAG_DIR_BIDIR,
		.duration_ms = 3000U,
		.max_bytes = 1048576ULL
	};
	MycelDiagReq req_out = {};

	assert_int_equal(mycelWireWriterInit(&w, buf, sizeof(buf)), MYCEL_WIRE_OK);
	assert_int_equal(mycelDiagEncodeReq(&w, &req_in), MYCEL_DIAG_OK);
	assert_int_equal(mycelWireWriterLen(&w), MYCEL_DIAG_REQ_WIRE_SIZE);

	assert_int_equal(mycelWireReaderInit(&r, buf, mycelWireWriterLen(&w)), MYCEL_WIRE_OK);
	assert_int_equal(mycelDiagDecodeReq(&r, &req_out), MYCEL_DIAG_OK);
	assert_int_equal(req_out.test_id, req_in.test_id);
	assert_int_equal(req_out.direction, req_in.direction);
	assert_int_equal(req_out.duration_ms, req_in.duration_ms);
	assert_int_equal(req_out.max_bytes, req_in.max_bytes);

	const MycelDiagDataHdr dh_in = {
		.test_id = 0x12345678U,
		.seq_num = 42U,
		.sent_ms = 987654321ULL
	};
	const uint8_t sample_pt[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
	MycelDiagDataHdr dh_out = {};
	const uint8_t* pt_out = nullptr;
	size_t pt_len_out = 0U;

	assert_int_equal(mycelWireWriterInit(&w, buf, sizeof(buf)), MYCEL_WIRE_OK);
	assert_int_equal(mycelDiagEncodeData(&w, &dh_in, sample_pt, sizeof(sample_pt)), MYCEL_DIAG_OK);
	assert_int_equal(mycelWireWriterLen(&w), MYCEL_DIAG_DATA_HDR_WIRE_SIZE + sizeof(sample_pt));

	assert_int_equal(mycelWireReaderInit(&r, buf, mycelWireWriterLen(&w)), MYCEL_WIRE_OK);
	assert_int_equal(mycelDiagDecodeData(&r, &dh_out, &pt_out, &pt_len_out), MYCEL_DIAG_OK);
	assert_int_equal(dh_out.test_id, dh_in.test_id);
	assert_int_equal(dh_out.seq_num, dh_in.seq_num);
	assert_int_equal(dh_out.sent_ms, dh_in.sent_ms);
	assert_int_equal(pt_len_out, sizeof(sample_pt));
	assert_memory_equal(pt_out, sample_pt, sizeof(sample_pt));

	const MycelDiagResult res_in = {
		.test_id = 0x12345678U,
		.status = MYCEL_DIAG_STATUS_OK,
		.duration_ms = 2500U,
		.rx_bytes = 500000ULL,
		.tx_bytes = 250000ULL,
		.rx_bps = 200000U,
		.tx_bps = 100000U,
		.loss_permille = 12U,
		.jitter_ms = 4U,
		.rtt_min_ms = 8U,
		.rtt_avg_ms = 11U,
		.rtt_max_ms = 19U
	};
	MycelDiagResult res_out = {};

	assert_int_equal(mycelWireWriterInit(&w, buf, sizeof(buf)), MYCEL_WIRE_OK);
	assert_int_equal(mycelDiagEncodeResult(&w, &res_in), MYCEL_DIAG_OK);
	assert_int_equal(mycelWireWriterLen(&w), MYCEL_DIAG_RESULT_WIRE_SIZE);

	assert_int_equal(mycelWireReaderInit(&r, buf, mycelWireWriterLen(&w)), MYCEL_WIRE_OK);
	assert_int_equal(mycelDiagDecodeResult(&r, &res_out), MYCEL_DIAG_OK);
	assert_int_equal(res_out.test_id, res_in.test_id);
	assert_int_equal(res_out.status, res_in.status);
	assert_int_equal(res_out.duration_ms, res_in.duration_ms);
	assert_int_equal(res_out.rx_bytes, res_in.rx_bytes);
	assert_int_equal(res_out.tx_bytes, res_in.tx_bytes);
	assert_int_equal(res_out.rx_bps, res_in.rx_bps);
	assert_int_equal(res_out.tx_bps, res_in.tx_bps);
	assert_int_equal(res_out.loss_permille, res_in.loss_permille);
	assert_int_equal(res_out.jitter_ms, res_in.jitter_ms);
	assert_int_equal(res_out.rtt_min_ms, res_in.rtt_min_ms);
	assert_int_equal(res_out.rtt_avg_ms, res_in.rtt_avg_ms);
	assert_int_equal(res_out.rtt_max_ms, res_in.rtt_max_ms);
}

static void test_diag_policy_gating_and_allowlist(void** state) {
	(void)state;

	const MycelPeerId peer_a = makeDiagPeerId(0xAAU);
	const MycelPeerId peer_b = makeDiagPeerId(0xBBU);
	const MycelDiagReq req = {
		.test_id = 1U,
		.direction = MYCEL_DIAG_DIR_TX,
		.duration_ms = 2000U,
		.max_bytes = 65536ULL
	};

	MycelDiagManager mgr = {};
	assert_int_equal(mycelDiagManagerInit(&mgr, nullptr), MYCEL_DIAG_OK);
	assert_false(mgr.policy.allow_incoming);

	assert_int_equal(
		mycelDiagEvaluateIncomingReq(&mgr, &peer_a, (uint32_t)MYCEL_CAP_RELAY, &req, 1000ULL),
		MYCEL_DIAG_STATUS_DENIED_CAP
	);
	assert_false(mgr.session.active);

	assert_int_equal(
		mycelDiagEvaluateIncomingReq(&mgr, &peer_a, (uint32_t)MYCEL_CAP_DIAG, &req, 1000ULL),
		MYCEL_DIAG_STATUS_DENIED_POLICY
	);
	assert_false(mgr.session.active);

	MycelDiagPolicy allowlist_policy = {
		.allow_incoming = true,
		.max_duration_ms = 5000U,
		.max_bytes = 1048576ULL,
		.cooldown_ms = 10000ULL,
		.allowlist_count = 1U
	};
	allowlist_policy.allowlist[0] = peer_a;
	assert_int_equal(mycelDiagManagerUpdatePolicy(&mgr, &allowlist_policy), MYCEL_DIAG_OK);

	assert_int_equal(
		mycelDiagEvaluateIncomingReq(&mgr, &peer_b, (uint32_t)MYCEL_CAP_DIAG, &req, 1000ULL),
		MYCEL_DIAG_STATUS_DENIED_POLICY
	);
	assert_false(mgr.session.active);

	assert_int_equal(
		mycelDiagEvaluateIncomingReq(&mgr, &peer_a, (uint32_t)MYCEL_CAP_DIAG, &req, 1000ULL),
		MYCEL_DIAG_STATUS_OK
	);
	assert_true(mgr.session.active);
}

static void test_diag_anti_abuse_metrics_and_cooldown(void** state) {
	(void)state;

	const MycelPeerId peer_a = makeDiagPeerId(0x11U);
	const MycelPeerId peer_b = makeDiagPeerId(0x22U);

	const MycelDiagPolicy policy = {
		.allow_incoming = true,
		.max_duration_ms = 2000U,
		.max_bytes = 2000ULL,
		.cooldown_ms = 5000ULL,
		.allowlist_count = 0U
	};
	MycelDiagManager mgr = {};
	assert_int_equal(mycelDiagManagerInit(&mgr, &policy), MYCEL_DIAG_OK);

	const MycelDiagReq req = {
		.test_id = 77U,
		.direction = MYCEL_DIAG_DIR_TX,
		.duration_ms = 9000U,
		.max_bytes = 99999ULL
	};
	assert_int_equal(
		mycelDiagEvaluateIncomingReq(&mgr, &peer_a, (uint32_t)MYCEL_CAP_DIAG, &req, 1000ULL),
		MYCEL_DIAG_STATUS_OK
	);
	assert_int_equal(mgr.session.max_duration_ms, 2000U);
	assert_int_equal(mgr.session.max_bytes, 2000ULL);

	assert_int_equal(
		mycelDiagEvaluateIncomingReq(&mgr, &peer_b, (uint32_t)MYCEL_CAP_DIAG, &req, 1050ULL),
		MYCEL_DIAG_STATUS_DENIED_BUSY
	);

	bool cap_reached = false;
	const MycelDiagDataHdr p0 = { .test_id = 77U, .seq_num = 0U, .sent_ms = 1000ULL };
	const MycelDiagDataHdr p2 = { .test_id = 77U, .seq_num = 2U, .sent_ms = 1100ULL };

	assert_int_equal(mycelDiagRecordDataPacket(&mgr, &peer_a, &p0, 1000U, 10U, 1010ULL, &cap_reached), MYCEL_DIAG_OK);
	assert_false(cap_reached);
	assert_int_equal(mycelDiagRecordDataPacket(&mgr, &peer_a, &p2, 1000U, 20U, 1120ULL, &cap_reached), MYCEL_DIAG_OK);
	assert_true(cap_reached);

	MycelDiagResult res = {};
	assert_int_equal(mycelDiagFinalizeSession(&mgr, MYCEL_DIAG_STATUS_OK, 2000ULL, &res), MYCEL_DIAG_OK);
	assert_false(mgr.session.active);
	assert_int_equal(res.test_id, 77U);
	assert_int_equal(res.status, MYCEL_DIAG_STATUS_OK);
	assert_int_equal(res.rx_bytes, 2000ULL);
	assert_int_equal(res.rx_bps, 2000U);
	assert_int_equal(res.loss_permille, 333U);
	assert_int_equal(res.rtt_min_ms, 10U);
	assert_int_equal(res.rtt_avg_ms, 15U);
	assert_int_equal(res.rtt_max_ms, 20U);

	assert_int_equal(
		mycelDiagEvaluateIncomingReq(&mgr, &peer_a, (uint32_t)MYCEL_CAP_DIAG, &req, 4000ULL),
		MYCEL_DIAG_STATUS_DENIED_COOLDOWN
	);
	assert_int_equal(
		mycelDiagEvaluateIncomingReq(&mgr, &peer_a, (uint32_t)MYCEL_CAP_DIAG, &req, 7000ULL),
		MYCEL_DIAG_STATUS_OK
	);

	MycelDiagResult timeout_res = {};
	assert_false(mycelDiagTick(&mgr, 8500ULL, &timeout_res));
	assert_true(mycelDiagTick(&mgr, 9000ULL, &timeout_res));
	assert_int_equal(timeout_res.status, MYCEL_DIAG_STATUS_TIMEOUT);
	assert_false(mgr.session.active);
}

#pragma endregion

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_diag_wire_roundtrip),
		cmocka_unit_test(test_diag_policy_gating_and_allowlist),
		cmocka_unit_test(test_diag_anti_abuse_metrics_and_cooldown)
	};

	return cmocka_run_group_tests(tests, nullptr, nullptr);
}