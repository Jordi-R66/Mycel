#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <cmocka.h>

#include "common/wire.h"
#include "core/nat.h"

#pragma region Helpers

typedef struct test_nat_capture {
	size_t count;
	MycelEndpoint last_dst;
	MycelNatPunchProbe last_probe;
} TestNatCapture;

static MycelPeerId makeNatPeerId(uint8_t tag) {
	MycelPeerId id = {};
	memset(id.bytes, (int)tag, sizeof(id.bytes));
	return id;
}

static void testNatEmitCb(void* user_ctx, const MycelEndpoint* dst, const MycelNatPunchProbe* probe) {
	TestNatCapture* cap = (TestNatCapture*)user_ctx;

	if ((cap != nullptr) && (dst != nullptr) && (probe != nullptr)) {
		cap->count++;
		cap->last_dst = *dst;
		cap->last_probe = *probe;
	}
}

#pragma endregion

#pragma region NAT unit tests

static void test_nat_wire_roundtrip(void** state) {
	(void)state;

	uint8_t buf[128] = {};
	MycelWireWriter w = {};
	MycelWireReader r = {};

	const MycelNatPunchReq req_in = {
		.target_peer_id = makeNatPeerId(0xAAU),
		.punch_id = 0x11223344U
	};
	MycelNatPunchReq req_out = {};

	assert_int_equal(mycelWireWriterInit(&w, buf, sizeof(buf)), MYCEL_WIRE_OK);
	assert_int_equal(mycelNatEncodePunchReq(&w, &req_in), MYCEL_NAT_OK);
	assert_int_equal(mycelWireWriterLen(&w), MYCEL_NAT_PUNCH_REQ_WIRE_SIZE);

	assert_int_equal(mycelWireReaderInit(&r, buf, mycelWireWriterLen(&w)), MYCEL_WIRE_OK);
	assert_int_equal(mycelNatDecodePunchReq(&r, &req_out), MYCEL_NAT_OK);
	assert_true(mycelPeerIdEquals(&req_out.target_peer_id, &req_in.target_peer_id));
	assert_int_equal(req_out.punch_id, req_in.punch_id);

	MycelNatPunchNotify notify_in = {
		.punch_id = 0x11223344U,
		.peer_id = makeNatPeerId(0xBBU),
		.start_delay_ms = 250U,
		.transport = (uint8_t)MYCEL_TRANSPORT_UDP,
		.addr_len = 7U
	};
	notify_in.addr[0] = 4U;
	notify_in.addr[1] = 0x1EU;
	notify_in.addr[2] = 0x61U;
	notify_in.addr[3] = 198U;
	notify_in.addr[4] = 51U;
	notify_in.addr[5] = 100U;
	notify_in.addr[6] = 10U;

	MycelNatPunchNotify notify_out = {};

	assert_int_equal(mycelWireWriterInit(&w, buf, sizeof(buf)), MYCEL_WIRE_OK);
	assert_int_equal(mycelNatEncodePunchNotify(&w, &notify_in), MYCEL_NAT_OK);

	assert_int_equal(mycelWireReaderInit(&r, buf, mycelWireWriterLen(&w)), MYCEL_WIRE_OK);
	assert_int_equal(mycelNatDecodePunchNotify(&r, &notify_out), MYCEL_NAT_OK);
	assert_int_equal(notify_out.punch_id, notify_in.punch_id);
	assert_true(mycelPeerIdEquals(&notify_out.peer_id, &notify_in.peer_id));
	assert_int_equal(notify_out.start_delay_ms, notify_in.start_delay_ms);
	assert_int_equal(notify_out.transport, notify_in.transport);
	assert_int_equal(notify_out.addr_len, notify_in.addr_len);
	assert_memory_equal(notify_out.addr, notify_in.addr, (size_t)notify_in.addr_len);

	const MycelNatPunchProbe probe_in = {
		.punch_id = 0x11223344U,
		.nonce = 0x0102030405060708ULL
	};
	MycelNatPunchProbe probe_out = {};

	assert_int_equal(mycelWireWriterInit(&w, buf, sizeof(buf)), MYCEL_WIRE_OK);
	assert_int_equal(mycelNatEncodePunchProbe(&w, &probe_in), MYCEL_NAT_OK);
	assert_int_equal(mycelWireWriterLen(&w), MYCEL_NAT_PUNCH_PROBE_WIRE_SIZE);

	assert_int_equal(mycelWireReaderInit(&r, buf, mycelWireWriterLen(&w)), MYCEL_WIRE_OK);
	assert_int_equal(mycelNatDecodePunchProbe(&r, &probe_out), MYCEL_NAT_OK);
	assert_int_equal(probe_out.punch_id, probe_in.punch_id);
	assert_int_equal(probe_out.nonce, probe_in.nonce);

	buf[0] = 0xFFU;
	assert_int_equal(mycelWireReaderInit(&r, buf, MYCEL_NAT_PUNCH_PROBE_WIRE_SIZE), MYCEL_WIRE_OK);
	assert_int_equal(mycelNatDecodePunchProbe(&r, &probe_out), MYCEL_NAT_ERR_WIRE);
}

static void test_nat_manager_lifecycle_and_completion(void** state) {
	(void)state;

	MycelNatManager mgr = {};
	TestNatCapture cap = {};

	assert_int_equal(mycelNatManagerInit(&mgr, 100U, 1000U), MYCEL_NAT_OK);

	MycelNatPunchNotify notify = {
		.punch_id = 77U,
		.peer_id = makeNatPeerId(0x42U),
		.start_delay_ms = 50U,
		.transport = (uint8_t)MYCEL_TRANSPORT_UDP,
		.addr_len = 7U
	};
	notify.addr[0] = 4U;

	assert_int_equal(mycelNatManagerStartPunch(&mgr, &notify, 3U, 1000ULL), MYCEL_NAT_OK);
	assert_int_equal(mgr.active_count, 1U);

	assert_int_equal(mycelNatManagerTick(&mgr, 1040ULL, testNatEmitCb, &cap), 0U);
	assert_int_equal(cap.count, 0U);

	assert_int_equal(mycelNatManagerTick(&mgr, 1050ULL, testNatEmitCb, &cap), 1U);
	assert_int_equal(cap.count, 1U);
	assert_int_equal(cap.last_dst.iface_id, 3U);
	assert_int_equal(cap.last_probe.punch_id, 77U);
	assert_int_equal(cap.last_probe.nonce, 1ULL);

	assert_int_equal(mycelNatManagerTick(&mgr, 1100ULL, testNatEmitCb, &cap), 0U);
	assert_int_equal(mycelNatManagerTick(&mgr, 1150ULL, testNatEmitCb, &cap), 1U);
	assert_int_equal(cap.count, 2U);
	assert_int_equal(cap.last_probe.nonce, 2ULL);

	MycelPeerId completed_peer = {};
	assert_int_equal(mycelNatManagerCompletePunch(&mgr, 77U, &completed_peer), MYCEL_NAT_OK);
	assert_true(mycelPeerIdEquals(&completed_peer, &notify.peer_id));
	assert_int_equal(mgr.active_count, 0U);

	assert_int_equal(mycelNatManagerCompletePunch(&mgr, 77U, &completed_peer), MYCEL_NAT_ERR_NOT_FOUND);
	mycelNatManagerDestroy(&mgr);
}

static void test_nat_manager_timeout_and_exhaustion(void** state) {
	(void)state;

	MycelNatManager mgr = {};
	TestNatCapture cap = {};

	assert_int_equal(mycelNatManagerInit(&mgr, 100U, 2000U), MYCEL_NAT_OK);

	MycelNatPunchNotify notify_timeout = {
		.punch_id = 10U,
		.peer_id = makeNatPeerId(0x10U),
		.start_delay_ms = 0U,
		.transport = (uint8_t)MYCEL_TRANSPORT_UDP,
		.addr_len = 7U
	};
	assert_int_equal(mycelNatManagerStartPunch(&mgr, &notify_timeout, 1U, 1000ULL), MYCEL_NAT_OK);
	assert_int_equal(mgr.active_count, 1U);

	assert_int_equal(mycelNatManagerTick(&mgr, 3000ULL, testNatEmitCb, &cap), 0U);
	assert_int_equal(mgr.active_count, 0U);

	MycelNatPunchNotify notify_exhaust = {
		.punch_id = 20U,
		.peer_id = makeNatPeerId(0x20U),
		.start_delay_ms = 0U,
		.transport = (uint8_t)MYCEL_TRANSPORT_UDP,
		.addr_len = 7U
	};
	assert_int_equal(mycelNatManagerStartPunch(&mgr, &notify_exhaust, 1U, 5000ULL), MYCEL_NAT_OK);

	uint64_t t = 5000ULL;
	for (uint32_t i = 0U; i < (uint32_t)MYCEL_NAT_DEFAULT_MAX_PROBES; i++) {
		assert_int_equal(mycelNatManagerTick(&mgr, t, testNatEmitCb, &cap), 1U);
		t += 100ULL;
	}
	assert_int_equal(mgr.active_count, 1U);

	assert_int_equal(mycelNatManagerTick(&mgr, t, testNatEmitCb, &cap), 0U);
	assert_int_equal(mgr.active_count, 0U);

	mycelNatManagerDestroy(&mgr);
}

#pragma endregion

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_nat_wire_roundtrip),
		cmocka_unit_test(test_nat_manager_lifecycle_and_completion),
		cmocka_unit_test(test_nat_manager_timeout_and_exhaustion)
	};

	return cmocka_run_group_tests(tests, nullptr, nullptr);
}