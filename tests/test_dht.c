#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <cmocka.h>
#include <string.h>

#include "core/dht.h"

#pragma region Test helpers

static MycelPeerId testMakePeerId(uint8_t byte0, uint8_t byte31) {
	MycelPeerId id = {};
	id.bytes[0] = byte0;
	id.bytes[MYCEL_PEER_ID_SIZE - 1U] = byte31;
	return id;
}

static MycelEndpoint testMakeEndpoint(uint8_t transport, uint8_t last_octet) {
	MycelEndpoint ep = {};
	ep.iface_id = 1U;
	ep.transport = transport;
	ep.addr_len = 7U;
	ep.addr[0] = 4U;
	ep.addr[1] = 0x1EU;
	ep.addr[2] = 0x61U;
	ep.addr[3] = 192U;
	ep.addr[4] = 0U;
	ep.addr[5] = 2U;
	ep.addr[6] = last_octet;
	return ep;
}

#pragma endregion

#pragma region DHT unit tests

static void testDhtDistanceAndBuckets(void** state) {
	(void)state;

	const MycelPeerId local = testMakePeerId(0x80U, 0x00U);
	const MycelPeerId same = local;
	const MycelPeerId flip_lsb = testMakePeerId(0x80U, 0x01U);
	const MycelPeerId flip_bit3 = testMakePeerId(0x80U, 0x08U);
	const MycelPeerId flip_msb = testMakePeerId(0x00U, 0x00U);
	MycelPeerId dist_a = {};
	MycelPeerId dist_b = {};

	assert_int_equal((int)mycelDhtXorDistance(nullptr, &same, &dist_a), (int)MYCEL_DHT_ERR_NULL);
	assert_int_equal((int)mycelDhtXorDistance(&local, &same, &dist_a), (int)MYCEL_DHT_OK);
	assert_true(mycelPeerIdIsZero(&dist_a));

	assert_int_equal((int)mycelDhtXorDistance(&local, &flip_lsb, &dist_a), (int)MYCEL_DHT_OK);
	assert_int_equal((int)mycelDhtXorDistance(&local, &flip_bit3, &dist_b), (int)MYCEL_DHT_OK);
	assert_int_equal(mycelDhtCompareDistance(&dist_a, &dist_b), -1);
	assert_int_equal(mycelDhtCompareDistance(&dist_b, &dist_a), 1);
	assert_int_equal(mycelDhtCompareDistance(&dist_a, &dist_a), 0);

	assert_int_equal(mycelDhtBucketIndex(&local, &same), -1);
	assert_int_equal(mycelDhtBucketIndex(&local, &flip_lsb), 0);
	assert_int_equal(mycelDhtBucketIndex(&local, &flip_bit3), 3);
	assert_int_equal(mycelDhtBucketIndex(&local, &flip_msb), 255);
}

static void testDhtUpsertEvictionAndLru(void** state) {
	(void)state;

	const MycelPeerId local = testMakePeerId(0x00U, 0x01U);
	const MycelPeerId zero = {};
	MycelDhtTable table = {};
	MycelDhtEntry evict_cand = {};
	const MycelEndpoint ep_base = testMakeEndpoint((uint8_t)MYCEL_TRANSPORT_UDP, 1U);

	assert_int_equal((int)mycelDhtInit(nullptr, &local, 0ULL), (int)MYCEL_DHT_ERR_NULL);
	assert_int_equal((int)mycelDhtInit(&table, &zero, 0ULL), (int)MYCEL_DHT_ERR_INVALID_ARG);
	assert_int_equal((int)mycelDhtInit(&table, &local, 10000ULL), (int)MYCEL_DHT_OK);
	assert_int_equal((uintmax_t)mycelDhtCount(&table), (uintmax_t)0U);

	assert_int_equal((int)mycelDhtUpsert(&table, &local, &ep_base, 1000ULL, 10U, nullptr), (int)MYCEL_DHT_ERR_SELF_PEER);
	assert_int_equal((int)mycelDhtUpsert(&table, &zero, &ep_base, 1000ULL, 10U, nullptr), (int)MYCEL_DHT_ERR_INVALID_ARG);

	MycelPeerId peers[MYCEL_DHT_K + 2U] = {};
	for (size_t i = 0U; i < ((size_t)MYCEL_DHT_K + 2U); i++) {
		peers[i] = testMakePeerId(0x80U, (uint8_t)(i + 1U));
	}

	for (size_t i = 0U; i < (size_t)MYCEL_DHT_K; i++) {
		const MycelEndpoint ep = testMakeEndpoint((uint8_t)MYCEL_TRANSPORT_UDP, (uint8_t)(10U + i));
		assert_int_equal(
			(int)mycelDhtUpsert(&table, &peers[i], &ep, 1000ULL + (i * 100ULL), 20U, &evict_cand),
			(int)MYCEL_DHT_OK
		);
	}
	assert_int_equal((uintmax_t)mycelDhtCount(&table), (uintmax_t)MYCEL_DHT_K);

	const MycelEndpoint ep_extra = testMakeEndpoint((uint8_t)MYCEL_TRANSPORT_UDP, 99U);
	assert_int_equal(
		(int)mycelDhtUpsert(&table, &peers[MYCEL_DHT_K], &ep_extra, 2000ULL, 15U, &evict_cand),
		(int)MYCEL_DHT_ERR_BUCKET_FULL
	);
	assert_true(mycelPeerIdEquals(&evict_cand.peer_id, &peers[0]));

	assert_int_equal(
		(int)mycelDhtUpsert(&table, &peers[0], &ep_extra, 2100ULL, 12U, nullptr),
		(int)MYCEL_DHT_OK
	);
	assert_int_equal(
		(int)mycelDhtUpsert(&table, &peers[MYCEL_DHT_K], &ep_extra, 2200ULL, 15U, &evict_cand),
		(int)MYCEL_DHT_ERR_BUCKET_FULL
	);
	assert_true(mycelPeerIdEquals(&evict_cand.peer_id, &peers[1]));

	bool evicted = false;
	for (uint32_t p = 0U; p < (uint32_t)MYCEL_DHT_MAX_FAILED_PROBES - 1U; p++) {
		assert_int_equal((int)mycelDhtMarkFailed(&table, &peers[1], &evicted), (int)MYCEL_DHT_OK);
		assert_false(evicted);
	}
	assert_int_equal((int)mycelDhtMarkFailed(&table, &peers[1], &evicted), (int)MYCEL_DHT_OK);
	assert_true(evicted);
	assert_null(mycelDhtFindExact(&table, &peers[1]));
	assert_int_equal((uintmax_t)mycelDhtCount(&table), (uintmax_t)(MYCEL_DHT_K - 1U));

	assert_int_equal(
		(int)mycelDhtUpsert(&table, &peers[MYCEL_DHT_K], &ep_extra, 2300ULL, 15U, nullptr),
		(int)MYCEL_DHT_OK
	);
	assert_non_null(mycelDhtFindExact(&table, &peers[MYCEL_DHT_K]));

	const size_t stale_removed = mycelDhtEvictStale(&table, 12050ULL);
	assert_int_equal((uintmax_t)stale_removed, (uintmax_t)(MYCEL_DHT_K - 2U));
	assert_int_equal((uintmax_t)mycelDhtCount(&table), (uintmax_t)2U);
	assert_non_null(mycelDhtFindExact(&table, &peers[0]));
	assert_non_null(mycelDhtFindExact(&table, &peers[MYCEL_DHT_K]));

	assert_int_equal((int)mycelDhtRemove(&table, &peers[0]), (int)MYCEL_DHT_OK);
	assert_int_equal((int)mycelDhtRemove(&table, &peers[0]), (int)MYCEL_DHT_ERR_NOT_FOUND);
	assert_int_equal((uintmax_t)mycelDhtCount(&table), (uintmax_t)1U);

	mycelDhtDestroy(&table);
}

static void testDhtFindClosestOrderAndExclusion(void** state) {
	(void)state;

	const MycelPeerId local = testMakePeerId(0x10U, 0x01U);
	const MycelPeerId target = testMakePeerId(0x40U, 0x00U);
	MycelDhtTable table = {};
	const MycelEndpoint ep = testMakeEndpoint((uint8_t)MYCEL_TRANSPORT_UDP, 5U);

	assert_int_equal((int)mycelDhtInit(&table, &local, 0ULL), (int)MYCEL_DHT_OK);

	const MycelPeerId p_far = testMakePeerId(0xFFU, 0x01U);
	const MycelPeerId p_mid = testMakePeerId(0x44U, 0x00U);
	const MycelPeerId p_close = testMakePeerId(0x40U, 0x02U);
	const MycelPeerId p_exact = testMakePeerId(0x40U, 0x00U);

	assert_int_equal((int)mycelDhtUpsert(&table, &p_far, &ep, 1000ULL, 10U, nullptr), (int)MYCEL_DHT_OK);
	assert_int_equal((int)mycelDhtUpsert(&table, &p_mid, &ep, 1000ULL, 10U, nullptr), (int)MYCEL_DHT_OK);
	assert_int_equal((int)mycelDhtUpsert(&table, &p_close, &ep, 1000ULL, 10U, nullptr), (int)MYCEL_DHT_OK);
	assert_int_equal((int)mycelDhtUpsert(&table, &p_exact, &ep, 1000ULL, 10U, nullptr), (int)MYCEL_DHT_OK);

	MycelDhtEntry out[3] = {};
	size_t count = 0U;

	assert_int_equal((int)mycelDhtFindClosest(&table, &target, nullptr, out, 3U, &count), (int)MYCEL_DHT_OK);
	assert_int_equal((uintmax_t)count, (uintmax_t)3U);
	assert_true(mycelPeerIdEquals(&out[0].peer_id, &p_exact));
	assert_true(mycelPeerIdEquals(&out[1].peer_id, &p_close));
	assert_true(mycelPeerIdEquals(&out[2].peer_id, &p_mid));

	assert_int_equal((int)mycelDhtFindClosest(&table, &target, &p_exact, out, 3U, &count), (int)MYCEL_DHT_OK);
	assert_int_equal((uintmax_t)count, (uintmax_t)3U);
	assert_true(mycelPeerIdEquals(&out[0].peer_id, &p_close));
	assert_true(mycelPeerIdEquals(&out[1].peer_id, &p_mid));
	assert_true(mycelPeerIdEquals(&out[2].peer_id, &p_far));

	mycelDhtDestroy(&table);
}

static void testDhtLinkMetricsAndCostModel(void** state) {
	(void)state;

	const MycelPeerId local = testMakePeerId(0x01U, 0x01U);
	const MycelPeerId p_l2 = testMakePeerId(0x02U, 0x01U);
	const MycelPeerId p_udp_fast = testMakePeerId(0x03U, 0x01U);
	const MycelPeerId p_udp_bad = testMakePeerId(0x04U, 0x01U);
	const MycelPeerId p_tcp = testMakePeerId(0x05U, 0x01U);
	MycelDhtTable table = {};
	const uint64_t t0 = 10000ULL;

	assert_int_equal((int)mycelDhtInit(&table, &local, 0ULL), (int)MYCEL_DHT_OK);
	assert_int_equal((uintmax_t)mycelDhtComputeLinkCost(nullptr, t0), (uintmax_t)MYCEL_DHT_COST_UNREACHABLE);

	const MycelEndpoint ep_l2 = testMakeEndpoint((uint8_t)MYCEL_TRANSPORT_ETHERNET_L2, 1U);
	const MycelEndpoint ep_udp1 = testMakeEndpoint((uint8_t)MYCEL_TRANSPORT_UDP, 2U);
	const MycelEndpoint ep_udp2 = testMakeEndpoint((uint8_t)MYCEL_TRANSPORT_UDP, 3U);
	const MycelEndpoint ep_tcp = testMakeEndpoint((uint8_t)MYCEL_TRANSPORT_TCP, 4U);

	assert_int_equal((int)mycelDhtUpsert(&table, &p_l2, &ep_l2, t0, 5U, nullptr), (int)MYCEL_DHT_OK);
	assert_int_equal((int)mycelDhtUpsert(&table, &p_udp_fast, &ep_udp1, t0, 5U, nullptr), (int)MYCEL_DHT_OK);
	assert_int_equal((int)mycelDhtUpsert(&table, &p_udp_bad, &ep_udp2, t0, 5U, nullptr), (int)MYCEL_DHT_OK);
	assert_int_equal((int)mycelDhtUpsert(&table, &p_tcp, &ep_tcp, t0, 5U, nullptr), (int)MYCEL_DHT_OK);

	const MycelDhtEntry* e_l2 = mycelDhtFindExact(&table, &p_l2);
	const MycelDhtEntry* e_udp_fast = mycelDhtFindExact(&table, &p_udp_fast);
	const MycelDhtEntry* e_udp_bad = mycelDhtFindExact(&table, &p_udp_bad);
	const MycelDhtEntry* e_tcp = mycelDhtFindExact(&table, &p_tcp);

	const uint32_t cost_l2 = mycelDhtComputeLinkCost(e_l2, t0);
	const uint32_t cost_udp_idle = mycelDhtComputeLinkCost(e_udp_fast, t0);
	const uint32_t cost_tcp = mycelDhtComputeLinkCost(e_tcp, t0);
	assert_true(cost_l2 < cost_udp_idle);
	assert_true(cost_udp_idle < cost_tcp);

	assert_int_equal(
		(int)mycelDhtRecordLinkSample(&table, &p_udp_fast, 5U, false, false, 120000000U, t0 + 100ULL),
		(int)MYCEL_DHT_OK
	);
	const uint32_t cost_udp_burst = mycelDhtComputeLinkCost(e_udp_fast, t0 + 100ULL);
	assert_true(cost_udp_burst < cost_udp_idle);

	const uint32_t cost_udp_decayed = mycelDhtComputeLinkCost(
		e_udp_fast,
		t0 + 100ULL + (35ULL * (uint64_t)MYCEL_DHT_PEAK_DECAY_INTERVAL_MS)
	);
	assert_int_equal((uintmax_t)cost_udp_decayed, (uintmax_t)cost_udp_idle);

	assert_int_equal(
		(int)mycelDhtRecordLinkSample(&table, &p_udp_bad, 5U, false, true, 120000000U, t0 + 100ULL),
		(int)MYCEL_DHT_OK
	);
	assert_int_equal(
		(int)mycelDhtRecordLinkSample(&table, &p_udp_bad, 5U, true, true, 0U, t0 + 200ULL),
		(int)MYCEL_DHT_OK
	);
	const uint32_t cost_udp_bad = mycelDhtComputeLinkCost(e_udp_bad, t0 + 200ULL);
	assert_true(cost_udp_bad > cost_udp_idle);
	assert_true(cost_udp_bad > cost_tcp);

	mycelDhtDestroy(&table);
}

static void testDhtWireCodecs(void** state) {
	(void)state;

	const MycelPeerId target = testMakePeerId(0xABU, 0xCDU);
	const MycelPeerId zero = {};
	uint8_t buf[MYCEL_DHT_MAX_FIND_RESP_PAYLOAD_SIZE] = {};
	MycelWireWriter w = {};
	MycelWireReader r = {};
	MycelPeerId decoded_target = {};

	assert_int_equal((int)mycelWireWriterInit(&w, buf, sizeof(buf)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelDhtEncodeFindNode(&w, &zero), (int)MYCEL_DHT_ERR_INVALID_ARG);
	assert_int_equal((int)mycelDhtEncodeFindNode(&w, &target), (int)MYCEL_DHT_OK);
	assert_int_equal((uintmax_t)mycelWireWriterLen(&w), (uintmax_t)MYCEL_DHT_FIND_NODE_PAYLOAD_SIZE);

	assert_int_equal((int)mycelWireReaderInit(&r, buf, mycelWireWriterLen(&w)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelDhtDecodeFindNode(&r, &decoded_target), (int)MYCEL_DHT_OK);
	assert_true(mycelPeerIdEquals(&decoded_target, &target));

	MycelDhtEntry sample_entry = {};
	sample_entry.peer_id = testMakePeerId(0x22U, 0x33U);
	sample_entry.endpoint = testMakeEndpoint((uint8_t)MYCEL_TRANSPORT_UDP, 44U);
	sample_entry.active = true;

	MycelDhtContact contacts[2] = {};
	assert_int_equal((int)mycelDhtEntryToContact(&sample_entry, &contacts[0]), (int)MYCEL_DHT_OK);
	contacts[1].peer_id = testMakePeerId(0x55U, 0x66U);
	contacts[1].transport = (uint8_t)MYCEL_TRANSPORT_TCP;
	contacts[1].addr_len = 7U;
	memcpy(contacts[1].addr, sample_entry.endpoint.addr, 7U);
	contacts[1].addr[6] = 45U;

	assert_int_equal((int)mycelWireWriterInit(&w, buf, sizeof(buf)), (int)MYCEL_WIRE_OK);
	assert_int_equal((int)mycelDhtEncodeFindNodeResp(&w, &target, contacts, 2U), (int)MYCEL_DHT_OK);

	MycelDhtContact decoded_contacts[MYCEL_DHT_K] = {};
	size_t decoded_count = 0U;

	assert_int_equal((int)mycelWireReaderInit(&r, buf, mycelWireWriterLen(&w)), (int)MYCEL_WIRE_OK);
	assert_int_equal(
		(int)mycelDhtDecodeFindNodeResp(&r, &decoded_target, decoded_contacts, 1U, &decoded_count),
		(int)MYCEL_DHT_ERR_BUFFER
	);
	assert_int_equal((uintmax_t)decoded_count, (uintmax_t)0U);

	assert_int_equal((int)mycelWireReaderInit(&r, buf, mycelWireWriterLen(&w)), (int)MYCEL_WIRE_OK);
	assert_int_equal(
		(int)mycelDhtDecodeFindNodeResp(&r, &decoded_target, decoded_contacts, MYCEL_DHT_K, &decoded_count),
		(int)MYCEL_DHT_OK
	);
	assert_true(mycelPeerIdEquals(&decoded_target, &target));
	assert_int_equal((uintmax_t)decoded_count, (uintmax_t)2U);
	assert_true(mycelPeerIdEquals(&decoded_contacts[0].peer_id, &contacts[0].peer_id));
	assert_int_equal((int)decoded_contacts[0].transport, (int)MYCEL_TRANSPORT_UDP);
	assert_memory_equal(decoded_contacts[0].addr, contacts[0].addr, 7U);
	assert_true(mycelPeerIdEquals(&decoded_contacts[1].peer_id, &contacts[1].peer_id));
	assert_int_equal((int)decoded_contacts[1].transport, (int)MYCEL_TRANSPORT_TCP);
	assert_memory_equal(decoded_contacts[1].addr, contacts[1].addr, 7U);

	buf[mycelWireWriterLen(&w)] = 0xEEU;
	assert_int_equal((int)mycelWireReaderInit(&r, buf, mycelWireWriterLen(&w) + 1U), (int)MYCEL_WIRE_OK);
	assert_int_equal(
		(int)mycelDhtDecodeFindNodeResp(&r, &decoded_target, decoded_contacts, MYCEL_DHT_K, &decoded_count),
		(int)MYCEL_DHT_ERR_WIRE
	);
}

#pragma endregion

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(testDhtDistanceAndBuckets),
		cmocka_unit_test(testDhtUpsertEvictionAndLru),
		cmocka_unit_test(testDhtFindClosestOrderAndExclusion),
		cmocka_unit_test(testDhtLinkMetricsAndCostModel),
		cmocka_unit_test(testDhtWireCodecs),
	};

	return cmocka_run_group_tests(tests, nullptr, nullptr);
}