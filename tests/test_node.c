#define _POSIX_C_SOURCE 200809L

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <cmocka.h>

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>

#include "core/node.h"

#pragma region Test helpers and callbacks

typedef struct test_node_sink {
	size_t connected_count;
	size_t disconnected_count;
	size_t msg_count;
	MycelPublicPeerId last_sender;
	uint8_t last_payload[256];
	size_t last_payload_len;
} TestNodeSink, * TestNodeSinkPtr;

static void testOnLocalData(void* user_ctx, const MycelIncomingMsg* msg) {
	TestNodeSinkPtr sink = (TestNodeSinkPtr)user_ctx;

	if ((sink != nullptr) && (msg != nullptr)) {
		sink->msg_count++;
		sink->last_sender = msg->sender_id;
		sink->last_payload_len = (msg->payload_len < sizeof(sink->last_payload))
			? msg->payload_len
			: sizeof(sink->last_payload);
		if ((msg->payload != nullptr) && (sink->last_payload_len > 0U)) {
			memcpy(sink->last_payload, msg->payload, sink->last_payload_len);
		}
	}
}

static void testOnPeerConnected(void* user_ctx, const MycelPeerId* peer_id, const MycelEndpoint* endpoint) {
	TestNodeSinkPtr sink = (TestNodeSinkPtr)user_ctx;
	(void)peer_id;
	(void)endpoint;

	if (sink != nullptr) {
		sink->connected_count++;
	}
}

static void testOnPeerDisconnected(void* user_ctx, const MycelPeerId* peer_id) {
	TestNodeSinkPtr sink = (TestNodeSinkPtr)user_ctx;
	(void)peer_id;

	if (sink != nullptr) {
		sink->disconnected_count++;
	}
}

static void testPumpNodes(MycelNodePtr* nodes, size_t node_count, uint64_t now_ms, int rounds) {
	for (int r = 0; r < rounds; r++) {
		struct pollfd pfds[MYCEL_TRANSPORT_MAX_IFACES] = {};
		nfds_t nfds = 0U;

		for (size_t n = 0U; n < node_count; n++) {
			for (size_t i = 0U; i < (size_t)MYCEL_TRANSPORT_MAX_IFACES; i++) {
				const MycelNetIface* iface = &nodes[n]->transport.ifaces[i];
				if (iface->is_open && (iface->fd >= 0) && (nfds < (nfds_t)MYCEL_TRANSPORT_MAX_IFACES)) {
					pfds[nfds].fd = iface->fd;
					pfds[nfds].events = POLLIN;
					nfds++;
				}
			}
		}

		if (nfds > 0U) {
			(void)poll(pfds, nfds, 10);
		}

		for (size_t n = 0U; n < node_count; n++) {
			for (size_t i = 0U; i < (size_t)MYCEL_TRANSPORT_MAX_IFACES; i++) {
				const MycelNetIface* iface = &nodes[n]->transport.ifaces[i];
				if (iface->is_open) {
					size_t processed = 0U;
					(void)mycelNodePollIface(nodes[n], iface->iface_id, now_ms, &processed);
				}
			}
		}
	}
}

static MycelNodeConfig testMakeNodeConfig(TestNodeSinkPtr sink, uint32_t caps, uint64_t ping_timeout_ms) {
	MycelNodeConfig cfg = {};
	cfg.local_caps = caps;
	cfg.max_sessions = 16U;
	cfg.dht_stale_timeout_ms = 60000ULL;
	cfg.ping_timeout_ms = ping_timeout_ms;
	cfg.callbacks.on_local_data = testOnLocalData;
	cfg.callbacks.on_peer_connected = testOnPeerConnected;
	cfg.callbacks.on_peer_disconnected = testOnPeerDisconnected;
	cfg.callbacks.user_ctx = sink;
	return cfg;
}

#pragma endregion

#pragma region Node unit tests

static void testNodeLifecycleAndDirectData(void** state) {
	(void)state;

	MycelIdentityKeyPair alice_id = {};
	MycelIdentityKeyPair bob_id = {};
	MycelNode alice = {};
	MycelNode bob = {};
	TestNodeSink alice_sink = {};
	TestNodeSink bob_sink = {};
	MycelNetIfacePtr alice_udp = nullptr;
	MycelNetIfacePtr bob_udp = nullptr;
	MycelIfaceConfig if_cfg = {};
	MycelNodeStatus status = {};
	MycelPeerInfo peers[4] = {};
	size_t peer_count = 0U;
	char ep_str[MYCEL_MAX_ENDPOINT_LEN] = {};
	const uint64_t t0 = 10000ULL;

	assert_int_equal((int)mycelCryptoIdentityGenerate(&alice_id), (int)MYCEL_CRYPTO_OK);
	assert_int_equal((int)mycelCryptoIdentityGenerate(&bob_id), (int)MYCEL_CRYPTO_OK);

	const MycelNodeConfig alice_cfg = testMakeNodeConfig(&alice_sink, (uint32_t)(MYCEL_CAP_RELAY | MYCEL_CAP_DHT), 1000ULL);
	const MycelNodeConfig bob_cfg = testMakeNodeConfig(&bob_sink, (uint32_t)(MYCEL_CAP_RELAY | MYCEL_CAP_DHT), 1000ULL);

	assert_int_equal((int)mycelNodeInit(nullptr, &alice_id, &alice_cfg, t0), (int)MYCEL_NODE_ERR_NULL);
	assert_int_equal((int)mycelNodeInit(&alice, &alice_id, &alice_cfg, t0), (int)MYCEL_NODE_OK);
	assert_int_equal((int)mycelNodeInit(&bob, &bob_id, &bob_cfg, t0), (int)MYCEL_NODE_OK);

	assert_int_equal((int)mycelNodeGetStatus(&alice, &status), (int)MYCEL_NODE_OK);
	assert_int_equal((int)status.state, (int)MYCEL_STATE_DEGRADED);
	assert_int_equal((uintmax_t)status.active_peers, (uintmax_t)0U);

	if_cfg.protocol = MYCEL_TRANSPORT_UDP;
	memcpy(if_cfg.bind_addr, "127.0.0.1", 10U);
	if_cfg.port = 0U;

	assert_int_equal((int)mycelNodeAddIface(&alice, &if_cfg, &alice_udp), (int)MYCEL_NODE_OK);
	assert_int_equal((int)mycelNodeAddIface(&bob, &if_cfg, &bob_udp), (int)MYCEL_NODE_OK);
	assert_int_equal((int)mycelNodeGetStatus(&alice, &status), (int)MYCEL_NODE_OK);
	assert_int_equal((int)status.state, (int)MYCEL_STATE_RUNNING);

	(void)snprintf(ep_str, sizeof(ep_str), "udp://127.0.0.1:%u", (unsigned)bob_udp->bound_port);
	assert_int_equal((int)mycelNodeConnectEndpoint(&alice, alice_udp->iface_id, ep_str, t0), (int)MYCEL_NODE_OK);

	MycelNodePtr nodes[2] = { &alice, &bob };
	testPumpNodes(nodes, 2U, t0 + 10ULL, 12);

	assert_int_equal((uintmax_t)alice_sink.connected_count, (uintmax_t)1U);
	assert_int_equal((uintmax_t)bob_sink.connected_count, (uintmax_t)1U);

	const uint8_t hello[15] = { 'h', 'e', 'l', 'l', 'o', '-', 'f', 'r', 'o', 'm', '-', 'n', 'o', 'd', 'e' };
	assert_int_equal(
		(int)mycelNodeSendData(&alice, &alice_id.peer_id, hello, sizeof(hello), t0 + 20ULL),
		(int)MYCEL_NODE_ERR_SELF_PEER
	);
	assert_int_equal(
		(int)mycelNodeSendData(&alice, &bob_id.peer_id, hello, sizeof(hello), t0 + 20ULL),
		(int)MYCEL_NODE_OK
	);

	testPumpNodes(nodes, 2U, t0 + 25ULL, 6);

	assert_int_equal((uintmax_t)bob_sink.msg_count, (uintmax_t)1U);
	assert_int_equal((uintmax_t)bob_sink.last_payload_len, (uintmax_t)sizeof(hello));
	assert_memory_equal(bob_sink.last_payload, hello, sizeof(hello));
	assert_memory_equal(bob_sink.last_sender.bytes, alice_id.peer_id.bytes, (size_t)MYCEL_PUBLIC_PEER_ID_SIZE);

	assert_int_equal((int)mycelNodeGetStatus(&alice, &status), (int)MYCEL_NODE_OK);
	assert_int_equal((uintmax_t)status.active_peers, (uintmax_t)1U);
	assert_int_equal((uintmax_t)status.known_routes, (uintmax_t)1U);
	assert_true(status.tx_bytes > 0ULL);
	assert_true(status.rx_bytes > 0ULL);

	assert_int_equal((int)mycelNodeExportPeers(&alice, peers, 4U, &peer_count), (int)MYCEL_NODE_OK);
	assert_int_equal((uintmax_t)peer_count, (uintmax_t)1U);
	assert_memory_equal(peers[0].id.bytes, bob_id.peer_id.bytes, (size_t)MYCEL_PUBLIC_PEER_ID_SIZE);
	assert_int_equal((int)peers[0].transport, (int)MYCEL_TRANSPORT_UDP);
	assert_string_equal(peers[0].endpoint, ep_str);

	assert_int_equal((int)mycelNodeDisconnectPeer(&alice, &bob_id.peer_id), (int)MYCEL_NODE_OK);
	assert_int_equal((uintmax_t)alice_sink.disconnected_count, (uintmax_t)1U);

	mycelNodeDestroy(&alice);
	mycelNodeDestroy(&bob);
	mycelCryptoSecureZero(&alice_id, sizeof(alice_id));
	mycelCryptoSecureZero(&bob_id, sizeof(bob_id));
}

static void testNodePingRttAndTimeoutEviction(void** state) {
	(void)state;

	MycelIdentityKeyPair alice_id = {};
	MycelIdentityKeyPair bob_id = {};
	MycelNode alice = {};
	MycelNode bob = {};
	TestNodeSink alice_sink = {};
	TestNodeSink bob_sink = {};
	MycelNetIfacePtr alice_udp = nullptr;
	MycelNetIfacePtr bob_udp = nullptr;
	MycelIfaceConfig if_cfg = {};
	MycelPeerInfo peers[4] = {};
	size_t peer_count = 0U;
	char ep_str[MYCEL_MAX_ENDPOINT_LEN] = {};
	const uint64_t t0 = 20000ULL;

	assert_int_equal((int)mycelCryptoIdentityGenerate(&alice_id), (int)MYCEL_CRYPTO_OK);
	assert_int_equal((int)mycelCryptoIdentityGenerate(&bob_id), (int)MYCEL_CRYPTO_OK);

	const MycelNodeConfig alice_cfg = testMakeNodeConfig(&alice_sink, (uint32_t)(MYCEL_CAP_RELAY | MYCEL_CAP_DHT), 500ULL);
	const MycelNodeConfig bob_cfg = testMakeNodeConfig(&bob_sink, (uint32_t)(MYCEL_CAP_RELAY | MYCEL_CAP_DHT), 500ULL);

	assert_int_equal((int)mycelNodeInit(&alice, &alice_id, &alice_cfg, t0), (int)MYCEL_NODE_OK);
	assert_int_equal((int)mycelNodeInit(&bob, &bob_id, &bob_cfg, t0), (int)MYCEL_NODE_OK);

	if_cfg.protocol = MYCEL_TRANSPORT_UDP;
	memcpy(if_cfg.bind_addr, "127.0.0.1", 10U);
	if_cfg.port = 0U;

	assert_int_equal((int)mycelNodeAddIface(&alice, &if_cfg, &alice_udp), (int)MYCEL_NODE_OK);
	assert_int_equal((int)mycelNodeAddIface(&bob, &if_cfg, &bob_udp), (int)MYCEL_NODE_OK);

	(void)snprintf(ep_str, sizeof(ep_str), "udp://127.0.0.1:%u", (unsigned)bob_udp->bound_port);
	assert_int_equal((int)mycelNodeConnectEndpoint(&alice, alice_udp->iface_id, ep_str, t0), (int)MYCEL_NODE_OK);

	MycelNodePtr nodes[2] = { &alice, &bob };
	testPumpNodes(nodes, 2U, t0 + 10ULL, 12);

	assert_int_equal((int)mycelNodeSendPing(&alice, &bob_id.peer_id, t0 + 100ULL), (int)MYCEL_NODE_OK);
	testPumpNodes(nodes, 2U, t0 + 125ULL, 6);

	assert_int_equal((int)mycelNodeExportPeers(&alice, peers, 4U, &peer_count), (int)MYCEL_NODE_OK);
	assert_int_equal((uintmax_t)peer_count, (uintmax_t)1U);
	assert_int_equal((uintmax_t)peers[0].rtt_ms, (uintmax_t)25U);

	uint64_t now = t0 + 1000ULL;
	for (uint32_t attempt = 0U; attempt < (uint32_t)MYCEL_DHT_MAX_FAILED_PROBES; attempt++) {
		assert_int_equal((int)mycelNodeSendPing(&alice, &bob_id.peer_id, now), (int)MYCEL_NODE_OK);
		now += 600ULL;
		mycelNodeTick(&alice, now);
	}

	assert_int_equal((uintmax_t)alice_sink.disconnected_count, (uintmax_t)1U);
	assert_null(mycelDhtFindExact(&alice.dht, &bob_id.peer_id));
	assert_int_equal((int)mycelNodeExportPeers(&alice, peers, 4U, &peer_count), (int)MYCEL_NODE_OK);
	assert_int_equal((uintmax_t)peer_count, (uintmax_t)0U);

	mycelNodeDestroy(&alice);
	mycelNodeDestroy(&bob);
	mycelCryptoSecureZero(&alice_id, sizeof(alice_id));
	mycelCryptoSecureZero(&bob_id, sizeof(bob_id));
}

static void testNodeFindNodeAndHeterogeneousMultiHopRelay(void** state) {
	(void)state;

	MycelIdentityKeyPair ids[3] = {};
	MycelPeerId dist0 = {};
	MycelPeerId dist1 = {};
	size_t alice_idx = 0U;
	size_t bob_idx = 1U;
	const size_t charlie_idx = 2U;

	for (size_t i = 0U; i < 3U; i++) {
		assert_int_equal((int)mycelCryptoIdentityGenerate(&ids[i]), (int)MYCEL_CRYPTO_OK);
	}

	assert_int_equal((int)mycelDhtXorDistance(&ids[0].peer_id, &ids[charlie_idx].peer_id, &dist0), (int)MYCEL_DHT_OK);
	assert_int_equal((int)mycelDhtXorDistance(&ids[1].peer_id, &ids[charlie_idx].peer_id, &dist1), (int)MYCEL_DHT_OK);
	if (mycelDhtCompareDistance(&dist0, &dist1) < 0) {
		alice_idx = 1U;
		bob_idx = 0U;
	}

	MycelNode alice = {};
	MycelNode bob = {};
	MycelNode charlie = {};
	TestNodeSink alice_sink = {};
	TestNodeSink bob_sink = {};
	TestNodeSink charlie_sink = {};
	MycelNetIfacePtr alice_udp = nullptr;
	MycelNetIfacePtr alice_tcp = nullptr;
	MycelNetIfacePtr bob_udp = nullptr;
	MycelNetIfacePtr bob_tcp = nullptr;
	MycelNetIfacePtr charlie_tcp = nullptr;
	MycelIfaceConfig udp_cfg = {};
	MycelIfaceConfig tcp_cfg = {};
	char ep_str[MYCEL_MAX_ENDPOINT_LEN] = {};
	const uint64_t t0 = 30000ULL;

	const uint32_t full_caps = (uint32_t)(MYCEL_CAP_RELAY | MYCEL_CAP_DHT);
	const MycelNodeConfig alice_cfg = testMakeNodeConfig(&alice_sink, full_caps, 2000ULL);
	const MycelNodeConfig bob_cfg = testMakeNodeConfig(&bob_sink, full_caps, 2000ULL);
	const MycelNodeConfig charlie_cfg = testMakeNodeConfig(&charlie_sink, full_caps, 2000ULL);

	assert_int_equal((int)mycelNodeInit(&alice, &ids[alice_idx], &alice_cfg, t0), (int)MYCEL_NODE_OK);
	assert_int_equal((int)mycelNodeInit(&bob, &ids[bob_idx], &bob_cfg, t0), (int)MYCEL_NODE_OK);
	assert_int_equal((int)mycelNodeInit(&charlie, &ids[charlie_idx], &charlie_cfg, t0), (int)MYCEL_NODE_OK);

	udp_cfg.protocol = MYCEL_TRANSPORT_UDP;
	memcpy(udp_cfg.bind_addr, "127.0.0.1", 10U);
	udp_cfg.port = 0U;

	tcp_cfg.protocol = MYCEL_TRANSPORT_TCP;
	memcpy(tcp_cfg.bind_addr, "127.0.0.1", 10U);
	tcp_cfg.port = 0U;

	assert_int_equal((int)mycelNodeAddIface(&alice, &udp_cfg, &alice_udp), (int)MYCEL_NODE_OK);
	assert_int_equal((int)mycelNodeAddIface(&alice, &tcp_cfg, &alice_tcp), (int)MYCEL_NODE_OK);
	assert_int_equal((int)mycelNodeAddIface(&bob, &udp_cfg, &bob_udp), (int)MYCEL_NODE_OK);
	assert_int_equal((int)mycelNodeAddIface(&bob, &tcp_cfg, &bob_tcp), (int)MYCEL_NODE_OK);
	assert_int_equal((int)mycelNodeAddIface(&charlie, &tcp_cfg, &charlie_tcp), (int)MYCEL_NODE_OK);

	(void)snprintf(ep_str, sizeof(ep_str), "udp://127.0.0.1:%u", (unsigned)bob_udp->bound_port);
	assert_int_equal((int)mycelNodeConnectEndpoint(&alice, alice_udp->iface_id, ep_str, t0), (int)MYCEL_NODE_OK);

	(void)snprintf(ep_str, sizeof(ep_str), "tcp://127.0.0.1:%u", (unsigned)charlie_tcp->bound_port);
	assert_int_equal((int)mycelNodeConnectEndpoint(&bob, bob_tcp->iface_id, ep_str, t0), (int)MYCEL_NODE_OK);

	MycelNodePtr nodes[3] = { &alice, &bob, &charlie };
	testPumpNodes(nodes, 3U, t0 + 10ULL, 18);

	assert_int_equal((uintmax_t)alice_sink.connected_count, (uintmax_t)1U);
	assert_int_equal((uintmax_t)bob_sink.connected_count, (uintmax_t)2U);
	assert_int_equal((uintmax_t)charlie_sink.connected_count, (uintmax_t)1U);

	assert_null(mycelDhtFindExact(&alice.dht, &ids[charlie_idx].peer_id));
	assert_int_equal(
		(int)mycelNodeSendFindNode(&alice, &ids[bob_idx].peer_id, &ids[charlie_idx].peer_id, t0 + 50ULL),
		(int)MYCEL_NODE_OK
	);
	testPumpNodes(nodes, 3U, t0 + 60ULL, 10);

	const MycelDhtEntry* learned_charlie = mycelDhtFindExact(&alice.dht, &ids[charlie_idx].peer_id);
	assert_non_null(learned_charlie);
	assert_int_equal((int)learned_charlie->endpoint.transport, (int)MYCEL_TRANSPORT_TCP);
	assert_null(mycelSessionFindByPeerId(&alice.sessions, &ids[charlie_idx].peer_id));

	const uint8_t relayed_msg[19] = {
		'r', 'e', 'l', 'a', 'y', '-', 'u', 'd', 'p', '-', 't', 'o', '-', 't', 'c', 'p', '-', 'o', 'k'
	};
	assert_int_equal(
		(int)mycelNodeSendData(&alice, &ids[charlie_idx].peer_id, relayed_msg, sizeof(relayed_msg), t0 + 100ULL),
		(int)MYCEL_NODE_OK
	);
	testPumpNodes(nodes, 3U, t0 + 120ULL, 24);

	assert_int_equal((uintmax_t)bob_sink.msg_count, (uintmax_t)0U);
	assert_int_equal((uintmax_t)bob.relayed_frames, (uintmax_t)5ULL);
	assert_int_equal((uintmax_t)charlie_sink.msg_count, (uintmax_t)1U);
	assert_int_equal((uintmax_t)charlie_sink.last_payload_len, (uintmax_t)sizeof(relayed_msg));
	assert_memory_equal(charlie_sink.last_payload, relayed_msg, sizeof(relayed_msg));
	assert_memory_equal(
		charlie_sink.last_sender.bytes,
		ids[alice_idx].peer_id.bytes,
		(size_t)MYCEL_PUBLIC_PEER_ID_SIZE
	);

	mycelNodeDestroy(&alice);
	mycelNodeDestroy(&bob);
	mycelNodeDestroy(&charlie);
	for (size_t i = 0U; i < 3U; i++) {
		mycelCryptoSecureZero(&ids[i], sizeof(ids[i]));
	}
}

#pragma endregion

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(testNodeLifecycleAndDirectData),
		cmocka_unit_test(testNodePingRttAndTimeoutEviction),
		cmocka_unit_test(testNodeFindNodeAndHeterogeneousMultiHopRelay),
	};

	return cmocka_run_group_tests(tests, nullptr, nullptr);
}