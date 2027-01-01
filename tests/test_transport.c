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
#include <time.h>

#include "transport/transport.h"

#pragma region Test helpers

static uint64_t testNowMonotonicMs(void) {
	struct timespec ts = {};
	uint64_t now_ms = 0ULL;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
		now_ms = ((uint64_t)ts.tv_sec * 1000ULL) + ((uint64_t)ts.tv_nsec / 1000000ULL);
	}

	return now_ms;
}

static MycelTransportErr testWaitRecvFrame(
	MycelNetIfacePtr target,
	MycelNetIfacePtr peer_pump,
	uint8_t* buf,
	size_t buf_cap,
	size_t* out_len,
	MycelEndpointPtr out_src,
	int timeout_ms
) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if ((target != nullptr) && (buf != nullptr) && (out_len != nullptr) && (out_src != nullptr)) {
		const uint64_t deadline_ms = testNowMonotonicMs() + (uint64_t)((timeout_ms > 0) ? timeout_ms : 0);
		uint8_t scratch[MYCEL_SESSION_MAX_WIRE_FRAME_SIZE] = {};
		size_t scratch_len = 0U;
		MycelEndpoint scratch_src = {};
		bool done = false;

		output = mycelTransportRecv(target, buf, buf_cap, out_len, out_src);
		if (output != MYCEL_TRANSPORT_ERR_WOULD_BLOCK) {
			done = true;
		}

		while (!done) {
			if (peer_pump != nullptr) {
				(void)mycelTransportRecv(peer_pump, scratch, sizeof(scratch), &scratch_len, &scratch_src);
			}

			output = mycelTransportRecv(target, buf, buf_cap, out_len, out_src);
			if (output != MYCEL_TRANSPORT_ERR_WOULD_BLOCK) {
				done = true;
			} else {
				const uint64_t now_ms = testNowMonotonicMs();
				if (now_ms >= deadline_ms) {
					done = true;
				} else {
					const int remaining = (int)(deadline_ms - now_ms);
					struct pollfd pfds[2] = {};
					nfds_t nfds = 1U;

					pfds[0].fd = target->fd;
					pfds[0].events = POLLIN;

					if (peer_pump != nullptr) {
						pfds[1].fd = peer_pump->fd;
						pfds[1].events = POLLIN;
						nfds = 2U;
					}

					const int rc = poll(pfds, nfds, remaining);
					if ((rc < 0) && (errno != EINTR)) {
						output = MYCEL_TRANSPORT_ERR_IO;
						done = true;
					} else if (rc == 0) {
						output = MYCEL_TRANSPORT_ERR_WOULD_BLOCK;
						done = true;
					}
				}
			}
		}
	}

	return output;
}

static void testRunPqHandshakeOverTransport(MycelTransportKind protocol, const char* scheme) {
	MycelIdentityKeyPair alice_id = {};
	MycelIdentityKeyPair bob_id = {};
	MycelSessionManager alice_sess_mgr = {};
	MycelSessionManager bob_sess_mgr = {};
	MycelTransportManager tr_mgr = {};
	MycelNetIfacePtr alice_iface = nullptr;
	MycelNetIfacePtr bob_iface = nullptr;
	MycelIfaceConfig cfg = {};
	MycelEndpoint bob_ep = {};
	MycelEndpoint rx_src = {};
	char bob_ep_str[MYCEL_MAX_ENDPOINT_LEN] = {};
	const uint64_t now_ms = 50000ULL;

	uint8_t tx_buf[MYCEL_SESSION_MAX_WIRE_FRAME_SIZE] = {};
	uint8_t rx_buf[MYCEL_SESSION_MAX_WIRE_FRAME_SIZE] = {};
	uint8_t reply_buf[MYCEL_SESSION_MAX_WIRE_FRAME_SIZE] = {};
	size_t tx_len = 0U;
	size_t rx_len = 0U;
	size_t sent = 0U;
	MycelSessionRxResult res_bob = {};
	MycelSessionRxResult res_alice = {};

	assert_int_equal((int)mycelCryptoIdentityGenerate(&alice_id), (int)MYCEL_CRYPTO_OK);
	assert_int_equal((int)mycelCryptoIdentityGenerate(&bob_id), (int)MYCEL_CRYPTO_OK);
	assert_int_equal(
		(int)mycelSessionManagerInit(&alice_sess_mgr, &alice_id, (uint32_t)(MYCEL_CAP_RELAY | MYCEL_CAP_DHT), 4U, now_ms),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal(
		(int)mycelSessionManagerInit(&bob_sess_mgr, &bob_id, (uint32_t)(MYCEL_CAP_RELAY | MYCEL_CAP_BRIDGE), 4U, now_ms),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal((int)mycelTransportManagerInit(&tr_mgr), (int)MYCEL_TRANSPORT_OK);

	cfg.protocol = protocol;
	memcpy(cfg.bind_addr, "127.0.0.1", 10U);
	cfg.port = 0U;

	assert_int_equal((int)mycelTransportAddIface(&tr_mgr, &cfg, &alice_iface), (int)MYCEL_TRANSPORT_OK);
	assert_int_equal((int)mycelTransportAddIface(&tr_mgr, &cfg, &bob_iface), (int)MYCEL_TRANSPORT_OK);
	assert_non_null(alice_iface);
	assert_non_null(bob_iface);
	assert_true(bob_iface->bound_port > 0U);

	const int fmt_rc = snprintf(bob_ep_str, sizeof(bob_ep_str), "%s127.0.0.1:%u", scheme, (unsigned)bob_iface->bound_port);
	assert_true((fmt_rc > 0) && ((size_t)fmt_rc < sizeof(bob_ep_str)));
	assert_int_equal((int)mycelTransportParseEndpoint(alice_iface, bob_ep_str, &bob_ep), (int)MYCEL_TRANSPORT_OK);

	assert_int_equal(
		(int)mycelSessionInitiate(&alice_sess_mgr, &bob_ep, now_ms, tx_buf, sizeof(tx_buf), &tx_len),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal((int)mycelTransportSend(alice_iface, &bob_ep, tx_buf, tx_len, &sent), (int)MYCEL_TRANSPORT_OK);
	assert_int_equal((uintmax_t)sent, (uintmax_t)tx_len);

	assert_int_equal(
		(int)testWaitRecvFrame(bob_iface, alice_iface, rx_buf, sizeof(rx_buf), &rx_len, &rx_src, 1000),
		(int)MYCEL_TRANSPORT_OK
	);
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&bob_sess_mgr, &rx_src, rx_buf, rx_len, now_ms, reply_buf, sizeof(reply_buf), &res_bob),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal((int)res_bob.action, (int)MYCEL_SESSION_ACTION_SEND_REPLY);
	assert_null(res_bob.session);
	assert_int_equal((int)mycelTransportSend(bob_iface, &rx_src, reply_buf, res_bob.reply_len, &sent), (int)MYCEL_TRANSPORT_OK);

	assert_int_equal(
		(int)testWaitRecvFrame(alice_iface, bob_iface, rx_buf, sizeof(rx_buf), &rx_len, &rx_src, 1000),
		(int)MYCEL_TRANSPORT_OK
	);
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&alice_sess_mgr, &rx_src, rx_buf, rx_len, now_ms, reply_buf, sizeof(reply_buf), &res_alice),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal((int)res_alice.action, (int)MYCEL_SESSION_ACTION_SEND_REPLY);
	assert_non_null(res_alice.session);
	assert_int_equal((int)mycelTransportSend(alice_iface, &bob_ep, reply_buf, res_alice.reply_len, &sent), (int)MYCEL_TRANSPORT_OK);

	assert_int_equal(
		(int)testWaitRecvFrame(bob_iface, alice_iface, rx_buf, sizeof(rx_buf), &rx_len, &rx_src, 1000),
		(int)MYCEL_TRANSPORT_OK
	);
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&bob_sess_mgr, &rx_src, rx_buf, rx_len, now_ms, reply_buf, sizeof(reply_buf), &res_bob),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal((int)res_bob.action, (int)MYCEL_SESSION_ACTION_SEND_REPLY);
	assert_non_null(res_bob.session);
	assert_int_equal((int)res_bob.session->state, (int)MYCEL_SESSION_ESTABLISHED);
	assert_int_equal((int)mycelTransportSend(bob_iface, &rx_src, reply_buf, res_bob.reply_len, &sent), (int)MYCEL_TRANSPORT_OK);

	assert_int_equal(
		(int)testWaitRecvFrame(alice_iface, bob_iface, rx_buf, sizeof(rx_buf), &rx_len, &rx_src, 1000),
		(int)MYCEL_TRANSPORT_OK
	);
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&alice_sess_mgr, &rx_src, rx_buf, rx_len, now_ms, reply_buf, sizeof(reply_buf), &res_alice),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal((int)res_alice.action, (int)MYCEL_SESSION_ACTION_HANDSHAKE_ESTABLISHED);
	assert_non_null(res_alice.session);
	assert_int_equal((uintmax_t)res_alice.session->negotiated_caps, (uintmax_t)MYCEL_CAP_RELAY);

	const uint8_t msg_a2b[19] = { 'm', 'y', 'c', 'e', 'l', '-', 't', 'r', 'a', 'n', 's', 'p', 'o', 'r', 't', '-', 'e', '2', 'e' };
	assert_int_equal(
		(int)mycelSessionSealFrame(
			res_alice.session,
			MYCEL_FRAME_DATA,
			(uint8_t)MYCEL_FLAG_DIRECT,
			1U,
			nullptr,
			msg_a2b,
			sizeof(msg_a2b),
			tx_buf,
			sizeof(tx_buf),
			&tx_len
		),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal((int)mycelTransportSend(alice_iface, &bob_ep, tx_buf, tx_len, &sent), (int)MYCEL_TRANSPORT_OK);

	assert_int_equal(
		(int)testWaitRecvFrame(bob_iface, alice_iface, rx_buf, sizeof(rx_buf), &rx_len, &rx_src, 1000),
		(int)MYCEL_TRANSPORT_OK
	);
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&bob_sess_mgr, &rx_src, rx_buf, rx_len, now_ms + 10ULL, nullptr, 0U, &res_bob),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal((int)res_bob.action, (int)MYCEL_SESSION_ACTION_DELIVER_FRAME);
	assert_int_equal((uintmax_t)res_bob.frame.header.payload_len, (uintmax_t)sizeof(msg_a2b));
	assert_memory_equal(res_bob.frame.payload, msg_a2b, sizeof(msg_a2b));

	const uint8_t msg_b2a[12] = { 'a', 'c', 'k', '-', 'f', 'r', 'o', 'm', '-', 'b', 'o', 'b' };
	assert_int_equal(
		(int)mycelSessionSealFrame(
			res_bob.session,
			MYCEL_FRAME_DATA,
			(uint8_t)MYCEL_FLAG_DIRECT,
			1U,
			nullptr,
			msg_b2a,
			sizeof(msg_b2a),
			tx_buf,
			sizeof(tx_buf),
			&tx_len
		),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal(
		(int)mycelTransportSend(bob_iface, &res_bob.session->remote_endpoint, tx_buf, tx_len, &sent),
		(int)MYCEL_TRANSPORT_OK
	);

	assert_int_equal(
		(int)testWaitRecvFrame(alice_iface, bob_iface, rx_buf, sizeof(rx_buf), &rx_len, &rx_src, 1000),
		(int)MYCEL_TRANSPORT_OK
	);
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&alice_sess_mgr, &rx_src, rx_buf, rx_len, now_ms + 20ULL, nullptr, 0U, &res_alice),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal((int)res_alice.action, (int)MYCEL_SESSION_ACTION_DELIVER_FRAME);
	assert_int_equal((uintmax_t)res_alice.frame.header.payload_len, (uintmax_t)sizeof(msg_b2a));
	assert_memory_equal(res_alice.frame.payload, msg_b2a, sizeof(msg_b2a));

	mycelTransportManagerDestroy(&tr_mgr);
	mycelSessionManagerDestroy(&alice_sess_mgr);
	mycelSessionManagerDestroy(&bob_sess_mgr);
	mycelCryptoSecureZero(&alice_id, sizeof(alice_id));
	mycelCryptoSecureZero(&bob_id, sizeof(bob_id));
}

#pragma endregion

#pragma region Transport unit tests

static void testTransportRegistryManagerAndEndpoints(void** state) {
	(void)state;

	MycelTransportManager mgr = {};
	MycelIfaceConfig cfg = {};
	MycelNetIfacePtr udp_iface = nullptr;
	MycelNetIfacePtr tcp_iface = nullptr;
	MycelEndpoint ep_v4 = {};
	MycelEndpoint ep_v4_alt = {};
	MycelEndpoint ep_v6 = {};
	char fmt_buf[MYCEL_MAX_ENDPOINT_LEN] = {};
	char tiny_buf[8] = {};

	assert_non_null(mycelTransportGetOps(MYCEL_TRANSPORT_UDP));
	assert_non_null(mycelTransportGetOps(MYCEL_TRANSPORT_TCP));
	assert_false(mycelTransportGetOps(MYCEL_TRANSPORT_UDP)->is_stream);
	assert_true(mycelTransportGetOps(MYCEL_TRANSPORT_TCP)->is_stream);
	assert_non_null(mycelTransportGetOps(MYCEL_TRANSPORT_ETHERNET_L2));
	assert_non_null(mycelTransportGetOps(MYCEL_TRANSPORT_RAW_IP_L3));
	assert_null(mycelTransportGetOps(MYCEL_TRANSPORT_UNKNOWN));

	assert_int_equal((int)mycelTransportManagerInit(nullptr), (int)MYCEL_TRANSPORT_ERR_NULL);
	assert_int_equal((int)mycelTransportManagerInit(&mgr), (int)MYCEL_TRANSPORT_OK);
	assert_int_equal((uintmax_t)mgr.active_count, (uintmax_t)0U);

	assert_int_equal((int)mycelTransportAddIface(nullptr, &cfg, &udp_iface), (int)MYCEL_TRANSPORT_ERR_NULL);
	assert_int_equal((int)mycelTransportAddIface(&mgr, nullptr, &udp_iface), (int)MYCEL_TRANSPORT_ERR_NULL);

	cfg.protocol = MYCEL_TRANSPORT_UNKNOWN;
	assert_int_equal((int)mycelTransportAddIface(&mgr, &cfg, &udp_iface), (int)MYCEL_TRANSPORT_ERR_INVALID_ARG);

	cfg.protocol = (MycelTransportKind)99;
	assert_int_equal((int)mycelTransportAddIface(&mgr, &cfg, &udp_iface), (int)MYCEL_TRANSPORT_ERR_UNSUPPORTED);

	cfg.protocol = MYCEL_TRANSPORT_ETHERNET_L2;
	assert_int_equal((int)mycelTransportAddIface(&mgr, &cfg, &udp_iface), (int)MYCEL_TRANSPORT_ERR_INVALID_ARG);

	cfg.protocol = MYCEL_TRANSPORT_UDP;
	memcpy(cfg.bind_addr, "not-an-ip", 10U);
	assert_int_equal((int)mycelTransportAddIface(&mgr, &cfg, &udp_iface), (int)MYCEL_TRANSPORT_ERR_ADDR_FORMAT);

	memset(&cfg, 0, sizeof(cfg));
	cfg.protocol = MYCEL_TRANSPORT_UDP;
	memcpy(cfg.bind_addr, "127.0.0.1", 10U);
	cfg.port = 0U;
	assert_int_equal((int)mycelTransportAddIface(&mgr, &cfg, &udp_iface), (int)MYCEL_TRANSPORT_OK);
	assert_non_null(udp_iface);
	assert_int_equal((uintmax_t)mgr.active_count, (uintmax_t)1U);
	assert_ptr_equal(mycelTransportFindById(&mgr, udp_iface->iface_id), udp_iface);
	assert_ptr_equal(mycelTransportFindByFd(&mgr, udp_iface->fd), udp_iface);

	cfg.protocol = MYCEL_TRANSPORT_TCP;
	assert_int_equal((int)mycelTransportAddIface(&mgr, &cfg, &tcp_iface), (int)MYCEL_TRANSPORT_OK);
	assert_non_null(tcp_iface);
	assert_int_equal((uintmax_t)mgr.active_count, (uintmax_t)2U);
	assert_true(udp_iface->iface_id != tcp_iface->iface_id);

	assert_int_equal((int)mycelTransportParseEndpoint(udp_iface, "udp://192.0.2.10:7777", &ep_v4), (int)MYCEL_TRANSPORT_OK);
	assert_int_equal((int)mycelTransportParseEndpoint(udp_iface, "192.0.2.10:7777", &ep_v4_alt), (int)MYCEL_TRANSPORT_OK);
	assert_true(mycelEndpointEquals(&ep_v4, &ep_v4_alt));
	assert_memory_equal(ep_v4.addr_hash, ep_v4_alt.addr_hash, (size_t)MYCEL_CRYPTO_HASH_SIZE);
	assert_int_equal((int)mycelTransportFormatEndpoint(&ep_v4, fmt_buf, sizeof(fmt_buf)), (int)MYCEL_TRANSPORT_OK);
	assert_string_equal(fmt_buf, "udp://192.0.2.10:7777");
	assert_int_equal((int)mycelTransportFormatEndpoint(&ep_v4, tiny_buf, sizeof(tiny_buf)), (int)MYCEL_TRANSPORT_ERR_BUFFER);

	assert_int_equal((int)mycelTransportParseEndpoint(tcp_iface, "tcp://[2001:db8::1]:8443", &ep_v6), (int)MYCEL_TRANSPORT_OK);
	assert_int_equal((int)mycelTransportFormatEndpoint(&ep_v6, fmt_buf, sizeof(fmt_buf)), (int)MYCEL_TRANSPORT_OK);
	assert_string_equal(fmt_buf, "tcp://[2001:db8::1]:8443");

	assert_int_equal((int)mycelTransportParseEndpoint(udp_iface, "tcp://192.0.2.10:7777", &ep_v4), (int)MYCEL_TRANSPORT_ERR_ADDR_FORMAT);
	assert_int_equal((int)mycelTransportParseEndpoint(udp_iface, "udp://192.0.2.10:0", &ep_v4), (int)MYCEL_TRANSPORT_ERR_ADDR_FORMAT);
	assert_int_equal((int)mycelTransportParseEndpoint(udp_iface, "udp://192.0.2.10:70000", &ep_v4), (int)MYCEL_TRANSPORT_ERR_ADDR_FORMAT);
	assert_int_equal((int)mycelTransportParseEndpoint(udp_iface, "udp://[2001:db8::1]", &ep_v4), (int)MYCEL_TRANSPORT_ERR_ADDR_FORMAT);

	const uint16_t removed_id = udp_iface->iface_id;
	assert_int_equal((int)mycelTransportRemoveIface(&mgr, removed_id), (int)MYCEL_TRANSPORT_OK);
	assert_int_equal((uintmax_t)mgr.active_count, (uintmax_t)1U);
	assert_null(mycelTransportFindById(&mgr, removed_id));
	assert_int_equal((int)mycelTransportRemoveIface(&mgr, removed_id), (int)MYCEL_TRANSPORT_ERR_NOT_FOUND);

	mycelTransportManagerDestroy(&mgr);
	assert_int_equal((uintmax_t)mgr.active_count, (uintmax_t)0U);
}

static void testTransportL2AndRawIpEndpoints(void** state) {
	(void)state;

	const MycelNetIface mock_eth = {
		.iface_id = 10U,
		.fd = -1,
		.protocol = MYCEL_TRANSPORT_ETHERNET_L2,
		.ops = mycelTransportGetOps(MYCEL_TRANSPORT_ETHERNET_L2),
		.mtu = (uint32_t)MYCEL_TRANSPORT_DEFAULT_MTU,
		.is_open = true
	};
	const MycelNetIface mock_raw = {
		.iface_id = 11U,
		.fd = -1,
		.protocol = MYCEL_TRANSPORT_RAW_IP_L3,
		.ops = mycelTransportGetOps(MYCEL_TRANSPORT_RAW_IP_L3),
		.mtu = (uint32_t)MYCEL_TRANSPORT_DEFAULT_MTU,
		.is_open = true
	};

	MycelEndpoint ep_eth = {};
	MycelEndpoint ep_eth_alt = {};
	MycelEndpoint ep_raw4 = {};
	MycelEndpoint ep_raw4_alt = {};
	MycelEndpoint ep_raw6 = {};
	char fmt_buf[MYCEL_MAX_ENDPOINT_LEN] = {};
	char tiny_buf[8] = {};

	assert_int_equal((int)mycelTransportParseEndpoint(&mock_eth, "eth-l2://aa:bb:cc:dd:ee:ff", &ep_eth), (int)MYCEL_TRANSPORT_OK);
	assert_int_equal((int)mycelTransportParseEndpoint(&mock_eth, "AA:BB:CC:DD:EE:FF", &ep_eth_alt), (int)MYCEL_TRANSPORT_OK);
	assert_true(mycelEndpointEquals(&ep_eth, &ep_eth_alt));
	assert_memory_equal(ep_eth.addr_hash, ep_eth_alt.addr_hash, (size_t)MYCEL_CRYPTO_HASH_SIZE);
	assert_int_equal((int)mycelTransportFormatEndpoint(&ep_eth, fmt_buf, sizeof(fmt_buf)), (int)MYCEL_TRANSPORT_OK);
	assert_string_equal(fmt_buf, "eth-l2://aa:bb:cc:dd:ee:ff");
	assert_int_equal((int)mycelTransportFormatEndpoint(&ep_eth, tiny_buf, sizeof(tiny_buf)), (int)MYCEL_TRANSPORT_ERR_BUFFER);

	assert_int_equal((int)mycelTransportParseEndpoint(&mock_eth, "eth-l2://aa:bb:cc:dd:ee", &ep_eth), (int)MYCEL_TRANSPORT_ERR_ADDR_FORMAT);
	assert_int_equal((int)mycelTransportParseEndpoint(&mock_eth, "eth-l2://zz:bb:cc:dd:ee:ff", &ep_eth), (int)MYCEL_TRANSPORT_ERR_ADDR_FORMAT);
	assert_int_equal((int)mycelTransportParseEndpoint(&mock_eth, "eth-l2://aa-bb-cc-dd-ee-ff", &ep_eth), (int)MYCEL_TRANSPORT_ERR_ADDR_FORMAT);

	assert_int_equal((int)mycelTransportParseEndpoint(&mock_raw, "raw-ip://198.51.100.42", &ep_raw4), (int)MYCEL_TRANSPORT_OK);
	assert_int_equal((int)mycelTransportParseEndpoint(&mock_raw, "198.51.100.42", &ep_raw4_alt), (int)MYCEL_TRANSPORT_OK);
	assert_true(mycelEndpointEquals(&ep_raw4, &ep_raw4_alt));
	assert_memory_equal(ep_raw4.addr_hash, ep_raw4_alt.addr_hash, (size_t)MYCEL_CRYPTO_HASH_SIZE);
	assert_int_equal((int)mycelTransportFormatEndpoint(&ep_raw4, fmt_buf, sizeof(fmt_buf)), (int)MYCEL_TRANSPORT_OK);
	assert_string_equal(fmt_buf, "raw-ip://198.51.100.42");
	assert_int_equal((int)mycelTransportFormatEndpoint(&ep_raw4, tiny_buf, sizeof(tiny_buf)), (int)MYCEL_TRANSPORT_ERR_BUFFER);

	assert_int_equal((int)mycelTransportParseEndpoint(&mock_raw, "raw-ip://[2001:db8::42]", &ep_raw6), (int)MYCEL_TRANSPORT_OK);
	assert_int_equal((int)mycelTransportFormatEndpoint(&ep_raw6, fmt_buf, sizeof(fmt_buf)), (int)MYCEL_TRANSPORT_OK);
	assert_string_equal(fmt_buf, "raw-ip://[2001:db8::42]");

	assert_int_equal((int)mycelTransportParseEndpoint(&mock_raw, "udp://198.51.100.42", &ep_raw4), (int)MYCEL_TRANSPORT_ERR_ADDR_FORMAT);
	assert_int_equal((int)mycelTransportParseEndpoint(&mock_raw, "raw-ip://not-an-ip", &ep_raw4), (int)MYCEL_TRANSPORT_ERR_ADDR_FORMAT);
	assert_int_equal((int)mycelTransportParseEndpoint(&mock_raw, "raw-ip://[2001:db8::42", &ep_raw6), (int)MYCEL_TRANSPORT_ERR_ADDR_FORMAT);
}

static void testTransportUdpLoopbackAndTruncation(void** state) {
	(void)state;

	MycelTransportManager mgr = {};
	MycelIfaceConfig cfg = {};
	MycelNetIfacePtr iface_a = nullptr;
	MycelNetIfacePtr iface_b = nullptr;
	MycelEndpoint ep_b = {};
	MycelEndpoint rx_src = {};
	char ep_str[MYCEL_MAX_ENDPOINT_LEN] = {};
	uint8_t tx_payload[128] = {};
	uint8_t rx_buf[256] = {};
	uint8_t small_buf[32] = {};
	uint8_t zero_hash[MYCEL_CRYPTO_HASH_SIZE] = {};
	size_t sent = 0U;
	size_t rx_len = 0U;

	for (size_t i = 0U; i < sizeof(tx_payload); i++) {
		tx_payload[i] = (uint8_t)(i ^ 0xA5U);
	}

	assert_int_equal((int)mycelTransportManagerInit(&mgr), (int)MYCEL_TRANSPORT_OK);
	cfg.protocol = MYCEL_TRANSPORT_UDP;
	memcpy(cfg.bind_addr, "127.0.0.1", 10U);
	cfg.port = 0U;

	assert_int_equal((int)mycelTransportAddIface(&mgr, &cfg, &iface_a), (int)MYCEL_TRANSPORT_OK);
	assert_int_equal((int)mycelTransportAddIface(&mgr, &cfg, &iface_b), (int)MYCEL_TRANSPORT_OK);

	assert_int_equal(
		(int)mycelTransportRecv(iface_b, rx_buf, sizeof(rx_buf), &rx_len, &rx_src),
		(int)MYCEL_TRANSPORT_ERR_WOULD_BLOCK
	);

	(void)snprintf(ep_str, sizeof(ep_str), "udp://127.0.0.1:%u", (unsigned)iface_b->bound_port);
	assert_int_equal((int)mycelTransportParseEndpoint(iface_a, ep_str, &ep_b), (int)MYCEL_TRANSPORT_OK);

	assert_int_equal((int)mycelTransportSend(iface_a, &ep_b, tx_payload, 64U, &sent), (int)MYCEL_TRANSPORT_OK);
	assert_int_equal((uintmax_t)sent, (uintmax_t)64U);

	assert_int_equal(
		(int)testWaitRecvFrame(iface_b, nullptr, rx_buf, sizeof(rx_buf), &rx_len, &rx_src, 500),
		(int)MYCEL_TRANSPORT_OK
	);
	assert_int_equal((uintmax_t)rx_len, (uintmax_t)64U);
	assert_memory_equal(rx_buf, tx_payload, 64U);
	assert_int_equal((uintmax_t)rx_src.iface_id, (uintmax_t)iface_b->iface_id);
	assert_int_equal((int)rx_src.transport, (int)MYCEL_TRANSPORT_UDP);
	assert_true(memcmp(rx_src.addr_hash, zero_hash, sizeof(zero_hash)) != 0);

	const uint16_t src_port = (uint16_t)(((uint16_t)rx_src.addr[1] << 8U) | (uint16_t)rx_src.addr[2]);
	assert_int_equal((uintmax_t)src_port, (uintmax_t)iface_a->bound_port);

	assert_int_equal((int)mycelTransportSend(iface_a, &ep_b, tx_payload, sizeof(tx_payload), &sent), (int)MYCEL_TRANSPORT_OK);
	assert_int_equal(
		(int)testWaitRecvFrame(iface_b, nullptr, small_buf, sizeof(small_buf), &rx_len, &rx_src, 500),
		(int)MYCEL_TRANSPORT_ERR_BUFFER
	);

	assert_int_equal(
		(int)mycelTransportSend(iface_b, &ep_b, tx_payload, 16U, &sent),
		(int)MYCEL_TRANSPORT_ERR_INVALID_ARG
	);

	MycelIfaceConfig cfg_v6 = {};
	MycelNetIfacePtr v6_a = nullptr;
	MycelNetIfacePtr v6_b = nullptr;
	cfg_v6.protocol = MYCEL_TRANSPORT_UDP;
	memcpy(cfg_v6.bind_addr, "::1", 4U);
	cfg_v6.port = 0U;

	if ((mycelTransportAddIface(&mgr, &cfg_v6, &v6_a) == MYCEL_TRANSPORT_OK) &&
		(mycelTransportAddIface(&mgr, &cfg_v6, &v6_b) == MYCEL_TRANSPORT_OK)) {
		MycelEndpoint ep_v6_b = {};
		(void)snprintf(ep_str, sizeof(ep_str), "udp://[::1]:%u", (unsigned)v6_b->bound_port);
		assert_int_equal((int)mycelTransportParseEndpoint(v6_a, ep_str, &ep_v6_b), (int)MYCEL_TRANSPORT_OK);
		assert_int_equal((int)mycelTransportSend(v6_a, &ep_v6_b, tx_payload, 48U, &sent), (int)MYCEL_TRANSPORT_OK);
		assert_int_equal(
			(int)testWaitRecvFrame(v6_b, nullptr, rx_buf, sizeof(rx_buf), &rx_len, &rx_src, 500),
			(int)MYCEL_TRANSPORT_OK
		);
		assert_int_equal((uintmax_t)rx_len, (uintmax_t)48U);
		assert_memory_equal(rx_buf, tx_payload, 48U);
	}

	mycelTransportManagerDestroy(&mgr);
}

static void testTransportTcpCoalescedAndBidirectional(void** state) {
	(void)state;

	MycelTransportManager mgr = {};
	MycelIfaceConfig cfg = {};
	MycelNetIfacePtr iface_a = nullptr;
	MycelNetIfacePtr iface_b = nullptr;
	MycelEndpoint ep_b = {};
	MycelEndpoint rx_src = {};
	char ep_str[MYCEL_MAX_ENDPOINT_LEN] = {};
	uint8_t msg1[64] = {};
	uint8_t msg2[7000] = {};
	uint8_t msg3[128] = {};
	uint8_t reply[32] = {};
	uint8_t rx_buf[MYCEL_SESSION_MAX_WIRE_FRAME_SIZE] = {};
	size_t sent = 0U;
	size_t rx_len = 0U;

	memset(msg1, 0x11U, sizeof(msg1));
	for (size_t i = 0U; i < sizeof(msg2); i++) {
		msg2[i] = (uint8_t)((i * 7U) & 0xFFU);
	}
	memset(msg3, 0x33U, sizeof(msg3));
	memset(reply, 0x77U, sizeof(reply));

	assert_int_equal((int)mycelTransportManagerInit(&mgr), (int)MYCEL_TRANSPORT_OK);
	cfg.protocol = MYCEL_TRANSPORT_TCP;
	memcpy(cfg.bind_addr, "127.0.0.1", 10U);
	cfg.port = 0U;

	assert_int_equal((int)mycelTransportAddIface(&mgr, &cfg, &iface_a), (int)MYCEL_TRANSPORT_OK);
	assert_int_equal((int)mycelTransportAddIface(&mgr, &cfg, &iface_b), (int)MYCEL_TRANSPORT_OK);

	(void)snprintf(ep_str, sizeof(ep_str), "tcp://127.0.0.1:%u", (unsigned)iface_b->bound_port);
	assert_int_equal((int)mycelTransportParseEndpoint(iface_a, ep_str, &ep_b), (int)MYCEL_TRANSPORT_OK);

	assert_int_equal((int)mycelTransportSend(iface_a, &ep_b, msg1, sizeof(msg1), &sent), (int)MYCEL_TRANSPORT_OK);
	assert_int_equal((int)mycelTransportSend(iface_a, &ep_b, msg2, sizeof(msg2), &sent), (int)MYCEL_TRANSPORT_OK);
	assert_int_equal((int)mycelTransportSend(iface_a, &ep_b, msg3, sizeof(msg3), &sent), (int)MYCEL_TRANSPORT_OK);

	assert_int_equal(
		(int)testWaitRecvFrame(iface_b, iface_a, rx_buf, sizeof(rx_buf), &rx_len, &rx_src, 1000),
		(int)MYCEL_TRANSPORT_OK
	);
	assert_int_equal((uintmax_t)rx_len, (uintmax_t)sizeof(msg1));
	assert_memory_equal(rx_buf, msg1, sizeof(msg1));

	assert_int_equal(
		(int)testWaitRecvFrame(iface_b, iface_a, rx_buf, sizeof(rx_buf), &rx_len, &rx_src, 1000),
		(int)MYCEL_TRANSPORT_OK
	);
	assert_int_equal((uintmax_t)rx_len, (uintmax_t)sizeof(msg2));
	assert_memory_equal(rx_buf, msg2, sizeof(msg2));

	assert_int_equal(
		(int)testWaitRecvFrame(iface_b, iface_a, rx_buf, sizeof(rx_buf), &rx_len, &rx_src, 1000),
		(int)MYCEL_TRANSPORT_OK
	);
	assert_int_equal((uintmax_t)rx_len, (uintmax_t)sizeof(msg3));
	assert_memory_equal(rx_buf, msg3, sizeof(msg3));

	assert_int_equal((int)mycelTransportSend(iface_b, &rx_src, reply, sizeof(reply), &sent), (int)MYCEL_TRANSPORT_OK);
	assert_int_equal(
		(int)testWaitRecvFrame(iface_a, iface_b, rx_buf, sizeof(rx_buf), &rx_len, &rx_src, 1000),
		(int)MYCEL_TRANSPORT_OK
	);
	assert_int_equal((uintmax_t)rx_len, (uintmax_t)sizeof(reply));
	assert_memory_equal(rx_buf, reply, sizeof(reply));
	assert_true(mycelEndpointEquals(&rx_src, &ep_b));

	assert_int_equal((int)mycelTransportRemoveIface(&mgr, iface_a->iface_id), (int)MYCEL_TRANSPORT_OK);
	assert_int_equal(
		(int)testWaitRecvFrame(iface_b, nullptr, rx_buf, sizeof(rx_buf), &rx_len, &rx_src, 100),
		(int)MYCEL_TRANSPORT_ERR_WOULD_BLOCK
	);

	mycelTransportManagerDestroy(&mgr);
}

static void testTransportEndToEndHandshakeUdp(void** state) {
	(void)state;
	testRunPqHandshakeOverTransport(MYCEL_TRANSPORT_UDP, "udp://");
}

static void testTransportEndToEndHandshakeTcp(void** state) {
	(void)state;
	testRunPqHandshakeOverTransport(MYCEL_TRANSPORT_TCP, "tcp://");
}

#pragma endregion

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(testTransportRegistryManagerAndEndpoints),
		cmocka_unit_test(testTransportL2AndRawIpEndpoints),
		cmocka_unit_test(testTransportUdpLoopbackAndTruncation),
		cmocka_unit_test(testTransportTcpCoalescedAndBidirectional),
		cmocka_unit_test(testTransportEndToEndHandshakeUdp),
		cmocka_unit_test(testTransportEndToEndHandshakeTcp),
	};

	return cmocka_run_group_tests(tests, nullptr, nullptr);
}