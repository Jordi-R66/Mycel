#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <cmocka.h>
#include <string.h>

#include "core/session.h"

#pragma region Test helpers

static MycelEndpoint testMakeEndpoint(uint16_t iface_id, uint8_t transport, uint8_t seed) {
	MycelEndpoint ep = { 0 };
	ep.iface_id = iface_id;
	ep.transport = transport;
	ep.addr_len = 6U;
	ep.addr[0] = 192U;
	ep.addr[1] = 0U;
	ep.addr[2] = 2U;
	ep.addr[3] = seed;
	ep.addr[4] = 0x1EU;
	ep.addr[5] = (uint8_t)(0x60U + seed);

	assert_int_equal((int)mycelCryptoHash(ep.addr, (size_t)ep.addr_len, ep.addr_hash), (int)MYCEL_CRYPTO_OK);

	return ep;
}

static void testEstablishPair(
	MycelSessionManagerPtr alice_mgr,
	MycelSessionManagerPtr bob_mgr,
	const MycelEndpoint* alice_ep,
	const MycelEndpoint* bob_ep,
	uint64_t now_ms,
	MycelSessionPtr* out_alice_session,
	MycelSessionPtr* out_bob_session
) {
	uint8_t wire_a[MYCEL_SESSION_MAX_WIRE_FRAME_SIZE] = { 0 };
	uint8_t wire_b[MYCEL_SESSION_MAX_WIRE_FRAME_SIZE] = { 0 };
	size_t len_a = 0U;
	MycelSessionRxResult res_bob = { 0 };
	MycelSessionRxResult res_alice = { 0 };

	assert_int_equal(
		(int)mycelSessionInitiate(alice_mgr, bob_ep, now_ms, wire_a, sizeof(wire_a), &len_a),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal(
		(int)mycelSessionProcessIncoming(bob_mgr, alice_ep, wire_a, len_a, now_ms, wire_b, sizeof(wire_b), &res_bob),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal((int)res_bob.action, (int)MYCEL_SESSION_ACTION_SEND_REPLY);
	assert_null(res_bob.session);

	assert_int_equal(
		(int)mycelSessionProcessIncoming(alice_mgr, bob_ep, wire_b, res_bob.reply_len, now_ms, wire_a, sizeof(wire_a), &res_alice),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal((int)res_alice.action, (int)MYCEL_SESSION_ACTION_SEND_REPLY);
	assert_non_null(res_alice.session);

	assert_int_equal(
		(int)mycelSessionProcessIncoming(bob_mgr, alice_ep, wire_a, res_alice.reply_len, now_ms, wire_b, sizeof(wire_b), &res_bob),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal((int)res_bob.action, (int)MYCEL_SESSION_ACTION_SEND_REPLY);
	assert_non_null(res_bob.session);

	assert_int_equal(
		(int)mycelSessionProcessIncoming(alice_mgr, bob_ep, wire_b, res_bob.reply_len, now_ms, wire_a, sizeof(wire_a), &res_alice),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal((int)res_alice.action, (int)MYCEL_SESSION_ACTION_HANDSHAKE_ESTABLISHED);
	assert_non_null(res_alice.session);

	if (out_alice_session != nullptr) {
		*out_alice_session = res_alice.session;
	}
	if (out_bob_session != nullptr) {
		*out_bob_session = res_bob.session;
	}
}

#pragma endregion

#pragma region Session unit tests

static void testSessionManagerInitAndValidation(void** state) {
	(void)state;

	MycelIdentityKeyPair id = { 0 };
	MycelSessionManager mgr = { 0 };
	MycelPeerId zero_id = { 0 };
	MycelEndpoint ep_a = testMakeEndpoint(1U, (uint8_t)MYCEL_TRANSPORT_UDP, 1U);
	MycelEndpoint ep_b = testMakeEndpoint(1U, (uint8_t)MYCEL_TRANSPORT_UDP, 1U);
	MycelEndpoint ep_diff_iface = testMakeEndpoint(2U, (uint8_t)MYCEL_TRANSPORT_UDP, 1U);
	MycelEndpoint ep_diff_proto = testMakeEndpoint(1U, (uint8_t)MYCEL_TRANSPORT_TCP, 1U);
	MycelEndpoint ep_diff_addr = testMakeEndpoint(1U, (uint8_t)MYCEL_TRANSPORT_UDP, 2U);
	uint8_t wire[64] = { 0 };
	size_t written = 0U;
	MycelSessionRxResult rx_res = { 0 };
	MycelFrame frame = { 0 };
	MycelPeerInfo info = { 0 };

	assert_int_equal((int)mycelCryptoIdentityGenerate(&id), (int)MYCEL_CRYPTO_OK);

	assert_false(mycelEndpointEquals(nullptr, &ep_a));
	assert_false(mycelEndpointEquals(&ep_a, nullptr));
	assert_true(mycelEndpointEquals(&ep_a, &ep_b));
	assert_false(mycelEndpointEquals(&ep_a, &ep_diff_iface));
	assert_false(mycelEndpointEquals(&ep_a, &ep_diff_proto));
	assert_false(mycelEndpointEquals(&ep_a, &ep_diff_addr));

	assert_int_equal((int)mycelSessionManagerInit(nullptr, &id, MYCEL_CAP_RELAY, 0U, 1000ULL), (int)MYCEL_SESSION_ERR_NULL);
	assert_int_equal((int)mycelSessionManagerInit(&mgr, nullptr, MYCEL_CAP_RELAY, 0U, 1000ULL), (int)MYCEL_SESSION_ERR_NULL);
	assert_int_equal((int)mycelSessionManagerInit(&mgr, &id, MYCEL_CAP_RELAY, 0U, 1000ULL), (int)MYCEL_SESSION_OK);
	assert_int_equal((uintmax_t)mgr.max_sessions, (uintmax_t)MYCEL_SESSION_DEFAULT_MAX_PEERS);
	assert_int_equal((uintmax_t)mgr.active_count, (uintmax_t)0U);

	assert_null(mycelSessionFindByPeerId(&mgr, &zero_id));
	assert_null(mycelSessionFindByPeerId(&mgr, &id.peer_id));
	assert_null(mycelSessionFindByEndpoint(&mgr, &ep_a));

	assert_int_equal((int)mycelSessionInitiate(nullptr, &ep_a, 1000ULL, wire, sizeof(wire), &written), (int)MYCEL_SESSION_ERR_NULL);
	assert_int_equal((int)mycelSessionProcessIncoming(nullptr, &ep_a, wire, sizeof(wire), 1000ULL, wire, sizeof(wire), &rx_res), (int)MYCEL_SESSION_ERR_NULL);
	assert_int_equal((int)mycelSessionSealFrame(nullptr, MYCEL_FRAME_DATA, (uint8_t)MYCEL_FLAG_DIRECT, 1U, nullptr, nullptr, 0U, wire, sizeof(wire), &written), (int)MYCEL_SESSION_ERR_NULL);
	assert_int_equal((int)mycelSessionOpenFrame(nullptr, wire, sizeof(wire), 1000ULL, &frame), (int)MYCEL_SESSION_ERR_NULL);
	assert_int_equal((int)mycelSessionExportPeerInfo(nullptr, "udp://192.0.2.1:7777", 10U, &info), (int)MYCEL_SESSION_ERR_NULL);

	mycelSessionManagerDestroy(&mgr);
	mycelCryptoSecureZero(&id, sizeof(id));
}

static void testSessionFullHandshakeAndExport(void** state) {
	(void)state;

	MycelIdentityKeyPair alice_id = { 0 };
	MycelIdentityKeyPair bob_id = { 0 };
	MycelSessionManager alice_mgr = { 0 };
	MycelSessionManager bob_mgr = { 0 };
	const MycelEndpoint alice_ep = testMakeEndpoint(1U, (uint8_t)MYCEL_TRANSPORT_UDP, 10U);
	const MycelEndpoint bob_ep = testMakeEndpoint(2U, (uint8_t)MYCEL_TRANSPORT_UDP, 20U);
	const uint64_t now_ms = 1798760580500ULL;

	uint8_t wire_a[MYCEL_SESSION_MAX_WIRE_FRAME_SIZE] = { 0 };
	uint8_t wire_b[MYCEL_SESSION_MAX_WIRE_FRAME_SIZE] = { 0 };
	size_t len_a = 0U;
	MycelSessionRxResult res_bob = { 0 };
	MycelSessionRxResult res_alice = { 0 };
	MycelFrame decoded_cookie = { 0 };
	MycelPeerInfo peer_info = { 0 };

	assert_int_equal((int)mycelCryptoIdentityGenerate(&alice_id), (int)MYCEL_CRYPTO_OK);
	assert_int_equal((int)mycelCryptoIdentityGenerate(&bob_id), (int)MYCEL_CRYPTO_OK);
	assert_int_equal(
		(int)mycelSessionManagerInit(&alice_mgr, &alice_id, (uint32_t)(MYCEL_CAP_RELAY | MYCEL_CAP_DHT), 8U, now_ms),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal(
		(int)mycelSessionManagerInit(&bob_mgr, &bob_id, (uint32_t)(MYCEL_CAP_RELAY | MYCEL_CAP_BRIDGE), 8U, now_ms),
		(int)MYCEL_SESSION_OK
	);

	assert_int_equal(
		(int)mycelSessionInitiate(&alice_mgr, &bob_ep, now_ms, wire_a, sizeof(wire_a), &len_a),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal((uintmax_t)alice_mgr.active_count, (uintmax_t)1U);

	MycelSessionPtr alice_slot = mycelSessionFindByEndpoint(&alice_mgr, &bob_ep);
	assert_non_null(alice_slot);
	assert_int_equal((int)alice_slot->state, (int)MYCEL_SESSION_INIT_SENT);
	assert_int_equal((int)mycelSessionExportPeerInfo(alice_slot, "udp://192.0.2.20:7796", 5U, &peer_info), (int)MYCEL_SESSION_ERR_STATE);

	assert_int_equal(
		(int)mycelSessionProcessIncoming(&bob_mgr, &alice_ep, wire_a, len_a, now_ms, wire_b, sizeof(wire_b), &res_bob),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal((int)res_bob.action, (int)MYCEL_SESSION_ACTION_SEND_REPLY);
	assert_null(res_bob.session);
	assert_int_equal((uintmax_t)bob_mgr.active_count, (uintmax_t)0U);
	assert_int_equal((int)mycelFrameDecode(wire_b, res_bob.reply_len, &decoded_cookie), (int)MYCEL_FRAME_OK);
	assert_int_equal((int)decoded_cookie.header.type, (int)MYCEL_FRAME_COOKIE);

	assert_int_equal(
		(int)mycelSessionProcessIncoming(&alice_mgr, &bob_ep, wire_b, res_bob.reply_len, now_ms, wire_a, sizeof(wire_a), &res_alice),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal((int)res_alice.action, (int)MYCEL_SESSION_ACTION_SEND_REPLY);
	assert_ptr_equal(res_alice.session, alice_slot);
	assert_int_equal((int)alice_slot->state, (int)MYCEL_SESSION_COOKIE_WAIT);

	assert_int_equal(
		(int)mycelSessionProcessIncoming(&bob_mgr, &alice_ep, wire_a, res_alice.reply_len, now_ms, wire_b, sizeof(wire_b), &res_bob),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal((int)res_bob.action, (int)MYCEL_SESSION_ACTION_SEND_REPLY);
	assert_non_null(res_bob.session);
	assert_int_equal((uintmax_t)bob_mgr.active_count, (uintmax_t)1U);
	assert_int_equal((int)res_bob.session->state, (int)MYCEL_SESSION_ESTABLISHED);
	assert_int_equal((uintmax_t)res_bob.session->negotiated_caps, (uintmax_t)MYCEL_CAP_RELAY);
	assert_true(mycelPeerIdEquals(&res_bob.session->remote_peer_id, &alice_id.peer_id));

	assert_int_equal(
		(int)mycelSessionProcessIncoming(&alice_mgr, &bob_ep, wire_b, res_bob.reply_len, now_ms, wire_a, sizeof(wire_a), &res_alice),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal((int)res_alice.action, (int)MYCEL_SESSION_ACTION_HANDSHAKE_ESTABLISHED);
	assert_ptr_equal(res_alice.session, alice_slot);
	assert_int_equal((int)alice_slot->state, (int)MYCEL_SESSION_ESTABLISHED);
	assert_int_equal((uintmax_t)alice_slot->negotiated_caps, (uintmax_t)MYCEL_CAP_RELAY);
	assert_true(mycelPeerIdEquals(&alice_slot->remote_peer_id, &bob_id.peer_id));

	assert_memory_equal(alice_slot->keys.tx_key, res_bob.session->keys.rx_key, (size_t)MYCEL_CRYPTO_AEAD_KEY_SIZE);
	assert_memory_equal(alice_slot->keys.rx_key, res_bob.session->keys.tx_key, (size_t)MYCEL_CRYPTO_AEAD_KEY_SIZE);
	assert_memory_equal(alice_slot->keys.tx_salt, res_bob.session->keys.rx_salt, (size_t)MYCEL_CRYPTO_NONCE_SALT_SIZE);
	assert_memory_equal(alice_slot->keys.rx_salt, res_bob.session->keys.tx_salt, (size_t)MYCEL_CRYPTO_NONCE_SALT_SIZE);

	assert_ptr_equal(mycelSessionFindByPeerId(&alice_mgr, &bob_id.peer_id), alice_slot);
	assert_ptr_equal(mycelSessionFindByPeerId(&bob_mgr, &alice_id.peer_id), res_bob.session);

	assert_int_equal(
		(int)mycelSessionExportPeerInfo(alice_slot, "udp://192.0.2.20:7796", 14U, &peer_info),
		(int)MYCEL_SESSION_OK
	);
	assert_memory_equal(peer_info.id.bytes, bob_id.peer_id.bytes, (size_t)MYCEL_PUBLIC_PEER_ID_SIZE);
	assert_int_equal((int)peer_info.transport, (int)MYCEL_TRANSPORT_UDP);
	assert_int_equal((uintmax_t)peer_info.rtt_ms, (uintmax_t)14U);
	assert_int_equal((uintmax_t)peer_info.last_seen_unix, (uintmax_t)(now_ms / 1000ULL));
	assert_string_equal(peer_info.endpoint, "udp://192.0.2.20:7796");

	mycelSessionClose(&alice_mgr, alice_slot);
	assert_int_equal((uintmax_t)alice_mgr.active_count, (uintmax_t)0U);
	assert_null(mycelSessionFindByPeerId(&alice_mgr, &bob_id.peer_id));

	mycelSessionManagerDestroy(&alice_mgr);
	mycelSessionManagerDestroy(&bob_mgr);
	mycelCryptoSecureZero(&alice_id, sizeof(alice_id));
	mycelCryptoSecureZero(&bob_id, sizeof(bob_id));
}

static void testSessionEncryptedTrafficAndReplayWindow(void** state) {
	(void)state;

	MycelIdentityKeyPair alice_id = { 0 };
	MycelIdentityKeyPair bob_id = { 0 };
	MycelSessionManager alice_mgr = { 0 };
	MycelSessionManager bob_mgr = { 0 };
	const MycelEndpoint alice_ep = testMakeEndpoint(1U, (uint8_t)MYCEL_TRANSPORT_UDP, 31U);
	const MycelEndpoint bob_ep = testMakeEndpoint(1U, (uint8_t)MYCEL_TRANSPORT_UDP, 32U);
	MycelSessionPtr alice_sess = nullptr;
	MycelSessionPtr bob_sess = nullptr;
	const uint64_t now_ms = 5000ULL;

	assert_int_equal((int)mycelCryptoIdentityGenerate(&alice_id), (int)MYCEL_CRYPTO_OK);
	assert_int_equal((int)mycelCryptoIdentityGenerate(&bob_id), (int)MYCEL_CRYPTO_OK);
	assert_int_equal((int)mycelSessionManagerInit(&alice_mgr, &alice_id, MYCEL_CAP_RELAY, 4U, now_ms), (int)MYCEL_SESSION_OK);
	assert_int_equal((int)mycelSessionManagerInit(&bob_mgr, &bob_id, MYCEL_CAP_RELAY, 4U, now_ms), (int)MYCEL_SESSION_OK);
	testEstablishPair(&alice_mgr, &bob_mgr, &alice_ep, &bob_ep, now_ms, &alice_sess, &bob_sess);

	const uint8_t msg_direct[14] = { 'h', 'e', 'l', 'l', 'o', '-', 'm', 'y', 'c', 'e', 'l', '-', 'p', 'q' };
	uint8_t pkt_seq[5][256] = { 0 };
	size_t pkt_len[5] = { 0 };

	for (size_t i = 0U; i < 5U; i++) {
		assert_int_equal(
			(int)mycelSessionSealFrame(
				alice_sess,
				MYCEL_FRAME_DATA,
				(uint8_t)MYCEL_FLAG_DIRECT,
				1U,
				nullptr,
				msg_direct,
				sizeof(msg_direct),
				pkt_seq[i],
				sizeof(pkt_seq[i]),
				&pkt_len[i]
			),
			(int)MYCEL_SESSION_OK
		);
	}

	uint8_t tampered[256] = { 0 };
	MycelSessionRxResult rx_res = { 0 };
	memcpy(tampered, pkt_seq[0], pkt_len[0]);
	tampered[pkt_len[0] - 1U] ^= 0x01U;
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&bob_mgr, &alice_ep, tampered, pkt_len[0], now_ms + 10ULL, nullptr, 0U, &rx_res),
		(int)MYCEL_SESSION_ERR_AUTH
	);
	assert_int_equal((int)rx_res.action, (int)MYCEL_SESSION_ACTION_DROPPED);

	memcpy(tampered, pkt_seq[0], pkt_len[0]);
	tampered[2] ^= 0x02U;
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&bob_mgr, &alice_ep, tampered, pkt_len[0], now_ms + 10ULL, nullptr, 0U, &rx_res),
		(int)MYCEL_SESSION_ERR_AUTH
	);

	uint8_t copy_seq0[256] = { 0 };
	memcpy(copy_seq0, pkt_seq[0], pkt_len[0]);
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&bob_mgr, &alice_ep, copy_seq0, pkt_len[0], now_ms + 20ULL, nullptr, 0U, &rx_res),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal((int)rx_res.action, (int)MYCEL_SESSION_ACTION_DELIVER_FRAME);
	assert_int_equal((uintmax_t)rx_res.frame.header.payload_len, (uintmax_t)sizeof(msg_direct));
	assert_memory_equal(rx_res.frame.payload, msg_direct, sizeof(msg_direct));

	memcpy(copy_seq0, pkt_seq[0], pkt_len[0]);
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&bob_mgr, &alice_ep, copy_seq0, pkt_len[0], now_ms + 21ULL, nullptr, 0U, &rx_res),
		(int)MYCEL_SESSION_ERR_REPLAY
	);

	uint8_t work[256] = { 0 };
	memcpy(work, pkt_seq[4], pkt_len[4]);
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&bob_mgr, &alice_ep, work, pkt_len[4], now_ms + 22ULL, nullptr, 0U, &rx_res),
		(int)MYCEL_SESSION_OK
	);

	memcpy(work, pkt_seq[2], pkt_len[2]);
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&bob_mgr, &alice_ep, work, pkt_len[2], now_ms + 23ULL, nullptr, 0U, &rx_res),
		(int)MYCEL_SESSION_OK
	);

	memcpy(work, pkt_seq[2], pkt_len[2]);
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&bob_mgr, &alice_ep, work, pkt_len[2], now_ms + 24ULL, nullptr, 0U, &rx_res),
		(int)MYCEL_SESSION_ERR_REPLAY
	);

	uint8_t far_pkt[256] = { 0 };
	size_t far_len = 0U;
	for (size_t i = 5U; i <= 70U; i++) {
		assert_int_equal(
			(int)mycelSessionSealFrame(
				alice_sess,
				MYCEL_FRAME_PING,
				(uint8_t)MYCEL_FLAG_DIRECT,
				1U,
				nullptr,
				nullptr,
				0U,
				far_pkt,
				sizeof(far_pkt),
				&far_len
			),
			(int)MYCEL_SESSION_OK
		);
	}
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&bob_mgr, &alice_ep, far_pkt, far_len, now_ms + 30ULL, nullptr, 0U, &rx_res),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal((int)rx_res.frame.header.type, (int)MYCEL_FRAME_PING);
	assert_int_equal((uintmax_t)rx_res.frame.header.payload_len, (uintmax_t)0U);

	memcpy(work, pkt_seq[1], pkt_len[1]);
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&bob_mgr, &alice_ep, work, pkt_len[1], now_ms + 31ULL, nullptr, 0U, &rx_res),
		(int)MYCEL_SESSION_ERR_REPLAY
	);

	MycelRoutingBlock routes = {
		.dest_peer_id = alice_id.peer_id,
		.src_peer_id = bob_id.peer_id
	};
	const uint8_t routed_msg[6] = { 'r', 'o', 'u', 't', 'e', 'd' };
	uint8_t routed_wire[256] = { 0 };
	size_t routed_len = 0U;

	assert_int_equal(
		(int)mycelSessionSealFrame(
			bob_sess,
			MYCEL_FRAME_DATA,
			(uint8_t)MYCEL_FLAG_NONE,
			8U,
			&routes,
			routed_msg,
			sizeof(routed_msg),
			routed_wire,
			sizeof(routed_wire),
			&routed_len
		),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&alice_mgr, &bob_ep, routed_wire, routed_len, now_ms + 40ULL, nullptr, 0U, &rx_res),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal((int)rx_res.action, (int)MYCEL_SESSION_ACTION_DELIVER_FRAME);
	assert_true(mycelPeerIdEquals(&rx_res.frame.header.addresses.src_peer_id, &bob_id.peer_id));
	assert_true(mycelPeerIdEquals(&rx_res.frame.header.addresses.dest_peer_id, &alice_id.peer_id));
	assert_memory_equal(rx_res.frame.payload, routed_msg, sizeof(routed_msg));

	alice_sess->tx_seq = (uint64_t)MYCEL_SESSION_REKEY_SEQ_LIMIT;
	assert_int_equal(
		(int)mycelSessionSealFrame(
			alice_sess,
			MYCEL_FRAME_PING,
			(uint8_t)MYCEL_FLAG_DIRECT,
			1U,
			nullptr,
			nullptr,
			0U,
			far_pkt,
			sizeof(far_pkt),
			&far_len
		),
		(int)MYCEL_SESSION_ERR_REKEY_REQUIRED
	);

	mycelSessionManagerDestroy(&alice_mgr);
	mycelSessionManagerDestroy(&bob_mgr);
	mycelCryptoSecureZero(&alice_id, sizeof(alice_id));
	mycelCryptoSecureZero(&bob_id, sizeof(bob_id));
}

static void testSessionSecurityRejectionsAndMobility(void** state) {
	(void)state;

	MycelIdentityKeyPair alice_id = { 0 };
	MycelIdentityKeyPair bob_id = { 0 };
	MycelSessionManager alice_mgr = { 0 };
	MycelSessionManager bob_mgr = { 0 };
	MycelSessionManager clone_mgr = { 0 };
	const MycelEndpoint alice_ep = testMakeEndpoint(1U, (uint8_t)MYCEL_TRANSPORT_UDP, 41U);
	const MycelEndpoint alice_moved_ep = testMakeEndpoint(1U, (uint8_t)MYCEL_TRANSPORT_UDP, 42U);
	const MycelEndpoint bob_ep = testMakeEndpoint(1U, (uint8_t)MYCEL_TRANSPORT_UDP, 43U);
	const uint64_t now_ms = 10000ULL;

	uint8_t wire_a[MYCEL_SESSION_MAX_WIRE_FRAME_SIZE] = { 0 };
	uint8_t wire_b[MYCEL_SESSION_MAX_WIRE_FRAME_SIZE] = { 0 };
	uint8_t bad_wire[MYCEL_SESSION_MAX_WIRE_FRAME_SIZE] = { 0 };
	size_t len_a = 0U;
	MycelSessionRxResult res_bob = { 0 };
	MycelSessionRxResult res_alice = { 0 };

	assert_int_equal((int)mycelCryptoIdentityGenerate(&alice_id), (int)MYCEL_CRYPTO_OK);
	assert_int_equal((int)mycelCryptoIdentityGenerate(&bob_id), (int)MYCEL_CRYPTO_OK);
	assert_int_equal((int)mycelSessionManagerInit(&alice_mgr, &alice_id, MYCEL_CAP_RELAY, 4U, now_ms), (int)MYCEL_SESSION_OK);
	assert_int_equal((int)mycelSessionManagerInit(&bob_mgr, &bob_id, MYCEL_CAP_RELAY, 4U, now_ms), (int)MYCEL_SESSION_OK);
	assert_int_equal((int)mycelSessionManagerInit(&clone_mgr, &alice_id, MYCEL_CAP_RELAY, 4U, now_ms), (int)MYCEL_SESSION_OK);

	assert_int_equal(
		(int)mycelSessionInitiate(&alice_mgr, &bob_ep, now_ms, wire_a, sizeof(wire_a), &len_a),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&clone_mgr, &alice_ep, wire_a, len_a, now_ms, wire_b, sizeof(wire_b), &res_bob),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&alice_mgr, &bob_ep, wire_b, res_bob.reply_len, now_ms, wire_a, sizeof(wire_a), &res_alice),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&clone_mgr, &alice_ep, wire_a, res_alice.reply_len, now_ms, wire_b, sizeof(wire_b), &res_bob),
		(int)MYCEL_SESSION_ERR_SELF_PEER
	);
	assert_int_equal((uintmax_t)clone_mgr.active_count, (uintmax_t)0U);

	mycelSessionClose(&alice_mgr, res_alice.session);

	assert_int_equal(
		(int)mycelSessionInitiate(&alice_mgr, &bob_ep, now_ms, wire_a, sizeof(wire_a), &len_a),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&bob_mgr, &alice_ep, wire_a, len_a, now_ms, wire_b, sizeof(wire_b), &res_bob),
		(int)MYCEL_SESSION_OK
	);

	memcpy(bad_wire, wire_b, res_bob.reply_len);
	bad_wire[res_bob.reply_len - 1U] ^= 0x55U;
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&alice_mgr, &bob_ep, bad_wire, res_bob.reply_len, now_ms, wire_a, sizeof(wire_a), &res_alice),
		(int)MYCEL_SESSION_ERR_AUTH
	);

	assert_int_equal(
		(int)mycelSessionProcessIncoming(&alice_mgr, &bob_ep, wire_b, res_bob.reply_len, now_ms, wire_a, sizeof(wire_a), &res_alice),
		(int)MYCEL_SESSION_OK
	);

	memcpy(bad_wire, wire_a, res_alice.reply_len);
	bad_wire[res_alice.reply_len - 1U] ^= 0x01U;
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&bob_mgr, &alice_ep, bad_wire, res_alice.reply_len, now_ms, wire_b, sizeof(wire_b), &res_bob),
		(int)MYCEL_SESSION_ERR_AUTH
	);
	assert_int_equal((uintmax_t)bob_mgr.active_count, (uintmax_t)0U);

	assert_int_equal(
		(int)mycelSessionProcessIncoming(&bob_mgr, &alice_ep, wire_a, res_alice.reply_len, now_ms, wire_b, sizeof(wire_b), &res_bob),
		(int)MYCEL_SESSION_OK
	);

	memcpy(bad_wire, wire_b, res_bob.reply_len);
	bad_wire[res_bob.reply_len - 1U] ^= 0x01U;
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&alice_mgr, &bob_ep, bad_wire, res_bob.reply_len, now_ms, wire_a, sizeof(wire_a), &res_alice),
		(int)MYCEL_SESSION_ERR_AUTH
	);

	assert_int_equal(
		(int)mycelSessionProcessIncoming(&alice_mgr, &bob_ep, wire_b, res_bob.reply_len, now_ms, wire_a, sizeof(wire_a), &res_alice),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal((int)res_alice.action, (int)MYCEL_SESSION_ACTION_HANDSHAKE_ESTABLISHED);

	MycelRoutingBlock routes = {
		.dest_peer_id = bob_id.peer_id,
		.src_peer_id = alice_id.peer_id
	};
	const uint8_t payload[4] = { 'm', 'o', 'v', 'e' };
	uint8_t moved_pkt[256] = { 0 };
	size_t moved_len = 0U;

	assert_int_equal(
		(int)mycelSessionSealFrame(
			res_alice.session,
			MYCEL_FRAME_DATA,
			(uint8_t)MYCEL_FLAG_NONE,
			4U,
			&routes,
			payload,
			sizeof(payload),
			moved_pkt,
			sizeof(moved_pkt),
			&moved_len
		),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&bob_mgr, &alice_moved_ep, moved_pkt, moved_len, now_ms + 50ULL, nullptr, 0U, &res_bob),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal((int)res_bob.action, (int)MYCEL_SESSION_ACTION_DELIVER_FRAME);
	assert_true(mycelEndpointEquals(&res_bob.session->remote_endpoint, &alice_moved_ep));

	mycelSessionManagerDestroy(&alice_mgr);
	mycelSessionManagerDestroy(&bob_mgr);
	mycelSessionManagerDestroy(&clone_mgr);
	mycelCryptoSecureZero(&alice_id, sizeof(alice_id));
	mycelCryptoSecureZero(&bob_id, sizeof(bob_id));
}

static void testSessionTickCookieRotationAndTimeout(void** state) {
	(void)state;

	MycelIdentityKeyPair alice_id = { 0 };
	MycelIdentityKeyPair bob_id = { 0 };
	MycelIdentityKeyPair charlie_id = { 0 };
	MycelSessionManager alice_mgr = { 0 };
	MycelSessionManager bob_mgr = { 0 };
	MycelSessionManager charlie_mgr = { 0 };
	const MycelEndpoint alice_ep = testMakeEndpoint(1U, (uint8_t)MYCEL_TRANSPORT_UDP, 51U);
	const MycelEndpoint bob_ep = testMakeEndpoint(1U, (uint8_t)MYCEL_TRANSPORT_UDP, 52U);
	const MycelEndpoint charlie_ep = testMakeEndpoint(1U, (uint8_t)MYCEL_TRANSPORT_UDP, 53U);
	const uint64_t t0 = 1000ULL;

	uint8_t wire_a[MYCEL_SESSION_MAX_WIRE_FRAME_SIZE] = { 0 };
	uint8_t wire_b[MYCEL_SESSION_MAX_WIRE_FRAME_SIZE] = { 0 };
	uint8_t wire_c[MYCEL_SESSION_MAX_WIRE_FRAME_SIZE] = { 0 };
	size_t len_a = 0U;
	size_t len_c = 0U;
	MycelSessionRxResult res_bob = { 0 };
	MycelSessionRxResult res_alice = { 0 };
	MycelSessionRxResult res_charlie = { 0 };

	assert_int_equal((int)mycelCryptoIdentityGenerate(&alice_id), (int)MYCEL_CRYPTO_OK);
	assert_int_equal((int)mycelCryptoIdentityGenerate(&bob_id), (int)MYCEL_CRYPTO_OK);
	assert_int_equal((int)mycelCryptoIdentityGenerate(&charlie_id), (int)MYCEL_CRYPTO_OK);
	assert_int_equal((int)mycelSessionManagerInit(&alice_mgr, &alice_id, MYCEL_CAP_RELAY, 1U, t0), (int)MYCEL_SESSION_OK);
	assert_int_equal((int)mycelSessionManagerInit(&bob_mgr, &bob_id, MYCEL_CAP_RELAY, 4U, t0), (int)MYCEL_SESSION_OK);
	assert_int_equal((int)mycelSessionManagerInit(&charlie_mgr, &charlie_id, MYCEL_CAP_RELAY, 4U, t0), (int)MYCEL_SESSION_OK);

	assert_int_equal(
		(int)mycelSessionInitiate(&alice_mgr, &bob_ep, t0, wire_a, sizeof(wire_a), &len_a),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal(
		(int)mycelSessionInitiate(&alice_mgr, &charlie_ep, t0, wire_c, sizeof(wire_c), &len_c),
		(int)MYCEL_SESSION_ERR_TABLE_FULL
	);

	mycelSessionManagerTick(&alice_mgr, t0 + (uint64_t)MYCEL_SESSION_DEFAULT_HS_TIMEOUT_MS - 1ULL);
	assert_int_equal((uintmax_t)alice_mgr.active_count, (uintmax_t)1U);

	mycelSessionManagerTick(&alice_mgr, t0 + (uint64_t)MYCEL_SESSION_DEFAULT_HS_TIMEOUT_MS);
	assert_int_equal((uintmax_t)alice_mgr.active_count, (uintmax_t)0U);
	assert_null(mycelSessionFindByEndpoint(&alice_mgr, &bob_ep));

	assert_int_equal(
		(int)mycelSessionInitiate(&alice_mgr, &bob_ep, t0, wire_a, sizeof(wire_a), &len_a),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&bob_mgr, &alice_ep, wire_a, len_a, t0, wire_b, sizeof(wire_b), &res_bob),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&alice_mgr, &bob_ep, wire_b, res_bob.reply_len, t0, wire_a, sizeof(wire_a), &res_alice),
		(int)MYCEL_SESSION_OK
	);

	const uint64_t t1 = t0 + (uint64_t)MYCEL_SESSION_DEFAULT_COOKIE_EPOCH_MS;
	mycelSessionManagerTick(&bob_mgr, t1);
	assert_int_equal((uintmax_t)bob_mgr.cookie_secret.epoch, (uintmax_t)2ULL);

	assert_int_equal(
		(int)mycelSessionProcessIncoming(&bob_mgr, &alice_ep, wire_a, res_alice.reply_len, t1, wire_b, sizeof(wire_b), &res_bob),
		(int)MYCEL_SESSION_OK
	);
	assert_non_null(res_bob.session);
	assert_int_equal((int)res_bob.session->state, (int)MYCEL_SESSION_ESTABLISHED);
	assert_int_equal((uintmax_t)bob_mgr.active_count, (uintmax_t)1U);

	assert_int_equal(
		(int)mycelSessionInitiate(&charlie_mgr, &bob_ep, t1, wire_c, sizeof(wire_c), &len_c),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&bob_mgr, &charlie_ep, wire_c, len_c, t1, wire_b, sizeof(wire_b), &res_bob),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal(
		(int)mycelSessionProcessIncoming(&charlie_mgr, &bob_ep, wire_b, res_bob.reply_len, t1, wire_c, sizeof(wire_c), &res_charlie),
		(int)MYCEL_SESSION_OK
	);

	const uint64_t t2 = t1 + (uint64_t)MYCEL_SESSION_DEFAULT_COOKIE_EPOCH_MS;
	const uint64_t t3 = t2 + (uint64_t)MYCEL_SESSION_DEFAULT_COOKIE_EPOCH_MS;
	mycelSessionManagerTick(&bob_mgr, t2);
	mycelSessionManagerTick(&bob_mgr, t3);
	assert_int_equal((uintmax_t)bob_mgr.cookie_secret.epoch, (uintmax_t)4ULL);

	assert_int_equal(
		(int)mycelSessionProcessIncoming(&bob_mgr, &charlie_ep, wire_c, res_charlie.reply_len, t3, wire_b, sizeof(wire_b), &res_bob),
		(int)MYCEL_SESSION_OK
	);
	assert_int_equal((int)res_bob.action, (int)MYCEL_SESSION_ACTION_SEND_REPLY);
	assert_null(res_bob.session);
	assert_int_equal((uintmax_t)bob_mgr.active_count, (uintmax_t)1U);

	mycelSessionManagerDestroy(&alice_mgr);
	mycelSessionManagerDestroy(&bob_mgr);
	mycelSessionManagerDestroy(&charlie_mgr);
	mycelCryptoSecureZero(&alice_id, sizeof(alice_id));
	mycelCryptoSecureZero(&bob_id, sizeof(bob_id));
	mycelCryptoSecureZero(&charlie_id, sizeof(charlie_id));
}

#pragma endregion

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(testSessionManagerInitAndValidation),
		cmocka_unit_test(testSessionFullHandshakeAndExport),
		cmocka_unit_test(testSessionEncryptedTrafficAndReplayWindow),
		cmocka_unit_test(testSessionSecurityRejectionsAndMobility),
		cmocka_unit_test(testSessionTickCookieRotationAndTimeout),
	};

	return cmocka_run_group_tests(tests, nullptr, nullptr);
}