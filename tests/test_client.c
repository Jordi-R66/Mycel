#define _POSIX_C_SOURCE 200809L

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>
#include <cmocka.h>

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "mycel/client.h"
#include "common/ipc.h"

#pragma region Mock IPC daemon helpers

typedef enum mock_daemon_mode : uint8_t {
	MOCK_MODE_DENY_HELLO = 1,
	MOCK_MODE_RPC_STANDARD = 2,
	MOCK_MODE_INTERLEAVED_EVENTS = 3
} MockDaemonMode;

typedef struct mock_daemon_ctx {
	int listen_fd;
	MockDaemonMode mode;
	pthread_t thread;
	bool started;
	char socket_path[108];
} MockDaemonCtx, * MockDaemonCtxPtr;

static bool mockWriteAll(int fd, const uint8_t* buf, size_t len) {
	bool output = (fd >= 0) && ((len == 0U) || (buf != nullptr));
	size_t sent_total = 0U;

	while (output && (sent_total < len)) {
		const ssize_t rc = send(fd, buf + sent_total, len - sent_total, MSG_NOSIGNAL);

		if (rc > 0) {
			sent_total += (size_t)rc;
		} else if ((rc == 0) || (errno != EINTR)) {
			output = false;
		}
	}

	return output;
}

static bool mockReadAll(int fd, uint8_t* buf, size_t len) {
	bool output = (fd >= 0) && ((len == 0U) || (buf != nullptr));
	size_t read_total = 0U;

	while (output && (read_total < len)) {
		const ssize_t rc = recv(fd, buf + read_total, len - read_total, 0);

		if (rc > 0) {
			read_total += (size_t)rc;
		} else if ((rc == 0) || (errno != EINTR)) {
			output = false;
		}
	}

	return output;
}

static bool mockSendFrame(int fd, MycelIpcOp op, MycelErr status, const uint8_t* payload, size_t payload_len) {
	bool output = (fd >= 0) && ((payload_len == 0U) || (payload != nullptr));
	uint8_t hdr_buf[MYCEL_IPC_HEADER_SIZE] = { 0 };

	if (output) {
		const MycelIpcHeader hdr = {
			.magic = (uint8_t)MYCEL_IPC_MAGIC,
			.version = (uint8_t)MYCEL_IPC_VERSION,
			.op = op,
			.status = (int8_t)status,
			.payload_len = (uint32_t)payload_len
		};
		MycelWireWriter w = { 0 };
		const MycelWireErr w_err = mycelWireWriterInit(&w, hdr_buf, sizeof(hdr_buf));
		const MycelIpcErr ipc_err = (w_err == MYCEL_WIRE_OK) ? mycelIpcHeaderEncode(&w, &hdr) : MYCEL_IPC_ERR_WIRE;
		output = (ipc_err == MYCEL_IPC_OK);
	}

	if (output) {
		output = mockWriteAll(fd, hdr_buf, sizeof(hdr_buf));
	}

	if (output && (payload_len > 0U)) {
		output = mockWriteAll(fd, payload, payload_len);
	}

	return output;
}

static bool mockHandleRpcStandard(int conn_fd, const MycelIpcHeader* req_hdr, const uint8_t* req_payload) {
	bool output = false;

	if (req_hdr->op == MYCEL_IPC_OP_HELLO_REQ) {
		output = mockSendFrame(conn_fd, MYCEL_IPC_OP_HELLO_RESP, MYCEL_OK, nullptr, 0U);
	} else if (req_hdr->op == MYCEL_IPC_OP_STATUS_REQ) {
		uint8_t st_buf[128] = { 0 };
		MycelNodeStatus st = { 0 };
		MycelWireWriter w = { 0 };

		memset(st.self_id.bytes, 0x44U, sizeof(st.self_id.bytes));
		st.state = (int32_t)MYCEL_STATE_RUNNING;
		st.active_peers = 2U;
		st.known_routes = 16U;
		st.rx_bytes = 4096ULL;
		st.tx_bytes = 8192ULL;

		if ((mycelWireWriterInit(&w, st_buf, sizeof(st_buf)) == MYCEL_WIRE_OK) &&
			(mycelIpcEncodeNodeStatus(&w, &st) == MYCEL_IPC_OK)) {
			output = mockSendFrame(conn_fd, MYCEL_IPC_OP_STATUS_RESP, MYCEL_OK, st_buf, mycelWireWriterLen(&w));
		}
	} else if (req_hdr->op == MYCEL_IPC_OP_PEERS_REQ) {
		uint8_t peers_buf[512] = { 0 };
		MycelPeerInfo peers[2] = { 0 };
		MycelWireWriter w = { 0 };

		memset(peers[0].id.bytes, 0x11U, sizeof(peers[0].id.bytes));
		peers[0].transport = (int32_t)MYCEL_TRANSPORT_UDP;
		peers[0].rtt_ms = 12U;
		peers[0].last_seen_unix = 1798760580ULL;
		memcpy(peers[0].endpoint, "udp://192.0.2.10:7777", 22U);

		memset(peers[1].id.bytes, 0x22U, sizeof(peers[1].id.bytes));
		peers[1].transport = (int32_t)MYCEL_TRANSPORT_ETHERNET_L2;
		peers[1].rtt_ms = 2U;
		peers[1].last_seen_unix = 1798760581ULL;
		memcpy(peers[1].endpoint, "eth0://02:00:00:00:00:02", 25U);

		if ((mycelWireWriterInit(&w, peers_buf, sizeof(peers_buf)) == MYCEL_WIRE_OK) &&
			(mycelIpcEncodePeerList(&w, peers, 2U) == MYCEL_IPC_OK)) {
			output = mockSendFrame(conn_fd, MYCEL_IPC_OP_PEERS_RESP, MYCEL_OK, peers_buf, mycelWireWriterLen(&w));
		}
	} else if (req_hdr->op == MYCEL_IPC_OP_BIND_REQ) {
		MycelWireReader r = { 0 };
		uint32_t port = 0U;

		if ((mycelWireReaderInit(&r, req_payload, (size_t)req_hdr->payload_len) == MYCEL_WIRE_OK) &&
			(mycelIpcDecodePortReq(&r, &port) == MYCEL_IPC_OK)) {
			const MycelErr bind_status = (port == 9999U) ? MYCEL_ERR_DENIED : MYCEL_OK;
			output = mockSendFrame(conn_fd, MYCEL_IPC_OP_BIND_RESP, bind_status, nullptr, 0U);
		}
	} else if (req_hdr->op == MYCEL_IPC_OP_UNBIND_REQ) {
		MycelWireReader r = { 0 };
		uint32_t port = 0U;

		if ((mycelWireReaderInit(&r, req_payload, (size_t)req_hdr->payload_len) == MYCEL_WIRE_OK) &&
			(mycelIpcDecodePortReq(&r, &port) == MYCEL_IPC_OK)) {
			output = mockSendFrame(conn_fd, MYCEL_IPC_OP_UNBIND_RESP, MYCEL_OK, nullptr, 0U);
		}
	} else if (req_hdr->op == MYCEL_IPC_OP_SEND_REQ) {
		MycelWireReader r = { 0 };
		MycelPublicPeerId dest_id = { 0 };
		uint32_t src_port = 0U;
		uint32_t dst_port = 0U;
		const uint8_t* msg_slice = nullptr;
		size_t msg_len = 0U;

		if ((mycelWireReaderInit(&r, req_payload, (size_t)req_hdr->payload_len) == MYCEL_WIRE_OK) &&
			(mycelIpcDecodeSendReq(&r, &dest_id, &src_port, &dst_port, &msg_slice, &msg_len) == MYCEL_IPC_OK)) {
			MycelErr send_status = MYCEL_ERR_INVALID_ARG;
			if (dst_port != (uint32_t)MYCEL_PORT_NONE) {
				send_status = (dest_id.bytes[0] == 0xAAU) ? MYCEL_OK : MYCEL_ERR_PEER_NOT_FOUND;
			}
			output = mockSendFrame(conn_fd, MYCEL_IPC_OP_SEND_RESP, send_status, nullptr, 0U);
		}
	}

	return output;
}

static bool mockHandleInterleavedEvents(int conn_fd, const MycelIpcHeader* req_hdr) {
	bool output = false;

	if (req_hdr->op == MYCEL_IPC_OP_HELLO_REQ) {
		output = mockSendFrame(conn_fd, MYCEL_IPC_OP_HELLO_RESP, MYCEL_OK, nullptr, 0U);
	} else if (req_hdr->op == MYCEL_IPC_OP_STATUS_REQ) {
		const uint8_t ev_data[10] = { 'q', 'u', 'e', 'u', 'e', 'd', '-', 'm', 's', 'g' };
		uint8_t ev_buf[128] = { 0 };
		MycelPublicPeerId sender = { 0 };
		MycelWireWriter ev_w = { 0 };

		memset(sender.bytes, 0x55U, sizeof(sender.bytes));

		if ((mycelWireWriterInit(&ev_w, ev_buf, sizeof(ev_buf)) == MYCEL_WIRE_OK) &&
			(mycelIpcEncodeIncomingEvent(&ev_w, &sender, 1000U, 4200U, 1798760580123ULL, ev_data, sizeof(ev_data)) == MYCEL_IPC_OK)) {
			output = mockSendFrame(conn_fd, MYCEL_IPC_OP_INCOMING_EVENT, MYCEL_OK, ev_buf, mycelWireWriterLen(&ev_w));
		}

		if (output) {
			uint8_t st_buf[128] = { 0 };
			MycelNodeStatus st = { 0 };
			MycelWireWriter st_w = { 0 };

			memset(st.self_id.bytes, 0x77U, sizeof(st.self_id.bytes));
			st.state = (int32_t)MYCEL_STATE_DEGRADED;
			st.active_peers = 1U;
			st.known_routes = 4U;

			output = (mycelWireWriterInit(&st_w, st_buf, sizeof(st_buf)) == MYCEL_WIRE_OK) &&
				(mycelIpcEncodeNodeStatus(&st_w, &st) == MYCEL_IPC_OK) &&
				mockSendFrame(conn_fd, MYCEL_IPC_OP_STATUS_RESP, MYCEL_OK, st_buf, mycelWireWriterLen(&st_w));
		}
	} else if (req_hdr->op == MYCEL_IPC_OP_SEND_REQ) {
		output = mockSendFrame(conn_fd, MYCEL_IPC_OP_SEND_RESP, MYCEL_OK, nullptr, 0U);

		if (output) {
			const uint8_t ev_data[10] = { 'd', 'i', 'r', 'e', 'c', 't', '-', 'm', 's', 'g' };
			uint8_t ev_buf[128] = { 0 };
			MycelPublicPeerId sender = { 0 };
			MycelWireWriter ev_w = { 0 };

			memset(sender.bytes, 0x66U, sizeof(sender.bytes));
			output = (mycelWireWriterInit(&ev_w, ev_buf, sizeof(ev_buf)) == MYCEL_WIRE_OK) &&
				(mycelIpcEncodeIncomingEvent(&ev_w, &sender, 2000U, 4200U, 1798760580456ULL, ev_data, sizeof(ev_data)) == MYCEL_IPC_OK) &&
				mockSendFrame(conn_fd, MYCEL_IPC_OP_INCOMING_EVENT, MYCEL_OK, ev_buf, mycelWireWriterLen(&ev_w));
		}
	}

	return output;
}

static void* mockDaemonThreadMain(void* arg) {
	MockDaemonCtxPtr ctx = (MockDaemonCtxPtr)arg;

	if (ctx != nullptr) {
		int conn_fd = -1;

		while (conn_fd < 0) {
			conn_fd = accept(ctx->listen_fd, nullptr, nullptr);
			if ((conn_fd < 0) && (errno != EINTR)) {
				break;
			}
		}

		if (conn_fd >= 0) {
			uint8_t* payload_buf = (uint8_t*)malloc((size_t)MYCEL_IPC_MAX_PAYLOAD_SIZE);
			bool running = (payload_buf != nullptr);

			while (running) {
				uint8_t hdr_buf[MYCEL_IPC_HEADER_SIZE] = { 0 };
				MycelIpcHeader hdr = { 0 };
				MycelWireReader r = { 0 };

				running = mockReadAll(conn_fd, hdr_buf, sizeof(hdr_buf)) &&
					(mycelWireReaderInit(&r, hdr_buf, sizeof(hdr_buf)) == MYCEL_WIRE_OK) &&
					(mycelIpcHeaderDecode(&r, &hdr) == MYCEL_IPC_OK);

				if (running && (hdr.payload_len > 0U)) {
					running = mockReadAll(conn_fd, payload_buf, (size_t)hdr.payload_len);
				}

				if (running) {
					if (ctx->mode == MOCK_MODE_DENY_HELLO) {
						(void)mockSendFrame(conn_fd, MYCEL_IPC_OP_HELLO_RESP, MYCEL_ERR_DENIED, nullptr, 0U);
						running = false;
					} else if (ctx->mode == MOCK_MODE_RPC_STANDARD) {
						running = mockHandleRpcStandard(conn_fd, &hdr, payload_buf);
					} else if (ctx->mode == MOCK_MODE_INTERLEAVED_EVENTS) {
						running = mockHandleInterleavedEvents(conn_fd, &hdr);
					} else {
						running = false;
					}
				}
			}

			free(payload_buf);
			close(conn_fd);
		}
	}

	return nullptr;
}

static bool mockDaemonStart(MockDaemonCtxPtr ctx, MockDaemonMode mode) {
	bool output = false;

	if (ctx != nullptr) {
		memset(ctx, 0, sizeof(*ctx));
		ctx->listen_fd = -1;
		ctx->mode = mode;

		const int written = snprintf(ctx->socket_path, sizeof(ctx->socket_path), "/tmp/mycel_test_%ld.sock", (long)getpid());
		if ((written > 0) && ((size_t)written < sizeof(ctx->socket_path))) {
			unlink(ctx->socket_path);
			ctx->listen_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
		}

		if (ctx->listen_fd >= 0) {
			struct sockaddr_un addr = { 0 };
			addr.sun_family = AF_UNIX;
			memcpy(addr.sun_path, ctx->socket_path, strlen(ctx->socket_path) + 1U);

			if ((bind(ctx->listen_fd, (const struct sockaddr*)&addr, sizeof(addr)) == 0) &&
				(listen(ctx->listen_fd, 1) == 0) &&
				(pthread_create(&ctx->thread, nullptr, mockDaemonThreadMain, ctx) == 0)) {
				ctx->started = true;
				output = true;
			}
		}

		if (!output) {
			if (ctx->listen_fd >= 0) {
				close(ctx->listen_fd);
				ctx->listen_fd = -1;
			}
			if (ctx->socket_path[0] != '\0') {
				unlink(ctx->socket_path);
			}
		}
	}

	return output;
}

static void mockDaemonStop(MockDaemonCtxPtr ctx) {
	if (ctx != nullptr) {
		if (ctx->started) {
			pthread_join(ctx->thread, nullptr);
			ctx->started = false;
		}
		if (ctx->listen_fd >= 0) {
			close(ctx->listen_fd);
			ctx->listen_fd = -1;
		}
		if (ctx->socket_path[0] != '\0') {
			unlink(ctx->socket_path);
		}
	}
}

#pragma endregion

#pragma region Client unit tests

static void testClientApiAndInvalidArgs(void** state) {
	(void)state;

	MycelClientPtr client = nullptr;
	MycelNodeStatus status = { 0 };
	MycelPeerInfo peers[2] = { 0 };
	MycelPublicPeerId dest = { 0 };
	MycelIncomingMsg msg = { 0 };
	size_t count = 0U;
	const uint8_t payload[4] = { 1U, 2U, 3U, 4U };

	assert_int_equal((uintmax_t)mycelApiVersion(), (uintmax_t)0x000400U);
	assert_string_equal(mycelErrStr(MYCEL_OK), "Success");
	assert_string_equal(mycelErrStr(MYCEL_ERR_PEER_NOT_FOUND), "Peer not found");
	assert_string_equal(mycelErrStr((MycelErr)-99), "Unknown error");

	assert_int_equal((int)mycelClientConnect(nullptr, "/tmp/any.sock"), (int)MYCEL_ERR_INVALID_ARG);
	assert_int_equal((int)mycelClientConnect(&client, ""), (int)MYCEL_ERR_INVALID_ARG);
	assert_null(client);

	assert_int_equal((int)mycelClientConnect(&client, "/tmp/mycel_nonexistent_socket_99999.sock"), (int)MYCEL_ERR_IO);
	assert_null(client);

	assert_int_equal(mycelClientGetFd(nullptr), -1);
	mycelClientDisconnect(nullptr);

	assert_int_equal((int)mycelClientGetStatus(nullptr, &status), (int)MYCEL_ERR_INVALID_ARG);
	assert_int_equal((int)mycelClientListPeers(nullptr, peers, 2U, &count), (int)MYCEL_ERR_INVALID_ARG);
	assert_int_equal((int)mycelClientBind(nullptr, 4200U), (int)MYCEL_ERR_INVALID_ARG);
	assert_int_equal((int)mycelClientUnbind(nullptr, 4200U), (int)MYCEL_ERR_INVALID_ARG);
	assert_int_equal((int)mycelClientSend(nullptr, &dest, 0U, 4200U, payload, sizeof(payload)), (int)MYCEL_ERR_INVALID_ARG);
	assert_int_equal((int)mycelClientRecv(nullptr, &msg, 0), (int)MYCEL_ERR_INVALID_ARG);
}

static void testClientConnectDenied(void** state) {
	(void)state;

	MockDaemonCtx daemon = { 0 };
	MycelClientPtr client = nullptr;

	assert_true(mockDaemonStart(&daemon, MOCK_MODE_DENY_HELLO));
	assert_int_equal((int)mycelClientConnect(&client, daemon.socket_path), (int)MYCEL_ERR_DENIED);
	assert_null(client);
	mockDaemonStop(&daemon);
}

static void testClientRpcStatusPeersAndSend(void** state) {
	(void)state;

	MockDaemonCtx daemon = { 0 };
	MycelClientPtr client = nullptr;
	MycelNodeStatus status = { 0 };
	MycelPeerInfo peers[2] = { 0 };
	MycelPublicPeerId known_dest = { 0 };
	MycelPublicPeerId unknown_dest = { 0 };
	size_t count = 0U;
	uint8_t expected_self[MYCEL_PUBLIC_PEER_ID_SIZE] = { 0 };
	const uint8_t payload[5] = { 'h', 'e', 'l', 'l', 'o' };

	memset(expected_self, 0x44U, sizeof(expected_self));
	memset(known_dest.bytes, 0xAAU, sizeof(known_dest.bytes));
	memset(unknown_dest.bytes, 0xBBU, sizeof(unknown_dest.bytes));

	assert_true(mockDaemonStart(&daemon, MOCK_MODE_RPC_STANDARD));
	assert_int_equal((int)mycelClientConnect(&client, daemon.socket_path), (int)MYCEL_OK);
	assert_non_null(client);
	assert_true(mycelClientGetFd(client) >= 0);

	assert_int_equal((int)mycelClientGetStatus(client, &status), (int)MYCEL_OK);
	assert_memory_equal(status.self_id.bytes, expected_self, sizeof(expected_self));
	assert_int_equal((int)status.state, (int)MYCEL_STATE_RUNNING);
	assert_int_equal((uintmax_t)status.active_peers, (uintmax_t)2U);
	assert_int_equal((uintmax_t)status.known_routes, (uintmax_t)16U);
	assert_int_equal((uintmax_t)status.rx_bytes, (uintmax_t)4096ULL);
	assert_int_equal((uintmax_t)status.tx_bytes, (uintmax_t)8192ULL);

	assert_int_equal((int)mycelClientListPeers(client, peers, 1U, &count), (int)MYCEL_ERR_MSG_TOO_LARGE);
	assert_int_equal((uintmax_t)count, (uintmax_t)2U);

	assert_int_equal((int)mycelClientListPeers(client, peers, 2U, &count), (int)MYCEL_OK);
	assert_int_equal((uintmax_t)count, (uintmax_t)2U);
	assert_int_equal((int)peers[0].transport, (int)MYCEL_TRANSPORT_UDP);
	assert_int_equal((uintmax_t)peers[0].rtt_ms, (uintmax_t)12U);
	assert_string_equal(peers[0].endpoint, "udp://192.0.2.10:7777");
	assert_int_equal((int)peers[1].transport, (int)MYCEL_TRANSPORT_ETHERNET_L2);
	assert_string_equal(peers[1].endpoint, "eth0://02:00:00:00:00:02");

	assert_int_equal((int)mycelClientBind(client, (uint32_t)MYCEL_PORT_NONE), (int)MYCEL_ERR_INVALID_ARG);
	assert_int_equal((int)mycelClientBind(client, 4200U), (int)MYCEL_OK);
	assert_int_equal((int)mycelClientBind(client, 9999U), (int)MYCEL_ERR_DENIED);
	assert_int_equal((int)mycelClientUnbind(client, (uint32_t)MYCEL_PORT_NONE), (int)MYCEL_ERR_INVALID_ARG);
	assert_int_equal((int)mycelClientUnbind(client, 4200U), (int)MYCEL_OK);

	assert_int_equal(
		(int)mycelClientSend(client, &known_dest, 1000U, (uint32_t)MYCEL_PORT_NONE, payload, sizeof(payload)),
		(int)MYCEL_ERR_INVALID_ARG
	);
	assert_int_equal(
		(int)mycelClientSend(client, &known_dest, 1000U, 4200U, payload, (size_t)MYCEL_CLIENT_MAX_PAYLOAD_SIZE + 1U),
		(int)MYCEL_ERR_MSG_TOO_LARGE
	);
	assert_int_equal((int)mycelClientSend(client, &known_dest, 1000U, 4200U, payload, sizeof(payload)), (int)MYCEL_OK);
	assert_int_equal((int)mycelClientSend(client, &unknown_dest, 1000U, 4200U, payload, sizeof(payload)), (int)MYCEL_ERR_PEER_NOT_FOUND);

	mycelClientDisconnect(client);
	mockDaemonStop(&daemon);
}

static void testClientRecvTimeoutAndInterleavedEvents(void** state) {
	(void)state;

	MockDaemonCtx daemon = { 0 };
	MycelClientPtr client = nullptr;
	MycelNodeStatus status = { 0 };
	MycelIncomingMsg msg = { 0 };
	MycelPublicPeerId dest = { 0 };
	uint8_t expected_sender_1[MYCEL_PUBLIC_PEER_ID_SIZE] = { 0 };
	uint8_t expected_sender_2[MYCEL_PUBLIC_PEER_ID_SIZE] = { 0 };
	const uint8_t req_data[3] = { 'p', 'i', 'n' };

	memset(expected_sender_1, 0x55U, sizeof(expected_sender_1));
	memset(expected_sender_2, 0x66U, sizeof(expected_sender_2));

	assert_true(mockDaemonStart(&daemon, MOCK_MODE_INTERLEAVED_EVENTS));
	assert_int_equal((int)mycelClientConnect(&client, daemon.socket_path), (int)MYCEL_OK);

	assert_int_equal((int)mycelClientRecv(client, &msg, 30), (int)MYCEL_ERR_TIMEOUT);

	assert_int_equal((int)mycelClientGetStatus(client, &status), (int)MYCEL_OK);
	assert_int_equal((int)status.state, (int)MYCEL_STATE_DEGRADED);

	assert_int_equal((int)mycelClientRecv(client, &msg, 0), (int)MYCEL_OK);
	assert_memory_equal(msg.sender_id.bytes, expected_sender_1, sizeof(expected_sender_1));
	assert_int_equal((uintmax_t)msg.src_port, (uintmax_t)1000U);
	assert_int_equal((uintmax_t)msg.dst_port, (uintmax_t)4200U);
	assert_int_equal((uintmax_t)msg.timestamp_ms, (uintmax_t)1798760580123ULL);
	assert_int_equal((uintmax_t)msg.payload_len, (uintmax_t)10U);
	assert_memory_equal(msg.payload, "queued-msg", 10U);

	assert_int_equal((int)mycelClientSend(client, &dest, 1000U, 4200U, req_data, sizeof(req_data)), (int)MYCEL_OK);
	assert_int_equal((int)mycelClientRecv(client, &msg, 500), (int)MYCEL_OK);
	assert_memory_equal(msg.sender_id.bytes, expected_sender_2, sizeof(expected_sender_2));
	assert_int_equal((uintmax_t)msg.src_port, (uintmax_t)2000U);
	assert_int_equal((uintmax_t)msg.dst_port, (uintmax_t)4200U);
	assert_int_equal((uintmax_t)msg.timestamp_ms, (uintmax_t)1798760580456ULL);
	assert_int_equal((uintmax_t)msg.payload_len, (uintmax_t)10U);
	assert_memory_equal(msg.payload, "direct-msg", 10U);

	mycelClientDisconnect(client);
	mockDaemonStop(&daemon);
}

#pragma endregion

int main(void) {
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(testClientApiAndInvalidArgs),
		cmocka_unit_test(testClientConnectDenied),
		cmocka_unit_test(testClientRpcStatusPeersAndSend),
		cmocka_unit_test(testClientRecvTimeoutAndInterleavedEvents),
	};

	return cmocka_run_group_tests(tests, nullptr, nullptr);
}