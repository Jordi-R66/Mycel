#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "daemon/loop.h"

#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#pragma region Internal constants and helpers

typedef enum mycel_epoll_tag_kind : uint8_t {
	MYCEL_TAG_IPC_LISTEN = 1U,
	MYCEL_TAG_TIMER = 2U,
	MYCEL_TAG_SIGNAL = 3U,
	MYCEL_TAG_IFACE = 4U,
	MYCEL_TAG_IPC_CLIENT = 5U,
	MYCEL_TAG_TAP = 6U
} MycelEpollTagKind;

static inline uint64_t mycelDaemonMakeTag(MycelEpollTagKind kind, uint32_t id) {
	return (((uint64_t)kind) << 56U) | (uint64_t)id;
}

static inline MycelEpollTagKind mycelDaemonTagKind(uint64_t tag) {
	return (MycelEpollTagKind)(tag >> 56U);
}

static inline uint32_t mycelDaemonTagId(uint64_t tag) {
	return (uint32_t)(tag & 0x00FFFFFFFFFFFFFFULL);
}

static uint64_t mycelDaemonNowMs(void) {
	struct timespec ts = {};
	uint64_t now_ms = 0ULL;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
		now_ms = ((uint64_t)ts.tv_sec * 1000ULL) + ((uint64_t)ts.tv_nsec / 1000000ULL);
	}

	return now_ms;
}

static int8_t mycelDaemonMapNodeErr(MycelNodeErr err) {
	int8_t mapped = (int8_t)MYCEL_ERR_INTERNAL;

	switch (err) {
	case MYCEL_NODE_OK:
		mapped = (int8_t)MYCEL_OK;
		break;
	case MYCEL_NODE_ERR_NULL:
	case MYCEL_NODE_ERR_INVALID_ARG:
	case MYCEL_NODE_ERR_SELF_PEER:
		mapped = (int8_t)MYCEL_ERR_INVALID_ARG;
		break;
	case MYCEL_NODE_ERR_NOMEM:
		mapped = (int8_t)MYCEL_ERR_NOMEM;
		break;
	case MYCEL_NODE_ERR_NO_ROUTE:
		mapped = (int8_t)MYCEL_ERR_PEER_NOT_FOUND;
		break;
	case MYCEL_NODE_ERR_MSG_TOO_LARGE:
		mapped = (int8_t)MYCEL_ERR_MSG_TOO_LARGE;
		break;
	case MYCEL_NODE_ERR_CRYPTO:
		mapped = (int8_t)MYCEL_ERR_CRYPTO;
		break;
	case MYCEL_NODE_ERR_TRANSPORT:
	case MYCEL_NODE_ERR_WOULD_BLOCK:
		mapped = (int8_t)MYCEL_ERR_IO;
		break;
	default:
		break;
	}

	return mapped;
}

static bool mycelDaemonResolvePeerByIpv6(
	const MycelNode* node,
	const uint8_t ipv6[MYCEL_TAP_IPV6_SIZE],
	MycelPeerIdPtr out_peer_id
) {
	bool found = false;

	if ((node != nullptr) && (ipv6 != nullptr) && (out_peer_id != nullptr) && (ipv6[0] == 0xFDU)) {
		memset(out_peer_id, 0, sizeof(*out_peer_id));

		if (node->sessions.sessions != nullptr) {
			for (size_t i = 0U; (i < node->sessions.max_sessions) && (!found); i++) {
				const MycelSession* sess = &node->sessions.sessions[i];
				if ((sess->state == MYCEL_SESSION_ESTABLISHED) &&
					(memcmp(sess->remote_peer_id.bytes, &ipv6[1], (size_t)MYCEL_TAP_IPV6_SIZE - 1U) == 0)) {
					*out_peer_id = sess->remote_peer_id;
					found = true;
				}
			}
		}

		if ((!found) && (node->e2e_sessions.sessions != nullptr)) {
			for (size_t i = 0U; (i < node->e2e_sessions.max_sessions) && (!found); i++) {
				const MycelSession* sess = &node->e2e_sessions.sessions[i];
				if ((sess->state == MYCEL_SESSION_ESTABLISHED) &&
					(memcmp(sess->remote_peer_id.bytes, &ipv6[1], (size_t)MYCEL_TAP_IPV6_SIZE - 1U) == 0)) {
					*out_peer_id = sess->remote_peer_id;
					found = true;
				}
			}
		}
	}

	return found;
}

static void mycelDaemonHandleTapRead(MycelDaemonLoopPtr loop, uint64_t now_ms) {
	if ((loop != nullptr) && loop->tap.is_open) {
		uint8_t frame_buf[MYCEL_TAP_MAX_FRAME_SIZE] = {};
		bool stop = false;
		size_t processed = 0U;

		while ((!stop) && (processed < (size_t)MYCEL_NODE_MAX_POLL_BATCH)) {
			size_t frame_len = 0U;
			const MycelTapErr t_err = mycelTapReadFrame(&loop->tap, frame_buf, sizeof(frame_buf), &frame_len);

			if (t_err == MYCEL_TAP_OK) {
				processed++;

				if (frame_len >= (size_t)MYCEL_TAP_ETH_HDR_SIZE) {
					const uint16_t ethertype = (uint16_t)(((uint16_t)frame_buf[12] << 8U) | (uint16_t)frame_buf[13]);
					const uint8_t* payload = frame_buf + (size_t)MYCEL_TAP_ETH_HDR_SIZE;
					const size_t payload_len = frame_len - (size_t)MYCEL_TAP_ETH_HDR_SIZE;

					if ((ethertype == (uint16_t)MYCEL_TAP_ETHERTYPE_IPV6) &&
						(payload_len >= 40U) &&
						((payload[0] >> 4U) == 6U)) {
						MycelPeerId dest_id = {};
						if (mycelDaemonResolvePeerByIpv6(loop->node, &payload[24], &dest_id)) {
							const size_t app_len = (size_t)MYCEL_DAEMON_APP_HEADER_SIZE + payload_len;
							uint8_t* app_buf = (uint8_t*)malloc(app_len);

							if (app_buf != nullptr) {
								MycelWireWriter w = {};
								if ((mycelWireWriterInit(&w, app_buf, app_len) == MYCEL_WIRE_OK) &&
									(mycelWireWriteU32(&w, (uint32_t)MYCEL_PORT_TUN_IPV6) == MYCEL_WIRE_OK) &&
									(mycelWireWriteU32(&w, (uint32_t)MYCEL_PORT_TUN_IPV6) == MYCEL_WIRE_OK) &&
									(mycelWireWriteBytes(&w, payload, payload_len) == MYCEL_WIRE_OK)) {
									(void)mycelNodeSendData(loop->node, &dest_id, app_buf, mycelWireWriterLen(&w), now_ms);
								}
								free(app_buf);
							}
						}
					}
				}
			} else {
				stop = true;
			}
		}
	}
}

static bool mycelDaemonClientHasPort(const MycelIpcClient* client, uint32_t port) {
	bool found = false;

	if ((client != nullptr) && (port != (uint32_t)MYCEL_PORT_NONE)) {
		for (size_t i = 0U; (i < client->bound_port_count) && (!found); i++) {
			if (client->bound_ports[i] == port) {
				found = true;
			}
		}
	}

	return found;
}

static MycelErr mycelDaemonClientBindPort(MycelDaemonLoopPtr loop, size_t idx, uint32_t port) {
	MycelErr output = MYCEL_ERR_INVALID_ARG;

	if ((loop != nullptr) && (idx < (size_t)MYCEL_DAEMON_MAX_IPC_CLIENTS) && (port != (uint32_t)MYCEL_PORT_NONE)) {
		MycelIpcClientPtr client = &loop->clients[idx];

		if (mycelDaemonClientHasPort(client, port)) {
			output = MYCEL_OK;
		} else {
			bool taken_by_other = false;

			for (size_t i = 0U; (i < (size_t)MYCEL_DAEMON_MAX_IPC_CLIENTS) && (!taken_by_other); i++) {
				if ((i != idx) && loop->clients[i].active && mycelDaemonClientHasPort(&loop->clients[i], port)) {
					taken_by_other = true;
				}
			}

			if (taken_by_other) {
				output = MYCEL_ERR_DENIED;
			} else if (client->bound_port_count >= (size_t)MYCEL_DAEMON_MAX_BOUND_PORTS) {
				output = MYCEL_ERR_NOMEM;
			} else {
				client->bound_ports[client->bound_port_count] = port;
				client->bound_port_count++;
				output = MYCEL_OK;
			}
		}
	}

	return output;
}

static MycelErr mycelDaemonClientUnbindPort(MycelDaemonLoopPtr loop, size_t idx, uint32_t port) {
	MycelErr output = MYCEL_ERR_INVALID_ARG;

	if ((loop != nullptr) && (idx < (size_t)MYCEL_DAEMON_MAX_IPC_CLIENTS) && (port != (uint32_t)MYCEL_PORT_NONE)) {
		MycelIpcClientPtr client = &loop->clients[idx];
		bool removed = false;

		for (size_t i = 0U; (i < client->bound_port_count) && (!removed); i++) {
			if (client->bound_ports[i] == port) {
				client->bound_ports[i] = client->bound_ports[client->bound_port_count - 1U];
				client->bound_ports[client->bound_port_count - 1U] = 0U;
				client->bound_port_count--;
				removed = true;
				output = MYCEL_OK;
			}
		}
	}

	return output;
}

static void mycelDaemonClientClose(MycelDaemonLoopPtr loop, size_t idx) {
	if ((loop != nullptr) && (idx < (size_t)MYCEL_DAEMON_MAX_IPC_CLIENTS)) {
		MycelIpcClientPtr client = &loop->clients[idx];
		if (loop->speedtest_pending && (loop->speedtest_client_idx == idx)) {
			loop->speedtest_pending = false;
		}
		if (client->fd >= 0) {
			if (loop->epoll_fd >= 0) {
				(void)epoll_ctl(loop->epoll_fd, EPOLL_CTL_DEL, client->fd, nullptr);
			}
			close(client->fd);
			client->fd = -1;
		}
		free(client->rx_buf);
		free(client->tx_buf);
		memset(client, 0, sizeof(*client));
		client->fd = -1;
	}
}

static void mycelDaemonClientUpdateEpoll(MycelDaemonLoopPtr loop, size_t idx) {
	if ((loop != nullptr) && (idx < (size_t)MYCEL_DAEMON_MAX_IPC_CLIENTS)) {
		MycelIpcClientPtr client = &loop->clients[idx];
		if (client->active && (client->fd >= 0) && (loop->epoll_fd >= 0)) {
			struct epoll_event ev = {};
			ev.data.u64 = mycelDaemonMakeTag(MYCEL_TAG_IPC_CLIENT, (uint32_t)idx);
			ev.events = EPOLLIN | EPOLLRDHUP;
			if (client->tx_off < client->tx_len) {
				ev.events |= EPOLLOUT;
			}
			(void)epoll_ctl(loop->epoll_fd, EPOLL_CTL_MOD, client->fd, &ev);
		}
	}
}

static bool mycelDaemonClientFlushTx(MycelDaemonLoopPtr loop, size_t idx) {
	bool alive = false;

	if ((loop != nullptr) && (idx < (size_t)MYCEL_DAEMON_MAX_IPC_CLIENTS)) {
		MycelIpcClientPtr client = &loop->clients[idx];
		alive = client->active && (client->fd >= 0);
		bool blocked = false;

		while (alive && (!blocked) && (client->tx_off < client->tx_len)) {
			const ssize_t rc = send(
				client->fd,
				client->tx_buf + client->tx_off,
				client->tx_len - client->tx_off,
				MSG_NOSIGNAL
			);

			if (rc > 0) {
				client->tx_off += (size_t)rc;
			} else if (rc == 0) {
				mycelDaemonClientClose(loop, idx);
				alive = false;
			} else if (errno != EINTR) {
				if ((errno == EAGAIN) || (errno == EWOULDBLOCK)) {
					blocked = true;
				} else {
					mycelDaemonClientClose(loop, idx);
					alive = false;
				}
			}
		}

		if (alive) {
			if (client->tx_off == client->tx_len) {
				client->tx_off = 0U;
				client->tx_len = 0U;
			}
			mycelDaemonClientUpdateEpoll(loop, idx);
		}
	}

	return alive;
}

static bool mycelDaemonClientQueueMsg(
	MycelDaemonLoopPtr loop,
	size_t idx,
	MycelIpcOp op,
	int8_t status,
	const uint8_t* payload,
	size_t payload_len
) {
	bool queued = false;

	if ((loop != nullptr) && (idx < (size_t)MYCEL_DAEMON_MAX_IPC_CLIENTS) &&
		((payload_len == 0U) || (payload != nullptr)) &&
		(payload_len <= (size_t)MYCEL_IPC_MAX_PAYLOAD_SIZE)) {
		MycelIpcClientPtr client = &loop->clients[idx];

		if (client->active && (client->fd >= 0)) {
			if (client->tx_off > 0U) {
				const size_t rem = client->tx_len - client->tx_off;
				if (rem > 0U) {
					memmove(client->tx_buf, client->tx_buf + client->tx_off, rem);
				}
				client->tx_len = rem;
				client->tx_off = 0U;
			}

			const size_t frame_len = (size_t)MYCEL_IPC_HEADER_SIZE + payload_len;

			if ((client->tx_len + frame_len) <= client->tx_cap) {
				const MycelIpcHeader hdr = {
					.magic = (uint8_t)MYCEL_IPC_MAGIC,
					.version = (uint8_t)MYCEL_IPC_VERSION,
					.op = op,
					.status = status,
					.payload_len = (uint32_t)payload_len
				};
				MycelWireWriter w = {};

				if ((mycelWireWriterInit(&w, client->tx_buf + client->tx_len, (size_t)MYCEL_IPC_HEADER_SIZE) == MYCEL_WIRE_OK) &&
					(mycelIpcHeaderEncode(&w, &hdr) == MYCEL_IPC_OK)) {
					if (payload_len > 0U) {
						memcpy(client->tx_buf + client->tx_len + (size_t)MYCEL_IPC_HEADER_SIZE, payload, payload_len);
					}
					client->tx_len += frame_len;
					queued = mycelDaemonClientFlushTx(loop, idx);
				}
			}
		}
	}

	return queued;
}

static void mycelDaemonAcceptIpcClients(MycelDaemonLoopPtr loop) {
	if ((loop != nullptr) && (loop->ipc_listen_fd >= 0)) {
		bool done = false;

		while (!done) {
			const int client_fd = accept4(loop->ipc_listen_fd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);

			if (client_fd >= 0) {
				bool has_slot = false;
				size_t slot_idx = 0U;

				for (size_t i = 0U; (i < (size_t)MYCEL_DAEMON_MAX_IPC_CLIENTS) && (!has_slot); i++) {
					if (!loop->clients[i].active) {
						slot_idx = i;
						has_slot = true;
					}
				}

				if (has_slot) {
					const size_t buf_cap = (size_t)MYCEL_DAEMON_IPC_BUF_SIZE;
					uint8_t* rx_buf = (uint8_t*)malloc(buf_cap);
					uint8_t* tx_buf = (uint8_t*)malloc(buf_cap * 2U);
					struct epoll_event ev = {};
					ev.events = EPOLLIN | EPOLLRDHUP;
					ev.data.u64 = mycelDaemonMakeTag(MYCEL_TAG_IPC_CLIENT, (uint32_t)slot_idx);

					if ((rx_buf != nullptr) && (tx_buf != nullptr) &&
						(epoll_ctl(loop->epoll_fd, EPOLL_CTL_ADD, client_fd, &ev) == 0)) {
						MycelIpcClientPtr c = &loop->clients[slot_idx];
						memset(c, 0, sizeof(*c));
						c->fd = client_fd;
						c->active = true;
						c->rx_buf = rx_buf;
						c->rx_cap = buf_cap;
						c->tx_buf = tx_buf;
						c->tx_cap = buf_cap * 2U;
					} else {
						free(rx_buf);
						free(tx_buf);
						close(client_fd);
					}
				} else {
					close(client_fd);
				}
			} else if (errno != EINTR) {
				done = true;
			}
		}
	}
}

static bool mycelDaemonDispatchIpcRequest(
	MycelDaemonLoopPtr loop,
	size_t idx,
	const MycelIpcHeader* hdr,
	const uint8_t* payload,
	uint64_t now_ms
) {
	bool keep_alive = false;

	if ((loop != nullptr) && (hdr != nullptr) && (idx < (size_t)MYCEL_DAEMON_MAX_IPC_CLIENTS)) {
		MycelIpcClientPtr client = &loop->clients[idx];

		switch (hdr->op) {
		case MYCEL_IPC_OP_HELLO_REQ: {
			if (hdr->payload_len == 0U) {
				client->handshake_done = true;
				keep_alive = mycelDaemonClientQueueMsg(loop, idx, MYCEL_IPC_OP_HELLO_RESP, (int8_t)MYCEL_OK, nullptr, 0U);
			}
			break;
		}
		case MYCEL_IPC_OP_STATUS_REQ: {
			if (client->handshake_done && (hdr->payload_len == 0U)) {
				MycelNodeStatus st = {};
				uint8_t out_buf[128] = {};
				MycelWireWriter w = {};
				const MycelNodeErr n_err = mycelNodeGetStatus(loop->node, &st);

				if ((n_err == MYCEL_NODE_OK) &&
					(mycelWireWriterInit(&w, out_buf, sizeof(out_buf)) == MYCEL_WIRE_OK) &&
					(mycelIpcEncodeNodeStatus(&w, &st) == MYCEL_IPC_OK)) {
					keep_alive = mycelDaemonClientQueueMsg(
						loop,
						idx,
						MYCEL_IPC_OP_STATUS_RESP,
						(int8_t)MYCEL_OK,
						out_buf,
						mycelWireWriterLen(&w)
					);
				} else {
					keep_alive = mycelDaemonClientQueueMsg(
						loop,
						idx,
						MYCEL_IPC_OP_STATUS_RESP,
						mycelDaemonMapNodeErr(n_err),
						nullptr,
						0U
					);
				}
			}
			break;
		}
		case MYCEL_IPC_OP_PEERS_REQ: {
			if (client->handshake_done && (hdr->payload_len == 0U)) {
				MycelPeerInfo peers[MYCEL_DAEMON_IPC_MAX_PEERS_EXPORT] = {};
				size_t count = 0U;
				const MycelNodeErr n_err = mycelNodeExportPeers(
					loop->node,
					peers,
					(size_t)MYCEL_DAEMON_IPC_MAX_PEERS_EXPORT,
					&count
				);

				if (n_err == MYCEL_NODE_OK) {
					const size_t max_buf = 2U + (count * (size_t)MYCEL_PEER_INFO_SIZE) + 256U;
					uint8_t* out_buf = (uint8_t*)malloc(max_buf);
					MycelWireWriter w = {};

					if ((out_buf != nullptr) &&
						(mycelWireWriterInit(&w, out_buf, max_buf) == MYCEL_WIRE_OK) &&
						(mycelIpcEncodePeerList(&w, peers, (uint16_t)count) == MYCEL_IPC_OK)) {
						keep_alive = mycelDaemonClientQueueMsg(
							loop,
							idx,
							MYCEL_IPC_OP_PEERS_RESP,
							(int8_t)MYCEL_OK,
							out_buf,
							mycelWireWriterLen(&w)
						);
					} else {
						keep_alive = mycelDaemonClientQueueMsg(
							loop,
							idx,
							MYCEL_IPC_OP_PEERS_RESP,
							(int8_t)MYCEL_ERR_NOMEM,
							nullptr,
							0U
						);
					}
					free(out_buf);
				} else {
					keep_alive = mycelDaemonClientQueueMsg(
						loop,
						idx,
						MYCEL_IPC_OP_PEERS_RESP,
						mycelDaemonMapNodeErr(n_err),
						nullptr,
						0U
					);
				}
			}
			break;
		}
		case MYCEL_IPC_OP_BIND_REQ: {
			if (client->handshake_done && (payload != nullptr)) {
				MycelWireReader r = {};
				uint32_t port = 0U;
				int8_t status = (int8_t)MYCEL_ERR_INVALID_ARG;

				if ((mycelWireReaderInit(&r, payload, (size_t)hdr->payload_len) == MYCEL_WIRE_OK) &&
					(mycelIpcDecodePortReq(&r, &port) == MYCEL_IPC_OK)) {
					status = (int8_t)mycelDaemonClientBindPort(loop, idx, port);
				}

				keep_alive = mycelDaemonClientQueueMsg(
					loop,
					idx,
					MYCEL_IPC_OP_BIND_RESP,
					status,
					nullptr,
					0U
				);
			}
			break;
		}
		case MYCEL_IPC_OP_UNBIND_REQ: {
			if (client->handshake_done && (payload != nullptr)) {
				MycelWireReader r = {};
				uint32_t port = 0U;
				int8_t status = (int8_t)MYCEL_ERR_INVALID_ARG;

				if ((mycelWireReaderInit(&r, payload, (size_t)hdr->payload_len) == MYCEL_WIRE_OK) &&
					(mycelIpcDecodePortReq(&r, &port) == MYCEL_IPC_OK)) {
					status = (int8_t)mycelDaemonClientUnbindPort(loop, idx, port);
				}

				keep_alive = mycelDaemonClientQueueMsg(
					loop,
					idx,
					MYCEL_IPC_OP_UNBIND_RESP,
					status,
					nullptr,
					0U
				);
			}
			break;
		}
		case MYCEL_IPC_OP_SEND_REQ: {
			if (client->handshake_done && (payload != nullptr)) {
				MycelWireReader r = {};
				MycelPublicPeerId pub_dest = {};
				uint32_t src_port = 0U;
				uint32_t dst_port = 0U;
				const uint8_t* msg_ptr = nullptr;
				size_t msg_len = 0U;

				if ((mycelWireReaderInit(&r, payload, (size_t)hdr->payload_len) == MYCEL_WIRE_OK) &&
					(mycelIpcDecodeSendReq(&r, &pub_dest, &src_port, &dst_port, &msg_ptr, &msg_len) == MYCEL_IPC_OK) &&
					(dst_port != (uint32_t)MYCEL_PORT_NONE)) {
					const size_t app_frame_len = (size_t)MYCEL_DAEMON_APP_HEADER_SIZE + msg_len;
					uint8_t* app_buf = (uint8_t*)malloc(app_frame_len);
					int8_t status = (int8_t)MYCEL_ERR_NOMEM;

					if (app_buf != nullptr) {
						MycelWireWriter w = {};
						if ((mycelWireWriterInit(&w, app_buf, app_frame_len) == MYCEL_WIRE_OK) &&
							(mycelWireWriteU32(&w, src_port) == MYCEL_WIRE_OK) &&
							(mycelWireWriteU32(&w, dst_port) == MYCEL_WIRE_OK) &&
							((msg_len == 0U) || (mycelWireWriteBytes(&w, msg_ptr, msg_len) == MYCEL_WIRE_OK))) {
							MycelPeerId dest_id = {};
							memcpy(dest_id.bytes, pub_dest.bytes, (size_t)MYCEL_PEER_ID_SIZE);

							const MycelNodeErr n_err = mycelNodeSendData(
								loop->node,
								&dest_id,
								app_buf,
								mycelWireWriterLen(&w),
								now_ms
							);
							status = mycelDaemonMapNodeErr(n_err);

							if ((n_err == MYCEL_NODE_OK) && loop->tap.is_open) {
								uint8_t dst_mac[MYCEL_TAP_MAC_SIZE] = {};
								(void)mycelTapDeriveMac(&dest_id, dst_mac);
								(void)mycelTapWriteFrame(
									&loop->tap,
									dst_mac,
									loop->tap.local_mac,
									(uint16_t)MYCEL_TAP_ETHERTYPE_MYCEL,
									app_buf,
									mycelWireWriterLen(&w)
								);
							}
						} else {
							status = (int8_t)MYCEL_ERR_INTERNAL;
						}
						free(app_buf);
					}

					keep_alive = mycelDaemonClientQueueMsg(
						loop,
						idx,
						MYCEL_IPC_OP_SEND_RESP,
						status,
						nullptr,
						0U
					);
				} else {
					keep_alive = mycelDaemonClientQueueMsg(
						loop,
						idx,
						MYCEL_IPC_OP_SEND_RESP,
						(int8_t)MYCEL_ERR_INVALID_ARG,
						nullptr,
						0U
					);
				}
			}
			break;
		}
		case MYCEL_IPC_OP_SPEEDTEST_REQ: {
			if (client->handshake_done && (payload != nullptr)) {
				MycelWireReader r = {};
				MycelPublicPeerId pub_dest = {};
				uint32_t duration_ms = 0U;
				uint64_t max_bytes = 0ULL;

				if (loop->speedtest_pending) {
					keep_alive = mycelDaemonClientQueueMsg(
						loop,
						idx,
						MYCEL_IPC_OP_SPEEDTEST_RESP,
						(int8_t)MYCEL_ERR_DENIED,
						nullptr,
						0U
					);
				} else if ((mycelWireReaderInit(&r, payload, (size_t)hdr->payload_len) == MYCEL_WIRE_OK) &&
					(mycelIpcDecodeSpeedtestReq(&r, &pub_dest, &duration_ms, &max_bytes) == MYCEL_IPC_OK) &&
					(duration_ms > 0U) &&
					(max_bytes > 0ULL)) {
					MycelPeerId dest_id = {};
					memcpy(dest_id.bytes, pub_dest.bytes, (size_t)MYCEL_PEER_ID_SIZE);

					loop->next_speedtest_id++;
					if (loop->next_speedtest_id == 0U) {
						loop->next_speedtest_id = 1U;
					}

					const MycelDiagReq req = {
						.test_id = loop->next_speedtest_id,
						.direction = MYCEL_DIAG_DIR_TX,
						.duration_ms = duration_ms,
						.max_bytes = max_bytes
					};
					const MycelNodeErr n_err = mycelNodeSendDiagReq(loop->node, &dest_id, &req, now_ms);

					if (n_err == MYCEL_NODE_OK) {
						loop->speedtest_pending = true;
						loop->speedtest_client_idx = idx;
						loop->speedtest_id = req.test_id;
						loop->speedtest_peer = dest_id;
						loop->speedtest_deadline_ms = now_ms + (uint64_t)duration_ms + 2000ULL;

						uint8_t dummy_data[1024] = {};
						uint64_t sent_total = 0ULL;
						uint32_t seq = 0U;
						bool send_ok = true;

						while (send_ok && (sent_total < max_bytes) && (seq < 64U)) {
							const size_t chunk = ((max_bytes - sent_total) < sizeof(dummy_data))
								? (size_t)(max_bytes - sent_total)
								: sizeof(dummy_data);
							const MycelDiagDataHdr dh = {
								.test_id = req.test_id,
								.seq_num = seq,
								.sent_ms = now_ms
							};
							if (mycelNodeSendDiagData(loop->node, &dest_id, &dh, dummy_data, chunk, now_ms) == MYCEL_NODE_OK) {
								sent_total += (uint64_t)chunk;
								seq++;
							} else {
								send_ok = false;
							}
						}
						keep_alive = true;
					} else {
						keep_alive = mycelDaemonClientQueueMsg(
							loop,
							idx,
							MYCEL_IPC_OP_SPEEDTEST_RESP,
							mycelDaemonMapNodeErr(n_err),
							nullptr,
							0U
						);
					}
				} else {
					keep_alive = mycelDaemonClientQueueMsg(
						loop,
						idx,
						MYCEL_IPC_OP_SPEEDTEST_RESP,
						(int8_t)MYCEL_ERR_INVALID_ARG,
						nullptr,
						0U
					);
				}
			}
			break;
		}
		default:
			break;
		}
	}

	return keep_alive;
}

static void mycelDaemonHandleIpcClientRead(MycelDaemonLoopPtr loop, size_t idx, uint64_t now_ms) {
	if ((loop != nullptr) && (idx < (size_t)MYCEL_DAEMON_MAX_IPC_CLIENTS)) {
		MycelIpcClientPtr client = &loop->clients[idx];
		bool alive = client->active && (client->fd >= 0);
		bool read_done = !alive;

		while (alive && (!read_done) && (client->rx_len < client->rx_cap)) {
			const ssize_t rc = recv(
				client->fd,
				client->rx_buf + client->rx_len,
				client->rx_cap - client->rx_len,
				0
			);

			if (rc > 0) {
				client->rx_len += (size_t)rc;
			} else if (rc == 0) {
				mycelDaemonClientClose(loop, idx);
				alive = false;
			} else if (errno != EINTR) {
				if ((errno == EAGAIN) || (errno == EWOULDBLOCK)) {
					read_done = true;
				} else {
					mycelDaemonClientClose(loop, idx);
					alive = false;
				}
			}
		}

		bool parse_done = !alive;

		while (alive && (!parse_done) && (client->rx_len >= (size_t)MYCEL_IPC_HEADER_SIZE)) {
			MycelWireReader r = {};
			MycelIpcHeader hdr = {};

			if ((mycelWireReaderInit(&r, client->rx_buf, (size_t)MYCEL_IPC_HEADER_SIZE) == MYCEL_WIRE_OK) &&
				(mycelIpcHeaderDecode(&r, &hdr) == MYCEL_IPC_OK)) {
				const size_t total_len = (size_t)MYCEL_IPC_HEADER_SIZE + (size_t)hdr.payload_len;

				if (client->rx_len >= total_len) {
					const uint8_t* payload = (hdr.payload_len > 0U)
						? (client->rx_buf + (size_t)MYCEL_IPC_HEADER_SIZE)
						: nullptr;
					const bool ok = mycelDaemonDispatchIpcRequest(loop, idx, &hdr, payload, now_ms);

					if (ok && client->active) {
						const size_t rem = client->rx_len - total_len;
						if (rem > 0U) {
							memmove(client->rx_buf, client->rx_buf + total_len, rem);
						}
						client->rx_len = rem;
					} else {
						mycelDaemonClientClose(loop, idx);
						alive = false;
					}
				} else {
					parse_done = true;
				}
			} else {
				mycelDaemonClientClose(loop, idx);
				alive = false;
			}
		}
	}
}

#pragma endregion

#pragma region Daemon loop API

MycelDaemonErr mycelDaemonLoopInit(
	MycelDaemonLoopPtr loop,
	MycelNodePtr node,
	const char* ipc_socket_path,
	uint32_t tick_interval_ms,
	bool enable_signalfd
) {
	MycelDaemonErr output = MYCEL_DAEMON_ERR_NULL;

	if ((loop != nullptr) && (node != nullptr) && (ipc_socket_path != nullptr)) {
		memset(loop, 0, sizeof(*loop));
		loop->epoll_fd = -1;
		loop->ipc_listen_fd = -1;
		loop->timer_fd = -1;
		loop->signal_fd = -1;
		loop->tap.fd = -1;
		for (size_t i = 0U; i < (size_t)MYCEL_DAEMON_MAX_IPC_CLIENTS; i++) {
			loop->clients[i].fd = -1;
		}

		const size_t path_len = strlen(ipc_socket_path);
		output = ((path_len > 0U) && (path_len < (size_t)MYCEL_DAEMON_IPC_PATH_MAX))
			? MYCEL_DAEMON_OK
			: MYCEL_DAEMON_ERR_INVALID_ARG;

		if (output == MYCEL_DAEMON_OK) {
			loop->node = node;
			loop->tick_interval_ms = (tick_interval_ms > 0U)
				? tick_interval_ms
				: (uint32_t)MYCEL_DAEMON_DEFAULT_TICK_MS;
			memcpy(loop->ipc_socket_path, ipc_socket_path, path_len + 1U);

			loop->epoll_fd = epoll_create1(EPOLL_CLOEXEC);
			output = (loop->epoll_fd >= 0) ? MYCEL_DAEMON_OK : MYCEL_DAEMON_ERR_IO;
		}

		if (output == MYCEL_DAEMON_OK) {
			loop->ipc_listen_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
			output = (loop->ipc_listen_fd >= 0) ? MYCEL_DAEMON_OK : MYCEL_DAEMON_ERR_IO;
		}

		if (output == MYCEL_DAEMON_OK) {
			struct sockaddr_un addr = {};
			addr.sun_family = AF_UNIX;
			memcpy(addr.sun_path, loop->ipc_socket_path, path_len + 1U);
			(void)unlink(loop->ipc_socket_path);

			const bool bound = (bind(loop->ipc_listen_fd, (const struct sockaddr*)&addr, (socklen_t)sizeof(addr)) == 0) &&
				(chmod(loop->ipc_socket_path, 0660) == 0) &&
				(listen(loop->ipc_listen_fd, (int)MYCEL_DAEMON_IPC_BACKLOG) == 0);
			output = bound ? MYCEL_DAEMON_OK : MYCEL_DAEMON_ERR_IO;
		}

		if (output == MYCEL_DAEMON_OK) {
			struct epoll_event ev = {};
			ev.events = EPOLLIN;
			ev.data.u64 = mycelDaemonMakeTag(MYCEL_TAG_IPC_LISTEN, 0U);
			output = (epoll_ctl(loop->epoll_fd, EPOLL_CTL_ADD, loop->ipc_listen_fd, &ev) == 0)
				? MYCEL_DAEMON_OK
				: MYCEL_DAEMON_ERR_IO;
		}

		if (output == MYCEL_DAEMON_OK) {
			loop->timer_fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
			output = (loop->timer_fd >= 0) ? MYCEL_DAEMON_OK : MYCEL_DAEMON_ERR_IO;
		}

		if (output == MYCEL_DAEMON_OK) {
			struct itimerspec its = {};
			its.it_interval.tv_sec = (time_t)(loop->tick_interval_ms / 1000U);
			its.it_interval.tv_nsec = (long)((loop->tick_interval_ms % 1000U) * 1000000U);
			its.it_value = its.it_interval;

			struct epoll_event ev = {};
			ev.events = EPOLLIN;
			ev.data.u64 = mycelDaemonMakeTag(MYCEL_TAG_TIMER, 0U);

			const bool timer_ok = (timerfd_settime(loop->timer_fd, 0, &its, nullptr) == 0) &&
				(epoll_ctl(loop->epoll_fd, EPOLL_CTL_ADD, loop->timer_fd, &ev) == 0);
			output = timer_ok ? MYCEL_DAEMON_OK : MYCEL_DAEMON_ERR_IO;
		}

		if ((output == MYCEL_DAEMON_OK) && enable_signalfd) {
			sigset_t mask = {};
			sigemptyset(&mask);
			sigaddset(&mask, SIGINT);
			sigaddset(&mask, SIGTERM);
			sigaddset(&mask, SIGHUP);

			if (sigprocmask(SIG_BLOCK, &mask, nullptr) == 0) {
				loop->signal_fd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
				if (loop->signal_fd >= 0) {
					struct epoll_event ev = {};
					ev.events = EPOLLIN;
					ev.data.u64 = mycelDaemonMakeTag(MYCEL_TAG_SIGNAL, 0U);
					output = (epoll_ctl(loop->epoll_fd, EPOLL_CTL_ADD, loop->signal_fd, &ev) == 0)
						? MYCEL_DAEMON_OK
						: MYCEL_DAEMON_ERR_IO;
				} else {
					output = MYCEL_DAEMON_ERR_IO;
				}
			} else {
				output = MYCEL_DAEMON_ERR_IO;
			}
		}

		if (output == MYCEL_DAEMON_OK) {
			for (size_t i = 0U; (i < (size_t)MYCEL_TRANSPORT_MAX_IFACES) && (output == MYCEL_DAEMON_OK); i++) {
				const MycelNetIface* iface = &node->transport.ifaces[i];
				if (iface->is_open) {
					output = mycelDaemonLoopAttachIface(loop, iface);
				}
			}
		}

		if (output == MYCEL_DAEMON_OK) {
			loop->initialized = true;
			loop->running = true;
		} else {
			mycelDaemonLoopDestroy(loop);
		}
	}

	return output;
}

void mycelDaemonLoopSetReloadHandler(MycelDaemonLoopPtr loop, MycelDaemonReloadFn fn, void* user_ctx) {
	if (loop != nullptr) {
		loop->on_reload = fn;
		loop->reload_ctx = user_ctx;
	}
}

MycelDaemonErr mycelDaemonLoopSetTickInterval(MycelDaemonLoopPtr loop, uint32_t tick_interval_ms) {
	MycelDaemonErr output = MYCEL_DAEMON_ERR_NULL;

	if (loop != nullptr) {
		if ((!loop->initialized) || (loop->timer_fd < 0)) {
			output = MYCEL_DAEMON_ERR_STATE;
		} else if ((tick_interval_ms == 0U) || (tick_interval_ms > 60000U)) {
			output = MYCEL_DAEMON_ERR_INVALID_ARG;
		} else {
			struct itimerspec its = {};
			its.it_interval.tv_sec = (time_t)(tick_interval_ms / 1000U);
			its.it_interval.tv_nsec = (long)((tick_interval_ms % 1000U) * 1000000U);
			its.it_value = its.it_interval;

			if (timerfd_settime(loop->timer_fd, 0, &its, nullptr) == 0) {
				loop->tick_interval_ms = tick_interval_ms;
				output = MYCEL_DAEMON_OK;
			} else {
				output = MYCEL_DAEMON_ERR_IO;
			}
		}
	}

	return output;
}

void mycelDaemonLoopDetachTap(MycelDaemonLoopPtr loop) {
	if ((loop != nullptr) && loop->tap.is_open) {
		if ((loop->epoll_fd >= 0) && (loop->tap.fd >= 0)) {
			(void)epoll_ctl(loop->epoll_fd, EPOLL_CTL_DEL, loop->tap.fd, nullptr);
		}
		mycelTapClose(&loop->tap);
	}
}

void mycelDaemonLoopDestroy(MycelDaemonLoopPtr loop) {
	if (loop != nullptr) {
		for (size_t i = 0U; i < (size_t)MYCEL_DAEMON_MAX_IPC_CLIENTS; i++) {
			if (loop->clients[i].active) {
				mycelDaemonClientClose(loop, i);
			}
		}
		if (loop->tap.is_open) {
			if ((loop->epoll_fd >= 0) && (loop->tap.fd >= 0)) {
				(void)epoll_ctl(loop->epoll_fd, EPOLL_CTL_DEL, loop->tap.fd, nullptr);
			}
			mycelTapClose(&loop->tap);
		}
		if (loop->signal_fd >= 0) {
			close(loop->signal_fd);
			loop->signal_fd = -1;
		}
		if (loop->timer_fd >= 0) {
			close(loop->timer_fd);
			loop->timer_fd = -1;
		}
		if (loop->ipc_listen_fd >= 0) {
			close(loop->ipc_listen_fd);
			loop->ipc_listen_fd = -1;
		}
		if (loop->epoll_fd >= 0) {
			close(loop->epoll_fd);
			loop->epoll_fd = -1;
		}
		if (loop->ipc_socket_path[0] != '\0') {
			(void)unlink(loop->ipc_socket_path);
		}
		memset(loop, 0, sizeof(*loop));
		loop->epoll_fd = -1;
		loop->ipc_listen_fd = -1;
		loop->timer_fd = -1;
		loop->signal_fd = -1;
		loop->tap.fd = -1;
		for (size_t i = 0U; i < (size_t)MYCEL_DAEMON_MAX_IPC_CLIENTS; i++) {
			loop->clients[i].fd = -1;
		}
	}
}

MycelDaemonErr mycelDaemonLoopAttachTap(MycelDaemonLoopPtr loop, const char* tap_name, uint32_t mtu) {
	MycelDaemonErr output = MYCEL_DAEMON_ERR_NULL;

	if (loop != nullptr) {
		output = (loop->initialized && (loop->epoll_fd >= 0) && (!loop->tap.is_open))
			? MYCEL_DAEMON_OK
			: MYCEL_DAEMON_ERR_STATE;

		if (output == MYCEL_DAEMON_OK) {
			const MycelTapErr t_err = mycelTapOpen(
				&loop->tap,
				tap_name,
				&loop->node->sessions.local_identity.peer_id,
				mtu
			);
			output = (t_err == MYCEL_TAP_OK) ? MYCEL_DAEMON_OK : MYCEL_DAEMON_ERR_IO;
		}

		if (output == MYCEL_DAEMON_OK) {
			struct epoll_event ev = {};
			ev.events = EPOLLIN;
			ev.data.u64 = mycelDaemonMakeTag(MYCEL_TAG_TAP, 0U);
			if (epoll_ctl(loop->epoll_fd, EPOLL_CTL_ADD, loop->tap.fd, &ev) != 0) {
				mycelTapClose(&loop->tap);
				output = MYCEL_DAEMON_ERR_IO;
			}
		}
	}

	return output;
}

MycelDaemonErr mycelDaemonLoopAttachIface(MycelDaemonLoopPtr loop, const MycelNetIface* iface) {
	MycelDaemonErr output = MYCEL_DAEMON_ERR_NULL;

	if ((loop != nullptr) && (iface != nullptr)) {
		output = ((loop->epoll_fd >= 0) && iface->is_open && (iface->fd >= 0))
			? MYCEL_DAEMON_OK
			: MYCEL_DAEMON_ERR_INVALID_ARG;

		if (output == MYCEL_DAEMON_OK) {
			struct epoll_event ev = {};
			ev.events = EPOLLIN;
			ev.data.u64 = mycelDaemonMakeTag(MYCEL_TAG_IFACE, (uint32_t)iface->iface_id);
			output = (epoll_ctl(loop->epoll_fd, EPOLL_CTL_ADD, iface->fd, &ev) == 0)
				? MYCEL_DAEMON_OK
				: MYCEL_DAEMON_ERR_IO;
		}
	}

	return output;
}

MycelDaemonErr mycelDaemonLoopDetachIface(MycelDaemonLoopPtr loop, const MycelNetIface* iface) {
	MycelDaemonErr output = MYCEL_DAEMON_ERR_NULL;

	if ((loop != nullptr) && (iface != nullptr)) {
		output = ((loop->epoll_fd >= 0) && (iface->fd >= 0))
			? MYCEL_DAEMON_OK
			: MYCEL_DAEMON_ERR_INVALID_ARG;

		if (output == MYCEL_DAEMON_OK) {
			output = (epoll_ctl(loop->epoll_fd, EPOLL_CTL_DEL, iface->fd, nullptr) == 0)
				? MYCEL_DAEMON_OK
				: MYCEL_DAEMON_ERR_IO;
		}
	}

	return output;
}

MycelDaemonErr mycelDaemonLoopStep(MycelDaemonLoopPtr loop, int timeout_ms) {
	MycelDaemonErr output = MYCEL_DAEMON_ERR_NULL;

	if (loop != nullptr) {
		output = (loop->initialized && (loop->epoll_fd >= 0))
			? MYCEL_DAEMON_OK
			: MYCEL_DAEMON_ERR_STATE;

		if (output == MYCEL_DAEMON_OK) {
			struct epoll_event events[MYCEL_DAEMON_MAX_EPOLL_EVENTS] = {};
			const int nfds = epoll_wait(loop->epoll_fd, events, (int)MYCEL_DAEMON_MAX_EPOLL_EVENTS, timeout_ms);

			if (nfds < 0) {
				output = (errno == EINTR) ? MYCEL_DAEMON_OK : MYCEL_DAEMON_ERR_IO;
			} else {
				const uint64_t now_ms = mycelDaemonNowMs();

				for (int i = 0; i < nfds; i++) {
					const MycelEpollTagKind kind = mycelDaemonTagKind(events[i].data.u64);
					const uint32_t id = mycelDaemonTagId(events[i].data.u64);
					const uint32_t ev_mask = events[i].events;

					switch (kind) {
					case MYCEL_TAG_IPC_LISTEN:
						mycelDaemonAcceptIpcClients(loop);
						break;
					case MYCEL_TAG_TIMER: {
						uint64_t expirations = 0ULL;
						(void)read(loop->timer_fd, &expirations, sizeof(expirations));
						mycelNodeTick(loop->node, now_ms);
						if (loop->speedtest_pending && (now_ms >= loop->speedtest_deadline_ms)) {
							const size_t st_idx = loop->speedtest_client_idx;
							loop->speedtest_pending = false;
							(void)mycelDaemonClientQueueMsg(
								loop,
								st_idx,
								MYCEL_IPC_OP_SPEEDTEST_RESP,
								(int8_t)MYCEL_ERR_TIMEOUT,
								nullptr,
								0U
							);
						}
						break;
					}
					case MYCEL_TAG_SIGNAL: {
						struct signalfd_siginfo si = {};
						if (read(loop->signal_fd, &si, sizeof(si)) == (ssize_t)sizeof(si)) {
							if (si.ssi_signo == (uint32_t)SIGHUP) {
								if (loop->on_reload != nullptr) {
									loop->on_reload(loop->reload_ctx);
								}
							} else {
								loop->running = false;
							}
						}
						break;
					}
					case MYCEL_TAG_IFACE: {
						size_t processed = 0U;
						(void)mycelNodePollIface(loop->node, (uint16_t)id, now_ms, &processed);
						break;
					}
					case MYCEL_TAG_TAP:
						mycelDaemonHandleTapRead(loop, now_ms);
						break;
					case MYCEL_TAG_IPC_CLIENT: {
						const size_t idx = (size_t)id;
						if (idx < (size_t)MYCEL_DAEMON_MAX_IPC_CLIENTS) {
							if ((ev_mask & (EPOLLERR | EPOLLHUP)) != 0U) {
								mycelDaemonClientClose(loop, idx);
							} else {
								if ((ev_mask & EPOLLOUT) != 0U) {
									(void)mycelDaemonClientFlushTx(loop, idx);
								}
								if (loop->clients[idx].active && ((ev_mask & (EPOLLIN | EPOLLRDHUP)) != 0U)) {
									mycelDaemonHandleIpcClientRead(loop, idx, now_ms);
								}
							}
						}
						break;
					}
					default:
						break;
					}
				}
			}
		}
	}

	return output;
}

MycelDaemonErr mycelDaemonLoopRun(MycelDaemonLoopPtr loop) {
	MycelDaemonErr output = MYCEL_DAEMON_ERR_NULL;

	if (loop != nullptr) {
		output = loop->initialized ? MYCEL_DAEMON_OK : MYCEL_DAEMON_ERR_STATE;

		while ((output == MYCEL_DAEMON_OK) && loop->running) {
			output = mycelDaemonLoopStep(loop, -1);
		}
	}

	return output;
}

void mycelDaemonLoopStop(MycelDaemonLoopPtr loop) {
	if (loop != nullptr) {
		loop->running = false;
	}
}

void mycelDaemonLoopOnLocalData(void* user_ctx, const MycelIncomingMsg* msg) {
	MycelDaemonLoopPtr loop = (MycelDaemonLoopPtr)user_ctx;

	if ((loop != nullptr) && loop->initialized && (msg != nullptr) &&
		(msg->payload != nullptr) &&
		(msg->payload_len >= (size_t)MYCEL_DAEMON_APP_HEADER_SIZE) &&
		(msg->payload_len <= (size_t)MYCEL_FRAME_HARD_PAYLOAD_MAX)) {
		MycelWireReader app_r = {};
		uint32_t src_port = 0U;
		uint32_t dst_port = 0U;

		if ((mycelWireReaderInit(&app_r, msg->payload, msg->payload_len) == MYCEL_WIRE_OK) &&
			(mycelWireReadU32(&app_r, &src_port) == MYCEL_WIRE_OK) &&
			(mycelWireReadU32(&app_r, &dst_port) == MYCEL_WIRE_OK) &&
			(dst_port != (uint32_t)MYCEL_PORT_NONE)) {
			const size_t app_payload_len = msg->payload_len - (size_t)MYCEL_DAEMON_APP_HEADER_SIZE;
			const uint8_t* app_payload = (app_payload_len > 0U)
				? (msg->payload + (size_t)MYCEL_DAEMON_APP_HEADER_SIZE)
				: nullptr;

			if (loop->tap.is_open) {
				MycelPeerId sender_id = {};
				uint8_t src_mac[MYCEL_TAP_MAC_SIZE] = {};
				memcpy(sender_id.bytes, msg->sender_id.bytes, (size_t)MYCEL_PEER_ID_SIZE);
				(void)mycelTapDeriveMac(&sender_id, src_mac);

				if (dst_port == (uint32_t)MYCEL_PORT_TUN_IPV6) {
					(void)mycelTapWriteFrame(
						&loop->tap,
						loop->tap.local_mac,
						src_mac,
						(uint16_t)MYCEL_TAP_ETHERTYPE_IPV6,
						app_payload,
						app_payload_len
					);
				} else {
					(void)mycelTapWriteFrame(
						&loop->tap,
						loop->tap.local_mac,
						src_mac,
						(uint16_t)MYCEL_TAP_ETHERTYPE_MYCEL,
						msg->payload,
						msg->payload_len
					);
				}
			}

			const size_t encoded_cap = (size_t)MYCEL_PUBLIC_PEER_ID_SIZE + (sizeof(uint32_t) * 2U) + sizeof(uint64_t) + app_payload_len;
			uint8_t* encoded = (uint8_t*)malloc(encoded_cap);
			MycelWireWriter w = {};

			if ((encoded != nullptr) &&
				(mycelWireWriterInit(&w, encoded, encoded_cap) == MYCEL_WIRE_OK) &&
				(mycelIpcEncodeIncomingEvent(&w, &msg->sender_id, src_port, dst_port, msg->timestamp_ms, app_payload, app_payload_len) == MYCEL_IPC_OK)) {
				const size_t encoded_len = mycelWireWriterLen(&w);
				bool delivered = false;

				for (size_t i = 0U; (i < (size_t)MYCEL_DAEMON_MAX_IPC_CLIENTS) && (!delivered); i++) {
					if (loop->clients[i].active &&
						loop->clients[i].handshake_done &&
						mycelDaemonClientHasPort(&loop->clients[i], dst_port)) {
						(void)mycelDaemonClientQueueMsg(
							loop,
							i,
							MYCEL_IPC_OP_INCOMING_EVENT,
							(int8_t)MYCEL_OK,
							encoded,
							encoded_len
						);
						delivered = true;
					}
				}
			}

			free(encoded);
		}
	}
}

void mycelDaemonLoopOnDiagResult(void* user_ctx, const MycelPeerId* peer_id, const MycelDiagResult* result) {
	MycelDaemonLoopPtr loop = (MycelDaemonLoopPtr)user_ctx;

	if ((loop != nullptr) && loop->initialized && loop->speedtest_pending &&
		(peer_id != nullptr) && (result != nullptr) &&
		(result->test_id == loop->speedtest_id) &&
		mycelPeerIdEquals(peer_id, &loop->speedtest_peer)) {
		const size_t idx = loop->speedtest_client_idx;
		loop->speedtest_pending = false;

		const MycelSpeedtestResult pub_res = {
			.test_id = result->test_id,
			.status = (uint8_t)result->status,
			.duration_ms = result->duration_ms,
			.rx_bytes = result->rx_bytes,
			.tx_bytes = result->tx_bytes,
			.rx_bps = result->rx_bps,
			.tx_bps = result->tx_bps,
			.loss_permille = result->loss_permille,
			.jitter_ms = result->jitter_ms,
			.rtt_min_ms = result->rtt_min_ms,
			.rtt_avg_ms = result->rtt_avg_ms,
			.rtt_max_ms = result->rtt_max_ms
		};
		uint8_t out_buf[64] = {};
		MycelWireWriter w = {};

		if ((mycelWireWriterInit(&w, out_buf, sizeof(out_buf)) == MYCEL_WIRE_OK) &&
			(mycelIpcEncodeSpeedtestResp(&w, &pub_res) == MYCEL_IPC_OK)) {
			(void)mycelDaemonClientQueueMsg(
				loop,
				idx,
				MYCEL_IPC_OP_SPEEDTEST_RESP,
				(int8_t)MYCEL_OK,
				out_buf,
				mycelWireWriterLen(&w)
			);
		}
	}
}

#pragma endregion