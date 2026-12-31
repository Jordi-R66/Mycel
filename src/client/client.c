#define _POSIX_C_SOURCE 200809L

#include "mycel/client.h"
#include "common/ipc.h"
#include "common/paths.h"

#include <errno.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#pragma region Internal constants and structures

typedef enum mycel_client_const : size_t {
	MYCEL_CLIENT_MAX_QUEUED_EVENTS = 32U,
	MYCEL_CLIENT_IO_BUF_SIZE = (size_t)MYCEL_IPC_HEADER_SIZE + (size_t)MYCEL_IPC_MAX_PAYLOAD_SIZE
} MycelClientConst;

typedef struct mycel_queued_event {
	MycelPublicPeerId sender_id;
	uint32_t src_port;
	uint32_t dst_port;
	uint64_t timestamp_ms;
	size_t payload_len;
	uint8_t* payload;
} MycelQueuedEvent, * MycelQueuedEventPtr;

struct mycel_client {
	int fd;
	bool connected;
	uint8_t* tx_buf;
	uint8_t* rx_buf;
	uint8_t* active_event_buf;
	size_t active_event_cap;
	MycelQueuedEvent event_queue[MYCEL_CLIENT_MAX_QUEUED_EVENTS];
	size_t queue_head;
	size_t queue_count;
};

#pragma endregion

#pragma region Internal helpers

static inline MycelErr mycelClientNormalizeStatus(int8_t raw_status) {
	MycelErr output = MYCEL_ERR_INTERNAL;

	if ((raw_status <= (int8_t)MYCEL_OK) && (raw_status >= (int8_t)MYCEL_ERR_INTERNAL)) {
		output = (MycelErr)raw_status;
	}

	return output;
}

static inline uint64_t mycelClientNowMonotonicMs(void) {
	struct timespec ts = { 0 };
	uint64_t now_ms = 0ULL;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
		now_ms = ((uint64_t)ts.tv_sec * 1000ULL) + ((uint64_t)ts.tv_nsec / 1000000ULL);
	}

	return now_ms;
}

static void mycelClientClearEventQueue(MycelClientPtr client) {
	if (client != nullptr) {
		for (size_t i = 0U; i < (size_t)MYCEL_CLIENT_MAX_QUEUED_EVENTS; i++) {
			free(client->event_queue[i].payload);
			client->event_queue[i].payload = nullptr;
			client->event_queue[i].payload_len = 0U;
			client->event_queue[i].src_port = 0U;
			client->event_queue[i].dst_port = 0U;
			client->event_queue[i].timestamp_ms = 0ULL;
			memset(&client->event_queue[i].sender_id, 0, sizeof(client->event_queue[i].sender_id));
		}
		client->queue_head = 0U;
		client->queue_count = 0U;
	}
}

static MycelErr mycelClientEnqueueEvent(
	MycelClientPtr client,
	const MycelPublicPeerId* sender_id,
	uint32_t src_port,
	uint32_t dst_port,
	uint64_t timestamp_ms,
	const uint8_t* payload,
	size_t payload_len
) {
	MycelErr output = MYCEL_ERR_INVALID_ARG;

	if ((client != nullptr) && (sender_id != nullptr) && ((payload_len == 0U) || (payload != nullptr))) {
		output = (client->queue_count < (size_t)MYCEL_CLIENT_MAX_QUEUED_EVENTS) ? MYCEL_OK : MYCEL_ERR_NOMEM;

		uint8_t* copy = nullptr;

		if ((output == MYCEL_OK) && (payload_len > 0U)) {
			copy = (uint8_t*)malloc(payload_len);
			output = (copy != nullptr) ? MYCEL_OK : MYCEL_ERR_NOMEM;
			if (output == MYCEL_OK) {
				memcpy(copy, payload, payload_len);
			}
		}

		if (output == MYCEL_OK) {
			const size_t slot_idx = (client->queue_head + client->queue_count) % (size_t)MYCEL_CLIENT_MAX_QUEUED_EVENTS;
			client->event_queue[slot_idx].sender_id = *sender_id;
			client->event_queue[slot_idx].src_port = src_port;
			client->event_queue[slot_idx].dst_port = dst_port;
			client->event_queue[slot_idx].timestamp_ms = timestamp_ms;
			client->event_queue[slot_idx].payload_len = payload_len;
			client->event_queue[slot_idx].payload = copy;
			client->queue_count++;
		}
	}

	return output;
}

static MycelErr mycelClientDequeueEvent(MycelClientPtr client, MycelIncomingMsgPtr out_msg, bool* out_dequeued) {
	MycelErr output = MYCEL_ERR_INVALID_ARG;

	if (out_dequeued != nullptr) {
		*out_dequeued = false;
	}

	if ((client != nullptr) && (out_msg != nullptr) && (out_dequeued != nullptr)) {
		output = MYCEL_OK;

		if (client->queue_count > 0U) {
			MycelQueuedEventPtr slot = &client->event_queue[client->queue_head];

			if (slot->payload_len > client->active_event_cap) {
				uint8_t* grown = (uint8_t*)realloc(client->active_event_buf, slot->payload_len);
				if (grown != nullptr) {
					client->active_event_buf = grown;
					client->active_event_cap = slot->payload_len;
				} else {
					output = MYCEL_ERR_NOMEM;
				}
			}

			if (output == MYCEL_OK) {
				memset(out_msg, 0, sizeof(*out_msg));
				out_msg->sender_id = slot->sender_id;
				out_msg->src_port = slot->src_port;
				out_msg->dst_port = slot->dst_port;
				out_msg->timestamp_ms = slot->timestamp_ms;
				out_msg->payload_len = slot->payload_len;

				if (slot->payload_len > 0U) {
					memcpy(client->active_event_buf, slot->payload, slot->payload_len);
					out_msg->payload = client->active_event_buf;
				}

				free(slot->payload);
				slot->payload = nullptr;
				slot->payload_len = 0U;
				slot->src_port = 0U;
				slot->dst_port = 0U;
				slot->timestamp_ms = 0ULL;
				memset(&slot->sender_id, 0, sizeof(slot->sender_id));

				client->queue_head = (client->queue_head + 1U) % (size_t)MYCEL_CLIENT_MAX_QUEUED_EVENTS;
				client->queue_count--;
				*out_dequeued = true;
			}
		}
	}

	return output;
}

static MycelErr mycelClientWriteAll(MycelClientPtr client, const uint8_t* buf, size_t len) {
	MycelErr output = MYCEL_ERR_INVALID_ARG;

	if ((client != nullptr) && ((len == 0U) || (buf != nullptr))) {
		output = client->connected ? MYCEL_OK : MYCEL_ERR_NOT_CONNECTED;
		size_t sent_total = 0U;

		while ((output == MYCEL_OK) && (sent_total < len)) {
			const ssize_t rc = send(client->fd, buf + sent_total, len - sent_total, MSG_NOSIGNAL);

			if (rc > 0) {
				sent_total += (size_t)rc;
			} else if (rc == 0) {
				client->connected = false;
				output = MYCEL_ERR_NOT_CONNECTED;
			} else if (errno != EINTR) {
				if ((errno == EPIPE) || (errno == ECONNRESET)) {
					client->connected = false;
					output = MYCEL_ERR_NOT_CONNECTED;
				} else {
					output = MYCEL_ERR_IO;
				}
			}
		}
	}

	return output;
}

static MycelErr mycelClientReadAll(MycelClientPtr client, uint8_t* buf, size_t len) {
	MycelErr output = MYCEL_ERR_INVALID_ARG;

	if ((client != nullptr) && ((len == 0U) || (buf != nullptr))) {
		output = client->connected ? MYCEL_OK : MYCEL_ERR_NOT_CONNECTED;
		size_t read_total = 0U;

		while ((output == MYCEL_OK) && (read_total < len)) {
			const ssize_t rc = recv(client->fd, buf + read_total, len - read_total, 0);

			if (rc > 0) {
				read_total += (size_t)rc;
			} else if (rc == 0) {
				client->connected = false;
				output = MYCEL_ERR_NOT_CONNECTED;
			} else if (errno != EINTR) {
				if (errno == ECONNRESET) {
					client->connected = false;
					output = MYCEL_ERR_NOT_CONNECTED;
				} else {
					output = MYCEL_ERR_IO;
				}
			}
		}
	}

	return output;
}

static MycelErr mycelClientPollReadable(MycelClientPtr client, int32_t timeout_ms) {
	MycelErr output = MYCEL_ERR_INVALID_ARG;

	if (client != nullptr) {
		output = client->connected ? MYCEL_OK : MYCEL_ERR_NOT_CONNECTED;

		if (output == MYCEL_OK) {
			const bool has_finite_timeout = (timeout_ms > 0);
			const uint64_t deadline_ms = has_finite_timeout ? (mycelClientNowMonotonicMs() + (uint64_t)timeout_ms) : 0ULL;
			int remaining_ms = (timeout_ms < 0) ? -1 : (int)timeout_ms;
			bool done = false;

			while ((output == MYCEL_OK) && (!done)) {
				struct pollfd pfd = {
					.fd = client->fd,
					.events = POLLIN,
					.revents = 0
				};
				const int rc = poll(&pfd, 1U, remaining_ms);

				if (rc > 0) {
					if ((pfd.revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
						done = true;
					} else if ((pfd.revents & POLLNVAL) != 0) {
						client->connected = false;
						output = MYCEL_ERR_NOT_CONNECTED;
					}
				} else if (rc == 0) {
					output = MYCEL_ERR_TIMEOUT;
				} else if (errno == EINTR) {
					if (has_finite_timeout) {
						const uint64_t now_ms = mycelClientNowMonotonicMs();
						if (now_ms >= deadline_ms) {
							output = MYCEL_ERR_TIMEOUT;
						} else {
							remaining_ms = (int)(deadline_ms - now_ms);
						}
					}
				} else {
					output = MYCEL_ERR_IO;
				}
			}
		}
	}

	return output;
}

static MycelErr mycelClientRecvFrame(MycelClientPtr client, MycelIpcHeaderPtr out_hdr, const uint8_t** out_payload) {
	MycelErr output = MYCEL_ERR_INVALID_ARG;

	if (out_payload != nullptr) {
		*out_payload = nullptr;
	}

	if ((client != nullptr) && (out_hdr != nullptr) && (out_payload != nullptr)) {
		memset(out_hdr, 0, sizeof(*out_hdr));
		output = mycelClientReadAll(client, client->rx_buf, (size_t)MYCEL_IPC_HEADER_SIZE);

		if (output == MYCEL_OK) {
			MycelWireReader r = { 0 };
			const MycelWireErr w_err = mycelWireReaderInit(&r, client->rx_buf, (size_t)MYCEL_IPC_HEADER_SIZE);
			const MycelIpcErr ipc_err = (w_err == MYCEL_WIRE_OK) ? mycelIpcHeaderDecode(&r, out_hdr) : MYCEL_IPC_ERR_WIRE;
			output = (ipc_err == MYCEL_IPC_OK) ? MYCEL_OK : MYCEL_ERR_INTERNAL;
		}

		if ((output == MYCEL_OK) && (out_hdr->payload_len > 0U)) {
			uint8_t* payload_dst = client->rx_buf + (size_t)MYCEL_IPC_HEADER_SIZE;
			output = mycelClientReadAll(client, payload_dst, (size_t)out_hdr->payload_len);
			if (output == MYCEL_OK) {
				*out_payload = payload_dst;
			}
		}
	}

	return output;
}

static MycelErr mycelClientSendAndAwaitResp(
	MycelClientPtr client,
	MycelIpcOp req_op,
	MycelIpcOp expected_resp_op,
	const uint8_t* req_payload,
	size_t req_payload_len,
	MycelIpcHeaderPtr out_resp_hdr,
	const uint8_t** out_resp_payload
) {
	MycelErr output = MYCEL_ERR_INVALID_ARG;

	if (out_resp_payload != nullptr) {
		*out_resp_payload = nullptr;
	}

	if ((client != nullptr) && (out_resp_hdr != nullptr) && (out_resp_payload != nullptr) && ((req_payload_len == 0U) || (req_payload != nullptr))) {
		output = client->connected ? MYCEL_OK : MYCEL_ERR_NOT_CONNECTED;

		if (output == MYCEL_OK) {
			output = (req_payload_len <= (size_t)MYCEL_IPC_MAX_PAYLOAD_SIZE) ? MYCEL_OK : MYCEL_ERR_MSG_TOO_LARGE;
		}

		if (output == MYCEL_OK) {
			const MycelIpcHeader req_hdr = {
				.magic = (uint8_t)MYCEL_IPC_MAGIC,
				.version = (uint8_t)MYCEL_IPC_VERSION,
				.op = req_op,
				.status = (int8_t)MYCEL_OK,
				.payload_len = (uint32_t)req_payload_len
			};
			MycelWireWriter w = { 0 };
			const MycelWireErr w_err = mycelWireWriterInit(&w, client->tx_buf, (size_t)MYCEL_CLIENT_IO_BUF_SIZE);
			const MycelIpcErr ipc_err = (w_err == MYCEL_WIRE_OK) ? mycelIpcHeaderEncode(&w, &req_hdr) : MYCEL_IPC_ERR_WIRE;
			output = (ipc_err == MYCEL_IPC_OK) ? MYCEL_OK : MYCEL_ERR_INTERNAL;
		}

		if ((output == MYCEL_OK) && (req_payload_len > 0U)) {
			memcpy(client->tx_buf + (size_t)MYCEL_IPC_HEADER_SIZE, req_payload, req_payload_len);
		}

		if (output == MYCEL_OK) {
			output = mycelClientWriteAll(client, client->tx_buf, (size_t)MYCEL_IPC_HEADER_SIZE + req_payload_len);
		}

		bool got_resp = false;

		while ((output == MYCEL_OK) && (!got_resp)) {
			MycelIpcHeader hdr = { 0 };
			const uint8_t* payload = nullptr;
			output = mycelClientRecvFrame(client, &hdr, &payload);

			if (output == MYCEL_OK) {
				if (hdr.op == expected_resp_op) {
					*out_resp_hdr = hdr;
					*out_resp_payload = payload;
					got_resp = true;
				} else if (hdr.op == MYCEL_IPC_OP_INCOMING_EVENT) {
					MycelWireReader r = { 0 };
					MycelPublicPeerId sender_id = { 0 };
					uint32_t src_port = 0U;
					uint32_t dst_port = 0U;
					uint64_t timestamp_ms = 0ULL;
					const uint8_t* ev_payload = nullptr;
					size_t ev_payload_len = 0U;

					const MycelWireErr r_err = mycelWireReaderInit(&r, payload, (size_t)hdr.payload_len);
					const MycelIpcErr ev_err = (r_err == MYCEL_WIRE_OK)
						? mycelIpcDecodeIncomingEvent(&r, &sender_id, &src_port, &dst_port, &timestamp_ms, &ev_payload, &ev_payload_len)
						: MYCEL_IPC_ERR_WIRE;
					output = (ev_err == MYCEL_IPC_OK) ? MYCEL_OK : MYCEL_ERR_INTERNAL;

					if (output == MYCEL_OK) {
						output = mycelClientEnqueueEvent(client, &sender_id, src_port, dst_port, timestamp_ms, ev_payload, ev_payload_len);
					}
				} else {
					output = MYCEL_ERR_INTERNAL;
				}
			}
		}
	}

	return output;
}

#pragma endregion

#pragma region Public API implementation

MYCEL_API uint32_t mycelApiVersion(void) {
	return ((uint32_t)MYCEL_API_VERSION_MAJOR << 16U) |
		((uint32_t)MYCEL_API_VERSION_MINOR << 8U) |
		(uint32_t)MYCEL_API_VERSION_PATCH;
}

MYCEL_API const char* mycelErrStr(MycelErr err) {
	const char* str = "Unknown error";

	switch (err) {
	case MYCEL_OK:
		str = "Success";
		break;
	case MYCEL_ERR_INVALID_ARG:
		str = "Invalid argument";
		break;
	case MYCEL_ERR_NOMEM:
		str = "Out of memory";
		break;
	case MYCEL_ERR_IO:
		str = "I/O error";
		break;
	case MYCEL_ERR_TIMEOUT:
		str = "Operation timed out";
		break;
	case MYCEL_ERR_NOT_CONNECTED:
		str = "Not connected to daemon";
		break;
	case MYCEL_ERR_PEER_NOT_FOUND:
		str = "Peer not found";
		break;
	case MYCEL_ERR_MSG_TOO_LARGE:
		str = "Message exceeds maximum payload size";
		break;
	case MYCEL_ERR_CRYPTO:
		str = "Cryptographic operation failed";
		break;
	case MYCEL_ERR_DENIED:
		str = "Operation denied";
		break;
	case MYCEL_ERR_INTERNAL:
		str = "Internal protocol error";
		break;
	default:
		break;
	}

	return str;
}

MYCEL_API MycelErr mycelClientConnect(MycelClientPtr* out_client, const char* socket_path) {
	MycelErr output = MYCEL_ERR_INVALID_ARG;

	if (out_client != nullptr) {
		*out_client = nullptr;
		struct sockaddr_un addr = { 0 };
		char resolved_path[sizeof(addr.sun_path)] = { 0 };
		size_t path_len = 0U;

		if (mycelResolveClientSocketPath(socket_path, resolved_path, sizeof(resolved_path))) {
			path_len = strlen(resolved_path);
			if ((path_len > 0U) && (path_len < sizeof(addr.sun_path))) {
				output = MYCEL_OK;
			}
		}

		MycelClientPtr client = nullptr;

		if (output == MYCEL_OK) {
			client = (MycelClientPtr)calloc(1U, sizeof(*client));
			output = (client != nullptr) ? MYCEL_OK : MYCEL_ERR_NOMEM;
		}

		if (output == MYCEL_OK) {
			client->fd = -1;
			client->tx_buf = (uint8_t*)malloc((size_t)MYCEL_CLIENT_IO_BUF_SIZE);
			client->rx_buf = (uint8_t*)malloc((size_t)MYCEL_CLIENT_IO_BUF_SIZE);
			output = ((client->tx_buf != nullptr) && (client->rx_buf != nullptr)) ? MYCEL_OK : MYCEL_ERR_NOMEM;
		}

		if (output == MYCEL_OK) {
			client->fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
			output = (client->fd >= 0) ? MYCEL_OK : MYCEL_ERR_IO;
		}

		if (output == MYCEL_OK) {
			addr.sun_family = AF_UNIX;
			memcpy(addr.sun_path, resolved_path, path_len + 1U);

			bool connected = false;
			while ((output == MYCEL_OK) && (!connected)) {
				if (connect(client->fd, (const struct sockaddr*)&addr, sizeof(addr)) == 0) {
					connected = true;
					client->connected = true;
				} else if (errno != EINTR) {
					output = MYCEL_ERR_IO;
				}
			}
		}

		if (output == MYCEL_OK) {
			MycelIpcHeader resp_hdr = { 0 };
			const uint8_t* resp_payload = nullptr;
			output = mycelClientSendAndAwaitResp(
				client,
				MYCEL_IPC_OP_HELLO_REQ,
				MYCEL_IPC_OP_HELLO_RESP,
				nullptr,
				0U,
				&resp_hdr,
				&resp_payload
			);

			if (output == MYCEL_OK) {
				output = mycelClientNormalizeStatus(resp_hdr.status);
			}
		}

		if (output == MYCEL_OK) {
			*out_client = client;
		} else if (client != nullptr) {
			mycelClientDisconnect(client);
		}
	}

	return output;
}

MYCEL_API void mycelClientDisconnect(MycelClientPtr client) {
	if (client != nullptr) {
		mycelClientClearEventQueue(client);
		if (client->fd >= 0) {
			close(client->fd);
			client->fd = -1;
		}
		client->connected = false;
		free(client->active_event_buf);
		free(client->tx_buf);
		free(client->rx_buf);
		free(client);
	}
}

MYCEL_API int mycelClientGetFd(const MycelClient* client) {
	int fd = -1;

	if ((client != nullptr) && client->connected) {
		fd = client->fd;
	}

	return fd;
}

MYCEL_API MycelErr mycelClientGetStatus(MycelClientPtr client, MycelNodeStatusPtr out_status) {
	MycelErr output = MYCEL_ERR_INVALID_ARG;

	if ((client != nullptr) && (out_status != nullptr)) {
		memset(out_status, 0, sizeof(*out_status));
		MycelIpcHeader resp_hdr = { 0 };
		const uint8_t* resp_payload = nullptr;

		output = mycelClientSendAndAwaitResp(
			client,
			MYCEL_IPC_OP_STATUS_REQ,
			MYCEL_IPC_OP_STATUS_RESP,
			nullptr,
			0U,
			&resp_hdr,
			&resp_payload
		);

		if (output == MYCEL_OK) {
			output = mycelClientNormalizeStatus(resp_hdr.status);
		}

		if (output == MYCEL_OK) {
			MycelWireReader r = { 0 };
			const MycelWireErr r_err = mycelWireReaderInit(&r, resp_payload, (size_t)resp_hdr.payload_len);
			const MycelIpcErr ipc_err = (r_err == MYCEL_WIRE_OK) ? mycelIpcDecodeNodeStatus(&r, out_status) : MYCEL_IPC_ERR_WIRE;
			output = (ipc_err == MYCEL_IPC_OK) ? MYCEL_OK : MYCEL_ERR_INTERNAL;
		}

		if (output != MYCEL_OK) {
			memset(out_status, 0, sizeof(*out_status));
		}
	}

	return output;
}

MYCEL_API MycelErr mycelClientListPeers(MycelClientPtr client, MycelPeerInfoPtr out_peers, size_t max_peers, size_t* out_count) {
	MycelErr output = MYCEL_ERR_INVALID_ARG;
	const bool has_valid_out_ptr = (max_peers == 0U) || (out_peers != nullptr);

	if (out_count != nullptr) {
		*out_count = 0U;
	}

	if ((client != nullptr) && (out_count != nullptr) && has_valid_out_ptr) {
		MycelIpcHeader resp_hdr = { 0 };
		const uint8_t* resp_payload = nullptr;

		output = mycelClientSendAndAwaitResp(
			client,
			MYCEL_IPC_OP_PEERS_REQ,
			MYCEL_IPC_OP_PEERS_RESP,
			nullptr,
			0U,
			&resp_hdr,
			&resp_payload
		);

		if (output == MYCEL_OK) {
			output = mycelClientNormalizeStatus(resp_hdr.status);
		}

		if (output == MYCEL_OK) {
			MycelWireReader r = { 0 };
			const MycelWireErr r_err = mycelWireReaderInit(&r, resp_payload, (size_t)resp_hdr.payload_len);
			const MycelIpcErr ipc_err = (r_err == MYCEL_WIRE_OK)
				? mycelIpcDecodePeerList(&r, out_peers, max_peers, out_count)
				: MYCEL_IPC_ERR_WIRE;

			if (ipc_err == MYCEL_IPC_OK) {
				output = MYCEL_OK;
			} else if (ipc_err == MYCEL_IPC_ERR_PAYLOAD_LEN) {
				output = MYCEL_ERR_MSG_TOO_LARGE;
			} else {
				output = MYCEL_ERR_INTERNAL;
			}
		}
	}

	return output;
}

MYCEL_API MycelErr mycelClientBind(MycelClientPtr client, uint32_t port) {
	MycelErr output = MYCEL_ERR_INVALID_ARG;

	if ((client != nullptr) && (port != (uint32_t)MYCEL_PORT_NONE)) {
		uint8_t req_buf[sizeof(uint32_t)] = { 0 };
		MycelWireWriter w = { 0 };
		const MycelWireErr w_err = mycelWireWriterInit(&w, req_buf, sizeof(req_buf));
		const MycelIpcErr ipc_err = (w_err == MYCEL_WIRE_OK) ? mycelIpcEncodePortReq(&w, port) : MYCEL_IPC_ERR_WIRE;
		output = (ipc_err == MYCEL_IPC_OK) ? MYCEL_OK : MYCEL_ERR_INTERNAL;

		if (output == MYCEL_OK) {
			MycelIpcHeader resp_hdr = { 0 };
			const uint8_t* resp_payload = nullptr;
			output = mycelClientSendAndAwaitResp(
				client,
				MYCEL_IPC_OP_BIND_REQ,
				MYCEL_IPC_OP_BIND_RESP,
				req_buf,
				mycelWireWriterLen(&w),
				&resp_hdr,
				&resp_payload
			);

			if (output == MYCEL_OK) {
				output = mycelClientNormalizeStatus(resp_hdr.status);
			}
		}
	}

	return output;
}

MYCEL_API MycelErr mycelClientUnbind(MycelClientPtr client, uint32_t port) {
	MycelErr output = MYCEL_ERR_INVALID_ARG;

	if ((client != nullptr) && (port != (uint32_t)MYCEL_PORT_NONE)) {
		uint8_t req_buf[sizeof(uint32_t)] = { 0 };
		MycelWireWriter w = { 0 };
		const MycelWireErr w_err = mycelWireWriterInit(&w, req_buf, sizeof(req_buf));
		const MycelIpcErr ipc_err = (w_err == MYCEL_WIRE_OK) ? mycelIpcEncodePortReq(&w, port) : MYCEL_IPC_ERR_WIRE;
		output = (ipc_err == MYCEL_IPC_OK) ? MYCEL_OK : MYCEL_ERR_INTERNAL;

		if (output == MYCEL_OK) {
			MycelIpcHeader resp_hdr = { 0 };
			const uint8_t* resp_payload = nullptr;
			output = mycelClientSendAndAwaitResp(
				client,
				MYCEL_IPC_OP_UNBIND_REQ,
				MYCEL_IPC_OP_UNBIND_RESP,
				req_buf,
				mycelWireWriterLen(&w),
				&resp_hdr,
				&resp_payload
			);

			if (output == MYCEL_OK) {
				output = mycelClientNormalizeStatus(resp_hdr.status);
			}
		}
	}

	return output;
}

MYCEL_API MycelErr mycelClientSend(
	MycelClientPtr client,
	const MycelPublicPeerId* dest_id,
	uint32_t src_port,
	uint32_t dst_port,
	const uint8_t* payload,
	size_t payload_len
) {
	MycelErr output = MYCEL_ERR_INVALID_ARG;
	const bool has_valid_payload = (payload_len == 0U) || (payload != nullptr);

	if ((client != nullptr) && (dest_id != nullptr) && (dst_port != (uint32_t)MYCEL_PORT_NONE) && has_valid_payload) {
		output = (payload_len <= (size_t)MYCEL_CLIENT_MAX_PAYLOAD_SIZE) ? MYCEL_OK : MYCEL_ERR_MSG_TOO_LARGE;

		uint8_t* req_buf = nullptr;
		size_t req_len = 0U;

		if (output == MYCEL_OK) {
			const size_t cap = (size_t)MYCEL_PUBLIC_PEER_ID_SIZE + (sizeof(uint32_t) * 2U) + payload_len;
			req_buf = (uint8_t*)malloc(cap);
			output = (req_buf != nullptr) ? MYCEL_OK : MYCEL_ERR_NOMEM;

			if (output == MYCEL_OK) {
				MycelWireWriter w = { 0 };
				const MycelWireErr w_err = mycelWireWriterInit(&w, req_buf, cap);
				const MycelIpcErr ipc_err = (w_err == MYCEL_WIRE_OK)
					? mycelIpcEncodeSendReq(&w, dest_id, src_port, dst_port, payload, payload_len)
					: MYCEL_IPC_ERR_WIRE;
				output = (ipc_err == MYCEL_IPC_OK) ? MYCEL_OK : MYCEL_ERR_INTERNAL;
				req_len = mycelWireWriterLen(&w);
			}
		}

		if (output == MYCEL_OK) {
			MycelIpcHeader resp_hdr = { 0 };
			const uint8_t* resp_payload = nullptr;
			output = mycelClientSendAndAwaitResp(
				client,
				MYCEL_IPC_OP_SEND_REQ,
				MYCEL_IPC_OP_SEND_RESP,
				req_buf,
				req_len,
				&resp_hdr,
				&resp_payload
			);

			if (output == MYCEL_OK) {
				output = mycelClientNormalizeStatus(resp_hdr.status);
			}
		}

		free(req_buf);
	}

	return output;
}

MYCEL_API MycelErr mycelClientRecv(MycelClientPtr client, MycelIncomingMsgPtr out_msg, int32_t timeout_ms) {
	MycelErr output = MYCEL_ERR_INVALID_ARG;

	if ((client != nullptr) && (out_msg != nullptr)) {
		memset(out_msg, 0, sizeof(*out_msg));
		bool dequeued = false;
		output = mycelClientDequeueEvent(client, out_msg, &dequeued);

		if ((output == MYCEL_OK) && (!dequeued)) {
			output = mycelClientPollReadable(client, timeout_ms);

			MycelIpcHeader hdr = { 0 };
			const uint8_t* payload = nullptr;

			if (output == MYCEL_OK) {
				output = mycelClientRecvFrame(client, &hdr, &payload);
			}

			if (output == MYCEL_OK) {
				output = (hdr.op == MYCEL_IPC_OP_INCOMING_EVENT) ? MYCEL_OK : MYCEL_ERR_INTERNAL;
			}

			if (output == MYCEL_OK) {
				output = mycelClientNormalizeStatus(hdr.status);
			}

			if (output == MYCEL_OK) {
				MycelWireReader r = { 0 };
				const uint8_t* ev_payload = nullptr;
				const MycelWireErr r_err = mycelWireReaderInit(&r, payload, (size_t)hdr.payload_len);
				const MycelIpcErr ipc_err = (r_err == MYCEL_WIRE_OK)
					? mycelIpcDecodeIncomingEvent(
						&r,
						&out_msg->sender_id,
						&out_msg->src_port,
						&out_msg->dst_port,
						&out_msg->timestamp_ms,
						&ev_payload,
						&out_msg->payload_len
					)
					: MYCEL_IPC_ERR_WIRE;
				output = (ipc_err == MYCEL_IPC_OK) ? MYCEL_OK : MYCEL_ERR_INTERNAL;

				if ((output == MYCEL_OK) && (out_msg->payload_len > 0U)) {
					if (out_msg->payload_len > client->active_event_cap) {
						uint8_t* grown = (uint8_t*)realloc(client->active_event_buf, out_msg->payload_len);
						if (grown != nullptr) {
							client->active_event_buf = grown;
							client->active_event_cap = out_msg->payload_len;
						} else {
							output = MYCEL_ERR_NOMEM;
						}
					}

					if (output == MYCEL_OK) {
						memcpy(client->active_event_buf, ev_payload, out_msg->payload_len);
						out_msg->payload = client->active_event_buf;
					}
				}
			}
		}

		if (output != MYCEL_OK) {
			memset(out_msg, 0, sizeof(*out_msg));
		}
	}

	return output;
}

MYCEL_API MycelErr mycelClientSpeedtest(
	MycelClientPtr client,
	const MycelPublicPeerId* peer_id,
	uint32_t duration_ms,
	uint64_t max_bytes,
	MycelSpeedtestResultPtr out_result
) {
	MycelErr output = MYCEL_ERR_INVALID_ARG;

	if ((client != nullptr) && (peer_id != nullptr) && (out_result != nullptr) &&
		(duration_ms > 0U) && (max_bytes > 0ULL)) {
		memset(out_result, 0, sizeof(*out_result));
		uint8_t req_buf[(size_t)MYCEL_PUBLIC_PEER_ID_SIZE + sizeof(uint32_t) + sizeof(uint64_t)] = {};
		MycelWireWriter w = {};
		const MycelWireErr w_err = mycelWireWriterInit(&w, req_buf, sizeof(req_buf));
		const MycelIpcErr ipc_err = (w_err == MYCEL_WIRE_OK)
			? mycelIpcEncodeSpeedtestReq(&w, peer_id, duration_ms, max_bytes)
			: MYCEL_IPC_ERR_WIRE;
		output = (ipc_err == MYCEL_IPC_OK) ? MYCEL_OK : MYCEL_ERR_INTERNAL;

		MycelIpcHeader resp_hdr = {};
		const uint8_t* resp_payload = nullptr;

		if (output == MYCEL_OK) {
			output = mycelClientSendAndAwaitResp(
				client,
				MYCEL_IPC_OP_SPEEDTEST_REQ,
				MYCEL_IPC_OP_SPEEDTEST_RESP,
				req_buf,
				mycelWireWriterLen(&w),
				&resp_hdr,
				&resp_payload
			);
		}

		if (output == MYCEL_OK) {
			output = mycelClientNormalizeStatus(resp_hdr.status);
		}

		if (output == MYCEL_OK) {
			MycelWireReader r = {};
			const MycelWireErr r_err = mycelWireReaderInit(&r, resp_payload, (size_t)resp_hdr.payload_len);
			const MycelIpcErr dec_err = (r_err == MYCEL_WIRE_OK)
				? mycelIpcDecodeSpeedtestResp(&r, out_result)
				: MYCEL_IPC_ERR_WIRE;
			output = (dec_err == MYCEL_IPC_OK) ? MYCEL_OK : MYCEL_ERR_INTERNAL;
		}

		if (output != MYCEL_OK) {
			memset(out_result, 0, sizeof(*out_result));
		}
	}

	return output;
}

#pragma endregion