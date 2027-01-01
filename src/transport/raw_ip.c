#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "transport/transport.h"
#include "transport/fragment.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#pragma region Driver private state and helpers

typedef struct mycel_raw_ip_ctx {
	int family;
	uint8_t ip_proto;
	uint32_t next_msg_id;
	MycelFragReassembler reasm;
} MycelRawIpCtx, * MycelRawIpCtxPtr;

typedef struct mycel_raw_ip_emit_ctx {
	int fd;
	struct sockaddr_storage dst_ss;
	socklen_t dst_len;
	MycelTransportErr last_err;
} MycelRawIpEmitCtx, * MycelRawIpEmitCtxPtr;

static uint64_t rawIpNowMs(void) {
	struct timespec ts = {};
	uint64_t now_ms = 0ULL;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
		now_ms = ((uint64_t)ts.tv_sec * 1000ULL) + ((uint64_t)ts.tv_nsec / 1000000ULL);
	}

	return now_ms;
}

static bool rawIpEndpointToSockaddr(
	int expected_family,
	const MycelEndpoint* ep,
	struct sockaddr_storage* out_ss,
	socklen_t* out_len
) {
	bool ok = false;

	if ((ep != nullptr) && (out_ss != nullptr) && (out_len != nullptr)) {
		memset(out_ss, 0, sizeof(*out_ss));
		*out_len = 0U;

		if ((expected_family == AF_INET) &&
			(ep->addr_len == (uint8_t)MYCEL_TRANSPORT_RAW_IP4_ADDR_LEN) &&
			(ep->addr[0] == 4U)) {
			struct sockaddr_in* sin = (struct sockaddr_in*)out_ss;
			sin->sin_family = AF_INET;
			memcpy(&sin->sin_addr, &ep->addr[1], sizeof(sin->sin_addr));
			*out_len = (socklen_t)sizeof(*sin);
			ok = true;
		} else if ((expected_family == AF_INET6) &&
			(ep->addr_len == (uint8_t)MYCEL_TRANSPORT_RAW_IP6_ADDR_LEN) &&
			(ep->addr[0] == 6U)) {
			struct sockaddr_in6* sin6 = (struct sockaddr_in6*)out_ss;
			sin6->sin6_family = AF_INET6;
			memcpy(&sin6->sin6_addr, &ep->addr[1], sizeof(sin6->sin6_addr));
			*out_len = (socklen_t)sizeof(*sin6);
			ok = true;
		}
	}

	return ok;
}

static MycelTransportErr rawIpSockaddrToEndpoint(
	const MycelNetIface* iface,
	const struct sockaddr_storage* ss,
	MycelEndpointPtr out_ep
) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if ((iface != nullptr) && (ss != nullptr) && (out_ep != nullptr)) {
		memset(out_ep, 0, sizeof(*out_ep));
		out_ep->iface_id = iface->iface_id;
		out_ep->transport = (uint8_t)MYCEL_TRANSPORT_RAW_IP_L3;

		if (ss->ss_family == AF_INET) {
			const struct sockaddr_in* sin = (const struct sockaddr_in*)ss;
			out_ep->addr[0] = 4U;
			memcpy(&out_ep->addr[1], &sin->sin_addr, sizeof(sin->sin_addr));
			out_ep->addr_len = (uint8_t)MYCEL_TRANSPORT_RAW_IP4_ADDR_LEN;
			output = mycelTransportComputeAddrHash(out_ep);
		} else if (ss->ss_family == AF_INET6) {
			const struct sockaddr_in6* sin6 = (const struct sockaddr_in6*)ss;
			out_ep->addr[0] = 6U;
			memcpy(&out_ep->addr[1], &sin6->sin6_addr, sizeof(sin6->sin6_addr));
			out_ep->addr_len = (uint8_t)MYCEL_TRANSPORT_RAW_IP6_ADDR_LEN;
			output = mycelTransportComputeAddrHash(out_ep);
		} else {
			output = MYCEL_TRANSPORT_ERR_ADDR_FORMAT;
		}
	}

	return output;
}

static bool rawIpEmitFrag(void* user_ctx, const uint8_t* frag_wire, size_t frag_len) {
	bool ok = false;
	MycelRawIpEmitCtxPtr ectx = (MycelRawIpEmitCtxPtr)user_ctx;

	if ((ectx != nullptr) && (frag_wire != nullptr) && (frag_len > 0U)) {
		bool done = false;

		while (!done) {
			const ssize_t rc = sendto(
				ectx->fd,
				frag_wire,
				frag_len,
				MSG_NOSIGNAL,
				(const struct sockaddr*)&ectx->dst_ss,
				ectx->dst_len
			);

			if (rc == (ssize_t)frag_len) {
				ectx->last_err = MYCEL_TRANSPORT_OK;
				ok = true;
				done = true;
			} else if (rc >= 0) {
				ectx->last_err = MYCEL_TRANSPORT_ERR_IO;
				done = true;
			} else if (errno != EINTR) {
				ectx->last_err = ((errno == EAGAIN) || (errno == EWOULDBLOCK))
					? MYCEL_TRANSPORT_ERR_WOULD_BLOCK
					: MYCEL_TRANSPORT_ERR_IO;
				done = true;
			}
		}
	}

	return ok;
}

#pragma endregion

#pragma region Raw IP L3 driver operations

static MycelTransportErr rawIpOpen(MycelNetIfacePtr iface, const MycelIfaceConfig* cfg) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if ((iface != nullptr) && (cfg != nullptr)) {
		struct sockaddr_storage bind_ss = {};
		socklen_t bind_len = 0U;
		int family = AF_INET;
		output = MYCEL_TRANSPORT_OK;

		if (cfg->bind_addr[0] == '\0') {
			struct sockaddr_in* sin = (struct sockaddr_in*)&bind_ss;
			sin->sin_family = AF_INET;
			sin->sin_addr.s_addr = htonl(INADDR_ANY);
			bind_len = (socklen_t)sizeof(*sin);
			family = AF_INET;
		} else {
			struct in_addr in4 = {};
			struct in6_addr in6 = {};

			if (inet_pton(AF_INET, cfg->bind_addr, &in4) == 1) {
				struct sockaddr_in* sin = (struct sockaddr_in*)&bind_ss;
				sin->sin_family = AF_INET;
				sin->sin_addr = in4;
				bind_len = (socklen_t)sizeof(*sin);
				family = AF_INET;
			} else if (inet_pton(AF_INET6, cfg->bind_addr, &in6) == 1) {
				struct sockaddr_in6* sin6 = (struct sockaddr_in6*)&bind_ss;
				sin6->sin6_family = AF_INET6;
				sin6->sin6_addr = in6;
				bind_len = (socklen_t)sizeof(*sin6);
				family = AF_INET6;
			} else {
				output = MYCEL_TRANSPORT_ERR_ADDR_FORMAT;
			}
		}

		const uint16_t raw_proto = (cfg->protocol_param != 0U)
			? cfg->protocol_param
			: (uint16_t)MYCEL_TRANSPORT_DEFAULT_IP_PROTO;
		if ((output == MYCEL_TRANSPORT_OK) && (raw_proto > 255U)) {
			output = MYCEL_TRANSPORT_ERR_INVALID_ARG;
		}

		MycelRawIpCtxPtr ctx = nullptr;

		if (output == MYCEL_TRANSPORT_OK) {
			ctx = (MycelRawIpCtxPtr)calloc(1U, sizeof(*ctx));
			output = (ctx != nullptr) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_NOMEM;
		}

		int fd = -1;

		if (output == MYCEL_TRANSPORT_OK) {
			fd = socket(family, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, (int)raw_proto);
			output = (fd >= 0) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_IO;
		}

		if ((output == MYCEL_TRANSPORT_OK) && (cfg->ifname[0] != '\0')) {
			const socklen_t iflen = (socklen_t)(strlen(cfg->ifname) + 1U);
			output = (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, cfg->ifname, iflen) == 0)
				? MYCEL_TRANSPORT_OK
				: MYCEL_TRANSPORT_ERR_IO;
		}

		if (output == MYCEL_TRANSPORT_OK) {
			output = (bind(fd, (const struct sockaddr*)&bind_ss, bind_len) == 0)
				? MYCEL_TRANSPORT_OK
				: MYCEL_TRANSPORT_ERR_IO;
		}

		if (output == MYCEL_TRANSPORT_OK) {
			const MycelFragErr f_err = mycelFragReassemblerInit(&ctx->reasm, 0ULL);
			output = (f_err == MYCEL_FRAG_OK) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_IO;
		}

		if (output == MYCEL_TRANSPORT_OK) {
			ctx->family = family;
			ctx->ip_proto = (uint8_t)raw_proto;
			ctx->next_msg_id = 1U;
			iface->fd = fd;
			iface->bound_port = raw_proto;
			iface->driver_ctx = ctx;
			iface->is_open = true;
		} else {
			if (fd >= 0) {
				close(fd);
			}
			free(ctx);
		}
	}

	return output;
}

static void rawIpClose(MycelNetIfacePtr iface) {
	if (iface != nullptr) {
		MycelRawIpCtxPtr ctx = (MycelRawIpCtxPtr)iface->driver_ctx;

		if (iface->fd >= 0) {
			close(iface->fd);
			iface->fd = -1;
		}
		if (ctx != nullptr) {
			mycelFragReassemblerDestroy(&ctx->reasm);
			free(ctx);
		}

		iface->driver_ctx = nullptr;
		iface->is_open = false;
	}
}

static MycelTransportErr rawIpSend(
	MycelNetIfacePtr iface,
	const MycelEndpoint* dst,
	const uint8_t* data,
	size_t len,
	size_t* out_sent
) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if ((iface != nullptr) && (dst != nullptr) && (data != nullptr) && (out_sent != nullptr)) {
		MycelRawIpCtxPtr ctx = (MycelRawIpCtxPtr)iface->driver_ctx;
		MycelRawIpEmitCtx ectx = {
			.fd = iface->fd,
			.last_err = MYCEL_TRANSPORT_OK
		};

		output = ((ctx != nullptr) && rawIpEndpointToSockaddr(ctx->family, dst, &ectx.dst_ss, &ectx.dst_len))
			? MYCEL_TRANSPORT_OK
			: MYCEL_TRANSPORT_ERR_ADDR_FORMAT;

		if (output == MYCEL_TRANSPORT_OK) {
			const uint32_t msg_id = ctx->next_msg_id++;
			if (ctx->next_msg_id == 0U) {
				ctx->next_msg_id = 1U;
			}

			const MycelFragErr f_err = mycelFragSplit(
				msg_id,
				data,
				len,
				(size_t)MYCEL_TRANSPORT_L3_WIRE_MTU,
				rawIpEmitFrag,
				&ectx
			);

			if (f_err == MYCEL_FRAG_OK) {
				*out_sent = len;
				output = MYCEL_TRANSPORT_OK;
			} else if (f_err == MYCEL_FRAG_ERR_EMIT) {
				output = (ectx.last_err != MYCEL_TRANSPORT_OK) ? ectx.last_err : MYCEL_TRANSPORT_ERR_IO;
			} else {
				output = MYCEL_TRANSPORT_ERR_BUFFER;
			}
		}
	}

	return output;
}

static MycelTransportErr rawIpRecv(
	MycelNetIfacePtr iface,
	uint8_t* buf,
	size_t buf_cap,
	size_t* out_len,
	MycelEndpointPtr out_src
) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if ((iface != nullptr) && (buf != nullptr) && (out_len != nullptr) && (out_src != nullptr)) {
		MycelRawIpCtxPtr ctx = (MycelRawIpCtxPtr)iface->driver_ctx;
		output = (ctx != nullptr) ? MYCEL_TRANSPORT_ERR_WOULD_BLOCK : MYCEL_TRANSPORT_ERR_CLOSED;

		uint8_t raw_pkt[MYCEL_TRANSPORT_L3_WIRE_MTU + 128U] = {};
		bool done = (ctx == nullptr);

		while (!done) {
			struct sockaddr_storage ss = {};
			socklen_t ss_len = (socklen_t)sizeof(ss);
			const ssize_t rc = recvfrom(
				iface->fd,
				raw_pkt,
				sizeof(raw_pkt),
				MSG_TRUNC,
				(struct sockaddr*)&ss,
				&ss_len
			);

			if (rc > 0) {
				if ((size_t)rc <= sizeof(raw_pkt)) {
					const uint8_t* frag_ptr = raw_pkt;
					size_t frag_len = (size_t)rc;
					bool hdr_ok = true;

					if (ctx->family == AF_INET) {
						const size_t ihl = (frag_len >= 20U) ? ((size_t)(raw_pkt[0] & 0x0FU) * 4U) : 0U;
						if ((ihl >= 20U) && (ihl < frag_len)) {
							frag_ptr = raw_pkt + ihl;
							frag_len -= ihl;
						} else {
							hdr_ok = false;
						}
					}

					MycelEndpoint src_ep = {};
					if (hdr_ok && (rawIpSockaddrToEndpoint(iface, &ss, &src_ep) == MYCEL_TRANSPORT_OK)) {
						size_t msg_len = 0U;
						const MycelFragErr f_err = mycelFragReassemblerFeed(
							&ctx->reasm,
							src_ep.addr_hash,
							frag_ptr,
							frag_len,
							rawIpNowMs(),
							buf,
							buf_cap,
							&msg_len
						);

						if (f_err == MYCEL_FRAG_COMPLETE) {
							*out_len = msg_len;
							*out_src = src_ep;
							output = MYCEL_TRANSPORT_OK;
							done = true;
						} else if (f_err == MYCEL_FRAG_ERR_BUFFER) {
							output = MYCEL_TRANSPORT_ERR_BUFFER;
							done = true;
						}
					}
				}
			} else if (rc == 0) {
				output = MYCEL_TRANSPORT_ERR_WOULD_BLOCK;
				done = true;
			} else if (errno != EINTR) {
				output = ((errno == EAGAIN) || (errno == EWOULDBLOCK))
					? MYCEL_TRANSPORT_ERR_WOULD_BLOCK
					: MYCEL_TRANSPORT_ERR_IO;
				done = true;
			}
		}
	}

	return output;
}

static MycelTransportErr rawIpParseEndpoint(
	const MycelNetIface* iface,
	const char* endpoint_str,
	MycelEndpointPtr out_ep
) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if (out_ep != nullptr) {
		memset(out_ep, 0, sizeof(*out_ep));
	}

	if ((iface != nullptr) && (endpoint_str != nullptr) && (out_ep != nullptr)) {
		const char* cursor = endpoint_str;
		if (strncmp(cursor, "raw-ip://", 9U) == 0) {
			cursor += 9U;
		}

		output = ((cursor[0] != '\0') && (strstr(cursor, "://") == nullptr))
			? MYCEL_TRANSPORT_OK
			: MYCEL_TRANSPORT_ERR_ADDR_FORMAT;

		char host_buf[INET6_ADDRSTRLEN] = {};

		if (output == MYCEL_TRANSPORT_OK) {
			if (cursor[0] == '[') {
				const char* close_b = strchr(cursor + 1, ']');
				const size_t len = ((close_b != nullptr) && (close_b[1] == '\0'))
					? (size_t)(close_b - (cursor + 1))
					: 0U;
				if ((len > 0U) && (len < sizeof(host_buf))) {
					memcpy(host_buf, cursor + 1, len);
					host_buf[len] = '\0';
				} else {
					output = MYCEL_TRANSPORT_ERR_ADDR_FORMAT;
				}
			} else {
				const size_t len = strlen(cursor);
				if ((len > 0U) && (len < sizeof(host_buf))) {
					memcpy(host_buf, cursor, len + 1U);
				} else {
					output = MYCEL_TRANSPORT_ERR_ADDR_FORMAT;
				}
			}
		}

		if (output == MYCEL_TRANSPORT_OK) {
			struct in_addr in4 = {};
			struct in6_addr in6 = {};

			out_ep->iface_id = iface->iface_id;
			out_ep->transport = (uint8_t)MYCEL_TRANSPORT_RAW_IP_L3;

			if (inet_pton(AF_INET, host_buf, &in4) == 1) {
				out_ep->addr[0] = 4U;
				memcpy(&out_ep->addr[1], &in4, sizeof(in4));
				out_ep->addr_len = (uint8_t)MYCEL_TRANSPORT_RAW_IP4_ADDR_LEN;
				output = mycelTransportComputeAddrHash(out_ep);
			} else if (inet_pton(AF_INET6, host_buf, &in6) == 1) {
				out_ep->addr[0] = 6U;
				memcpy(&out_ep->addr[1], &in6, sizeof(in6));
				out_ep->addr_len = (uint8_t)MYCEL_TRANSPORT_RAW_IP6_ADDR_LEN;
				output = mycelTransportComputeAddrHash(out_ep);
			} else {
				output = MYCEL_TRANSPORT_ERR_ADDR_FORMAT;
			}
		}

		if (output != MYCEL_TRANSPORT_OK) {
			memset(out_ep, 0, sizeof(*out_ep));
		}
	}

	return output;
}

static MycelTransportErr rawIpFormatEndpoint(
	const MycelEndpoint* ep,
	char* out_buf,
	size_t out_cap
) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if ((ep != nullptr) && (out_buf != nullptr)) {
		output = (out_cap > 0U) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_BUFFER;

		if (output == MYCEL_TRANSPORT_OK) {
			char ip_str[INET6_ADDRSTRLEN] = {};
			int written = -1;

			if ((ep->addr_len == (uint8_t)MYCEL_TRANSPORT_RAW_IP4_ADDR_LEN) && (ep->addr[0] == 4U)) {
				struct in_addr in4 = {};
				memcpy(&in4, &ep->addr[1], sizeof(in4));
				if (inet_ntop(AF_INET, &in4, ip_str, sizeof(ip_str)) != nullptr) {
					written = snprintf(out_buf, out_cap, "raw-ip://%s", ip_str);
				} else {
					output = MYCEL_TRANSPORT_ERR_ADDR_FORMAT;
				}
			} else if ((ep->addr_len == (uint8_t)MYCEL_TRANSPORT_RAW_IP6_ADDR_LEN) && (ep->addr[0] == 6U)) {
				struct in6_addr in6 = {};
				memcpy(&in6, &ep->addr[1], sizeof(in6));
				if (inet_ntop(AF_INET6, &in6, ip_str, sizeof(ip_str)) != nullptr) {
					written = snprintf(out_buf, out_cap, "raw-ip://[%s]", ip_str);
				} else {
					output = MYCEL_TRANSPORT_ERR_ADDR_FORMAT;
				}
			} else {
				output = MYCEL_TRANSPORT_ERR_ADDR_FORMAT;
			}

			if (output == MYCEL_TRANSPORT_OK) {
				output = ((written > 0) && ((size_t)written < out_cap))
					? MYCEL_TRANSPORT_OK
					: MYCEL_TRANSPORT_ERR_BUFFER;
			}
		}
	}

	return output;
}

static const MycelTransportOps MYCEL_RAW_IP_OPS = {
	.kind = MYCEL_TRANSPORT_RAW_IP_L3,
	.name = "raw-ip",
	.is_stream = false,
	.default_mtu = (uint32_t)MYCEL_TRANSPORT_DEFAULT_MTU,
	.open = rawIpOpen,
	.close = rawIpClose,
	.send = rawIpSend,
	.recv = rawIpRecv,
	.parseEndpoint = rawIpParseEndpoint,
	.formatEndpoint = rawIpFormatEndpoint
};

const MycelTransportOps* mycelTransportRawIpOps(void) {
	return &MYCEL_RAW_IP_OPS;
}

#pragma endregion