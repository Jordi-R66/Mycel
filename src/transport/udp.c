#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "transport/transport.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#pragma region Driver private state and helpers

typedef struct mycel_udp_ctx {
	int family;
} MycelUdpCtx, * MycelUdpCtxPtr;

static bool udpEndpointToSockaddr(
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
			(ep->addr_len == (uint8_t)MYCEL_TRANSPORT_IP4_ADDR_LEN) &&
			(ep->addr[0] == 4U)) {
			struct sockaddr_in* sin = (struct sockaddr_in*)out_ss;
			const uint16_t port = (uint16_t)(((uint16_t)ep->addr[1] << 8U) | (uint16_t)ep->addr[2]);
			sin->sin_family = AF_INET;
			sin->sin_port = htons(port);
			memcpy(&sin->sin_addr, &ep->addr[3], sizeof(sin->sin_addr));
			*out_len = (socklen_t)sizeof(*sin);
			ok = true;
		} else if ((expected_family == AF_INET6) &&
			(ep->addr_len == (uint8_t)MYCEL_TRANSPORT_IP6_ADDR_LEN) &&
			(ep->addr[0] == 6U)) {
			struct sockaddr_in6* sin6 = (struct sockaddr_in6*)out_ss;
			const uint16_t port = (uint16_t)(((uint16_t)ep->addr[1] << 8U) | (uint16_t)ep->addr[2]);
			sin6->sin6_family = AF_INET6;
			sin6->sin6_port = htons(port);
			memcpy(&sin6->sin6_addr, &ep->addr[3], sizeof(sin6->sin6_addr));
			*out_len = (socklen_t)sizeof(*sin6);
			ok = true;
		}
	}

	return ok;
}

static MycelTransportErr udpSockaddrToEndpoint(
	const MycelNetIface* iface,
	const struct sockaddr_storage* ss,
	MycelEndpointPtr out_ep
) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if ((iface != nullptr) && (ss != nullptr) && (out_ep != nullptr)) {
		memset(out_ep, 0, sizeof(*out_ep));
		out_ep->iface_id = iface->iface_id;
		out_ep->transport = (uint8_t)MYCEL_TRANSPORT_UDP;

		if (ss->ss_family == AF_INET) {
			const struct sockaddr_in* sin = (const struct sockaddr_in*)ss;
			const uint16_t port = ntohs(sin->sin_port);
			out_ep->addr[0] = 4U;
			out_ep->addr[1] = (uint8_t)((port >> 8U) & 0xFFU);
			out_ep->addr[2] = (uint8_t)(port & 0xFFU);
			memcpy(&out_ep->addr[3], &sin->sin_addr, sizeof(sin->sin_addr));
			out_ep->addr_len = (uint8_t)MYCEL_TRANSPORT_IP4_ADDR_LEN;
			output = mycelTransportComputeAddrHash(out_ep);
		} else if (ss->ss_family == AF_INET6) {
			const struct sockaddr_in6* sin6 = (const struct sockaddr_in6*)ss;
			const uint16_t port = ntohs(sin6->sin6_port);
			out_ep->addr[0] = 6U;
			out_ep->addr[1] = (uint8_t)((port >> 8U) & 0xFFU);
			out_ep->addr[2] = (uint8_t)(port & 0xFFU);
			memcpy(&out_ep->addr[3], &sin6->sin6_addr, sizeof(sin6->sin6_addr));
			out_ep->addr_len = (uint8_t)MYCEL_TRANSPORT_IP6_ADDR_LEN;
			output = mycelTransportComputeAddrHash(out_ep);
		} else {
			output = MYCEL_TRANSPORT_ERR_ADDR_FORMAT;
		}
	}

	return output;
}

#pragma endregion

#pragma region UDP driver operations

static MycelTransportErr udpOpen(MycelNetIfacePtr iface, const MycelIfaceConfig* cfg) {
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
			sin->sin_port = htons(cfg->port);
			bind_len = (socklen_t)sizeof(*sin);
			family = AF_INET;
		}
		else {
			struct in_addr in4 = {};
			struct in6_addr in6 = {};

			if (inet_pton(AF_INET, cfg->bind_addr, &in4) == 1) {
				struct sockaddr_in* sin = (struct sockaddr_in*)&bind_ss;
				sin->sin_family = AF_INET;
				sin->sin_addr = in4;
				sin->sin_port = htons(cfg->port);
				bind_len = (socklen_t)sizeof(*sin);
				family = AF_INET;
			} else if (inet_pton(AF_INET6, cfg->bind_addr, &in6) == 1) {
				struct sockaddr_in6* sin6 = (struct sockaddr_in6*)&bind_ss;
				sin6->sin6_family = AF_INET6;
				sin6->sin6_addr = in6;
				sin6->sin6_port = htons(cfg->port);
				bind_len = (socklen_t)sizeof(*sin6);
				family = AF_INET6;
			} else {
				output = MYCEL_TRANSPORT_ERR_ADDR_FORMAT;
			}
		}

		MycelUdpCtxPtr ctx = nullptr;

		if (output == MYCEL_TRANSPORT_OK) {
			ctx = (MycelUdpCtxPtr)calloc(1U, sizeof(*ctx));
			output = (ctx != nullptr) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_NOMEM;
		}

		int fd = -1;

		if (output == MYCEL_TRANSPORT_OK) {
			fd = socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
			output = (fd >= 0) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_IO;
		}

		if (output == MYCEL_TRANSPORT_OK) {
			const int reuse = 1;
			output = (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, (socklen_t)sizeof(reuse)) == 0)
				? MYCEL_TRANSPORT_OK
				: MYCEL_TRANSPORT_ERR_IO;
		}

		if ((output == MYCEL_TRANSPORT_OK) && (family == AF_INET6)) {
			const int v6only = 1;
			output = (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, (socklen_t)sizeof(v6only)) == 0)
				? MYCEL_TRANSPORT_OK
				: MYCEL_TRANSPORT_ERR_IO;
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

		uint16_t bound_port = 0U;

		if (output == MYCEL_TRANSPORT_OK) {
			struct sockaddr_storage local_ss = {};
			socklen_t local_len = (socklen_t)sizeof(local_ss);

			if (getsockname(fd, (struct sockaddr*)&local_ss, &local_len) == 0) {
				if (local_ss.ss_family == AF_INET) {
					bound_port = ntohs(((const struct sockaddr_in*)&local_ss)->sin_port);
				} else if (local_ss.ss_family == AF_INET6) {
					bound_port = ntohs(((const struct sockaddr_in6*)&local_ss)->sin6_port);
				}
			} else {
				output = MYCEL_TRANSPORT_ERR_IO;
			}
		}

		if (output == MYCEL_TRANSPORT_OK) {
			ctx->family = family;
			iface->fd = fd;
			iface->bound_port = bound_port;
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

static void udpClose(MycelNetIfacePtr iface) {
	if (iface != nullptr) {
		if (iface->fd >= 0) {
			close(iface->fd);
			iface->fd = -1;
		}

		free(iface->driver_ctx);
		iface->driver_ctx = nullptr;
		iface->is_open = false;
	}
}

static MycelTransportErr udpSend(
	MycelNetIfacePtr iface,
	const MycelEndpoint* dst,
	const uint8_t* data,
	size_t len,
	size_t* out_sent
) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if ((iface != nullptr) && (dst != nullptr) && (data != nullptr) && (out_sent != nullptr)) {
		const MycelUdpCtx* ctx = (const MycelUdpCtx*)iface->driver_ctx;
		struct sockaddr_storage ss = {};
		socklen_t ss_len = 0U;

		output = ((ctx != nullptr) && udpEndpointToSockaddr(ctx->family, dst, &ss, &ss_len))
			? MYCEL_TRANSPORT_OK
			: MYCEL_TRANSPORT_ERR_ADDR_FORMAT;

		if (output == MYCEL_TRANSPORT_OK) {
			bool done = false;

			while (!done) {
				const ssize_t rc = sendto(
					iface->fd,
					data,
					len,
					MSG_NOSIGNAL,
					(const struct sockaddr*)&ss,
					ss_len
				);

				if (rc >= 0) {
					*out_sent = (size_t)rc;
					output = MYCEL_TRANSPORT_OK;
					done = true;
				} else if (errno != EINTR) {
					output = ((errno == EAGAIN) || (errno == EWOULDBLOCK))
						? MYCEL_TRANSPORT_ERR_WOULD_BLOCK
						: MYCEL_TRANSPORT_ERR_IO;
					done = true;
				}
			}
		}
	}

	return output;
}

static MycelTransportErr udpRecv(
	MycelNetIfacePtr iface,
	uint8_t* buf,
	size_t buf_cap,
	size_t* out_len,
	MycelEndpointPtr out_src
) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if ((iface != nullptr) && (buf != nullptr) && (out_len != nullptr) && (out_src != nullptr)) {
		struct sockaddr_storage ss = {};
		socklen_t ss_len = (socklen_t)sizeof(ss);
		ssize_t rc = -1;
		bool done = false;

		while (!done) {
			rc = recvfrom(iface->fd, buf, buf_cap, MSG_TRUNC, (struct sockaddr*)&ss, &ss_len);

			if (rc >= 0) {
				done = true;
				if ((size_t)rc > buf_cap) {
					output = MYCEL_TRANSPORT_ERR_BUFFER;
				} else {
					output = udpSockaddrToEndpoint(iface, &ss, out_src);
					if (output == MYCEL_TRANSPORT_OK) {
						*out_len = (size_t)rc;
					}
				}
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

static MycelTransportErr udpParseEndpoint(
	const MycelNetIface* iface,
	const char* endpoint_str,
	MycelEndpointPtr out_ep
) {
	return mycelTransportIpParseEndpoint(iface, "udp://", endpoint_str, out_ep);
}

static MycelTransportErr udpFormatEndpoint(
	const MycelEndpoint* ep,
	char* out_buf,
	size_t out_cap
) {
	return mycelTransportIpFormatEndpoint(ep, "udp://", out_buf, out_cap);
}

static const MycelTransportOps MYCEL_UDP_OPS = {
	.kind = MYCEL_TRANSPORT_UDP,
	.name = "udp",
	.is_stream = false,
	.default_mtu = (uint32_t)MYCEL_TRANSPORT_DEFAULT_MTU,
	.open = udpOpen,
	.close = udpClose,
	.send = udpSend,
	.recv = udpRecv,
	.parseEndpoint = udpParseEndpoint,
	.formatEndpoint = udpFormatEndpoint
};

const MycelTransportOps* mycelTransportUdpOps(void) {
	return &MYCEL_UDP_OPS;
}

#pragma endregion