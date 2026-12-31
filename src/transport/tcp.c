#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "transport/transport.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#pragma region Driver private state and helpers

typedef enum mycel_tcp_internal_const : uint64_t {
	MYCEL_TCP_EPOLL_LISTEN_TAG = UINT64_MAX,
	MYCEL_TCP_EPOLL_MAX_EVENTS = 16U
} MycelTcpInternalConst;

typedef struct mycel_tcp_conn {
	int fd;
	bool active;
	bool connecting;
	bool peer_eof;
	MycelEndpoint remote_ep;
	uint8_t* rx_buf;
	size_t rx_cap;
	size_t rx_len;
	uint8_t* tx_buf;
	size_t tx_cap;
	size_t tx_len;
	size_t tx_off;
} MycelTcpConn, * MycelTcpConnPtr;

typedef struct mycel_tcp_ctx {
	int epoll_fd;
	int listen_fd;
	int family;
	char ifname[MYCEL_TRANSPORT_MAX_IFNAME_LEN];
	size_t rx_rr_cursor;
	MycelTcpConn conns[MYCEL_TRANSPORT_TCP_MAX_CONNS];
} MycelTcpCtx, * MycelTcpCtxPtr;

static inline void tcpWriteU32Be(uint8_t* dst, uint32_t value) {
	dst[0] = (uint8_t)((value >> 24U) & 0xFFU);
	dst[1] = (uint8_t)((value >> 16U) & 0xFFU);
	dst[2] = (uint8_t)((value >> 8U) & 0xFFU);
	dst[3] = (uint8_t)(value & 0xFFU);
}

static inline uint32_t tcpReadU32Be(const uint8_t* src) {
	return ((uint32_t)src[0] << 24U) |
		((uint32_t)src[1] << 16U) |
		((uint32_t)src[2] << 8U) |
		(uint32_t)src[3];
}

static bool tcpEndpointToSockaddr(
	int expected_family,
	const MycelEndpoint* ep,
	struct sockaddr_storage* out_ss,
	socklen_t* out_len
) {
	bool ok = false;

	if ((ep != nullptr) && (out_ss != nullptr) && (out_len != nullptr)) {
		memset(out_ss, 0, sizeof(*out_ss));
		*out_len = 0U;

		if ((expected_family == AF_INET) && (ep->addr_len == (uint8_t)MYCEL_TRANSPORT_IP4_ADDR_LEN) && (ep->addr[0] == 4U)) {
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

static MycelTransportErr tcpSockaddrToEndpoint(
	const MycelNetIface* iface,
	const struct sockaddr_storage* ss,
	MycelEndpointPtr out_ep
) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if ((iface != nullptr) && (ss != nullptr) && (out_ep != nullptr)) {
		memset(out_ep, 0, sizeof(*out_ep));
		out_ep->iface_id = iface->iface_id;
		out_ep->transport = (uint8_t)MYCEL_TRANSPORT_TCP;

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

static void tcpConnClose(MycelTcpCtxPtr ctx, size_t idx) {
	if ((ctx != nullptr) && (idx < (size_t)MYCEL_TRANSPORT_TCP_MAX_CONNS)) {
		MycelTcpConnPtr conn = &ctx->conns[idx];
		if (conn->fd >= 0) {
			if (ctx->epoll_fd >= 0) {
				(void)epoll_ctl(ctx->epoll_fd, EPOLL_CTL_DEL, conn->fd, nullptr);
			}
			close(conn->fd);
			conn->fd = -1;
		}
		free(conn->rx_buf);
		free(conn->tx_buf);
		memset(conn, 0, sizeof(*conn));
		conn->fd = -1;
	}
}

static void tcpConnDetachSocket(MycelTcpCtxPtr ctx, size_t idx) {
	if ((ctx != nullptr) && (idx < (size_t)MYCEL_TRANSPORT_TCP_MAX_CONNS)) {
		MycelTcpConnPtr conn = &ctx->conns[idx];
		if (conn->fd >= 0) {
			if (ctx->epoll_fd >= 0) {
				(void)epoll_ctl(ctx->epoll_fd, EPOLL_CTL_DEL, conn->fd, nullptr);
			}
			close(conn->fd);
			conn->fd = -1;
		}
		conn->peer_eof = true;
		conn->connecting = false;
	}
}

static void tcpConnUpdateEpoll(MycelTcpCtxPtr ctx, size_t idx) {
	if ((ctx != nullptr) && (idx < (size_t)MYCEL_TRANSPORT_TCP_MAX_CONNS)) {
		MycelTcpConnPtr conn = &ctx->conns[idx];
		if (conn->active && (conn->fd >= 0) && (ctx->epoll_fd >= 0)) {
			struct epoll_event ev = {};
			ev.data.u64 = (uint64_t)idx;
			ev.events = EPOLLIN | EPOLLRDHUP;
			if (conn->connecting || (conn->tx_off < conn->tx_len)) {
				ev.events |= EPOLLOUT;
			}
			(void)epoll_ctl(ctx->epoll_fd, EPOLL_CTL_MOD, conn->fd, &ev);
		}
	}
}

static bool tcpConnFindByEndpoint(const MycelTcpCtx* ctx, const MycelEndpoint* ep, size_t* out_idx) {
	bool found = false;

	if ((ctx != nullptr) && (ep != nullptr) && (out_idx != nullptr)) {
		for (size_t i = 0U; (i < (size_t)MYCEL_TRANSPORT_TCP_MAX_CONNS) && (!found); i++) {
			const MycelTcpConn* conn = &ctx->conns[i];
			if (conn->active && (!conn->peer_eof) && (conn->fd >= 0) && mycelEndpointEquals(&conn->remote_ep, ep)) {
				*out_idx = i;
				found = true;
			}
		}
	}

	return found;
}

static bool tcpConnAllocSlot(const MycelTcpCtx* ctx, size_t* out_idx) {
	bool found = false;

	if ((ctx != nullptr) && (out_idx != nullptr)) {
		for (size_t i = 0U; (i < (size_t)MYCEL_TRANSPORT_TCP_MAX_CONNS) && (!found); i++) {
			if (!ctx->conns[i].active) {
				*out_idx = i;
				found = true;
			}
		}
	}

	return found;
}

static MycelTransportErr tcpConnInitSlot(
	const MycelNetIface* iface,
	MycelTcpCtxPtr ctx,
	size_t idx,
	int conn_fd,
	bool connecting,
	const MycelEndpoint* remote_ep
) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if ((iface != nullptr) && (ctx != nullptr) && (remote_ep != nullptr) && (idx < (size_t)MYCEL_TRANSPORT_TCP_MAX_CONNS)) {
		const size_t rx_cap = (size_t)MYCEL_TRANSPORT_TCP_FRAME_HDR_SIZE + (size_t)iface->mtu;
		const size_t tx_cap = rx_cap * 2U;
		uint8_t* rx_buf = (uint8_t*)malloc(rx_cap);
		uint8_t* tx_buf = (uint8_t*)malloc(tx_cap);

		output = ((rx_buf != nullptr) && (tx_buf != nullptr)) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_NOMEM;

		if (output == MYCEL_TRANSPORT_OK) {
			struct epoll_event ev = {};
			ev.data.u64 = (uint64_t)idx;
			ev.events = EPOLLIN | EPOLLRDHUP;
			if (connecting) {
				ev.events |= EPOLLOUT;
			}
			output = (epoll_ctl(ctx->epoll_fd, EPOLL_CTL_ADD, conn_fd, &ev) == 0)
				? MYCEL_TRANSPORT_OK
				: MYCEL_TRANSPORT_ERR_IO;
		}

		if (output == MYCEL_TRANSPORT_OK) {
			MycelTcpConnPtr conn = &ctx->conns[idx];
			memset(conn, 0, sizeof(*conn));
			conn->fd = conn_fd;
			conn->active = true;
			conn->connecting = connecting;
			conn->peer_eof = false;
			conn->remote_ep = *remote_ep;
			conn->rx_buf = rx_buf;
			conn->rx_cap = rx_cap;
			conn->tx_buf = tx_buf;
			conn->tx_cap = tx_cap;
		} else {
			free(rx_buf);
			free(tx_buf);
		}
	}

	return output;
}

static bool tcpConnFlushTx(MycelTcpCtxPtr ctx, size_t idx) {
	bool alive = false;

	if ((ctx != nullptr) && (idx < (size_t)MYCEL_TRANSPORT_TCP_MAX_CONNS)) {
		MycelTcpConnPtr conn = &ctx->conns[idx];
		alive = conn->active && (conn->fd >= 0);

		if (alive && conn->connecting) {
			int so_err = 0;
			socklen_t so_len = (socklen_t)sizeof(so_err);
			if ((getsockopt(conn->fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) == 0) && (so_err == 0)) {
				conn->connecting = false;
			} else {
				tcpConnClose(ctx, idx);
				alive = false;
			}
		}

		bool blocked = false;

		while (alive && (!conn->connecting) && (!blocked) && (conn->tx_off < conn->tx_len)) {
			const ssize_t rc = send(
				conn->fd,
				conn->tx_buf + conn->tx_off,
				conn->tx_len - conn->tx_off,
				MSG_NOSIGNAL
			);

			if (rc > 0) {
				conn->tx_off += (size_t)rc;
			} else if (rc == 0) {
				tcpConnClose(ctx, idx);
				alive = false;
			} else if (errno != EINTR) {
				if ((errno == EAGAIN) || (errno == EWOULDBLOCK)) {
					blocked = true;
				} else {
					tcpConnClose(ctx, idx);
					alive = false;
				}
			}
		}

		if (alive) {
			if (conn->tx_off == conn->tx_len) {
				conn->tx_off = 0U;
				conn->tx_len = 0U;
			}
			tcpConnUpdateEpoll(ctx, idx);
		}
	}

	return alive;
}

static void tcpConnDrainRx(MycelTcpCtxPtr ctx, size_t idx) {
	if ((ctx != nullptr) && (idx < (size_t)MYCEL_TRANSPORT_TCP_MAX_CONNS)) {
		MycelTcpConnPtr conn = &ctx->conns[idx];
		bool done = !(conn->active && (conn->fd >= 0));

		while (!done && (conn->rx_len < conn->rx_cap)) {
			const ssize_t rc = recv(
				conn->fd,
				conn->rx_buf + conn->rx_len,
				conn->rx_cap - conn->rx_len,
				0
			);

			if (rc > 0) {
				conn->rx_len += (size_t)rc;
			} else if (rc == 0) {
				tcpConnDetachSocket(ctx, idx);
				done = true;
			} else if (errno != EINTR) {
				if ((errno == EAGAIN) || (errno == EWOULDBLOCK)) {
					done = true;
				} else {
					tcpConnClose(ctx, idx);
					done = true;
				}
			}
		}
	}
}

static void tcpAcceptPending(const MycelNetIface* iface, MycelTcpCtxPtr ctx) {
	if ((iface != nullptr) && (ctx != nullptr) && (ctx->listen_fd >= 0)) {
		bool done = false;

		while (!done) {
			struct sockaddr_storage ss = {};
			socklen_t ss_len = (socklen_t)sizeof(ss);
			const int conn_fd = accept4(
				ctx->listen_fd,
				(struct sockaddr*)&ss,
				&ss_len,
				SOCK_NONBLOCK | SOCK_CLOEXEC
			);

			if (conn_fd >= 0) {
				const int nodelay = 1;
				size_t slot_idx = 0U;
				MycelEndpoint remote_ep = {};

				const bool setup_ok =
					(setsockopt(conn_fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, (socklen_t)sizeof(nodelay)) == 0) &&
					(tcpSockaddrToEndpoint(iface, &ss, &remote_ep) == MYCEL_TRANSPORT_OK) &&
					tcpConnAllocSlot(ctx, &slot_idx) &&
					(tcpConnInitSlot(iface, ctx, slot_idx, conn_fd, false, &remote_ep) == MYCEL_TRANSPORT_OK);

				if (!setup_ok) {
					close(conn_fd);
				}
			} else if (errno != EINTR) {
				done = true;
			}
		}
	}
}

static MycelTransportErr tcpTryPopFrame(
	const MycelNetIface* iface,
	MycelTcpCtxPtr ctx,
	uint8_t* buf,
	size_t buf_cap,
	size_t* out_len,
	MycelEndpointPtr out_src
) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_WOULD_BLOCK;

	if ((iface != nullptr) && (ctx != nullptr) && (buf != nullptr) && (out_len != nullptr) && (out_src != nullptr)) {
		const size_t total = (size_t)MYCEL_TRANSPORT_TCP_MAX_CONNS;
		bool resolved = false;

		for (size_t step = 0U; (step < total) && (!resolved); step++) {
			const size_t idx = (ctx->rx_rr_cursor + step) % total;
			MycelTcpConnPtr conn = &ctx->conns[idx];

			if (conn->active) {
				if (conn->rx_len >= (size_t)MYCEL_TRANSPORT_TCP_FRAME_HDR_SIZE) {
					const uint32_t frame_len = tcpReadU32Be(conn->rx_buf);

					if ((frame_len == 0U) || (frame_len > iface->mtu)) {
						tcpConnClose(ctx, idx);
					} else if (conn->rx_len >= ((size_t)MYCEL_TRANSPORT_TCP_FRAME_HDR_SIZE + (size_t)frame_len)) {
						if ((size_t)frame_len > buf_cap) {
							output = MYCEL_TRANSPORT_ERR_BUFFER;
							resolved = true;
						} else {
							const size_t consumed = (size_t)MYCEL_TRANSPORT_TCP_FRAME_HDR_SIZE + (size_t)frame_len;
							const size_t remaining = conn->rx_len - consumed;

							memcpy(buf, conn->rx_buf + (size_t)MYCEL_TRANSPORT_TCP_FRAME_HDR_SIZE, (size_t)frame_len);
							if (remaining > 0U) {
								memmove(conn->rx_buf, conn->rx_buf + consumed, remaining);
							}
							conn->rx_len = remaining;

							*out_len = (size_t)frame_len;
							*out_src = conn->remote_ep;

							if (conn->peer_eof && (conn->rx_len == 0U)) {
								tcpConnClose(ctx, idx);
							}

							ctx->rx_rr_cursor = (idx + 1U) % total;
							output = MYCEL_TRANSPORT_OK;
							resolved = true;
						}
					} else if (conn->peer_eof) {
						tcpConnClose(ctx, idx);
					}
				} else if (conn->peer_eof) {
					tcpConnClose(ctx, idx);
				}
			}
		}
	}

	return output;
}

static void tcpPumpEpoll(const MycelNetIface* iface, MycelTcpCtxPtr ctx) {
	if ((iface != nullptr) && (ctx != nullptr) && (ctx->epoll_fd >= 0)) {
		struct epoll_event events[MYCEL_TCP_EPOLL_MAX_EVENTS] = {};
		int nfds = 0;
		bool wait_done = false;

		while (!wait_done) {
			nfds = epoll_wait(ctx->epoll_fd, events, (int)MYCEL_TCP_EPOLL_MAX_EVENTS, 0);
			if ((nfds >= 0) || (errno != EINTR)) {
				wait_done = true;
			}
		}

		for (int i = 0; i < nfds; i++) {
			const uint64_t tag = events[i].data.u64;
			const uint32_t ev_mask = events[i].events;

			if (tag == (uint64_t)MYCEL_TCP_EPOLL_LISTEN_TAG) {
				tcpAcceptPending(iface, ctx);
			} else if (tag < (uint64_t)MYCEL_TRANSPORT_TCP_MAX_CONNS) {
				const size_t idx = (size_t)tag;
				MycelTcpConnPtr conn = &ctx->conns[idx];

				if (conn->active) {
					if ((ev_mask & EPOLLERR) != 0U) {
						tcpConnClose(ctx, idx);
					} else {
						if ((ev_mask & EPOLLOUT) != 0U) {
							(void)tcpConnFlushTx(ctx, idx);
						}
						if (conn->active && ((ev_mask & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0U)) {
							tcpConnDrainRx(ctx, idx);
							if (conn->active && ((ev_mask & EPOLLHUP) != 0U)) {
								tcpConnDetachSocket(ctx, idx);
							}
						}
					}
				}
			}
		}
	}
}

#pragma endregion

#pragma region TCP driver operations

static MycelTransportErr tcpOpen(MycelNetIfacePtr iface, const MycelIfaceConfig* cfg) {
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
		} else {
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

		MycelTcpCtxPtr ctx = nullptr;

		if (output == MYCEL_TRANSPORT_OK) {
			ctx = (MycelTcpCtxPtr)calloc(1U, sizeof(*ctx));
			output = (ctx != nullptr) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_NOMEM;
		}

		if (output == MYCEL_TRANSPORT_OK) {
			ctx->epoll_fd = -1;
			ctx->listen_fd = -1;
			ctx->family = family;
			memcpy(ctx->ifname, cfg->ifname, sizeof(ctx->ifname));
			for (size_t i = 0U; i < (size_t)MYCEL_TRANSPORT_TCP_MAX_CONNS; i++) {
				ctx->conns[i].fd = -1;
			}

			ctx->epoll_fd = epoll_create1(EPOLL_CLOEXEC);
			output = (ctx->epoll_fd >= 0) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_IO;
		}

		if (output == MYCEL_TRANSPORT_OK) {
			ctx->listen_fd = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
			output = (ctx->listen_fd >= 0) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_IO;
		}

		if (output == MYCEL_TRANSPORT_OK) {
			const int opt_on = 1;
			const bool sock_ok =
				(setsockopt(ctx->listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt_on, (socklen_t)sizeof(opt_on)) == 0) &&
				(setsockopt(ctx->listen_fd, IPPROTO_TCP, TCP_NODELAY, &opt_on, (socklen_t)sizeof(opt_on)) == 0);
			output = sock_ok ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_IO;
		}

		if ((output == MYCEL_TRANSPORT_OK) && (family == AF_INET6)) {
			const int v6only = 1;
			output = (setsockopt(ctx->listen_fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, (socklen_t)sizeof(v6only)) == 0)
				? MYCEL_TRANSPORT_OK
				: MYCEL_TRANSPORT_ERR_IO;
		}

		if ((output == MYCEL_TRANSPORT_OK) && (cfg->ifname[0] != '\0')) {
			const socklen_t iflen = (socklen_t)(strlen(cfg->ifname) + 1U);
			output = (setsockopt(ctx->listen_fd, SOL_SOCKET, SO_BINDTODEVICE, cfg->ifname, iflen) == 0)
				? MYCEL_TRANSPORT_OK
				: MYCEL_TRANSPORT_ERR_IO;
		}

		if (output == MYCEL_TRANSPORT_OK) {
			const bool bound =
				(bind(ctx->listen_fd, (const struct sockaddr*)&bind_ss, bind_len) == 0) &&
				(listen(ctx->listen_fd, (int)MYCEL_TRANSPORT_TCP_LISTEN_BACKLOG) == 0);
			output = bound ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_IO;
		}

		uint16_t bound_port = 0U;

		if (output == MYCEL_TRANSPORT_OK) {
			struct sockaddr_storage local_ss = {};
			socklen_t local_len = (socklen_t)sizeof(local_ss);

			if (getsockname(ctx->listen_fd, (struct sockaddr*)&local_ss, &local_len) == 0) {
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
			struct epoll_event ev = {};
			ev.events = EPOLLIN;
			ev.data.u64 = (uint64_t)MYCEL_TCP_EPOLL_LISTEN_TAG;
			output = (epoll_ctl(ctx->epoll_fd, EPOLL_CTL_ADD, ctx->listen_fd, &ev) == 0)
				? MYCEL_TRANSPORT_OK
				: MYCEL_TRANSPORT_ERR_IO;
		}

		if (output == MYCEL_TRANSPORT_OK) {
			iface->fd = ctx->epoll_fd;
			iface->bound_port = bound_port;
			iface->driver_ctx = ctx;
			iface->is_open = true;
		} else if (ctx != nullptr) {
			if (ctx->listen_fd >= 0) {
				close(ctx->listen_fd);
			}
			if (ctx->epoll_fd >= 0) {
				close(ctx->epoll_fd);
			}
			free(ctx);
		}
	}

	return output;
}

static void tcpClose(MycelNetIfacePtr iface) {
	if (iface != nullptr) {
		MycelTcpCtxPtr ctx = (MycelTcpCtxPtr)iface->driver_ctx;

		if (ctx != nullptr) {
			for (size_t i = 0U; i < (size_t)MYCEL_TRANSPORT_TCP_MAX_CONNS; i++) {
				if (ctx->conns[i].active) {
					tcpConnClose(ctx, i);
				}
			}
			if (ctx->listen_fd >= 0) {
				close(ctx->listen_fd);
				ctx->listen_fd = -1;
			}
			if (ctx->epoll_fd >= 0) {
				close(ctx->epoll_fd);
				ctx->epoll_fd = -1;
			}
			free(ctx);
		}

		iface->fd = -1;
		iface->driver_ctx = nullptr;
		iface->is_open = false;
	}
}

static MycelTransportErr tcpSend(
	MycelNetIfacePtr iface,
	const MycelEndpoint* dst,
	const uint8_t* data,
	size_t len,
	size_t* out_sent
) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if ((iface != nullptr) && (dst != nullptr) && (data != nullptr) && (out_sent != nullptr)) {
		MycelTcpCtxPtr ctx = (MycelTcpCtxPtr)iface->driver_ctx;
		struct sockaddr_storage ss = {};
		socklen_t ss_len = 0U;

		output = ((ctx != nullptr) && tcpEndpointToSockaddr(ctx->family, dst, &ss, &ss_len))
			? MYCEL_TRANSPORT_OK
			: MYCEL_TRANSPORT_ERR_ADDR_FORMAT;

		size_t conn_idx = 0U;

		if ((output == MYCEL_TRANSPORT_OK) && (!tcpConnFindByEndpoint(ctx, dst, &conn_idx))) {
			output = tcpConnAllocSlot(ctx, &conn_idx) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_TABLE_FULL;

			int conn_fd = -1;
			bool connecting = false;

			if (output == MYCEL_TRANSPORT_OK) {
				conn_fd = socket(ctx->family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
				output = (conn_fd >= 0) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_IO;
			}

			if (output == MYCEL_TRANSPORT_OK) {
				const int nodelay = 1;
				output = (setsockopt(conn_fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, (socklen_t)sizeof(nodelay)) == 0)
					? MYCEL_TRANSPORT_OK
					: MYCEL_TRANSPORT_ERR_IO;
			}

			if ((output == MYCEL_TRANSPORT_OK) && (ctx->ifname[0] != '\0')) {
				const socklen_t iflen = (socklen_t)(strlen(ctx->ifname) + 1U);
				output = (setsockopt(conn_fd, SOL_SOCKET, SO_BINDTODEVICE, ctx->ifname, iflen) == 0)
					? MYCEL_TRANSPORT_OK
					: MYCEL_TRANSPORT_ERR_IO;
			}

			if (output == MYCEL_TRANSPORT_OK) {
				bool conn_done = false;
				while (!conn_done) {
					if (connect(conn_fd, (const struct sockaddr*)&ss, ss_len) == 0) {
						connecting = false;
						conn_done = true;
					} else if (errno == EINPROGRESS) {
						connecting = true;
						conn_done = true;
					} else if (errno != EINTR) {
						output = MYCEL_TRANSPORT_ERR_IO;
						conn_done = true;
					}
				}
			}

			if (output == MYCEL_TRANSPORT_OK) {
				output = tcpConnInitSlot(iface, ctx, conn_idx, conn_fd, connecting, dst);
			}

			if ((output != MYCEL_TRANSPORT_OK) && (conn_fd >= 0)) {
				close(conn_fd);
			}
		}

		if (output == MYCEL_TRANSPORT_OK) {
			MycelTcpConnPtr conn = &ctx->conns[conn_idx];

			if (conn->tx_off > 0U) {
				const size_t rem = conn->tx_len - conn->tx_off;
				if (rem > 0U) {
					memmove(conn->tx_buf, conn->tx_buf + conn->tx_off, rem);
				}
				conn->tx_len = rem;
				conn->tx_off = 0U;
			}

			const size_t framed_len = (size_t)MYCEL_TRANSPORT_TCP_FRAME_HDR_SIZE + len;
			output = ((conn->tx_len + framed_len) <= conn->tx_cap)
				? MYCEL_TRANSPORT_OK
				: MYCEL_TRANSPORT_ERR_WOULD_BLOCK;

			if (output == MYCEL_TRANSPORT_OK) {
				tcpWriteU32Be(conn->tx_buf + conn->tx_len, (uint32_t)len);
				memcpy(conn->tx_buf + conn->tx_len + (size_t)MYCEL_TRANSPORT_TCP_FRAME_HDR_SIZE, data, len);
				conn->tx_len += framed_len;

				if (!conn->connecting) {
					output = tcpConnFlushTx(ctx, conn_idx) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_IO;
				} else {
					tcpConnUpdateEpoll(ctx, conn_idx);
				}
			}

			if (output == MYCEL_TRANSPORT_OK) {
				*out_sent = len;
			}
		}
	}

	return output;
}

static MycelTransportErr tcpRecv(
	MycelNetIfacePtr iface,
	uint8_t* buf,
	size_t buf_cap,
	size_t* out_len,
	MycelEndpointPtr out_src
) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if ((iface != nullptr) && (buf != nullptr) && (out_len != nullptr) && (out_src != nullptr)) {
		MycelTcpCtxPtr ctx = (MycelTcpCtxPtr)iface->driver_ctx;
		output = (ctx != nullptr) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_CLOSED;

		if (output == MYCEL_TRANSPORT_OK) {
			output = tcpTryPopFrame(iface, ctx, buf, buf_cap, out_len, out_src);

			if (output == MYCEL_TRANSPORT_ERR_WOULD_BLOCK) {
				tcpPumpEpoll(iface, ctx);
				output = tcpTryPopFrame(iface, ctx, buf, buf_cap, out_len, out_src);
			}
		}
	}

	return output;
}

static MycelTransportErr tcpParseEndpoint(
	const MycelNetIface* iface,
	const char* endpoint_str,
	MycelEndpointPtr out_ep
) {
	return mycelTransportIpParseEndpoint(iface, "tcp://", endpoint_str, out_ep);
}

static MycelTransportErr tcpFormatEndpoint(
	const MycelEndpoint* ep,
	char* out_buf,
	size_t out_cap
) {
	return mycelTransportIpFormatEndpoint(ep, "tcp://", out_buf, out_cap);
}

static const MycelTransportOps MYCEL_TCP_OPS = {
	.kind = MYCEL_TRANSPORT_TCP,
	.name = "tcp",
	.is_stream = true,
	.default_mtu = (uint32_t)MYCEL_TRANSPORT_DEFAULT_MTU,
	.open = tcpOpen,
	.close = tcpClose,
	.send = tcpSend,
	.recv = tcpRecv,
	.parseEndpoint = tcpParseEndpoint,
	.formatEndpoint = tcpFormatEndpoint
};

const MycelTransportOps* mycelTransportTcpOps(void) {
	return &MYCEL_TCP_OPS;
}

#pragma endregion