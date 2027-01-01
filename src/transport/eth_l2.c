#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "transport/transport.h"
#include "transport/fragment.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#pragma region Driver private state and helpers

typedef struct mycel_eth_l2_ctx {
	int ifindex;
	uint16_t ethertype;
	uint32_t next_msg_id;
	MycelFragReassembler reasm;
} MycelEthL2Ctx, * MycelEthL2CtxPtr;

typedef struct mycel_eth_l2_emit_ctx {
	int fd;
	struct sockaddr_ll dst_addr;
	MycelTransportErr last_err;
} MycelEthL2EmitCtx, * MycelEthL2EmitCtxPtr;

static uint64_t ethL2NowMs(void) {
	struct timespec ts = {};
	uint64_t now_ms = 0ULL;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
		now_ms = ((uint64_t)ts.tv_sec * 1000ULL) + ((uint64_t)ts.tv_nsec / 1000000ULL);
	}

	return now_ms;
}

static bool ethL2HexNibble(char c, uint8_t* out_val) {
	bool ok = false;

	if (out_val != nullptr) {
		*out_val = 0U;
		if ((c >= '0') && (c <= '9')) {
			*out_val = (uint8_t)(c - '0');
			ok = true;
		} else if ((c >= 'a') && (c <= 'f')) {
			*out_val = (uint8_t)(10 + (c - 'a'));
			ok = true;
		} else if ((c >= 'A') && (c <= 'F')) {
			*out_val = (uint8_t)(10 + (c - 'A'));
			ok = true;
		}
	}

	return ok;
}

static bool ethL2EmitFrag(void* user_ctx, const uint8_t* frag_wire, size_t frag_len) {
	bool ok = false;
	MycelEthL2EmitCtxPtr ectx = (MycelEthL2EmitCtxPtr)user_ctx;

	if ((ectx != nullptr) && (frag_wire != nullptr) && (frag_len > 0U)) {
		bool done = false;

		while (!done) {
			const ssize_t rc = sendto(
				ectx->fd,
				frag_wire,
				frag_len,
				MSG_NOSIGNAL,
				(const struct sockaddr*)&ectx->dst_addr,
				(socklen_t)sizeof(ectx->dst_addr)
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

#pragma region Ethernet L2 driver operations

static MycelTransportErr ethL2Open(MycelNetIfacePtr iface, const MycelIfaceConfig* cfg) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if ((iface != nullptr) && (cfg != nullptr)) {
		output = (cfg->ifname[0] != '\0') ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_INVALID_ARG;

		unsigned int ifindex = 0U;

		if (output == MYCEL_TRANSPORT_OK) {
			ifindex = if_nametoindex(cfg->ifname);
			output = (ifindex != 0U) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_NOT_FOUND;
		}

		MycelEthL2CtxPtr ctx = nullptr;

		if (output == MYCEL_TRANSPORT_OK) {
			ctx = (MycelEthL2CtxPtr)calloc(1U, sizeof(*ctx));
			output = (ctx != nullptr) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_NOMEM;
		}

		const uint16_t ethertype = (cfg->protocol_param != 0U)
			? cfg->protocol_param
			: (uint16_t)MYCEL_TRANSPORT_DEFAULT_ETHERTYPE;

		int fd = -1;

		if (output == MYCEL_TRANSPORT_OK) {
			fd = socket(AF_PACKET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, htons(ethertype));
			output = (fd >= 0) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_IO;
		}

		if (output == MYCEL_TRANSPORT_OK) {
			struct sockaddr_ll sll = {};
			sll.sll_family = AF_PACKET;
			sll.sll_protocol = htons(ethertype);
			sll.sll_ifindex = (int)ifindex;
			output = (bind(fd, (const struct sockaddr*)&sll, (socklen_t)sizeof(sll)) == 0)
				? MYCEL_TRANSPORT_OK
				: MYCEL_TRANSPORT_ERR_IO;
		}

		if (output == MYCEL_TRANSPORT_OK) {
			const MycelFragErr f_err = mycelFragReassemblerInit(&ctx->reasm, 0ULL);
			output = (f_err == MYCEL_FRAG_OK) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_IO;
		}

		if (output == MYCEL_TRANSPORT_OK) {
			ctx->ifindex = (int)ifindex;
			ctx->ethertype = ethertype;
			ctx->next_msg_id = 1U;
			iface->fd = fd;
			iface->bound_port = ethertype;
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

static void ethL2Close(MycelNetIfacePtr iface) {
	if (iface != nullptr) {
		MycelEthL2CtxPtr ctx = (MycelEthL2CtxPtr)iface->driver_ctx;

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

static MycelTransportErr ethL2Send(
	MycelNetIfacePtr iface,
	const MycelEndpoint* dst,
	const uint8_t* data,
	size_t len,
	size_t* out_sent
) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if ((iface != nullptr) && (dst != nullptr) && (data != nullptr) && (out_sent != nullptr)) {
		MycelEthL2CtxPtr ctx = (MycelEthL2CtxPtr)iface->driver_ctx;
		output = ((ctx != nullptr) && (dst->addr_len == (uint8_t)MYCEL_TRANSPORT_ETH_ADDR_LEN))
			? MYCEL_TRANSPORT_OK
			: MYCEL_TRANSPORT_ERR_ADDR_FORMAT;

		if (output == MYCEL_TRANSPORT_OK) {
			MycelEthL2EmitCtx ectx = {
				.fd = iface->fd,
				.last_err = MYCEL_TRANSPORT_OK
			};
			ectx.dst_addr.sll_family = AF_PACKET;
			ectx.dst_addr.sll_protocol = htons(ctx->ethertype);
			ectx.dst_addr.sll_ifindex = ctx->ifindex;
			ectx.dst_addr.sll_halen = (uint8_t)MYCEL_TRANSPORT_ETH_ADDR_LEN;
			memcpy(ectx.dst_addr.sll_addr, dst->addr, (size_t)MYCEL_TRANSPORT_ETH_ADDR_LEN);

			const uint32_t msg_id = ctx->next_msg_id++;
			if (ctx->next_msg_id == 0U) {
				ctx->next_msg_id = 1U;
			}

			const MycelFragErr f_err = mycelFragSplit(
				msg_id,
				data,
				len,
				(size_t)MYCEL_TRANSPORT_L2_WIRE_MTU,
				ethL2EmitFrag,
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

static MycelTransportErr ethL2Recv(
	MycelNetIfacePtr iface,
	uint8_t* buf,
	size_t buf_cap,
	size_t* out_len,
	MycelEndpointPtr out_src
) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if ((iface != nullptr) && (buf != nullptr) && (out_len != nullptr) && (out_src != nullptr)) {
		MycelEthL2CtxPtr ctx = (MycelEthL2CtxPtr)iface->driver_ctx;
		output = (ctx != nullptr) ? MYCEL_TRANSPORT_ERR_WOULD_BLOCK : MYCEL_TRANSPORT_ERR_CLOSED;

		uint8_t raw_frag[MYCEL_TRANSPORT_L2_WIRE_MTU + 64U] = {};
		bool done = (ctx == nullptr);

		while (!done) {
			struct sockaddr_ll sll = {};
			socklen_t sll_len = (socklen_t)sizeof(sll);
			const ssize_t rc = recvfrom(
				iface->fd,
				raw_frag,
				sizeof(raw_frag),
				MSG_TRUNC,
				(struct sockaddr*)&sll,
				&sll_len
			);

			if (rc > 0) {
				if ((sll.sll_pkttype != PACKET_OUTGOING) &&
					((size_t)rc <= sizeof(raw_frag)) &&
					(sll.sll_halen == (uint8_t)MYCEL_TRANSPORT_ETH_ADDR_LEN)) {
					MycelEndpoint src_ep = {};
					src_ep.iface_id = iface->iface_id;
					src_ep.transport = (uint8_t)MYCEL_TRANSPORT_ETHERNET_L2;
					src_ep.addr_len = (uint8_t)MYCEL_TRANSPORT_ETH_ADDR_LEN;
					memcpy(src_ep.addr, sll.sll_addr, (size_t)MYCEL_TRANSPORT_ETH_ADDR_LEN);

					if (mycelTransportComputeAddrHash(&src_ep) == MYCEL_TRANSPORT_OK) {
						size_t msg_len = 0U;
						const MycelFragErr f_err = mycelFragReassemblerFeed(
							&ctx->reasm,
							src_ep.addr_hash,
							raw_frag,
							(size_t)rc,
							ethL2NowMs(),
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

static MycelTransportErr ethL2ParseEndpoint(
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
		if (strncmp(cursor, "eth-l2://", 9U) == 0) {
			cursor += 9U;
		}

		output = (strlen(cursor) == 17U) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_ADDR_FORMAT;

		uint8_t mac[MYCEL_TRANSPORT_ETH_ADDR_LEN] = {};

		for (size_t i = 0U; (i < (size_t)MYCEL_TRANSPORT_ETH_ADDR_LEN) && (output == MYCEL_TRANSPORT_OK); i++) {
			uint8_t hi = 0U;
			uint8_t lo = 0U;
			const size_t off = i * 3U;
			const bool sep_ok = (i == 5U) || (cursor[off + 2U] == ':');

			if (ethL2HexNibble(cursor[off], &hi) && ethL2HexNibble(cursor[off + 1U], &lo) && sep_ok) {
				mac[i] = (uint8_t)((hi << 4U) | lo);
			} else {
				output = MYCEL_TRANSPORT_ERR_ADDR_FORMAT;
			}
		}

		if (output == MYCEL_TRANSPORT_OK) {
			out_ep->iface_id = iface->iface_id;
			out_ep->transport = (uint8_t)MYCEL_TRANSPORT_ETHERNET_L2;
			out_ep->addr_len = (uint8_t)MYCEL_TRANSPORT_ETH_ADDR_LEN;
			memcpy(out_ep->addr, mac, sizeof(mac));
			output = mycelTransportComputeAddrHash(out_ep);
		}

		if (output != MYCEL_TRANSPORT_OK) {
			memset(out_ep, 0, sizeof(*out_ep));
		}
	}

	return output;
}

static MycelTransportErr ethL2FormatEndpoint(
	const MycelEndpoint* ep,
	char* out_buf,
	size_t out_cap
) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if ((ep != nullptr) && (out_buf != nullptr)) {
		output = (out_cap > 0U) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_BUFFER;

		if (output == MYCEL_TRANSPORT_OK) {
			output = (ep->addr_len == (uint8_t)MYCEL_TRANSPORT_ETH_ADDR_LEN)
				? MYCEL_TRANSPORT_OK
				: MYCEL_TRANSPORT_ERR_ADDR_FORMAT;
		}

		if (output == MYCEL_TRANSPORT_OK) {
			const int written = snprintf(
				out_buf,
				out_cap,
				"eth-l2://%02x:%02x:%02x:%02x:%02x:%02x",
				(unsigned)ep->addr[0],
				(unsigned)ep->addr[1],
				(unsigned)ep->addr[2],
				(unsigned)ep->addr[3],
				(unsigned)ep->addr[4],
				(unsigned)ep->addr[5]
			);
			output = ((written > 0) && ((size_t)written < out_cap))
				? MYCEL_TRANSPORT_OK
				: MYCEL_TRANSPORT_ERR_BUFFER;
		}
	}

	return output;
}

static const MycelTransportOps MYCEL_ETH_L2_OPS = {
	.kind = MYCEL_TRANSPORT_ETHERNET_L2,
	.name = "eth-l2",
	.is_stream = false,
	.default_mtu = (uint32_t)MYCEL_TRANSPORT_DEFAULT_MTU,
	.open = ethL2Open,
	.close = ethL2Close,
	.send = ethL2Send,
	.recv = ethL2Recv,
	.parseEndpoint = ethL2ParseEndpoint,
	.formatEndpoint = ethL2FormatEndpoint
};

const MycelTransportOps* mycelTransportEthL2Ops(void) {
	return &MYCEL_ETH_L2_OPS;
}

#pragma endregion