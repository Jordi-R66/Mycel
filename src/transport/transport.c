#define _POSIX_C_SOURCE 200809L

#include "transport/transport.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

#pragma region Internal helpers

static bool mycelTransportParsePort(const char* str, uint16_t* out_port) {
	bool output = false;

	if ((str != nullptr) && (out_port != nullptr) && (str[0] != '\0')) {
		uint32_t acc = 0U;
		bool valid = true;

		for (size_t i = 0U; (str[i] != '\0') && valid; i++) {
			if ((str[i] >= '0') && (str[i] <= '9')) {
				acc = (acc * 10U) + (uint32_t)(str[i] - '0');
				if (acc > 65535U) {
					valid = false;
				}
			} else {
				valid = false;
			}
		}

		if (valid && (acc > 0U)) {
			*out_port = (uint16_t)acc;
			output = true;
		}
	}

	return output;
}

static uint16_t mycelTransportAllocIfaceId(MycelTransportManagerPtr mgr) {
	uint16_t allocated = 0U;

	if (mgr != nullptr) {
		uint16_t candidate = (mgr->next_iface_id == 0U) ? 1U : mgr->next_iface_id;
		bool found = false;

		for (uint32_t attempts = 0U; (attempts < 65535U) && (!found); attempts++) {
			if (candidate == 0U) {
				candidate = 1U;
			}
			if (mycelTransportFindById(mgr, candidate) == nullptr) {
				allocated = candidate;
				mgr->next_iface_id = (candidate == UINT16_MAX) ? 1U : (uint16_t)(candidate + 1U);
				found = true;
			} else {
				candidate = (candidate == UINT16_MAX) ? 1U : (uint16_t)(candidate + 1U);
			}
		}
	}

	return allocated;
}

static MycelNetIfacePtr mycelTransportAllocSlot(MycelTransportManagerPtr mgr) {
	MycelNetIfacePtr slot = nullptr;

	if (mgr != nullptr) {
		for (size_t i = 0U; (i < (size_t)MYCEL_TRANSPORT_MAX_IFACES) && (slot == nullptr); i++) {
			if (!mgr->ifaces[i].is_open) {
				slot = &mgr->ifaces[i];
			}
		}
	}

	return slot;
}

#pragma endregion

#pragma region Driver registry and manager API

const MycelTransportOps* mycelTransportGetOps(MycelTransportKind kind) {
	const MycelTransportOps* ops = nullptr;

	switch (kind) {
	case MYCEL_TRANSPORT_UDP:
		ops = mycelTransportUdpOps();
		break;
	case MYCEL_TRANSPORT_TCP:
		ops = mycelTransportTcpOps();
		break;
	case MYCEL_TRANSPORT_ETHERNET_L2:
		ops = mycelTransportEthL2Ops();
		break;
	case MYCEL_TRANSPORT_RAW_IP_L3:
		ops = mycelTransportRawIpOps();
		break;
	default:
		break;
	}

	return ops;
}

MycelTransportErr mycelTransportManagerInit(MycelTransportManagerPtr mgr) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if (mgr != nullptr) {
		memset(mgr, 0, sizeof(*mgr));
		mgr->next_iface_id = 1U;

		for (size_t i = 0U; i < (size_t)MYCEL_TRANSPORT_MAX_IFACES; i++) {
			mgr->ifaces[i].fd = -1;
		}

		output = MYCEL_TRANSPORT_OK;
	}

	return output;
}

void mycelTransportManagerDestroy(MycelTransportManagerPtr mgr) {
	if (mgr != nullptr) {
		for (size_t i = 0U; i < (size_t)MYCEL_TRANSPORT_MAX_IFACES; i++) {
			MycelNetIfacePtr iface = &mgr->ifaces[i];
			if (iface->is_open && (iface->ops != nullptr) && (iface->ops->close != nullptr)) {
				iface->ops->close(iface);
			}

			memset(iface, 0, sizeof(*iface));
			iface->fd = -1;
		}
		mgr->active_count = 0U;
		mgr->next_iface_id = 1U;
	}
}

MycelTransportErr mycelTransportAddIface(
	MycelTransportManagerPtr mgr,
	const MycelIfaceConfig* cfg,
	MycelNetIfacePtr* out_iface
) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if (out_iface != nullptr) {
		*out_iface = nullptr;
	}

	if ((mgr != nullptr) && (cfg != nullptr)) {
		const bool ifname_terminated = strnlen(cfg->ifname, (size_t)MYCEL_TRANSPORT_MAX_IFNAME_LEN) < (size_t)MYCEL_TRANSPORT_MAX_IFNAME_LEN;
		const bool bind_terminated = strnlen(cfg->bind_addr, (size_t)MYCEL_TRANSPORT_MAX_BIND_ADDR_LEN) < (size_t)MYCEL_TRANSPORT_MAX_BIND_ADDR_LEN;
		const bool mtu_valid = cfg->mtu <= (uint32_t)MYCEL_SESSION_MAX_WIRE_FRAME_SIZE;

		output = (ifname_terminated && bind_terminated && mtu_valid && (cfg->protocol != MYCEL_TRANSPORT_UNKNOWN))
			? MYCEL_TRANSPORT_OK
			: MYCEL_TRANSPORT_ERR_INVALID_ARG;

		const MycelTransportOps* ops = nullptr;

		if (output == MYCEL_TRANSPORT_OK) {
			ops = mycelTransportGetOps(cfg->protocol);
			output = ((ops != nullptr) && (ops->open != nullptr) && (ops->close != nullptr))
				? MYCEL_TRANSPORT_OK
				: MYCEL_TRANSPORT_ERR_UNSUPPORTED;
		}

		MycelNetIfacePtr slot = nullptr;

		if (output == MYCEL_TRANSPORT_OK) {
			slot = mycelTransportAllocSlot(mgr);
			output = (slot != nullptr) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_TABLE_FULL;
		}

		uint16_t iface_id = 0U;

		if (output == MYCEL_TRANSPORT_OK) {
			iface_id = mycelTransportAllocIfaceId(mgr);
			output = (iface_id != 0U) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_TABLE_FULL;
		}

		if (output == MYCEL_TRANSPORT_OK) {
			memset(slot, 0, sizeof(*slot));
			slot->iface_id = iface_id;
			slot->fd = -1;
			slot->protocol = cfg->protocol;
			slot->ops = ops;
			memcpy(slot->ifname, cfg->ifname, sizeof(slot->ifname));
			slot->mtu = (cfg->mtu > 0U) ? cfg->mtu : ops->default_mtu;

			output = ops->open(slot, cfg);

			if (output == MYCEL_TRANSPORT_OK) {
				mgr->active_count++;
				if (out_iface != nullptr) {
					*out_iface = slot;
				}
			} else {
				memset(slot, 0, sizeof(*slot));
				slot->fd = -1;
			}
		}
	}

	return output;
}

MycelTransportErr mycelTransportRemoveIface(MycelTransportManagerPtr mgr, uint16_t iface_id) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if (mgr != nullptr) {
		output = (iface_id != 0U) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_INVALID_ARG;

		MycelNetIfacePtr iface = nullptr;

		if (output == MYCEL_TRANSPORT_OK) {
			iface = mycelTransportFindById(mgr, iface_id);
			output = (iface != nullptr) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_NOT_FOUND;
		}

		if (output == MYCEL_TRANSPORT_OK) {
			if ((iface->ops != nullptr) && (iface->ops->close != nullptr)) {
				iface->ops->close(iface);
			}

			memset(iface, 0, sizeof(*iface));
			iface->fd = -1;

			if (mgr->active_count > 0U) {
				mgr->active_count--;
			}
		}
	}

	return output;
}

MycelNetIfacePtr mycelTransportFindById(MycelTransportManagerPtr mgr, uint16_t iface_id) {
	MycelNetIfacePtr found = nullptr;

	if ((mgr != nullptr) && (iface_id != 0U)) {
		for (size_t i = 0U; (i < (size_t)MYCEL_TRANSPORT_MAX_IFACES) && (found == nullptr); i++) {
			if (mgr->ifaces[i].is_open && (mgr->ifaces[i].iface_id == iface_id)) {
				found = &mgr->ifaces[i];
			}
		}
	}

	return found;
}

MycelNetIfacePtr mycelTransportFindByFd(MycelTransportManagerPtr mgr, int fd) {
	MycelNetIfacePtr found = nullptr;

	if ((mgr != nullptr) && (fd >= 0)) {
		for (size_t i = 0U; (i < (size_t)MYCEL_TRANSPORT_MAX_IFACES) && (found == nullptr); i++) {
			if (mgr->ifaces[i].is_open && (mgr->ifaces[i].fd == fd)) {
				found = &mgr->ifaces[i];
			}
		}
	}

	return found;
}

#pragma endregion

#pragma region Endpoint and I/O dispatch API

MycelTransportErr mycelTransportComputeAddrHash(MycelEndpointPtr ep) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if (ep != nullptr) {
		output = (ep->addr_len <= (uint8_t)MYCEL_SESSION_MAX_ADDR_LEN)
			? MYCEL_TRANSPORT_OK
			: MYCEL_TRANSPORT_ERR_INVALID_ARG;

		if (output == MYCEL_TRANSPORT_OK) {
			uint8_t hash_input[2U + (size_t)MYCEL_SESSION_MAX_ADDR_LEN] = {};
			hash_input[0] = ep->transport;
			hash_input[1] = ep->addr_len;
			if (ep->addr_len > 0U) {
				memcpy(&hash_input[2], ep->addr, (size_t)ep->addr_len);
			}

			const MycelCryptoErr c_err = mycelCryptoHash(
				hash_input,
				2U + (size_t)ep->addr_len,
				ep->addr_hash
			);
			output = (c_err == MYCEL_CRYPTO_OK) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_CRYPTO;
		}
	}

	return output;
}

MycelTransportErr mycelTransportSend(
	MycelNetIfacePtr iface,
	const MycelEndpoint* dst,
	const uint8_t* data,
	size_t len,
	size_t* out_sent
) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if (out_sent != nullptr) {
		*out_sent = 0U;
	}

	if ((iface != nullptr) && (dst != nullptr) && (data != nullptr)) {
		output = (iface->is_open && (iface->ops != nullptr) && (iface->ops->send != nullptr))
			? MYCEL_TRANSPORT_OK
			: MYCEL_TRANSPORT_ERR_CLOSED;

		if (output == MYCEL_TRANSPORT_OK) {
			const bool valid_target = (dst->iface_id == iface->iface_id) &&
				(dst->transport == (uint8_t)iface->protocol) &&
				(dst->addr_len > 0U) &&
				(dst->addr_len <= (uint8_t)MYCEL_SESSION_MAX_ADDR_LEN) &&
				(len > 0U);
			output = valid_target ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_INVALID_ARG;
		}

		if (output == MYCEL_TRANSPORT_OK) {
			output = (len <= (size_t)iface->mtu) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_BUFFER;
		}

		if (output == MYCEL_TRANSPORT_OK) {
			size_t sent_local = 0U;
			output = iface->ops->send(iface, dst, data, len, &sent_local);
			if ((output == MYCEL_TRANSPORT_OK) && (out_sent != nullptr)) {
				*out_sent = sent_local;
			}
		}
	}

	return output;
}

MycelTransportErr mycelTransportRecv(
	MycelNetIfacePtr iface,
	uint8_t* buf,
	size_t buf_cap,
	size_t* out_len,
	MycelEndpointPtr out_src
) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if (out_len != nullptr) {
		*out_len = 0U;
	}
	if (out_src != nullptr) {
		memset(out_src, 0, sizeof(*out_src));
	}

	if ((iface != nullptr) && (buf != nullptr) && (out_len != nullptr) && (out_src != nullptr)) {
		output = (iface->is_open && (iface->ops != nullptr) && (iface->ops->recv != nullptr))
			? MYCEL_TRANSPORT_OK
			: MYCEL_TRANSPORT_ERR_CLOSED;

		if (output == MYCEL_TRANSPORT_OK) {
			output = (buf_cap > 0U) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_BUFFER;
		}

		if (output == MYCEL_TRANSPORT_OK) {
			output = iface->ops->recv(iface, buf, buf_cap, out_len, out_src);
		}
	}

	return output;
}

MycelTransportErr mycelTransportParseEndpoint(
	const MycelNetIface* iface,
	const char* endpoint_str,
	MycelEndpointPtr out_ep
) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if (out_ep != nullptr) {
		memset(out_ep, 0, sizeof(*out_ep));
	}

	if ((iface != nullptr) && (endpoint_str != nullptr) && (out_ep != nullptr)) {
		output = (iface->is_open && (iface->ops != nullptr) && (iface->ops->parseEndpoint != nullptr))
			? MYCEL_TRANSPORT_OK
			: MYCEL_TRANSPORT_ERR_CLOSED;

		if (output == MYCEL_TRANSPORT_OK) {
			output = iface->ops->parseEndpoint(iface, endpoint_str, out_ep);
		}
	}

	return output;
}

MycelTransportErr mycelTransportFormatEndpoint(
	const MycelEndpoint* ep,
	char* out_buf,
	size_t out_cap
) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if ((out_buf != nullptr) && (out_cap > 0U)) {
		out_buf[0] = '\0';
	}

	if ((ep != nullptr) && (out_buf != nullptr)) {
		output = (out_cap > 0U) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_BUFFER;

		const MycelTransportOps* ops = nullptr;

		if (output == MYCEL_TRANSPORT_OK) {
			ops = mycelTransportGetOps((MycelTransportKind)ep->transport);
			output = ((ops != nullptr) && (ops->formatEndpoint != nullptr))
				? MYCEL_TRANSPORT_OK
				: MYCEL_TRANSPORT_ERR_UNSUPPORTED;
		}

		if (output == MYCEL_TRANSPORT_OK) {
			output = ops->formatEndpoint(ep, out_buf, out_cap);
		}
	}

	return output;
}

MycelTransportErr mycelTransportIpParseEndpoint(
	const MycelNetIface* iface,
	const char* scheme,
	const char* endpoint_str,
	MycelEndpointPtr out_ep
) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if (out_ep != nullptr) {
		memset(out_ep, 0, sizeof(*out_ep));
	}

	if ((iface != nullptr) && (scheme != nullptr) && (endpoint_str != nullptr) && (out_ep != nullptr)) {
		const size_t scheme_len = strlen(scheme);
		const char* cursor = endpoint_str;

		if (strncmp(cursor, scheme, scheme_len) == 0) {
			cursor += scheme_len;
		}

		output = ((cursor[0] != '\0') && (strstr(cursor, "://") == nullptr))
			? MYCEL_TRANSPORT_OK
			: MYCEL_TRANSPORT_ERR_ADDR_FORMAT;

		char host_buf[INET6_ADDRSTRLEN] = {};
		uint16_t port = 0U;
		bool is_v6 = false;

		if (output == MYCEL_TRANSPORT_OK) {
			if (cursor[0] == '[') {
				is_v6 = true;
				const char* close_bracket = strchr(cursor + 1, ']');
				const bool has_port_sep = (close_bracket != nullptr) && (close_bracket[1] == ':');
				const size_t host_len = has_port_sep ? (size_t)(close_bracket - (cursor + 1)) : 0U;

				if (has_port_sep && (host_len > 0U) && (host_len < sizeof(host_buf)) &&
					mycelTransportParsePort(close_bracket + 2, &port)) {
					memcpy(host_buf, cursor + 1, host_len);
					host_buf[host_len] = '\0';
				} else {
					output = MYCEL_TRANSPORT_ERR_ADDR_FORMAT;
				}
			} else {
				const char* colon = strrchr(cursor, ':');
				const size_t host_len = (colon != nullptr) ? (size_t)(colon - cursor) : 0U;

				if ((colon != nullptr) && (host_len > 0U) && (host_len < sizeof(host_buf)) &&
					(strchr(cursor, ':') == colon) &&
					mycelTransportParsePort(colon + 1, &port)) {
					memcpy(host_buf, cursor, host_len);
					host_buf[host_len] = '\0';
				} else {
					output = MYCEL_TRANSPORT_ERR_ADDR_FORMAT;
				}
			}
		}

		if (output == MYCEL_TRANSPORT_OK) {
			out_ep->iface_id = iface->iface_id;
			out_ep->transport = (uint8_t)iface->protocol;
			out_ep->addr[1] = (uint8_t)((port >> 8U) & 0xFFU);
			out_ep->addr[2] = (uint8_t)(port & 0xFFU);

			if (is_v6) {
				struct in6_addr in6 = {};
				if (inet_pton(AF_INET6, host_buf, &in6) == 1) {
					out_ep->addr[0] = 6U;
					memcpy(&out_ep->addr[3], &in6, sizeof(in6));
					out_ep->addr_len = (uint8_t)MYCEL_TRANSPORT_IP6_ADDR_LEN;
				} else {
					output = MYCEL_TRANSPORT_ERR_ADDR_FORMAT;
				}
			} else {
				struct in_addr in4 = {};
				if (inet_pton(AF_INET, host_buf, &in4) == 1) {
					out_ep->addr[0] = 4U;
					memcpy(&out_ep->addr[3], &in4, sizeof(in4));
					out_ep->addr_len = (uint8_t)MYCEL_TRANSPORT_IP4_ADDR_LEN;
				} else {
					output = MYCEL_TRANSPORT_ERR_ADDR_FORMAT;
				}
			}
		}

		if (output == MYCEL_TRANSPORT_OK) {
			output = mycelTransportComputeAddrHash(out_ep);
		}

		if (output != MYCEL_TRANSPORT_OK) {
			memset(out_ep, 0, sizeof(*out_ep));
		}
	}

	return output;
}

MycelTransportErr mycelTransportIpFormatEndpoint(
	const MycelEndpoint* ep,
	const char* scheme,
	char* out_buf,
	size_t out_cap
) {
	MycelTransportErr output = MYCEL_TRANSPORT_ERR_NULL;

	if ((ep != nullptr) && (scheme != nullptr) && (out_buf != nullptr)) {
		output = (out_cap > 0U) ? MYCEL_TRANSPORT_OK : MYCEL_TRANSPORT_ERR_BUFFER;

		if (output == MYCEL_TRANSPORT_OK) {
			char ip_str[INET6_ADDRSTRLEN] = {};
			int written = -1;

			if ((ep->addr_len == (uint8_t)MYCEL_TRANSPORT_IP4_ADDR_LEN) && (ep->addr[0] == 4U)) {
				const uint16_t port = (uint16_t)(((uint16_t)ep->addr[1] << 8U) | (uint16_t)ep->addr[2]);
				struct in_addr in4 = {};
				memcpy(&in4, &ep->addr[3], sizeof(in4));
				if (inet_ntop(AF_INET, &in4, ip_str, sizeof(ip_str)) != nullptr) {
					written = snprintf(out_buf, out_cap, "%s%s:%u", scheme, ip_str, (unsigned)port);
				} else {
					output = MYCEL_TRANSPORT_ERR_ADDR_FORMAT;
				}
			} else if ((ep->addr_len == (uint8_t)MYCEL_TRANSPORT_IP6_ADDR_LEN) && (ep->addr[0] == 6U)) {
				const uint16_t port = (uint16_t)(((uint16_t)ep->addr[1] << 8U) | (uint16_t)ep->addr[2]);
				struct in6_addr in6 = {};
				memcpy(&in6, &ep->addr[3], sizeof(in6));
				if (inet_ntop(AF_INET6, &in6, ip_str, sizeof(ip_str)) != nullptr) {
					written = snprintf(out_buf, out_cap, "%s[%s]:%u", scheme, ip_str, (unsigned)port);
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

#pragma endregion