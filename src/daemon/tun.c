#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "daemon/tun.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_arp.h>
#include <linux/if_tun.h>
#include <linux/ipv6.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#pragma region Internal helpers

static bool mycelTapConfigureLink(const MycelTap* tap) {
	bool ok = false;

	if ((tap != nullptr) && (tap->ifname[0] != '\0')) {
		const int ioctl_fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

		if (ioctl_fd >= 0) {
			struct ifreq ifr = {};
			memcpy(ifr.ifr_name, tap->ifname, sizeof(ifr.ifr_name));

			ifr.ifr_hwaddr.sa_family = ARPHRD_ETHER;
			memcpy(ifr.ifr_hwaddr.sa_data, tap->local_mac, (size_t)MYCEL_TAP_MAC_SIZE);
			ok = (ioctl(ioctl_fd, SIOCSIFHWADDR, &ifr) == 0);

			if (ok) {
				memset(&ifr, 0, sizeof(ifr));
				memcpy(ifr.ifr_name, tap->ifname, sizeof(ifr.ifr_name));
				ifr.ifr_mtu = (int)tap->mtu;
				ok = (ioctl(ioctl_fd, SIOCSIFMTU, &ifr) == 0);
			}

			if (ok) {
				memset(&ifr, 0, sizeof(ifr));
				memcpy(ifr.ifr_name, tap->ifname, sizeof(ifr.ifr_name));
				ok = (ioctl(ioctl_fd, SIOCGIFFLAGS, &ifr) == 0);
			}

			if (ok) {
				ifr.ifr_flags = (short)(ifr.ifr_flags | IFF_UP | IFF_RUNNING | IFF_NOARP);
				ok = (ioctl(ioctl_fd, SIOCSIFFLAGS, &ifr) == 0);
			}

			close(ioctl_fd);
		}
	}

	return ok;
}

static bool mycelTapConfigureIpv6(const MycelTap* tap) {
	bool ok = false;

	if ((tap != nullptr) && (tap->ifname[0] != '\0')) {
		const unsigned int ifindex = if_nametoindex(tap->ifname);

		if (ifindex > 0U) {
			const int ioctl6_fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);

			if (ioctl6_fd >= 0) {
				struct in6_ifreq ifr6 = {};
				memcpy(&ifr6.ifr6_addr, tap->local_ipv6, (size_t)MYCEL_TAP_IPV6_SIZE);
				ifr6.ifr6_prefixlen = (uint32_t)MYCEL_TAP_IPV6_PREFIX_LEN;
				ifr6.ifr6_ifindex = (int)ifindex;

				ok = (ioctl(ioctl6_fd, SIOCSIFADDR, &ifr6) == 0);
				close(ioctl6_fd);
			}
		}
	}

	return ok;
}

#pragma endregion

#pragma region TAP API implementation

bool mycelTapDeriveMac(const MycelPeerId* peer_id, uint8_t out_mac[MYCEL_TAP_MAC_SIZE]) {
	bool ok = false;

	if ((peer_id != nullptr) && (out_mac != nullptr)) {
		out_mac[0] = (uint8_t)((peer_id->bytes[0] & 0xFEU) | 0x02U);
		memcpy(&out_mac[1], &peer_id->bytes[1], (size_t)MYCEL_TAP_MAC_SIZE - 1U);
		ok = true;
	}

	return ok;
}

bool mycelTapDeriveIpv6(const MycelPeerId* peer_id, uint8_t out_ipv6[MYCEL_TAP_IPV6_SIZE]) {
	bool ok = false;

	if ((peer_id != nullptr) && (out_ipv6 != nullptr)) {
		out_ipv6[0] = 0xFDU;
		memcpy(&out_ipv6[1], peer_id->bytes, (size_t)MYCEL_TAP_IPV6_SIZE - 1U);
		ok = true;
	}

	return ok;
}

MycelTapErr mycelTapOpen(
	MycelTapPtr tap,
	const char* requested_name,
	const MycelPeerId* local_peer_id,
	uint32_t mtu
) {
	MycelTapErr output = MYCEL_TAP_ERR_NULL;

	if ((tap != nullptr) && (local_peer_id != nullptr)) {
		memset(tap, 0, sizeof(*tap));
		tap->fd = -1;

		const char* name = ((requested_name != nullptr) && (requested_name[0] != '\0'))
			? requested_name
			: "mycel%d";
		const size_t name_len = strlen(name);
		const uint32_t eff_mtu = (mtu > 0U) ? mtu : (uint32_t)MYCEL_TAP_DEFAULT_MTU;

		output = ((name_len < (size_t)IFNAMSIZ) &&
			(eff_mtu >= 1280U) &&
			(eff_mtu <= (uint32_t)MYCEL_FRAME_HARD_PAYLOAD_MAX))
			? MYCEL_TAP_OK
			: MYCEL_TAP_ERR_INVALID_ARG;

		if (output == MYCEL_TAP_OK) {
			tap->mtu = eff_mtu;
			(void)mycelTapDeriveMac(local_peer_id, tap->local_mac);
			(void)mycelTapDeriveIpv6(local_peer_id, tap->local_ipv6);

			tap->fd = open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
			output = (tap->fd >= 0) ? MYCEL_TAP_OK : MYCEL_TAP_ERR_IO;
		}

		if (output == MYCEL_TAP_OK) {
			struct ifreq ifr = {};
			ifr.ifr_flags = (short)(IFF_TAP | IFF_NO_PI);
			memcpy(ifr.ifr_name, name, name_len + 1U);

			if (ioctl(tap->fd, TUNSETIFF, &ifr) == 0) {
				memcpy(tap->ifname, ifr.ifr_name, sizeof(tap->ifname));
				tap->ifname[IFNAMSIZ - 1U] = '\0';
			} else {
				output = MYCEL_TAP_ERR_IO;
			}
		}

		if (output == MYCEL_TAP_OK) {
			output = (mycelTapConfigureLink(tap) && mycelTapConfigureIpv6(tap))
				? MYCEL_TAP_OK
				: MYCEL_TAP_ERR_IO;
		}

		if (output == MYCEL_TAP_OK) {
			tap->is_open = true;
		} else {
			mycelTapClose(tap);
		}
	}

	return output;
}

void mycelTapClose(MycelTapPtr tap) {
	if (tap != nullptr) {
		if (tap->fd >= 0) {
			close(tap->fd);
			tap->fd = -1;
		}
		memset(tap, 0, sizeof(*tap));
		tap->fd = -1;
	}
}

MycelTapErr mycelTapWriteFrame(
	const MycelTap* tap,
	const uint8_t dst_mac[MYCEL_TAP_MAC_SIZE],
	const uint8_t src_mac[MYCEL_TAP_MAC_SIZE],
	uint16_t ethertype,
	const uint8_t* payload,
	size_t payload_len
) {
	MycelTapErr output = MYCEL_TAP_ERR_NULL;
	const bool valid_payload = (payload_len == 0U) || (payload != nullptr);

	if ((tap != nullptr) && (dst_mac != nullptr) && (src_mac != nullptr) && valid_payload) {
		output = (tap->is_open && (tap->fd >= 0)) ? MYCEL_TAP_OK : MYCEL_TAP_ERR_INVALID_ARG;

		const size_t total_len = (size_t)MYCEL_TAP_ETH_HDR_SIZE + payload_len;
		if ((output == MYCEL_TAP_OK) && (total_len > (size_t)MYCEL_TAP_MAX_FRAME_SIZE)) {
			output = MYCEL_TAP_ERR_BUFFER;
		}

		if (output == MYCEL_TAP_OK) {
			uint8_t frame_buf[MYCEL_TAP_MAX_FRAME_SIZE] = {};
			memcpy(&frame_buf[0], dst_mac, (size_t)MYCEL_TAP_MAC_SIZE);
			memcpy(&frame_buf[6], src_mac, (size_t)MYCEL_TAP_MAC_SIZE);
			frame_buf[12] = (uint8_t)((ethertype >> 8U) & 0xFFU);
			frame_buf[13] = (uint8_t)(ethertype & 0xFFU);

			if (payload_len > 0U) {
				memcpy(&frame_buf[MYCEL_TAP_ETH_HDR_SIZE], payload, payload_len);
			}

			const ssize_t rc = write(tap->fd, frame_buf, total_len);
			if (rc == (ssize_t)total_len) {
				output = MYCEL_TAP_OK;
			} else if ((rc < 0) && ((errno == EAGAIN) || (errno == EWOULDBLOCK))) {
				output = MYCEL_TAP_ERR_WOULD_BLOCK;
			} else {
				output = MYCEL_TAP_ERR_IO;
			}
		}
	}

	return output;
}

MycelTapErr mycelTapReadFrame(
	const MycelTap* tap,
	uint8_t* out_buf,
	size_t out_cap,
	size_t* out_len
) {
	MycelTapErr output = MYCEL_TAP_ERR_NULL;

	if (out_len != nullptr) {
		*out_len = 0U;
	}

	if ((tap != nullptr) && (out_buf != nullptr) && (out_len != nullptr)) {
		output = (tap->is_open && (tap->fd >= 0) && (out_cap >= (size_t)MYCEL_TAP_ETH_HDR_SIZE))
			? MYCEL_TAP_OK
			: MYCEL_TAP_ERR_INVALID_ARG;

		if (output == MYCEL_TAP_OK) {
			const ssize_t rc = read(tap->fd, out_buf, out_cap);

			if (rc > 0) {
				*out_len = (size_t)rc;
				output = MYCEL_TAP_OK;
			} else if ((rc < 0) && ((errno == EAGAIN) || (errno == EWOULDBLOCK))) {
				output = MYCEL_TAP_ERR_WOULD_BLOCK;
			} else {
				output = MYCEL_TAP_ERR_IO;
			}
		}
	}

	return output;
}

#pragma endregion