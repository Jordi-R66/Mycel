#pragma once

#ifndef MYCEL_DAEMON_TUN_H
#define MYCEL_DAEMON_TUN_H 1

#include <net/if.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "common/frame.h"

#pragma region TAP constants and errors

typedef enum mycel_tap_const : uint32_t {
	MYCEL_TAP_ETH_HDR_SIZE = 14U,
	MYCEL_TAP_MAC_SIZE = 6U,
	MYCEL_TAP_IPV6_SIZE = 16U,
	MYCEL_TAP_IPV6_PREFIX_LEN = 8U,
	MYCEL_TAP_ETHERTYPE_IPV6 = 0x86DDU,
	MYCEL_TAP_ETHERTYPE_MYCEL = 0x88B5U,
	MYCEL_TAP_DEFAULT_MTU = 1400U,
	MYCEL_TAP_MAX_FRAME_SIZE = MYCEL_TAP_ETH_HDR_SIZE + MYCEL_FRAME_HARD_PAYLOAD_MAX
} MycelTapConst;

typedef enum mycel_tap_err : int8_t {
	MYCEL_TAP_OK = 0,
	MYCEL_TAP_ERR_NULL = -1,
	MYCEL_TAP_ERR_INVALID_ARG = -2,
	MYCEL_TAP_ERR_IO = -3,
	MYCEL_TAP_ERR_WOULD_BLOCK = -4,
	MYCEL_TAP_ERR_BUFFER = -5
} MycelTapErr;

#pragma endregion

#pragma region Data structures

typedef struct mycel_tap {
	int fd;
	bool is_open;
	uint32_t mtu;
	char ifname[IFNAMSIZ];
	uint8_t local_mac[MYCEL_TAP_MAC_SIZE];
	uint8_t local_ipv6[MYCEL_TAP_IPV6_SIZE];
} MycelTap, * MycelTapPtr;

#pragma endregion

#pragma region TAP API

/// Derives a deterministic locally-administered unicast MAC address from peer_id.
bool mycelTapDeriveMac(const MycelPeerId* peer_id, uint8_t out_mac[MYCEL_TAP_MAC_SIZE]);

/// Derives a deterministic IPv6 ULA address (fd00::/8) from peer_id.
bool mycelTapDeriveIpv6(const MycelPeerId* peer_id, uint8_t out_ipv6[MYCEL_TAP_IPV6_SIZE]);

/// Opens a Linux IFF_TAP | IFF_NO_PI virtual interface (default name "mycel%d"),
/// configures its MAC, MTU, IFF_UP | IFF_NOARP flags, and assigns its fd00::/8 IPv6 ULA.
MycelTapErr mycelTapOpen(
	MycelTapPtr tap,
	const char* requested_name,
	const MycelPeerId* local_peer_id,
	uint32_t mtu
);

/// Closes the TAP file descriptor and zeroes tap.
void mycelTapClose(MycelTapPtr tap);

/// Writes an Ethernet frame (dst_mac | src_mac | ethertype | payload) to the TAP device.
MycelTapErr mycelTapWriteFrame(
	const MycelTap* tap,
	const uint8_t dst_mac[MYCEL_TAP_MAC_SIZE],
	const uint8_t src_mac[MYCEL_TAP_MAC_SIZE],
	uint16_t ethertype,
	const uint8_t* payload,
	size_t payload_len
);

/// Reads a single raw Ethernet frame from the non-blocking TAP device.
/// Returns MYCEL_TAP_ERR_WOULD_BLOCK when no frame is ready.
MycelTapErr mycelTapReadFrame(
	const MycelTap* tap,
	uint8_t* out_buf,
	size_t out_cap,
	size_t* out_len
);

#pragma endregion

#endif