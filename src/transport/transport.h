#pragma once

#ifndef MYCEL_TRANSPORT_TRANSPORT_H
#define MYCEL_TRANSPORT_TRANSPORT_H 1

#include <stddef.h>
#include <stdint.h>

#include "mycel/types.h"
#include "core/session.h"

#pragma region Transport constants and errors

/// Sizing limits, defaults, and framing constants for network transports.
typedef enum mycel_transport_const : uint32_t {
	MYCEL_TRANSPORT_MAX_IFNAME_LEN = 16,                             ///< Maximum Linux interface name length (IFNAMSIZ)
	MYCEL_TRANSPORT_MAX_BIND_ADDR_LEN = 64,                          ///< Maximum literal IPv4/IPv6 bind address string length
	MYCEL_TRANSPORT_MAX_IFACES = 32,                                 ///< Maximum number of simultaneously active interfaces
	MYCEL_TRANSPORT_IP4_ADDR_LEN = 7,                                ///< Canonical IPv4 endpoint payload length (ver + port + addr)
	MYCEL_TRANSPORT_IP6_ADDR_LEN = 19,                               ///< Canonical IPv6 endpoint payload length (ver + port + addr)
	MYCEL_TRANSPORT_ETH_ADDR_LEN = 6,                                ///< Canonical Ethernet L2 MAC address length in bytes
	MYCEL_TRANSPORT_RAW_IP4_ADDR_LEN = 5,                            ///< Canonical Raw IPv4 endpoint payload length (ver + addr)
	MYCEL_TRANSPORT_RAW_IP6_ADDR_LEN = 17,                           ///< Canonical Raw IPv6 endpoint payload length (ver + addr)
	MYCEL_TRANSPORT_DEFAULT_PORT = 7777,                             ///< Default port for IP-based transports
	MYCEL_TRANSPORT_DEFAULT_ETHERTYPE = 0x88B5,                      ///< Default IEEE 802 Local Experimental EtherType for L2
	MYCEL_TRANSPORT_DEFAULT_IP_PROTO = 253,                          ///< Default RFC 3692 experimental IP protocol number for L3
	MYCEL_TRANSPORT_L2_WIRE_MTU = 1500,                              ///< Maximum single-fragment payload size on Ethernet L2
	MYCEL_TRANSPORT_L3_WIRE_MTU = 1460,                              ///< Maximum single-fragment payload size on Raw IP L3
	MYCEL_TRANSPORT_DEFAULT_MTU = MYCEL_SESSION_MAX_WIRE_FRAME_SIZE, ///< Default maximum wire frame payload supported (16481 bytes)
	MYCEL_TRANSPORT_TCP_FRAME_HDR_SIZE = 4,                          ///< Big-Endian uint32 length prefix used for TCP stream framing
	MYCEL_TRANSPORT_TCP_MAX_CONNS = 64,                              ///< Maximum concurrent peer TCP connections per interface
	MYCEL_TRANSPORT_TCP_LISTEN_BACKLOG = 32                          ///< Kernel listen backlog for TCP interfaces
} MycelTransportConst;

/// Error codes returned by transport manager and protocol driver operations.
typedef enum mycel_transport_err : int8_t {
	MYCEL_TRANSPORT_OK = 0,                 ///< Operation succeeded
	MYCEL_TRANSPORT_ERR_NULL = -1,          ///< Null pointer passed as argument
	MYCEL_TRANSPORT_ERR_INVALID_ARG = -2,   ///< Invalid parameter, protocol, or interface mismatch
	MYCEL_TRANSPORT_ERR_UNSUPPORTED = -3,   ///< Protocol kind declared but has no registered driver
	MYCEL_TRANSPORT_ERR_NOMEM = -4,         ///< Internal driver memory allocation failed
	MYCEL_TRANSPORT_ERR_IO = -5,            ///< Underlying OS socket or epoll error
	MYCEL_TRANSPORT_ERR_WOULD_BLOCK = -6,   ///< Non-blocking socket has no data ready or TX queue is full
	MYCEL_TRANSPORT_ERR_BUFFER = -7,        ///< Buffer too small or received datagram truncated
	MYCEL_TRANSPORT_ERR_ADDR_FORMAT = -8,   ///< Malformed bind address or endpoint string
	MYCEL_TRANSPORT_ERR_CRYPTO = -9,        ///< Failed to compute SHA3-256 addr_hash
	MYCEL_TRANSPORT_ERR_CLOSED = -10,       ///< Interface is closed or uninitialized
	MYCEL_TRANSPORT_ERR_TABLE_FULL = -11,   ///< Interface or connection table capacity reached
	MYCEL_TRANSPORT_ERR_NOT_FOUND = -12     ///< Requested interface ID or fd not found
} MycelTransportErr;

#pragma endregion

#pragma region Data structures and driver vtable

typedef struct mycel_net_iface MycelNetIface, * MycelNetIfacePtr;

/// Declarative configuration used to attach a local interface with a base protocol.
typedef struct mycel_iface_config {
	MycelTransportKind protocol;                       ///< Base transport protocol (UDP, TCP, ETHERNET_L2, RAW_IP_L3)
	char ifname[MYCEL_TRANSPORT_MAX_IFNAME_LEN];       ///< Optional Linux interface name (required for ETHERNET_L2)
	char bind_addr[MYCEL_TRANSPORT_MAX_BIND_ADDR_LEN]; ///< Optional local IPv4/IPv6 bind literal (empty = 0.0.0.0)
	uint16_t port;                                     ///< Local port (0 = ephemeral kernel-assigned port)
	uint16_t protocol_param;                           ///< Driver-specific parameter (EtherType for L2, IP proto for L3)
	uint32_t mtu;                                      ///< Maximum wire frame size (0 = driver default)
} MycelIfaceConfig, * MycelIfaceConfigPtr;

/// Polymorphic driver vtable implemented by each concrete transport protocol.
typedef struct mycel_transport_ops {
	MycelTransportKind kind;  ///< Protocol kind handled by this driver
	const char* name;         ///< Short driver identifier ("udp", "tcp", "eth-l2", "raw-ip")
	bool is_stream;           ///< True for stream-oriented transports requiring internal framing (TCP)
	uint32_t default_mtu;     ///< Default wire frame MTU supported by this driver

	/// Opens the OS socket(s) and initializes iface->fd and iface->driver_ctx.
	MycelTransportErr(*open)(MycelNetIfacePtr iface, const MycelIfaceConfig* cfg);

	/// Releases all OS file descriptors and driver_ctx memory held by iface.
	void (*close)(MycelNetIfacePtr iface);

	/// Sends a single complete wire frame to dst over iface.
	MycelTransportErr(*send)(
		MycelNetIfacePtr iface,
		const MycelEndpoint* dst,
		const uint8_t* data,
		size_t len,
		size_t* out_sent
		);

	/// Receives the next complete wire frame from iface (and drives internal I/O for stream drivers).
	MycelTransportErr(*recv)(
		MycelNetIfacePtr iface,
		uint8_t* buf,
		size_t buf_cap,
		size_t* out_len,
		MycelEndpointPtr out_src
		);

	/// Parses a human-readable endpoint string into a canonical MycelEndpoint bound to iface.
	MycelTransportErr(*parseEndpoint)(
		const MycelNetIface* iface,
		const char* endpoint_str,
		MycelEndpointPtr out_ep
		);

	/// Formats a canonical MycelEndpoint into a human-readable string for IPC reporting.
	MycelTransportErr(*formatEndpoint)(
		const MycelEndpoint* ep,
		char* out_buf,
		size_t out_cap
		);
} MycelTransportOps, * MycelTransportOpsPtr;

/// Active network interface instance managed by the daemon reactor.
struct mycel_net_iface {
	uint16_t iface_id;                                ///< Unique non-zero interface identifier (0 = free slot)
	int fd;                                           ///< Non-blocking pollable fd registered in the daemon epoll loop
	MycelTransportKind protocol;                      ///< Base transport protocol bound to this interface
	const MycelTransportOps* ops;                     ///< Concrete protocol driver vtable
	char ifname[MYCEL_TRANSPORT_MAX_IFNAME_LEN];      ///< Bound Linux interface name, if any
	uint16_t bound_port;                              ///< Effective local port after bind (for IP transports)
	uint32_t mtu;                                     ///< Active maximum wire frame size
	bool is_open;                                     ///< True while the underlying socket/epoll instance is live
	void* driver_ctx;                                 ///< Opaque driver-owned private state
};

/// Registry of active network interfaces owned by the daemon.
typedef struct mycel_transport_manager {
	MycelNetIface ifaces[MYCEL_TRANSPORT_MAX_IFACES]; ///< Fixed pool of interface slots
	size_t active_count;                              ///< Number of currently open interfaces
	uint16_t next_iface_id;                           ///< Monotonic allocator for unique iface_id values
} MycelTransportManager, * MycelTransportManagerPtr;

#define MYCEL_IFACE_CONFIG_STRUCT_SIZE sizeof(MycelIfaceConfig)
#define MYCEL_NET_IFACE_STRUCT_SIZE sizeof(MycelNetIface)
#define MYCEL_TRANSPORT_MANAGER_STRUCT_SIZE sizeof(MycelTransportManager)

#pragma endregion

#pragma region Driver registry and manager API

/// Returns the driver vtable for kind, or nullptr if kind is unsupported.
const MycelTransportOps* mycelTransportGetOps(MycelTransportKind kind);

/// Returns the built-in UDP transport driver vtable.
const MycelTransportOps* mycelTransportUdpOps(void);

/// Returns the built-in TCP transport driver vtable.
const MycelTransportOps* mycelTransportTcpOps(void);

/// Returns the built-in raw Ethernet L2 (AF_PACKET) transport driver vtable.
const MycelTransportOps* mycelTransportEthL2Ops(void);

/// Returns the built-in raw IP L3 (SOCK_RAW) transport driver vtable.
const MycelTransportOps* mycelTransportRawIpOps(void);

/// Initializes a transport manager with zero active interfaces.
MycelTransportErr mycelTransportManagerInit(MycelTransportManagerPtr mgr);

/// Closes all open interfaces and resets mgr.
void mycelTransportManagerDestroy(MycelTransportManagerPtr mgr);

/// Opens and registers a new interface matching cfg, optionally returning its handle in out_iface.
MycelTransportErr mycelTransportAddIface(
	MycelTransportManagerPtr mgr,
	const MycelIfaceConfig* cfg,
	MycelNetIfacePtr* out_iface
);

/// Closes and removes the active interface identified by iface_id.
MycelTransportErr mycelTransportRemoveIface(MycelTransportManagerPtr mgr, uint16_t iface_id);

/// Looks up an active interface by its iface_id, or returns nullptr.
MycelNetIfacePtr mycelTransportFindById(MycelTransportManagerPtr mgr, uint16_t iface_id);

/// Looks up an active interface by its pollable fd, or returns nullptr.
MycelNetIfacePtr mycelTransportFindByFd(MycelTransportManagerPtr mgr, int fd);

#pragma endregion

#pragma region Endpoint and I/O dispatch API

/// Computes the deterministic SHA3-256 addr_hash of ep from (transport, addr_len, addr).
MycelTransportErr mycelTransportComputeAddrHash(MycelEndpointPtr ep);

/// Sends a complete wire frame to dst through iface.
MycelTransportErr mycelTransportSend(
	MycelNetIfacePtr iface,
	const MycelEndpoint* dst,
	const uint8_t* data,
	size_t len,
	size_t* out_sent
);

/// Receives the next complete wire frame available on iface, or MYCEL_TRANSPORT_ERR_WOULD_BLOCK.
MycelTransportErr mycelTransportRecv(
	MycelNetIfacePtr iface,
	uint8_t* buf,
	size_t buf_cap,
	size_t* out_len,
	MycelEndpointPtr out_src
);

/// Parses endpoint_str using iface's driver into out_ep (including addr_hash).
MycelTransportErr mycelTransportParseEndpoint(
	const MycelNetIface* iface,
	const char* endpoint_str,
	MycelEndpointPtr out_ep
);

/// Formats ep into a human-readable string using the driver matching ep->transport.
MycelTransportErr mycelTransportFormatEndpoint(
	const MycelEndpoint* ep,
	char* out_buf,
	size_t out_cap
);

/// Shared IPv4/IPv6 endpoint parser used by IP-based drivers (UDP/TCP).
MycelTransportErr mycelTransportIpParseEndpoint(
	const MycelNetIface* iface,
	const char* scheme,
	const char* endpoint_str,
	MycelEndpointPtr out_ep
);

/// Shared IPv4/IPv6 endpoint formatter used by IP-based drivers (UDP/TCP).
MycelTransportErr mycelTransportIpFormatEndpoint(
	const MycelEndpoint* ep,
	const char* scheme,
	char* out_buf,
	size_t out_cap
);

#pragma endregion

#endif