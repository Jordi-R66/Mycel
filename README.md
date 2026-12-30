# Mycel

**Mycel** is a low-level, transport-agnostic peer-to-peer mesh networking stack written in C for Linux. It decouples node identity and routing from underlying network interfaces, allowing peers to exchange authenticated, post-quantum encrypted frames seamlessly over raw Ethernet (L2), raw IPv4/IPv6 (L3), UDP, and TCP.

> **Status:** Early development — core protocol framing, transport drivers, and daemon scaffolding are currently under active implementation.

## Architecture

The repository is structured as a single C monorepo producing four distinct targets:

* **`libmycel`**: The core protocol engine. Implements the binary wire format, transport abstraction drivers (L2/L3/L4), S/Kademlia distributed hash table (DHT) routing, NAT traversal, and post-quantum cryptographic handshakes.
* **`myceld`**: A lightweight background system daemon built on `libmycel`. It manages network sockets via `epoll`, maintains mesh routing tables, drops root privileges immediately after acquiring `CAP_NET_RAW`, and exposes a local Unix domain socket IPC interface.
* **`libmycel-client`**: A client SDK allowing external applications (C, Java via JNI/FFM, Python, etc.) to connect to the local `myceld` instance to send and receive payloads over the mesh without managing raw sockets or routing state.
* **`mycel-ctl`**: A command-line utility for inspecting peer tables, active transport interfaces, and node diagnostics.

## Key Technical Features

* **Transport Polymorphism (L2 / L3 / L4):** Nodes encapsulate a unified core frame across multiple link and transport layers simultaneously:
  * **Ethernet (`AF_PACKET`):** Zero-configuration local discovery and direct link communication without an IP stack.
  * **Raw IP (`SOCK_RAW`):** Direct IPv4/IPv6 encapsulation for private networks and point-to-point links.
  * **UDP & TCP (`AF_INET` / `AF_INET6`):** Internet routing, NAT hole punching, and strict firewall fallback.
* **Cryptographic Node Identity:** Nodes are addressed by a 256-bit `Peer ID` derived from their long-term public key rather than transient IP addresses.
* **Post-Quantum Security:** Built on **OpenSSL 3.5+**, leveraging **ML-KEM (FIPS 203)** for key establishment, **ML-DSA (FIPS 204)** for node authentication, and **ChaCha20-Poly1305** for authenticated symmetric packet transport.
* **Hardened DHT Routing:** Uses **S/Kademlia** with identity proof-of-work and disjoint lookup paths to mitigate Sybil and eclipse attacks.

## Build Requirements

Targeting **Debian 13 (Trixie)** or newer Linux distributions with kernel `epoll` and `AF_PACKET` support:

* C11 compiler (`gcc` or `clang`)
* `cmake` (>= 3.25) and `pkg-config`
* `libssl-dev` (>= 3.5.0 for native ML-KEM / ML-DSA support)
* `libcap-ng-dev` (for dropping `CAP_NET_RAW` privileges)
* `libcmocka-dev` (optional, for running the unit test suite)

```bash
sudo apt install build-essential cmake pkg-config libssl-dev libcap-ng-dev libcmocka-dev
```

## Building

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)
```

## License

MSL 2.0