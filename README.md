# Mycel

**Mycel** is a low-level, transport-agnostic peer-to-peer mesh networking stack written in C23 for Linux. It decouples cryptographic node identity and routing from underlying network interfaces, allowing peers to exchange authenticated, post-quantum encrypted frames seamlessly across multiple transports.

> **Status:** **v0.1.0 (MVP)** - Core post-quantum handshake, UDP/TCP multi-interface transports, Kademlia DHT, multi-hop relaying, `myceld` daemon, `libmycel-client` SDK, and `mycel-ctl` CLI are implemented and verified (9/9 CMocka test suites passing).

## Architecture

The repository is structured as a single C monorepo producing four distinct targets:

* **`libmycel`**: The core protocol engine. Implements the binary wire format, frame codecs, post-quantum cryptographic handshakes and sessions, Kademlia DHT routing with passive link metrics, and multi-interface transport drivers.
* **`myceld`**: A lightweight background daemon built on `libmycel`. It multiplexes network sockets, timers, signals, and a local Unix domain socket IPC server inside a single `epoll` reactor, and applies privilege dropping and process hardening after opening interfaces.
* **`libmycel-client`**: A C shared library SDK allowing external applications (C, Java via JNI/FFM, Python, etc.) to talk to a local `myceld` instance over Unix IPC without managing raw sockets or routing state.
* **`mycel-ctl`**: A command-line utility built on `libmycel-client` to inspect node status, list peers, send messages, and listen for incoming traffic.

## Implemented Features (v0.1.0)

* **Post-Quantum Link Cryptography (OpenSSL 3.5+):**
  * **ML-KEM-768 (FIPS 203)** for ephemeral key establishment.
  * **ML-DSA-65 (FIPS 204)** for mutual node authentication.
  * **ChaCha20-Poly1305** for authenticated hop-by-hop symmetric frame transport with a 64-bit anti-replay window.
  * **SHA3-256** for 256-bit `Peer ID` derivation and stateless HMAC anti-DoS handshake cookies.
* **Multi-Interface L4 Transports:** Non-blocking **UDP** and **TCP** (IPv4/IPv6) drivers running concurrently on a single node, with dynamic interface management.
* **Kademlia DHT & Multi-Hop Relaying:**
  * 256-bucket Kademlia routing table with LRU eclipse-resistant replacement and anti-poisoning `FIND_NODE` / `FIND_NODE_RESP` handling.
  * Passive link telemetry (EWMA RTT via `PING`/`PONG`, probe failure tracking, `WOULD_BLOCK` congestion signaling) and integer link-cost estimation.
  * Loop-free multi-hop `DATA` relaying across heterogeneous transports (e.g., `UDP -> TCP`).
* **Daemon, IPC & CLI:**
  * Unified `epoll` reactor (`myceld`) with `timerfd`, `signalfd`, optional persistent key file (`-k`), and privilege hardening (`setuid`/`setgid`, `PR_SET_DUMPABLE=0`, `PR_SET_NO_NEW_PRIVS`).
  * Full Unix IPC client library (`libmycel-client`) and CLI (`mycel-ctl`) supporting `version`, `status`, `peers`, `send`, and `listen`.

## Planned Features (Roadmap)

* **End-to-End (E2E) Post-Quantum Encryption:**
  * Logical end-to-end PQ sessions (ML-KEM-768 + ML-DSA-65 + ChaCha20-Poly1305) tunneled over multi-hop `DATA` frames so intermediate relay nodes only see routing headers (`src`, `dest`, `ttl`) and cannot decrypt transiting payloads.
* **Ergonomics & Identity Persistence:**
  * Automatic persistent identity storage by default (with an explicit `--ephemeral` flag for temporary nodes).
  * Unified deterministic IPC socket resolution (`-s`, `MYCEL_SOCKET`, `$XDG_RUNTIME_DIR/mycel/`, `/run/mycel/`).
  * Outbound-only / ephemeral port mode (connecting to the mesh without declaring fixed listening ports).
* **Application-Level Port Multiplexing:**
  * Extended 32/64-bit application ports (or service-name hashes) carried in `DATA` frames to route traffic to specific local applications.
  * IPC `LISTENING` mode (`BIND_PORT` / `UNBIND_PORT`) so multiple local apps can share one `myceld` without receiving each other's payloads.
* **Virtual Network Interface (Linux TUN):**
  * Expose each node as a dedicated Linux network interface (`mycel0`, `mycel1`, ...) visible in `ip a` / `ifconfig` and natively inspectable in cleartext with Wireshark for local RX/TX traffic (excluding relayed transit frames).
  * Deterministic `Peer ID -> IPv6 ULA` address mapping to allow unmodified IPv6 applications (`ssh`, `ping`, browsers) to communicate over the mesh, paired with `libcap-ng` (`CAP_NET_ADMIN`) privilege dropping.
* **Low-Level Transports (L2 / L3) & Fragmentation:**
  * Raw Ethernet (`AF_PACKET`, L2) for zero-configuration local mesh links without an IP stack.
  * Raw IP (`SOCK_RAW`, L3) for direct IPv4/IPv6 encapsulation.
  * Transport-level segmentation and `MYCEL_FLAG_FRAGMENT` reassembly to carry ~6.5 KB PQ handshakes over 1500-byte MTUs.
* **Advanced Routing, Security & Diagnostics:**
  * S/Kademlia hardening (identity proof-of-work and disjoint lookup paths) and NAT traversal / hole punching.
  * Passive burst throughput estimation (`burst_bps`), `MYCEL_FLAG_ACK_REQ` loss tracking, and on-demand diagnostic speedtests gated by `MYCEL_CAP_DIAG`.

## Build Requirements

Targeting **Debian 13 (Trixie)** or newer Linux distributions with `epoll` support:

* C23 compiler (`gcc` or `clang`)
* `cmake` (>= 3.25) and `pkg-config`
* `libssl-dev` (>= 3.5.0 for native ML-KEM / ML-DSA support)
* `libcap-ng-dev`
* `libcmocka-dev` (optional, for running the unit test suite)

```bash
sudo apt install build-essential cmake pkg-config libssl-dev libcap-ng-dev libcmocka-dev
```

## Building & Testing

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build -j$(nproc)
ctest --test-dir build --output-on-failure
```

## Quickstart (Local 2-Node Mesh)

1. **Start Node A:**
   ```bash
   ./build/myceld -s /tmp/mycel-a.sock -k /tmp/node-a.key -l udp://127.0.0.1:7777
   ```
2. **Start Node B (bootstrapping to Node A):**
   ```bash
   ./build/myceld -s /tmp/mycel-b.sock -k /tmp/node-b.key -l udp://127.0.0.1:7778 -p udp://127.0.0.1:7777
   ```
3. **Inspect & exchange encrypted messages via `mycel-ctl`:**
   ```bash
   ./build/mycel-ctl -s /tmp/mycel-a.sock status
   ./build/mycel-ctl -s /tmp/mycel-a.sock peers
   ./build/mycel-ctl -s /tmp/mycel-b.sock listen
   # In another terminal (using Node B's 64-char hex Peer ID):
   ./build/mycel-ctl -s /tmp/mycel-a.sock send <NODE_B_PEER_ID> "hello post-quantum mesh"
   ```

## License

MSL 2.0