# Mycel

**Mycel** is a low-level, transport-agnostic peer-to-peer mesh networking stack written in C23 for Linux. It decouples cryptographic node identity and routing from underlying network interfaces, allowing peers to exchange authenticated, post-quantum encrypted frames seamlessly across multiple transports.

> **Status:** **v0.4.1** - Post-quantum hop-by-hop and end-to-end (E2E) encryption, decoupled identity key rotation with anti-rollback delegations, virtual group nodes (`GroupId`) with configurable architectures and sender masking, multi-interface L2/L3/L4 transports (**UDP**, **TCP**, plus **Raw Ethernet `AF_PACKET`** and **Raw IP `SOCK_RAW`** in `libmycel`) with automatic MTU fragmentation/reassembly, S/Kademlia-hardened DHT with passive telemetry, NAT hole punching, on-demand diagnostic speedtest (`MYCEL_CAP_DIAG`), multi-hop relaying, 32-bit application port multiplexing, virtual Linux TAP interface (`mycel0`, IPv6 ULA + Wireshark Lua dissector `0x88B5`), configuration file + `SIGHUP` hot reload, `systemd` service with `CAP_NET_ADMIN`, Debian `.deb` packaging, and automated GitHub Releases (14/14 CMocka test suites passing).

> **Documentation:** Full architecture guides, multi-hop lab walkthroughs, CLI/SDK reference, and protocol glossary are available in the **[Mycel GitHub Wiki](https://github.com/Jordi-R66/Mycel/wiki/)**.

---

## Architecture

The repository is structured as a single C monorepo producing four distinct targets:

* **`libmycel`**: The core protocol engine. Implements the binary wire format, frame codecs, post-quantum cryptographic handshakes and sessions (hop-by-hop + E2E), decoupled identity delegation/rotation, virtual group nodes, on-demand diagnostic speedtest, S/Kademlia DHT routing with passive link metrics, NAT hole-punching coordination, transport-level fragmentation, and multi-interface L2/L3/L4 transport drivers.
* **`myceld`**: A lightweight background daemon (`/usr/sbin/myceld`) built on `libmycel`. It multiplexes network sockets, a virtual Linux TAP device (`mycel0`), timers, signals (`SIGHUP` hot reload), and a local Unix domain socket IPC server inside a single `epoll` reactor, handles application port binding/demultiplexing and async speedtest sessions, and drops privileges/capabilities (`libcap-ng`) after opening interfaces.
* **`libmycel-client`**: A C shared library SDK (API v0.4.1) allowing external applications (C, Java via JNI/FFM, Python, etc.) to talk to a local `myceld` instance over Unix IPC without managing raw sockets or routing state.
* **`mycel-ctl`**: A command-line utility (`/usr/bin/mycel-ctl`) built on `libmycel-client` to discover local instances, inspect node status, list peers, send messages to specific application ports, bind/listen for incoming traffic, and run on-demand diagnostic speedtests.

## Key Capabilities (v0.4.1)

* **Layered Post-Quantum Cryptography (OpenSSL 3.5+):** ML-KEM-768 (FIPS 203), ML-DSA-65 (FIPS 204), ChaCha20-Poly1305 AEAD with 64-bit anti-replay window, SHA3-256 `PeerId` derivation, and systematic E2E node encryption with **relay blindness**.
* **Identity Key Rotation & Virtual Groups:** Decoupled operational key rotation via signed `MycelKeyDelegation` attestations (`src/core/identity.{h,c}`), and 256-bit `GroupId` virtual group nodes (`src/core/group.{h,c}`) with selectable topologies and sender masking.
* **Heterogeneous Transports & Fragmentation:** Concurrent non-blocking **UDP** and **TCP** (IPv4/IPv6) in `myceld`, plus **Raw Ethernet L2 (`AF_PACKET`)** and **Raw IP L3 (`SOCK_RAW`)** drivers in `libmycel`, backed by a 12-byte `MYCEL_FLAG_FRAGMENT` header and 32-slot out-of-order reassembler for ~11.8 KB PQ handshakes.
* **S/Kademlia DHT, Telemetry & NAT Traversal:** 256-bucket Kademlia routing with identity PoW, up to 4 disjoint lookup paths, passive link-cost telemetry (`RTT`, `ACK` loss, `WOULD_BLOCK`, `burst_bps`), and relay-coordinated UDP NAT hole punching.
* **Virtual TAP (`mycel0`) & Wireshark Visibility:** Automatic `IFF_TAP | IFF_NO_PI | IFF_NOARP` interface mapping `PeerId` to deterministic IPv6 ULA (`fd00::/8`) tunneled over E2E port `1`, plus `0x88B5` local frame mirroring decoded by `packaging/wireshark/mycel.lua`.
* **Diagnostics, Configuration & Packaging:** Default-deny `MYCEL_CAP_DIAG` speedtest responder hot-reloadable via `SIGHUP`, `/etc/mycel/myceld.conf`, unprivileged `myceld.service` (`CAP_NET_ADMIN`), and Debian `.deb` packaging via CPack.

---

## Build Requirements

Targeting **Debian 13 (Trixie)** or newer Linux distributions with `epoll` support:

* C23 compiler (`gcc` >= 14 or `clang`)
* `cmake` (>= 3.25) and `pkg-config`
* `libssl-dev` (>= 3.5.0 for native ML-KEM / ML-DSA support)
* `libcap-ng-dev`
* `libcmocka-dev` (optional, for running the unit test suite)

```bash
sudo apt install build-essential cmake pkg-config libssl-dev libcap-ng-dev libcmocka-dev
```

## Building, Testing & Packaging

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

Build, test, and generate a Debian `.deb` package under `build/`:

```bash
./scripts/build-deb.sh                # Build, test, and package
./scripts/build-deb.sh --clean        # Clean rebuild + package
./scripts/build-deb.sh --install      # Build, package, reinstall .deb, and restart myceld
```

Install the `.deb`, enable the `systemd` service, and grant local IPC access to your user:

```bash
sudo apt install ./build/mycel-*.deb
sudo usermod -aG mycel "$USER"
newgrp mycel
sudo systemctl enable --now myceld
```

---

## Quickstart (Local 2-Node Mesh)

1. **Start Node A:**
   ```bash
   /usr/sbin/myceld -s /tmp/mycel-a.sock -k /tmp/node-a.key -l udp://127.0.0.1:7777
   ```
   *(Use `./build/myceld` when running from source. Pass `-N` to disable `mycel0` if `CAP_NET_ADMIN` is not set.)*
2. **Start Node B (bootstrapping to Node A):**
   ```bash
   /usr/sbin/myceld -s /tmp/mycel-b.sock -k /tmp/node-b.key -l udp://127.0.0.1:7778 -p udp://127.0.0.1:7777
   ```
3. **Inspect & exchange E2E-encrypted messages on application port `4200`:**
   ```bash
   mycel-ctl instances
   mycel-ctl -s /tmp/mycel-a.sock status
   mycel-ctl -s /tmp/mycel-a.sock peers
   mycel-ctl -s /tmp/mycel-b.sock listen 4200
   # In another terminal (using Node B's 64-char hex Peer ID):
   mycel-ctl -s /tmp/mycel-a.sock send <NODE_B_PEER_ID> 4200 "hello post-quantum mesh"
   ```

For 3-node heterogeneous multi-hop labs (`UDP <-> TCP`), `mycel0` IPv6 tunneling, Wireshark setup, and `mycel-ctl speedtest`, see the **[Wiki](https://github.com/Jordi-R66/Mycel/wiki/)**.

---

## License

MSL 2.0