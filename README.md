# Mycel

**Mycel** is a low-level, transport-agnostic peer-to-peer mesh networking stack written in C23 for Linux. It decouples cryptographic node identity and routing from underlying network interfaces, allowing peers to exchange authenticated, post-quantum encrypted frames seamlessly across multiple transports.

> **Status:** **v0.4.1** - Post-quantum hop-by-hop and end-to-end (E2E) encryption, decoupled identity key rotation with anti-rollback delegations, virtual group nodes (`GroupId`) with configurable architectures and sender masking, multi-interface L2/L3/L4 transports (**UDP**, **TCP**, plus **Raw Ethernet `AF_PACKET`** and **Raw IP `SOCK_RAW`** drivers in `libmycel`) with automatic MTU fragmentation/reassembly, S/Kademlia-hardened DHT with passive telemetry, NAT hole punching, on-demand diagnostic speedtest (`MYCEL_CAP_DIAG`), multi-hop relaying, 32-bit application port multiplexing, virtual Linux TAP interface (`mycel0`, legacy IPv6 ULA + Wireshark Lua dissector `0x88B5`), configuration file + `SIGHUP` hot reload, `systemd` service with `CAP_NET_ADMIN`, Debian `.deb` packaging, and automated GitHub Releases (14/14 CMocka test suites passing).

> **Documentation:** Full architecture guides, multi-hop lab walkthroughs, CLI/SDK reference, and protocol glossary are available in the [**Mycel GitHub Wiki**](https://github.com/Jordi-R66/Mycel/wiki/).

## Architecture

The repository is structured as a single C monorepo producing four distinct targets:

* **`libmycel`**: The core protocol engine. Implements the binary wire format, frame codecs, post-quantum cryptographic handshakes and sessions (hop-by-hop + E2E), decoupled identity delegation/rotation, virtual group nodes, on-demand diagnostic speedtest, S/Kademlia DHT routing with passive link metrics, NAT hole-punching coordination, transport-level fragmentation, and multi-interface L2/L3/L4 transport drivers.

* **`myceld`**: A lightweight background daemon (`/usr/sbin/myceld`) built on `libmycel`. It multiplexes network sockets, a virtual Linux TAP device (`mycel0`), timers, signals (`SIGHUP` hot reload), and a local Unix domain socket IPC server inside a single `epoll` reactor, handles application port binding/demultiplexing and async speedtest sessions, and drops privileges/capabilities (`libcap-ng`) after opening interfaces.

* **`libmycel-client`**: A C shared library SDK (API v0.4.1) allowing external applications (C, Java via JNI/FFM, Python, etc.) to talk to a local `myceld` instance over Unix IPC without managing raw sockets or routing state.

* **`mycel-ctl`**: A command-line utility (`/usr/bin/mycel-ctl`) built on `libmycel-client` to discover local instances, inspect node status, list peers, send messages to specific application ports, bind/listen for incoming traffic, and run on-demand diagnostic speedtests.

### IP-Abstracted Transport, Topological Routing, Naming & User-Space Egress (Roadmap)

Starting in `v0.5`, Mycel deprecates its legacy `mycel0` IPv6 ULA (`fd00::/8`) tunnel in favor of a pure IP-abstracted mesh architecture (`v0.6`–`v0.8`):

* **Standardized Underlay Schemes & Interface Binding (`v0.5`):** Exposes canonical `eth://`, `ip://` (`ip4://`, `ip6://`), `udp://` (`udp4://`, `udp6://`), and `tcp://` (`tcp4://`, `tcp6://`) underlay endpoints in `myceld` (where un-suffixed schemes attempt dual-stack IPv4+IPv6 and `4`/`6` suffixes enforce strict family selection), alongside `SO_BINDTODEVICE` interface-bound listeners (e.g., `udp4://@wlp2s0:7777`), runtime `connect`/`disconnect`/`listen-add` control, and CLI startup config mutation.

* **Full 256-bit `PeerId` Addressing (`v0.6`):** Application traffic binds directly to cryptographic 256-bit `PeerId`s and 32-bit service ports rather than 120-bit truncated IPv6 ULA addresses, preserving full collision resistance and allowing unprivileged execution (containers, mobile, non-root daemons without `CAP_NET_ADMIN`).

* **Multiplexed Datagram & Reliable Stream Modes (`v0.6`):** Within a single E2E post-quantum session (`Relay Blindness` preserved), applications can choose between best-effort datagrams for real-time workloads and lightweight 64-bit SACK-based reliable streams with IPC-coupled flow control for ordered delivery.

* **Rootless Packet Inspection (`v0.6`):** Decrypted E2E frames can be exported as standard `0x88B5` PCAP streams over `SO_PEERCRED`-authenticated IPC (`mycel-ctl capture`), replacing `mycel0` while keeping full Wireshark dissector support without kernel privileges.

* **Blind Forwarding & Hybrid Topological Routing (`v0.7`):** Because cryptographic `PeerId` hashes carry no physical topology information, Mycel combines flat XOR DHT routing with local neighbor reachability advertisements, virtual topological coordinates, per-relay LRU loop detection, adaptive TTL scaling, and blind `E2E_HELLO` key bootstrapping—allowing nodes to reach out-of-table peers across constrained topologies without leaking communication intent via `FIND_NODE` broadcasts.

* **User-Space Exit Nodes & Transparent OS Interception (`v0.8`):** Authorized exit nodes (`MYCEL_CAP_EGRESS`) discovered via signed DHT/gossip descriptors proxy E2E `PeerId` streams and datagrams to standard outbound OS sockets while enforcing default-deny private/bogon CIDR blocking with granular per-`PeerId` and per-`GroupId` exceptions. On client hosts, optional eBPF cgroup hooks (per-app) and a user-space TCP/IP `TUN` terminator (per-CIDR or full-tunnel with LAN exclusion, mandatory DNS capture, fail-closed kill-switch, and flow-to-egress pinning) allow unmodified applications to route traffic over Mycel without kernel NAT or mid-flow connection drops.

* **Bidirectional `.mycel.alt` Naming (`v0.8`, RFC 9476):** A 3-tier cryptographic naming layer under the special-use `.alt` non-DNS TLD (self-certifying `<base32_peer_id>.mycel.alt` names, local petnames, `ML-DSA-65`-signed DHT zone records for `PeerId`/`GroupId`, and opt-in forward-confirmed reverse lookups) integrated with `libnss_mycel` and Split-DNS so standard OS tools resolve `.mycel.alt` domains directly to 256-bit `PeerId` sessions without IPv6 truncation or ICANN gTLD namespace collisions.

## Key Capabilities (v0.4.1)

* **Layered Post-Quantum Cryptography (OpenSSL 3.5+):** ML-KEM-768 (FIPS 203), ML-DSA-65 (FIPS 204), ChaCha20-Poly1305 AEAD with 64-bit anti-replay window, SHA3-256 `PeerId` derivation, and systematic E2E node encryption with **relay blindness**.

* **Identity Key Rotation & Virtual Groups:** Decoupled operational key rotation via signed `MycelKeyDelegation` attestations (`src/core/identity.{h,c}`), and 256-bit `GroupId` virtual group nodes (`src/core/group.{h,c}`) with selectable topologies and sender masking.

* **Heterogeneous Transports & Fragmentation:** Concurrent non-blocking **UDP** and **TCP** (IPv4/IPv6) in `myceld`, plus **Raw Ethernet L2 (`AF_PACKET`)** and **Raw IP L3 (`SOCK_RAW`)** drivers in `libmycel`, backed by a 12-byte `MYCEL_FLAG_FRAGMENT` header and 32-slot out-of-order reassembler for \~11.8 KB PQ handshakes.

* **S/Kademlia DHT, Telemetry & NAT Traversal:** 256-bucket Kademlia routing with identity PoW, up to 4 disjoint lookup paths, passive link-cost telemetry (`RTT`, `ACK` loss, `WOULD_BLOCK`, `burst_bps`), and relay-coordinated UDP NAT hole punching.

* **Virtual TAP (`mycel0`) & Wireshark Visibility:** Automatic `IFF_TAP | IFF_NO_PI | IFF_NOARP` interface mapping `PeerId` to deterministic IPv6 ULA (`fd00::/8`) tunneled over E2E port `1` (scheduled for deprecation in `v0.5` in favor of native 256-bit transport), plus `0x88B5` local frame mirroring decoded by `packaging/wireshark/mycel.lua`.

* **Diagnostics, Configuration & Packaging:** Default-deny `MYCEL_CAP_DIAG` speedtest responder hot-reloadable via `SIGHUP`, `/etc/mycel/myceld.conf`, unprivileged `myceld.service` (`CAP_NET_ADMIN`), and Debian `.deb` packaging via CPack.

## Build Requirements

Targeting **Debian 13 (Trixie)** or newer Linux distributions with `epoll` support:

* C23 compiler (`gcc` >= 14 or `clang`)

* `cmake` (>= 3.25) and `pkg-config`

* `libssl-dev` (>= 3.5.0 for native ML-KEM / ML-DSA support)

* `libcap-ng-dev`

* `libcmocka-dev` (optional, for running the unit test suite)

```
sudo apt install build-essential cmake pkg-config libssl-dev libcap-ng-dev libcmocka-dev

```

## Building, Testing & Packaging

```
cmake -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure

```

Build, test, and generate a Debian `.deb` package under `build/`:

```
./scripts/build-deb.sh                # Build, test, and package
./scripts/build-deb.sh --clean        # Clean rebuild + package
./scripts/build-deb.sh --install      # Build, package, reinstall .deb, and restart myceld

```

Install the `.deb`, enable the `systemd` service, and grant local IPC access to your user:

```
sudo apt install ./build/mycel-*.deb
sudo usermod -aG mycel "$USER"
newgrp mycel
sudo systemctl enable --now myceld

```

## Quickstart (Local 2-Node Mesh)

1. **Start Node A:**

   ```
   /usr/sbin/myceld -s /tmp/mycel-a.sock -k /tmp/node-a.key -l udp://127.0.0.1:7777
   
   ```

   *(Use `./build/myceld` when running from source. Pass `-N` to disable `mycel0` if `CAP_NET_ADMIN` is not set.)*

2. **Start Node B (bootstrapping to Node A):**

   ```
   /usr/sbin/myceld -s /tmp/mycel-b.sock -k /tmp/node-b.key -l udp://127.0.0.1:7778 -p udp://127.0.0.1:7777
   
   ```

3. **Inspect & exchange E2E-encrypted messages on application port `4200`:**

   ```
   mycel-ctl instances
   mycel-ctl -s /tmp/mycel-a.sock status
   mycel-ctl -s /tmp/mycel-a.sock peers
   mycel-ctl -s /tmp/mycel-b.sock listen 4200
   # In another terminal (using Node B's 64-char hex Peer ID):
   mycel-ctl -s /tmp/mycel-a.sock send <NODE_B_PEER_ID> 4200 "hello post-quantum mesh"
   
   ```

For 3-node heterogeneous multi-hop labs (`UDP <-> TCP`), `mycel0` IPv6 tunneling, Wireshark setup, and `mycel-ctl speedtest`, see the [**Wiki**](https://github.com/Jordi-R66/Mycel/wiki/).

## License

MPL 2.0