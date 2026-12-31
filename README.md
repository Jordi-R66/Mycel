# Mycel

**Mycel** is a low-level, transport-agnostic peer-to-peer mesh networking stack written in C23 for Linux. It decouples cryptographic node identity and routing from underlying network interfaces, allowing peers to exchange authenticated, post-quantum encrypted frames seamlessly across multiple transports.

> **Status:** **v0.2.0** - Post-quantum hop-by-hop and end-to-end (E2E) encryption, UDP/TCP multi-interface transports, Kademlia DHT, multi-hop relaying, 32-bit application port multiplexing, virtual Linux TAP interface (`mycel0`, IPv6 ULA + Wireshark EtherType `0x88B5`), unified XDG/system path ergonomics, `myceld` daemon, `libmycel-client` SDK, and `mycel-ctl` CLI are implemented and verified (9/9 CMocka test suites passing).

## Architecture

The repository is structured as a single C monorepo producing four distinct targets:

* **`libmycel`**: The core protocol engine. Implements the binary wire format, frame codecs, post-quantum cryptographic handshakes and sessions (hop-by-hop + E2E), Kademlia DHT routing with passive link metrics, and multi-interface transport drivers.
* **`myceld`**: A lightweight background daemon built on `libmycel`. It multiplexes network sockets, a virtual Linux TAP device (`mycel0`, ...), timers, signals, and a local Unix domain socket IPC server inside a single `epoll` reactor, handles application port binding/demultiplexing, and drops privileges/capabilities (`libcap-ng`) after opening interfaces.
* **`libmycel-client`**: A C shared library SDK allowing external applications (C, Java via JNI/FFM, Python, etc.) to talk to a local `myceld` instance over Unix IPC without managing raw sockets or routing state.
* **`mycel-ctl`**: A command-line utility built on `libmycel-client` to discover local instances, inspect node status, list peers, send messages to specific application ports, and bind/listen for incoming traffic.

## Implemented Features (v0.2.0)

* **Layered Post-Quantum Cryptography (OpenSSL 3.5+):**
  * **ML-KEM-768 (FIPS 203)** for ephemeral key establishment.
  * **ML-DSA-65 (FIPS 204)** for mutual node authentication.
  * **ChaCha20-Poly1305** for authenticated symmetric frame transport with a 64-bit anti-replay window.
  * **SHA3-256** for 256-bit `Peer ID` derivation and stateless HMAC anti-DoS handshake cookies.
  * **Systematic End-to-End (E2E) Node Encryption:** Logical E2E PQ sessions tunneled over multi-hop `DATA` frames with bounded pending-payload queuing and reverse-path fallback, ensuring intermediate relays only see the outer `RoutingBlock` (`src`, `dest`, `ttl`) and cannot decrypt payloads or application ports.
* **Multi-Interface L4 Transports:** Non-blocking **UDP** and **TCP** (IPv4/IPv6) drivers running concurrently on a single node, with dynamic interface management and outbound-only ephemeral UDP port mode (`-o`).
* **Kademlia DHT & Multi-Hop Relaying:**
  * 256-bucket Kademlia routing table with LRU eclipse-resistant replacement and anti-poisoning `FIND_NODE` / `FIND_NODE_RESP` handling.
  * Passive link telemetry (EWMA RTT via `PING`/`PONG`, probe failure tracking, `WOULD_BLOCK` congestion signaling) and integer link-cost estimation.
  * Loop-free multi-hop `DATA` relaying across heterogeneous transports (e.g., `UDP -> TCP`).
* **Virtual Linux TAP Interface & Wireshark Visibility:**
  * Automatically exposes each daemon as a virtual `IFF_TAP | IFF_NO_PI` interface (`mycel0`, `mycel1`, ...) when `CAP_NET_ADMIN` is available (gracefully disabled otherwise, or disabled explicitly with `-N`).
  * Deterministic `Peer ID -> IPv6 ULA` (`fd00::/8`) and MAC address mapping with `IFF_NOARP`.
  * Local IPv6 traffic (`0x86DD`) is routed over E2E `MYCEL_PORT_TUN_IPV6` (port `1`), while local native Mycel application frames are mirrored on the TAP with EtherType `0x88B5` (IEEE 802 Local Experimental) so Wireshark displays both protocols separately without exposing relayed transit traffic.
* **Application Port Multiplexing & Daemon Ergonomics:**
  * 32-bit application ports (`src_port`, `dst_port`) encapsulated inside E2E-encrypted `DATA` frames.
  * Exclusive IPC port ownership (`BIND_REQ` / `UNBIND_REQ`) in `myceld` and `libmycel-client` so multiple local apps share one daemon without receiving each other's traffic.
  * Automatic persistent identity storage by default (`-e` for RAM-only ephemeral mode), unified XDG/system IPC socket resolution (`-s`, `MYCEL_SOCKET`, `$XDG_RUNTIME_DIR/mycel/`, `/run/mycel/`), and `mycel-ctl instances` discovery.
  * Unified `epoll` reactor (`myceld`) with `timerfd`, `signalfd`, `libcap-ng` capability dropping, and process hardening (`setuid`/`setgid`, `PR_SET_DUMPABLE=0`, `PR_SET_NO_NEW_PRIVS`).

## Planned Features (Roadmap)

* **Configuration, Service Lifecycle & Packaging:**
  * Structured configuration file support (e.g., `/etc/mycel/myceld.conf` and user-level config with CLI overrides) and hot reload (`SIGHUP`).
  * Automatic service integration supporting standard lifecycle commands (`enable`, `start`, `stop`, `restart`, `reload`, `status`) via `systemd` units and compatibility wrappers.
  * Automated GitHub Actions CI pipeline building binaries, running `ctest`, and publishing `.deb` packages.
  * Non-root / OpenVPN-like TUN/TAP privilege ergonomics (ambient capabilities, `postinst` `setcap` / group policies, and optional privileged fd handoff).
* **Identity & Key Rotation Abstraction:**
  * Decouple `PeerId` from operational ML-DSA-65 / ML-KEM-768 keys using signed delegation/rotation attestations, anti-rollback sequence numbers, and grace windows so keys can rotate without breaking DHT routes, E2E sessions, or IPv6 ULA mappings.
* **Virtual Group Nodes & Configurable Group Architectures:**
  * Group-level `GroupId` abstraction decoupled from group encryption keys and epochs, keeping 1-to-1 `MycelSession` anti-replay intact.
  * Pluggable group topologies: sender keys, encrypted group keys, and E2E fan-out with relay or coordinator nodes.
  * Optional sender masking policies (group/exit attribution rather than raw `src_peer_id` spoofing in `node.c`).
* **Wireshark Lua Dissector:**
  * Provide a Lua dissector hooked to EtherType `0x88B5` to decode Mycel application ports and payloads directly inside Wireshark.
* **Low-Level Transports (L2 / L3) & Fragmentation:**
  * Raw Ethernet (`AF_PACKET`, L2) for zero-configuration local mesh links without an IP stack.
  * Raw IP (`SOCK_RAW`, L3) for direct IPv4/IPv6 encapsulation.
  * Transport-level segmentation and `MYCEL_FLAG_FRAGMENT` reassembly to carry ~6.5 KB PQ handshakes over 1500-byte MTUs.
* **Advanced Routing, Security & Diagnostics:**
  * S/Kademlia hardening (identity proof-of-work and disjoint lookup paths) and NAT traversal / hole punching.
  * Passive burst throughput estimation (`burst_bps`), `MYCEL_FLAG_ACK_REQ` loss tracking, and opt-in diagnostic speedtests gated by `MYCEL_CAP_DIAG` with configurable per-node refusal policies (disabled by default, hot-reloadable via `SIGHUP`).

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

## Packaging, Service & Useful Commands

### Build, Test & Package (`.deb`)

Use the helper script to compile, run the test suite, and generate a Debian package under `build/`:

```bash
./scripts/build-deb.sh                # Build, test, and generate build/mycel-*.deb
./scripts/build-deb.sh --clean        # Clean rebuild + package
./scripts/build-deb.sh --install      # Build, package, reinstall .deb, and restart myceld
```

Inspect the generated package contents and metadata:

```bash
dpkg-deb -I build/mycel-*.deb
dpkg-deb -c build/mycel-*.deb
```

### Systemd Service & Permissions

Install the `.deb` and enable the daemon (runs as unprivileged user `mycel` with `AmbientCapabilities=CAP_NET_ADMIN` for automatic `mycel0` TAP creation):

```bash
sudo apt install ./build/mycel-*.deb
sudo systemctl enable --now myceld
```

Allow your regular user to talk to the system daemon over `/run/mycel/myceld.sock`:

```bash
sudo usermod -aG mycel "$USER"
newgrp mycel
```

Common service management and diagnostics:

```bash
sudo systemctl status myceld
sudo systemctl reload myceld                    # Live SIGHUP config reload
sudo systemctl restart myceld
sudo journalctl -u myceld -n 50 --no-pager      # Daemon logs
ip a show mycel0                                # Virtual TAP interface & IPv6 ULA
```

### CLI (`mycel-ctl`)

```bash
mycel-ctl instances                             # List local myceld IPC sockets
mycel-ctl status                                # Show local Peer ID, interfaces, and status
mycel-ctl peers                                 # List known DHT peers and link metrics
mycel-ctl listen 4200                           # Bind and listen on application port 4200
mycel-ctl send <PEER_ID_HEX> 4200 "hello"       # Send E2E-encrypted payload to port 4200
```

*(Pass `-s /path/to/myceld.sock` or set `MYCEL_SOCKET` to target a non-default daemon instance.)*

### Wireshark Dissector (`0x88B5`)

The `.deb` installs the Lua dissector automatically. For local development without installing the package:

```bash
mkdir -p ~/.local/lib/wireshark/plugins
cp packaging/wireshark/mycel.lua ~/.local/lib/wireshark/plugins/
```

Capture on `mycel0` and filter with `mycel` or `mycel.dst_port == 4200`.

## Quickstart (Local 2-Node Mesh)

1. **Start Node A:**
   ```bash
   ./build/myceld -s /tmp/mycel-a.sock -k /tmp/node-a.key -l udp://127.0.0.1:7777
   ```
   *(Run with `sudo` or `setcap cap_net_admin+ep ./build/myceld` to automatically attach `mycel0`.)*
2. **Start Node B (bootstrapping to Node A):**
   ```bash
   ./build/myceld -s /tmp/mycel-b.sock -k /tmp/node-b.key -l udp://127.0.0.1:7778 -p udp://127.0.0.1:7777
   ```
3. **Inspect & exchange E2E-encrypted messages on application port `4200` via `mycel-ctl`:**
   ```bash
   ./build/mycel-ctl instances
   ./build/mycel-ctl -s /tmp/mycel-a.sock status
   ./build/mycel-ctl -s /tmp/mycel-a.sock peers
   ./build/mycel-ctl -s /tmp/mycel-b.sock listen 4200
   # In another terminal (using Node B's 64-char hex Peer ID):
   ./build/mycel-ctl -s /tmp/mycel-a.sock send <NODE_B_PEER_ID> 4200 "hello post-quantum mesh"
   ```

## License

MSL 2.0