# Mycel

**Mycel** is a low-level, transport-agnostic peer-to-peer mesh networking stack written in C23 for Linux. It decouples cryptographic node identity and routing from underlying network interfaces, allowing peers to exchange authenticated, post-quantum encrypted frames seamlessly across multiple transports.

> **Status:** **v0.3.0** - Post-quantum hop-by-hop and end-to-end (E2E) encryption, decoupled identity key rotation with anti-rollback delegations, virtual group nodes (`GroupId`) with configurable architectures and sender masking, UDP/TCP multi-interface transports, Kademlia DHT with passive telemetry (`RTT`, `ACK_REQ` loss, `burst_bps`), multi-hop relaying, 32-bit application port multiplexing, virtual Linux TAP interface (`mycel0`, IPv6 ULA + Wireshark Lua dissector `0x88B5`), configuration file + `SIGHUP` hot reload, `systemd` service with `CAP_NET_ADMIN`, Debian `.deb` packaging, and GitHub Actions CI are implemented and verified (11/11 CMocka test suites passing).

## Architecture

The repository is structured as a single C monorepo producing four distinct targets:

* **`libmycel`**: The core protocol engine. Implements the binary wire format, frame codecs, post-quantum cryptographic handshakes and sessions (hop-by-hop + E2E), decoupled identity delegation/rotation, virtual group nodes, Kademlia DHT routing with passive link metrics, and multi-interface transport drivers.
* **`myceld`**: A lightweight background daemon built on `libmycel`. It multiplexes network sockets, a virtual Linux TAP device (`mycel0`, ...), timers, signals (`SIGHUP` hot reload), and a local Unix domain socket IPC server inside a single `epoll` reactor, handles application port binding/demultiplexing, and drops privileges/capabilities (`libcap-ng`) after opening interfaces.
* **`libmycel-client`**: A C shared library SDK allowing external applications (C, Java via JNI/FFM, Python, etc.) to talk to a local `myceld` instance over Unix IPC without managing raw sockets or routing state.
* **`mycel-ctl`**: A command-line utility built on `libmycel-client` to discover local instances, inspect node status, list peers, send messages to specific application ports, and bind/listen for incoming traffic.

## Implemented Features (v0.3.0)

* **Layered Post-Quantum Cryptography (OpenSSL 3.5+):**
  * **ML-KEM-768 (FIPS 203)** for ephemeral key establishment.
  * **ML-DSA-65 (FIPS 204)** for mutual node authentication.
  * **ChaCha20-Poly1305** for authenticated symmetric frame transport with a 64-bit anti-replay window.
  * **SHA3-256** for 256-bit `Peer ID` derivation and stateless HMAC anti-DoS handshake cookies.
  * **Systematic End-to-End (E2E) Node Encryption:** Logical E2E PQ sessions tunneled over multi-hop `DATA` frames with bounded pending-payload queuing and reverse-path fallback, ensuring intermediate relays only see the outer `RoutingBlock` (`src`, `dest`, `ttl`) and cannot decrypt payloads or application ports.
* **Identity Key Rotation without `PeerId` Impact:**
  * Decouples invariant `PeerId` (`SHA3-256` of root ML-DSA-65 public key) from operational ML-DSA-65 signing keys via signed `MycelKeyDelegation` attestations (`src/core/identity.{h,c}`).
  * Enforces strictly monotonic anti-rollback sequence numbers, configurable grace windows, emergency revocation flags, and backward-compatible delegated handshakes in `src/core/session.{h,c}`.
* **Virtual Group Nodes (`GroupId`):**
  * Group-level 256-bit `GroupId` decoupled from group encryption keys and rotation epochs (`src/core/group.{h,c}`), preserving 1-to-1 `MycelSession` anti-replay spaces.
  * Selectable per-group architectures: **Sender Keys**, **Shared Epoch Key**, and **E2E Fan-out** (direct or via coordinator).
  * Explicit sender masking policies (`MYCEL_MASK_NONE`, `MYCEL_MASK_GROUP_ALIAS`, `MYCEL_MASK_EXIT_RELAY`) without spoofing `src_peer_id` in `node.c`.
* **Multi-Interface L4 Transports:** Non-blocking **UDP** and **TCP** (IPv4/IPv6) drivers running concurrently on a single node, with dynamic interface management and outbound-only ephemeral UDP port mode (`-o`).
* **Kademlia DHT, Multi-Hop Relaying & Passive Telemetry:**
  * 256-bucket Kademlia routing table with LRU eclipse-resistant replacement and anti-poisoning `FIND_NODE` / `FIND_NODE_RESP` handling.
  * Passive link telemetry: EWMA RTT via `PING`/`PONG` and `MYCEL_FLAG_ACK_REQ`/`ACK`, packet loss tracking on unacknowledged frames, `WOULD_BLOCK` congestion signaling, and passive burst throughput estimation (`burst_bps`) across back-to-back frames without averaging idle traffic.
  * Loop-free multi-hop `DATA` relaying across heterogeneous transports (e.g., `UDP -> TCP`) using integer link-cost selection.
* **Virtual Linux TAP Interface & Wireshark Visibility:**
  * Automatically exposes each daemon as a virtual `IFF_TAP | IFF_NO_PI` interface (`mycel0`, `mycel1`, ...) when `CAP_NET_ADMIN` is available (gracefully disabled otherwise, or disabled explicitly with `-N`).
  * Deterministic `Peer ID -> IPv6 ULA` (`fd00::/8`) and MAC address mapping with `IFF_NOARP`.
  * Local IPv6 traffic (`0x86DD`) is routed over E2E `MYCEL_PORT_TUN_IPV6` (port `1`), while local native Mycel application frames are mirrored on the TAP with EtherType `0x88B5` and decoded by the bundled Wireshark Lua dissector (`packaging/wireshark/mycel.lua`).
* **Configuration, Packaging, Service Lifecycle & Daemon Ergonomics:**
  * 32-bit application ports (`src_port`, `dst_port`) with exclusive IPC port ownership (`BIND_REQ` / `UNBIND_REQ`).
  * Structured key=value configuration (`/etc/mycel/myceld.conf` or XDG user config) with CLI override precedence and `SIGHUP` live reload.
  * Automatic persistent identity storage by default (`-e` for RAM-only ephemeral mode), unified XDG/system IPC socket resolution, and `mycel-ctl instances` discovery.
  * `systemd` service unit (`packaging/myceld.service`) running unprivileged with `AmbientCapabilities=CAP_NET_ADMIN`, Debian `.deb` packaging via CPack (`postinst`/`prerm`), and GitHub Actions CI pipeline.

## Planned Features (Roadmap - v0.4+)

* **On-Demand Diagnostic Speedtest:**
  * `MYCEL_FRAME_EXTENDED` (`0x0F`) sub-opcodes (`DIAG_SPEEDTEST_REQ`, `DIAG_SPEEDTEST_DATA`, `DIAG_SPEEDTEST_RESULT`) gated behind negotiated `MYCEL_CAP_DIAG` (disabled by default).
  * Configurable refusal policies, peer allowlists, responder anti-abuse guards (byte/duration caps, cooldowns), `SIGHUP` hot toggle, and `mycel-ctl speedtest <peer_id>`.
* **Low-Level Transports (L2 / L3) & Fragmentation:**
  * Raw Ethernet (`AF_PACKET`, L2) for zero-configuration local mesh links without an IP stack.
  * Raw IP (`SOCK_RAW`, L3) for direct IPv4/IPv6 encapsulation.
  * Transport-level segmentation and `MYCEL_FLAG_FRAGMENT` reassembly to carry post-quantum handshakes over 1500-byte MTUs.
* **Advanced Routing & Security:**
  * S/Kademlia hardening (identity proof-of-work and disjoint lookup paths) and NAT traversal / hole punching.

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