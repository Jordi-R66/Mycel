# Mycel Roadmap & TODO

## v0.2 - Ergonomics, Persistence & Outbound Mode

- [x] **Default identity persistence:** Load/create identity automatically from `$XDG_STATE_HOME/mycel/identity.key` (or `/var/lib/mycel/identity.key` when running as root); add `-e` to opt into RAM-only ephemeral keys.
- [x] **Unified IPC socket resolution:** Align `myceld`, `libmycel-client`, and `mycel-ctl` on a deterministic fallback order: `-s <path>` -> `MYCEL_SOCKET` -> `$XDG_RUNTIME_DIR/mycel/myceld.sock` -> `/run/mycel/myceld.sock`.
- [x] **Outbound-only / ephemeral port mode:** Allow starting `myceld -o` without declaring fixed listening ports (UDP bound to ephemeral port `:0`).
- [x] **Instance discovery:** Add `mycel-ctl instances` to list active/stale sockets under `$XDG_RUNTIME_DIR/mycel/` and `/run/mycel/`.

## v0.2 - End-to-End (E2E) Encryption over Multi-Hop Relays

- [x] **Logical E2E PQ sessions:** Establish end-to-end ML-KEM-768 + ML-DSA-65 sessions between source and destination peers tunneled through multi-hop relayed frames.
- [x] **Relay blindness:** Encrypt application payloads (including `src_port`/`dst_port`) end-to-end with ChaCha20-Poly1305 before hop-by-hop encapsulation so intermediate relays only read the routing block (`src_peer_id`, `dest_peer_id`, `ttl`) and cannot inspect transiting data.
- [x] **E2E session lifecycle:** Support pending E2E handshake buffering (`pending_e2e`), reverse-path handshake fallback, and timeout eviction in `mycelNodeTick()`.

## v0.2 - Application Port Multiplexing & Listening Mode

- [x] **Extended application ports:** Define an 8-byte application sub-header inside E2E-encrypted `MYCEL_FRAME_DATA` carrying `uint32_t` `src_port` and `dst_port`.
- [x] **IPC `LISTENING` mode:** Add `BIND_REQ` / `UNBIND_REQ` IPC opcodes in `src/common/ipc.{h,c}`, `src/daemon/loop.c`, and `libmycel-client` so incoming frames are routed exclusively to clients bound to the matching `dst_port` instead of broadcast to all IPC clients.
- [x] **CLI support:** Update `mycel-ctl send <peer_hex> <dst_port> <msg> [src_port]` and `mycel-ctl listen <port> [timeout_ms]`.

## v0.2 - Virtual Linux Network Interface (TAP)

- [x] **TAP driver (`src/daemon/tun.{h,c}`):** Automatically create one virtual `IFF_TAP | IFF_NO_PI` interface per daemon (`mycel0`, `mycel1`, ...) with `IFF_NOARP`, integrated into the `epoll` reactor (with graceful fallback if `CAP_NET_ADMIN` is absent, `-n <name>` override, and `-N` to disable).
- [x] **IPv6 ULA addressing & Wireshark visibility:** Map 256-bit `PeerId` deterministically to an IPv6 ULA (`fd00::/8`) and MAC address; carry local IPv6 (`0x86DD`) over E2E port `1` and mirror local native Mycel frames with EtherType `0x88B5` while keeping relayed transit traffic off the virtual interface.
- [x] **Fine-grained capability dropping:** Use `libcap-ng` in `src/daemon/privs.c` to drop `CAP_NET_ADMIN` cleanly after interface creation.

## v0.3 - Configuration, Packaging, Service Lifecycle & Privilege Ergonomics

- [x] **GitHub CI pipeline:** Add a GitHub Actions workflow to build in Release mode, run `ctest`, check compiler warnings, and export `.deb` release artifacts.
- [x] **Debian `.deb` packaging:** Add packaging metadata (`debian/` or CPack DEB) for `myceld`, `mycel-ctl`, shared libraries, headers, and `postinst`/`prerm` hooks.
- [x] **Configuration file support:** Add a config file parser (e.g., `/etc/mycel/myceld.conf` and user config overridden by CLI flags) plus `SIGHUP` hot reload in `myceld`.
- [x] **Service lifecycle integration:** Ship a `systemd` unit (and optional `service` wrapper) supporting `enable`, `start`, `stop`, `restart`, `reload`, and `status`.
- [x] **Non-root TUN/TAP ergonomics (OpenVPN-like):** Support ambient capabilities (`AmbientCapabilities=CAP_NET_ADMIN`), `postinst` `setcap` / group policies, and an optional privileged fd-passing broker so users do not need full root sessions.

## v0.3 - Identity Key Rotation & Virtual Group Nodes

- [x] **Key rotation without `PeerId` impact:** Abstract `PeerId` from operational ML-DSA-65 / ML-KEM-768 keys via signed delegation/rotation attestations, anti-rollback sequence numbers, and grace windows.
- [x] **Virtual group nodes (`GroupId`):** Add group-level identities decoupled from group encryption keys and epochs, preserving 1-to-1 `MycelSession` anti-replay spaces.
- [x] **Configurable group architectures:** Support selectable group topologies per group (sender keys, encrypted group keys, and E2E fan-out with relay or coordinator nodes).
- [x] **Group key rotation & sender masking:** Rotate group keys across epochs without changing `GroupId`, and support explicit sender masking policies (group/exit attribution rather than raw `src_peer_id` spoofing in `node.c`).

## v0.3 - Wireshark Dissector, Routing & Passive Telemetry

- [x] **Wireshark Lua dissector:** Write a Lua dissector registered on EtherType `0x88B5` to inspect Mycel `src_port`, `dst_port`, and application payloads in Wireshark.
- [x] Feed RTT samples from `MYCEL_FRAME_PING` / `MYCEL_FRAME_PONG` exchanges into `mycelDhtRecordLinkSample()`.
- [x] Record congestion signals when `mycelTransportSend()` returns `MYCEL_TRANSPORT_ERR_WOULD_BLOCK`.
- [x] Select relay next-hop in `node.c` using `mycelDhtComputeLinkCost()` among the closest Kademlia candidates.
- [x] Track unacknowledged `MYCEL_FLAG_ACK_REQ` frames to feed packet loss samples into `mycelDhtRecordLinkSample()`.
- [x] Estimate passive burst throughput (`burst_bps`) across back-to-back full-size frames (never averaging idle traffic).

## v0.4 - On-Demand Diagnostic Speedtest

- [x] Define `MYCEL_FRAME_EXTENDED` (`0x0F`) sub-opcodes:
  - [x] `DIAG_SPEEDTEST_REQ` (requested duration, direction, max bytes).
  - [x] `DIAG_SPEEDTEST_DATA` (sequenced test payload).
  - [x] `DIAG_SPEEDTEST_RESULT` (measured RX/TX throughput, loss, jitter, RTT min/avg/max).
- [x] Gate execution strictly behind negotiated `MYCEL_CAP_DIAG` (configurable, disabled by default on constrained nodes).
- [x] Add configurable refusal policy: allow disabling/refusing incoming speedtest requests (and optional peer allowlists), rejecting `DIAG_SPEEDTEST_REQ` immediately without allocating diagnostic state, returning a policy-denial status, and supporting hot toggle via `SIGHUP`.
- [x] Enforce responder anti-abuse guards: hard cap on bytes per test, max duration (e.g., 5s), single concurrent diagnostic session, and per-peer cooldown.
- [x] Expose IPC opcodes and `mycel-ctl speedtest <peer_id>` command in `libmycel-client` and `src/ctl/main.c`.

## v0.4 - Additional Transports & Fragmentation

- [x] Implement `src/transport/eth_l2.c` (`MYCEL_TRANSPORT_ETHERNET_L2` via `AF_PACKET`).
- [x] Implement `src/transport/raw_ip.c` (`MYCEL_TRANSPORT_RAW_IP_L3` via `SOCK_RAW`).
- [x] Implement transport-level segmentation and `MYCEL_FLAG_FRAGMENT` reassembly to carry PQ handshake frames (~6.5 KB) over 1500-byte L2/L3 MTUs.
- [ ] Add S/Kademlia hardening (identity PoW, disjoint lookup paths) and NAT hole punching.