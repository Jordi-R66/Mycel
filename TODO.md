# Mycel Roadmap & TODO

## v0.2 - Ergonomics, Persistence & Outbound Mode
- [ ] **Default identity persistence:** Load/create identity automatically from `$XDG_STATE_HOME/mycel/identity.key` (or `/var/lib/mycel/identity.key` when running as root); add `--ephemeral` to opt into RAM-only keys.
- [ ] **Unified IPC socket resolution:** Align `myceld`, `libmycel-client`, and `mycel-ctl` on a deterministic fallback order: `-s <path>` -> `MYCEL_SOCKET` -> `$XDG_RUNTIME_DIR/mycel/myceld.sock` -> `/run/mycel/myceld.sock`.
- [ ] **Instance discovery:** Add a `mycel-ctl instances` helper to list active sockets under `$XDG_RUNTIME_DIR/mycel/` and `/run/mycel/`.
- [ ] **Outbound-only / ephemeral port mode:** Allow starting `myceld` without declaring fixed listening ports (UDP bound to `:0`, TCP client-only outbound mode without `listen()`).

## v0.2 - End-to-End (E2E) Encryption over Multi-Hop Relays
- [ ] **Logical E2E PQ sessions:** Establish end-to-end ML-KEM-768 + ML-DSA-65 sessions between source and destination peers tunneled through multi-hop relayed frames.
- [ ] **Relay blindness:** Encrypt application payloads end-to-end with ChaCha20-Poly1305 before hop-by-hop encapsulation so intermediate relays only read the routing block (`src_peer_id`, `dest_peer_id`, `ttl`) and cannot inspect transiting data.
- [ ] **E2E session lifecycle:** Support pending E2E handshake buffering, session rekeying, and idle timeout eviction independently of direct link sessions.

## v0.2 - Application Port Multiplexing & Listening Mode
- [ ] **Extended application ports:** Define a lightweight application sub-header inside E2E-encrypted `MYCEL_FRAME_DATA` carrying `src_port` and `dst_port` (`uint32_t` or `uint64_t`, with helper to derive deterministic ports from service names via SHA3-256).
- [ ] **IPC `LISTENING` mode:** Add `BIND_PORT` / `UNBIND_PORT` IPC opcodes in `src/common/ipc.{h,c}`, `src/daemon/loop.c`, and `libmycel-client` so incoming frames are routed only to clients bound to the matching `dst_port` instead of broadcast to all IPC clients.
- [ ] **CLI support:** Update `mycel-ctl send` and `mycel-ctl listen` to accept target/listening ports.

## v0.3 - Virtual Linux Network Interface (TUN)
- [ ] **TUN driver (`src/daemon/tun.{h,c}`):** Create one virtual `IFF_TUN | IFF_NO_PI` interface per daemon (`mycel0`, `mycel1`, ...) visible in `ip a` / `ifconfig`, integrated into the `epoll` reactor.
- [ ] **IPv6 ULA addressing & Wireshark compatibility:** Map 256-bit `PeerId` deterministically to an IPv6 ULA (`fd00::/8` + 120 bits) and inject only local RX/TX IPv6 packets into the TUN device so Wireshark captures local traffic in cleartext while transit relay traffic never touches the virtual interface.
- [ ] **Fine-grained capability dropping:** Use `libcap-ng` in `src/daemon/privs.c` to drop `CAP_NET_ADMIN` / `CAP_NET_RAW` cleanly after interface creation.

## Routing & Passive Telemetry (`node.c`)
- [x] Feed RTT samples from `MYCEL_FRAME_PING` / `MYCEL_FRAME_PONG` exchanges into `mycelDhtRecordLinkSample()`.
- [x] Record congestion signals when `mycelTransportSend()` returns `MYCEL_TRANSPORT_ERR_WOULD_BLOCK`.
- [x] Select relay next-hop in `node.c` using `mycelDhtComputeLinkCost()` among the closest Kademlia candidates.
- [ ] Track unacknowledged `MYCEL_FLAG_ACK_REQ` frames to feed packet loss samples into `mycelDhtRecordLinkSample()`.
- [ ] Estimate passive burst throughput (`burst_bps`) across back-to-back full-size frames (never averaging idle traffic).

## Additional Transports & Fragmentation
- [ ] Implement `src/transport/eth_l2.c` (`MYCEL_TRANSPORT_ETHERNET_L2` via `AF_PACKET`).
- [ ] Implement `src/transport/raw_ip.c` (`MYCEL_TRANSPORT_RAW_IP_L3` via `SOCK_RAW`).
- [ ] Implement transport-level segmentation and `MYCEL_FLAG_FRAGMENT` reassembly to carry PQ handshake frames (~6.5 KB) over 1500-byte L2/L3 MTUs.
- [ ] Add S/Kademlia hardening (identity PoW, disjoint lookup paths) and NAT hole punching.

## On-Demand Diagnostic Speedtest
- [ ] Define `MYCEL_FRAME_EXTENDED` (`0x0F`) sub-opcodes:
  - `DIAG_SPEEDTEST_REQ` (requested duration, direction, max bytes).
  - `DIAG_SPEEDTEST_DATA` (sequenced test payload).
  - `DIAG_SPEEDTEST_RESULT` (measured RX/TX throughput, loss, jitter, RTT min/avg/max).
- [ ] Gate execution strictly behind negotiated `MYCEL_CAP_DIAG` (configurable, disabled by default on constrained nodes).
- [ ] Enforce responder anti-abuse guards: hard cap on bytes per test, max duration (e.g., 5s), single concurrent diagnostic session, and per-peer cooldown.
- [ ] Expose IPC opcodes and `mycel-ctl speedtest <peer_id>` command in `libmycel-client` and `src/ctl/main.c`.