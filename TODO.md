# Mycel Roadmap & TODO

> Completed milestones (`v0.2.0` - `v0.4.1`) have been archived in the git history and release notes. This roadmap tracks upcoming networking, routing, diagnostics, and cryptographic features.

---

## v0.5 - Routing, Native Mesh Diagnostics, Traffic Control & Zero-Trust Access Control

### Routing & Virtual TAP (`mycel0`) Fixes
- [ ] **Origin-fallback & reverse-path learning (`src/core/node.c`):** Integrate the `mycelNodeSelectNextHop()` origin fallback for asymmetric XOR topologies (leaf/star/tree) and add a reverse-path relay cache on E2E sessions so multi-hop replies always find a valid return path.
- [ ] **Multi-hop IPv6 ULA resolution (`src/daemon/loop.c`):** Extend `mycelDaemonResolvePeerByIpv6()` to search `node->dht` (not only already-established sessions) and trigger `FIND_NODE` lookups on unknown `fd00::/8` prefixes so `ping -6` works without a prior `mycel-ctl send`.
- [ ] **Expose L2 & L3 transports in `myceld`:** Support `eth-l2://` and `raw-ip://` endpoints in `myceld` CLI flags (`-l` / `-p`) and `/etc/mycel/myceld.conf` (with automatic `CAP_NET_RAW` drop via `libcap-ng`).

### Native Mesh Diagnostics (ICMP-Equivalent) & Route Inspection
- [ ] **Native `ping` (`mycel-ctl ping <peer_id>`):** Implement a native Mycel echo request/reply diagnostic working both hop-by-hop and end-to-end (multi-hop) with RTT (`min`/`avg`/`max`) and packet loss reporting.
- [ ] **Native `traceroute` / `tracert` (`mycel-ctl traceroute <peer_id>`):** Implement TTL-incrementing path discovery returning intermediate relay `PeerId`s (or hop-exceeded responses) and per-hop RTT across heterogeneous transports.
- [ ] **Configurable stealth / anonymity policy:** Add `myceld.conf` options (hot-reloadable via `SIGHUP`) to refuse or silently ignore incoming `ping` and/or `traceroute` probes (analogous to ICMP drop policies) so privacy-sensitive nodes can hide their presence or relay identity.
- [ ] **Routing table inspection (`mycel-ctl routes`):** Add an IPC opcode and CLI command to display the local S/Kademlia DHT routing table, bucket distribution, computed `link_cost`, and active next-hop relays.

### E2E Multi-Hop Speedtest & Hierarchical Bandwidth Control
- [ ] **E2E multi-hop speedtest:** Tunnel diagnostic speedtest frames inside E2E `MYCEL_FRAME_DATA` sessions so end-to-end benchmarking works across multi-hop relays without breaking **relay blindness**.
- [ ] **Hierarchical Token Bucket rate-limiting:**
  - [ ] Per-interface bandwidth caps (`tx_bps` / `rx_bps`) in `myceld.conf` tailored to each physical/logical link.
  - [ ] Global relay transit budget (`relay_max_bps`) and per-session relay quotas to ensure local node traffic is never starved by transit traffic or E2E speedtests.
- [ ] **2-tier QoS queue:** Prioritize control frames (`PING`/`PONG`, `ACK`, handshakes, `FIND_NODE`) ahead of relayed `DATA` frames to prevent session timeouts under heavy load.

### Daemon & CLI Completeness
- [ ] **Wire existing `libmycel` features into `myceld` / `mycel-ctl`:** Expose operational key rotation (`mycel-ctl rotate-key`), virtual group management (`mycel-ctl group ...`), and NAT hole-punching status/triggers over IPC.
- [ ] **Persistent peer cache (`peers.dat`):** Persist known DHT contacts to disk and reload them automatically on `myceld` startup.
- [ ] **Zero-Config LAN discovery:** Add optional UDP multicast / Ethernet L2 (`0x88B5`) broadcast discovery to auto-bootstrap peers on a local network without manual `-p` flags.

### Zero-Trust Access Control & Local Hardening
- [ ] **Per-peer & per-port ACLs (`default-deny`):** Enforce fine-grained authorization rules on `(PeerId, dst_port)` (including `MYCEL_PORT_TUN_IPV6` for `mycel0`), configurable in `/etc/mycel/myceld.conf` and hot-reloadable via `SIGHUP`, so authenticated peers can only reach explicitly permitted services.
- [ ] **Local IPC hardening (`SO_PEERCRED`):** Verify client UID, GID, and PID on Unix domain socket connections (`/run/mycel/myceld.sock`) and enforce per-UID/per-process policies restricting which application ports or administrative opcodes (`rotate-key`, `speedtest`, `routes`) a local process is allowed to bind or invoke.
- [ ] **Local TAP isolation (`mycel0`):** Add optional policy rules restricting which local UIDs or remote `PeerId`s may exchange IPv6 ULA traffic over the virtual `mycel0` interface.

---

## v0.6+ - Multi-Path Resilience, Hardware Key Security & Advanced Cryptography

### IP-Abstracted Native Transport, User-Space Egress & Diagnostics
- [ ] **Dual-mode native transport (`Datagram` + `Reliable Stream`):** Extend E2E encrypted sessions in `libmycel` and `libmycel-client` with two multiplexed primitives over full 256-bit `PeerId` addressing (eliminating IPv6 ULA 120-bit truncation collision risks and `CAP_NET_ADMIN` / TAP requirements):
  - [ ] **Unreliable Datagrams (`send_datagram`):** Zero-overhead best-effort delivery for real-time audio, video, and telemetry without Head-of-Line blocking.
  - [ ] **Lightweight Reliable Streams (`open_stream`):** Ordered, loss-recovered byte streams using MTU-aligned framing, selective acknowledgments (**SACK** via 64-bit bitmap), RTT-based retransmission, and sliding-window flow control (`rwnd`) coupled to local Unix IPC backpressure.
- [ ] **User-space Exit Nodes (Application-Layer Internet Egress):** Allow designated nodes to expose explicit `dst_port` egress policies that translate incoming E2E `PeerId` streams and datagrams (carrying target IPv4/IPv6 + port metadata) into standard outbound OS TCP/UDP sockets, avoiding kernel NAT (`MASQUERADE`), asymmetric routing rules, or root privileges on the exit host:
  - [ ] **Signed DHT/Gossip Egress Discovery (`MYCEL_CAP_EGRESS`):** Publish ML-DSA-65 signed egress capability descriptors (IPv4/IPv6 support, region/ASN, policy digest) to deterministic DHT keys and gossip exchanges instead of network-wide broadcast flooding, supporting both explicit `egress_peer_id` pinning and `AUTO` selection.
  - [ ] **Anti-Honeypot & Destination-Aware Egress Scoring:** Rank candidate exit nodes locally by combining trust weights (`Device Group` > trusted `GroupId` > public), unforgeable local path telemetry (`RTT`, loss), capped advertised load, and passive per-prefix/ASN reachability/throughput history without leaking target IPs prior to connection.
  - [ ] **Fail-Safe CIDR Filtering & Identity Exceptions:** Block private, loopback, link-local (`169.254.0.0/16`), CGNAT, and IPv4-mapped IPv6 (`::ffff:0:0/96`) ranges by default on exit nodes (enforced post-DNS resolution to prevent DNS rebinding), with granular per-`PeerId` and per-`GroupId` CIDR allowlists for Zero-Trust bastion access.
- [ ] **User-space PCAP capture & Wireshark `extcap` (`mycel-ctl capture`):** Stream decrypted E2E frames over the Unix IPC socket (gated by `SO_PEERCRED` ACLs) wrapped in standard PCAP headers (`DLT_EN10MB` / EtherType `0x88B5`), preserving full Wireshark Lua dissector visibility without requiring `mycel0` (or with IPv6 disabled in `mirror` mode).

### Cryptographic & Key Management Hardening
- [ ] **Hardware-backed & encrypted key storage:** Seal `identity.key` using **TPM 2.0** when available, with an **Argon2id + AEAD** passphrase/keyfile fallback instead of plaintext `0600` key storage.
- [ ] **Multi-Device Identity Binding (`Device Group ID`):** Implement a 1-to-N hierarchy where a master ML-DSA-65 root key signs secondary device `PeerId`s (`Cert_device`), supporting targeted per-device revocation, `DEVICE_BIND_ANNOUNCE` propagation, and redundant multi-device routing with automatic failover.
- [ ] **Group Cryptographic Governance:** Add threshold **Multisig (ML-DSA-65)** for group administration without a single point of failure, generic `CHALLENGE_AUTH`/`CHALLENGE_RESP` frames, and distributed group re-keying (PQ TGDH / TreeKEM) with configurable *Backward Secrecy*.

### Topological Routing, Multi-Path & Extreme Resilience
- [ ] **Blind E2E Bootstrapping & Adaptive TTL:** Support sending frames directly to out-of-table `PeerId`s without prior `FIND_NODE` lookups (avoiding communication intent leaks) via an ephemeral `E2E_HELLO` key-exchange bootstrap, paired with per-relay LRU loop-detection caches and per-destination adaptive TTL scaling (`TTL_EXCEEDED` feedback).
- [ ] **Hybrid Topological & Distance-Vector Routing:** Complement flat XOR DHT routing (where cryptographic `PeerId` proximity does not guarantee physical reachability across constrained links) with local multi-hop neighbor reachability advertisements (signed Bloom filters / distance vectors), spanning-tree or landmark virtual coordinates, and bounded epidemic (*Spray-and-Wait*) fallback to escape XOR local minima.
- [ ] **Multi-Path & Seamless Failover:** Decouple `MycelSession` from a single `remote_endpoint` so a node can maintain multiple concurrent transports (e.g., `eth-l2` + `udp` + `tcp`) to the same `PeerId` and fail over seamlessly without breaking anti-replay state.
- [ ] **Full Hybrid ICE-like NAT Traversal:** Extend `src/core/nat.c` with STUN-like reflexive address discovery via bootstrap nodes, **TCP Simultaneous Open**, and an automated state machine switching between direct, hole-punched, and relayed (TURN-like) paths.
- [ ] **Split-Brain Detection & Forced Bridging:** Detect DHT partitions via heartbeat/topology anomalies and trigger aggressive cross-partition reconnection (`BRIDGE_SYNC`) using persisted border endpoints.
- [ ] **Gossip Routing & Opportunistic Store-and-Forward:** Add probabilistic epidemic routing as a fallback under severe censorship/churn, plus bounded store-and-forward queuing for intermittently connected nodes.
- [ ] **Dynamic Anti-Flood PoW:** Require a lightweight adaptive Proof-of-Work header on incoming relay traffic only when a node approaches CPU/bandwidth saturation.

### Non-IP Agility & Decentralized Bootstrap
- [ ] **Pluggable Non-IP Transport Adapter (`pipe://` / `serial://`):** Provide a generic bidirectional framing interface to bridge external transports (LoRa, serial radio, satellite links) into `libmycel` without modifying core protocol code.
- [ ] **Community DNS Seeds:** Support querying multiple independent DNS seed domains for decentralized initial bootstrap.