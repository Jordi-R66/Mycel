# Mycel Roadmap & TODO

> Completed milestones (`v0.2.0` - `v0.4.1`) have been archived in the git history and release notes. This roadmap tracks upcoming networking, routing, naming, diagnostics, and cryptographic features.

---

## v0.5 - Native Mesh Routing, Diagnostics, Traffic Control & Zero-Trust Access Control

### Native Mesh Routing & IPv6 ULA Tunnel Deprecation
- [ ] **Origin-fallback & reverse-path learning (`src/core/node.c`):** Integrate the `mycelNodeSelectNextHop()` origin fallback for asymmetric XOR topologies (leaf/star/tree) and add a reverse-path relay cache on E2E sessions so multi-hop replies always find a valid return path.
- [ ] **Deprecate IPv6 ULA tunneling (`mycel0` mirror-only mode):** Freeze `MYCEL_PORT_TUN_IPV6`, disable kernel IPv6 on `mycel0` (`net.ipv6.conf.mycel0.disable_ipv6=1`), and switch the TAP loop to write-only `0x88B5` frame mirroring for Wireshark diagnostics until rootless IPC PCAP capture lands in `v0.6`.
- [ ] **Standardized L2/L3/L4 URI scheme & `myceld` raw transport wiring:** Wire existing `AF_PACKET` and `SOCK_RAW` drivers from `libmycel` into the endpoint parser, `myceld` CLI flags (`-l` / `-p`), and `/etc/mycel/myceld.conf` (with automatic `CAP_NET_RAW` drop via `libcap-ng`) using canonical schemes:
  - `eth://` for Raw Ethernet L2 (`AF_PACKET`)
  - `ip://`, `ip4://`, `ip6://` for Raw IP L3 (`SOCK_RAW`)
  - `udp://`, `udp4://`, `udp6://` and `tcp://`, `tcp4://`, `tcp6://` for L4 transports (un-suffixed schemes attempt dual-stack IPv4+IPv6; `4`/`6` suffixes enforce strict address-family binding)
- [ ] **Interface-bound listeners (`SO_BINDTODEVICE`) & explicit IP family selection:** Support binding listeners directly to network interfaces by name with explicit address-family selection (`IPv4`, `IPv6`, or dual-stack, e.g., `udp4://@wlp2s0:7777`, `udp6://@wlp2s0:7777`, `udp://@wlp2s0:7777`, `tcp4://@eth0:7777`, `tcp6://@eth0:7777`, `ip4://@eth0`, `ip6://@eth0`, `eth://@eth0`) so roaming nodes survive DHCP IP changes while isolating untrusted interfaces and avoiding unwanted dual-stack exposure.

### Native Mesh Diagnostics (ICMP-Equivalent) & Route Inspection
- [ ] **Native `ping` (`mycel-ctl ping <peer_id>`):** Implement a native Mycel echo request/reply diagnostic working both hop-by-hop and end-to-end (multi-hop) over 256-bit `PeerId`s with RTT (`min`/`avg`/`max`) and packet loss reporting.
- [ ] **Native `traceroute` / `tracert` (`mycel-ctl traceroute <peer_id>`):** Implement TTL-incrementing path discovery returning intermediate relay `PeerId`s (or hop-exceeded responses) and per-hop RTT across heterogeneous transports.
- [ ] **Configurable stealth / anonymity policy:** Add `myceld.conf` options (hot-reloadable via `SIGHUP`) to refuse or silently ignore incoming `ping` and/or `traceroute` probes (analogous to ICMP drop policies) so privacy-sensitive nodes can hide their presence or relay identity.
- [ ] **Routing table inspection (`mycel-ctl routes`):** Add an IPC opcode and CLI command to display the local S/Kademlia DHT routing table, bucket distribution, computed `link_cost`, and active next-hop relays.

### E2E Multi-Hop Speedtest & Hierarchical Bandwidth Control
- [ ] **E2E multi-hop speedtest:** Tunnel diagnostic speedtest frames inside E2E `MYCEL_FRAME_DATA` sessions so end-to-end benchmarking works across multi-hop relays without breaking **relay blindness**.
- [ ] **Hierarchical Token Bucket rate-limiting:**
  - [ ] Per-interface bandwidth caps (`tx_bps` / `rx_bps`) in `myceld.conf` tailored to each physical/logical link.
  - [ ] Global relay transit budget (`relay_max_bps`) and per-session relay quotas to ensure local node traffic is never starved by transit traffic or E2E speedtests.
- [ ] **2-tier QoS queue:** Prioritize control frames (`PING`/`PONG`, `ACK`, handshakes, `FIND_NODE`) ahead of relayed `DATA` frames to prevent session timeouts under heavy load.

### Daemon Runtime Control, Multi-Instance & CLI Completeness
- [ ] **Dynamic runtime peer & listener management (`mycel-ctl`):**
  - [ ] Add IPC opcodes and CLI commands (`mycel-ctl connect <endpoint>`, `mycel-ctl disconnect <peer_id|endpoint>`) to establish or tear down peer connections at runtime without restarting `myceld`.
  - [ ] Support hot-reloading `listen` endpoints on `SIGHUP` and via `mycel-ctl listen-add <endpoint>` / `mycel-ctl listen-del <endpoint>` (retaining `CAP_NET_RAW` in the `permitted` set when `SO_BINDTODEVICE` or `ip://`/`eth://` is used) without dropping active sessions.
  - [ ] Support `--config / -c <path>` CLI override on `myceld` and persistent startup config mutation directly from the CLI (`mycel-ctl config set <key> <val>`, `mycel-ctl config add <key> <val>`, `mycel-ctl config del <key> <val>`, plus `--save` flags on `connect`, `disconnect`, `listen-add`, and `listen-del`).
- [ ] **Multi-instance `mycel-ctl` reliability:** Fix instance discovery and socket selection when multiple `myceld` daemons run concurrently on the same host (prune stale `.sock` files safely, support `MYCEL_SOCK` environment variable, enforce deterministic auto-selection or clear multi-instance error reporting when `-s` is omitted).
- [ ] **Wire existing `libmycel` features into `myceld` / `mycel-ctl`:** Expose operational key rotation (`mycel-ctl rotate-key`), virtual group management (`mycel-ctl group ...`), and NAT hole-punching status/triggers over IPC.
- [ ] **Persistent peer cache (`peers.dat`):** Persist known DHT contacts to disk and reload them automatically on `myceld` startup.
- [ ] **Zero-Config LAN discovery:** Add optional UDP multicast / Ethernet L2 (`0x88B5`) broadcast discovery to auto-bootstrap peers on a local network without manual `-p` flags.

### Zero-Trust Access Control & Local Hardening
- [ ] **Per-peer & per-port ACLs (`default-deny`):** Enforce fine-grained authorization rules on `(PeerId / GroupId, dst_port)` for native 32-bit application ports, configurable in `/etc/mycel/myceld.conf` and hot-reloadable via `SIGHUP`, so authenticated peers can only reach explicitly permitted services.
- [ ] **Local IPC hardening (`SO_PEERCRED`):** Verify client UID, GID, and PID on Unix domain socket connections (`/run/mycel/myceld.sock`) and enforce per-UID/per-process policies restricting which application ports or administrative opcodes (`rotate-key`, `speedtest`, `routes`, `connect`, `disconnect`, `listen-add`, `config`) a local process is allowed to bind or invoke.

---

## v0.6 - IP-Abstracted Native Transport & Rootless Diagnostics

### Dual-Mode Native Transport (`Datagram` + `Reliable Stream`)
- [ ] **Full 256-bit `PeerId` native transport API (`libmycel` & `libmycel-client`):** Decouple application transport from IPv6 ULA 120-bit truncation (eliminating collision risks and `CAP_NET_ADMIN` / TAP requirements) by multiplexing two primitives inside a single E2E encrypted session:
  - [ ] **Unreliable Datagrams (`send_datagram`):** Zero-overhead best-effort delivery for real-time audio, video, and telemetry without Head-of-Line blocking.
  - [ ] **Lightweight Reliable Streams (`open_stream`):** Ordered, loss-recovered byte streams using MTU-aligned framing, selective acknowledgments (**SACK** via 64-bit bitmap), RTT-based retransmission, and sliding-window flow control (`rwnd`) coupled to local Unix IPC backpressure.

### Rootless Packet Inspection & Wireshark Integration
- [ ] **User-space PCAP capture & Wireshark `extcap` (`mycel-ctl capture`):** Stream decrypted E2E frames over the Unix IPC socket (gated by `SO_PEERCRED` ACLs) wrapped in standard PCAP headers (`DLT_EN10MB` / EtherType `0x88B5`), preserving full Wireshark Lua dissector visibility without requiring `mycel0` (retiring the legacy TAP device).

---

## v0.7 - Topological Hybrid Routing & Blind Forwarding

### Blind E2E Bootstrapping & Loop Prevention
- [ ] **Blind E2E key-exchange bootstrapping (`E2E_HELLO`):** Support sending frames directly to out-of-table `PeerId`s without prior `FIND_NODE` lookups (avoiding communication intent leaks) via an ephemeral key-exchange bootstrap, paired with per-relay LRU loop-detection caches and per-destination adaptive TTL scaling (`TTL_EXCEEDED` feedback).

### Hybrid Topological & Distance-Vector Routing
- [ ] **Multi-layer reachability routing:** Complement flat XOR DHT routing (where cryptographic `PeerId` proximity does not guarantee physical reachability across constrained links) with:
  - [ ] Local multi-hop neighbor reachability advertisements (signed Bloom filters / distance vectors) to resolve bridges, star topologies, and asymmetric NAT relays.
  - [ ] Spanning-tree or landmark-based virtual topological coordinates for deterministic path convergence on partially connected graphs.
  - [ ] Bounded epidemic (*Spray-and-Wait*) fallback with short TTL to escape XOR local minima without network-wide flooding.

---

## v0.8 - User-Space Exit Nodes, OS Traffic Interception & `.mycel.alt` Naming

### User-Space Exit Nodes (Application-Layer Internet Egress)
- [ ] **Application-layer egress proxy (`MYCEL_CAP_EGRESS`):** Allow designated nodes to expose explicit `dst_port` egress policies that translate incoming E2E `PeerId` streams and datagrams (carrying target IPv4/IPv6 + port metadata) into standard outbound OS TCP/UDP sockets, avoiding kernel NAT (`MASQUERADE`), asymmetric routing rules, or root privileges on the exit host.
- [ ] **Signed DHT/Gossip Egress Discovery & Anti-Honeypot Scoring:** Publish ML-DSA-65 signed egress capability descriptors (IPv4/IPv6 support, region/ASN, policy digest) to deterministic DHT keys/gossip, and rank candidates locally by combining trust weights (`Device Group` > trusted `GroupId` > public), unforgeable local path telemetry (`RTT`, loss), capped advertised load, and passive per-prefix/ASN reachability/throughput history without leaking target IPs prior to connection.
- [ ] **Fail-Safe CIDR Filtering & Identity Exceptions:** Block private, loopback, link-local (`169.254.0.0/16`), CGNAT, and IPv4-mapped IPv6 (`::ffff:0:0/96`) ranges by default on exit nodes (enforced post-DNS resolution to prevent DNS rebinding), with granular per-`PeerId` and per-`GroupId` CIDR allowlists for Zero-Trust bastion access.

### Transparent OS Traffic Interception & Egress Policy Engine
- [ ] **Per-application & global/CIDR traffic encapsulation:** Allow routing all or part of host OS traffic into Mycel (automatically excluding LAN/loopback ranges and `myceld` underlay sockets via `SO_MARK` / `fwmark` to prevent routing loops):
  - [ ] **Per-application hooks:** Intercept `connect()`/`sendmsg()` by cgroup/UID/binary via eBPF (`cgroup/connect4`, `cgroup/connect6`, `cgroup/sendmsg`) or local `TPROXY`/`SOCKS5`.
  - [ ] **CIDR & full-tunnel user-space TCP/IP termination:** Terminate OS IPv4/IPv6 packets from a `TUN` device inside a lightweight user-space TCP/IP stack in `myceld` (`lwIP`/`smoltcp`), translating flows into native E2E `Reliable Streams` and `Datagrams` rather than raw IP-in-Mycel packets.
- [ ] **Deterministic Egress Routing Rules, Kill-Switch & Flow Pinning:**
  - [ ] Hierarchical policy resolution (`App rule` > `CIDR/Domain rule` > `Global Exit Node` > `AUTO` score selection) with mandatory **fail-closed kill-switch** (never leaking pinned/strict traffic to clearnet).
  - [ ] **Flow-to-Egress Pinning:** Pin active TCP streams and stateful UDP sessions (with inactivity timeout) to their initial `egress_peer_id` so `AUTO` score updates never break mid-flight connections, while issuing clean `TCP RST` signals on hard egress failure.
  - [ ] **Mandatory DNS capture:** Intercept host DNS queries (`UDP/TCP 53`, DoT/DoH) to prevent clearnet DNS leaks and ensure accurate CIDR-based egress routing.

### Bidirectional `.mycel.alt` Naming System (`Domain <-> PeerId`, RFC 9476)
- [ ] **3-tier cryptographic name resolution:** Provide human-readable bidirectional resolution between `.mycel.alt` domain names (using the IETF special-use `.alt` TLD to prevent ICANN gTLD collisions) and 256-bit `PeerId`s / `GroupId`s without central authorities or name-squatting vulnerabilities:
  - [ ] **Self-certifying names & local petnames (`hosts.mycel.alt`):** Zero-lookup resolution for `<base32_peer_id>.mycel.alt` and locally trusted petname mappings.
  - [ ] **Signed DHT zone records (`MycelNameRecord`):** Delegate zones anchored to root `ML-DSA-65` public keys (`<zone_id>.mycel.alt` or configured trust anchors) publishing signed, rollback-protected `NODE` (`PeerId`/`GroupId`) and `SRV` (`PeerId`, `dst_port`, transport mode) records under `SHA3-256("mycel:dns:" + fqdn)`.
  - [ ] **Privacy-preserving reverse lookup (`PeerId -> Domain`):** Opt-in signed reverse records verified via **Forward-Confirmed Reverse Lookup** (or queried inside E2E sessions by ACL-authorized peers) to prevent passive relay deanonymization.
- [ ] **OS Name Service integration (`libnss_mycel` & Split-DNS):** Provide a glibc NSS module (`libnss_mycel.so.2`, with optional opt-in `.mycel` local shorthand) and local `.mycel.alt` Split-DNS responder integrated with `myceld` so standard tools (`ssh`, `curl`, browsers) resolve `.mycel.alt` names directly into E2E `PeerId` sessions without IPv6 address truncation.

---

## v0.9+ - Multi-Path Resilience, Hardware Key Security & Advanced Cryptography

### Cryptographic & Key Management Hardening
- [ ] **Hardware-backed & encrypted key storage:** Seal `identity.key` using **TPM 2.0** when available, with an **Argon2id + AEAD** passphrase/keyfile fallback instead of plaintext `0600` key storage.
- [ ] **Multi-Device Identity Binding (`Device Group ID`):** Implement a 1-to-N hierarchy where a master ML-DSA-65 root key signs secondary device `PeerId`s (`Cert_device`), supporting targeted per-device revocation, `DEVICE_BIND_ANNOUNCE` propagation, and redundant multi-device routing with automatic failover.
- [ ] **Group Cryptographic Governance:** Add threshold **Multisig (ML-DSA-65)** for group administration without a single point of failure, generic `CHALLENGE_AUTH`/`CHALLENGE_RESP` frames, and distributed group re-keying (PQ TGDH / TreeKEM) with configurable *Backward Secrecy*.

### Multi-Path, Hybrid NAT Traversal & Extreme Resilience
- [ ] **Multi-Path & Seamless Failover:** Decouple `MycelSession` from a single `remote_endpoint` so a node can maintain multiple concurrent transports (e.g., `eth-l2` + `udp` + `tcp`) to the same `PeerId` and fail over seamlessly without breaking anti-replay state.
- [ ] **Full Hybrid ICE-like NAT Traversal:** Extend `src/core/nat.c` with STUN-like reflexive address discovery via bootstrap nodes, **TCP Simultaneous Open**, and an automated state machine switching between direct, hole-punched, and relayed (TURN-like) paths.
- [ ] **Split-Brain Detection & Forced Bridging:** Detect DHT partitions via heartbeat/topology anomalies and trigger aggressive cross-partition reconnection (`BRIDGE_SYNC`) using persisted border endpoints.
- [ ] **Gossip Routing & Opportunistic Store-and-Forward:** Add probabilistic epidemic routing as a fallback under severe censorship/churn, plus bounded store-and-forward queuing for intermittently connected nodes.
- [ ] **Dynamic Anti-Flood PoW:** Require a lightweight adaptive Proof-of-Work header on incoming relay traffic only when a node approaches CPU/bandwidth saturation.

### Non-IP Agility & Decentralized Bootstrap
- [ ] **Pluggable Non-IP Transport Adapter (`pipe://` / `serial://`):** Provide a generic bidirectional framing interface to bridge external transports (LoRa, serial radio, satellite links) into `libmycel` without modifying core protocol code.
- [ ] **Community DNS Seeds:** Support querying multiple independent DNS seed domains for decentralized initial bootstrap.