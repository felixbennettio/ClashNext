# ClashNext target architecture

This document describes the system architecture and actual workspace layout. Memory budgets, latency, and frame-rate figures are engineering targets unless backed by verified CI evidence in the [roadmap](ROADMAP.md) and [protocol regression matrix](PROTOCOL-REGRESSION.md).

## 1. Design Goals & Non-Goals

### Goals
1. **True Platform-Native UX + Unified 100% Rust Core**: Zero Electron/WebView/Flutter runtime bloat; shared self-developed Rust control & data-plane kernel across macOS, iOS, Windows, Linux, Android, HarmonyOS NEXT, and CLI/CUI/TUI.
2. **iOS 50 MB PacketTunnel Survival with 100k+ Rules + Active Mesh**: Memory-mapped binary rule table (`CNRB`) + bounded ring buffers + Darwin memory-pressure eviction keep steady `NEPacketTunnelProvider` RSS below 32 MB.
3. **Self-Developed Pure-Rust Default Kernel (Plan A) + Explicit Compatibility Bridges**. ClashNext's `cn-*` workspace crates form a complete, self-developed pure-Rust native kernel (`rust-native` default): `DIRECT`, `REJECT`, `REJECT-DROP`, `HTTP(S) CONNECT`, `SOCKS4/4a/5`, `Shadowsocks AEAD`, `SS-2022` (single & multi-user), `VMess AEAD`, `Trojan`, `VLESS` (`Vision`, `REALITY`, `XUDP`, `packetaddr`, `WS`, `HTTPUpgrade`, `H2`, `gRPC`, `XHTTP` `stream-one`/`stream-up`/`packet-up` + separate download), `Hysteria 1` (`XPlus`, port hopping, `Brutal`), `Hysteria 2` (`Salamander`, `Brutal`), `TUIC v4` & `v5`, `AnyTLS v2`, `ShadowTLS v1/v2/v3`, `MASQUE` (`CONNECT-UDP` & `CONNECT-IP`), `Juicity`, padded HTTP/2 `NaiveProxy`, `SSH`, `Snell v5 QUIC`, `WireGuard`, `AmneziaWG 1.5`, `WARP`, and `Tailscale`. In `direct_edition` builds only, the out-of-process `BridgeSupervisor` supervises explicitly selected `Mihomo`, `Sing-box`, or `Xray` workers for legacy or compatibility workloads (`SSR`, `Snell`, `Mieru`, or explicit engine comparison). See the [protocol coverage matrix](PROTOCOL-COVERAGE.md) and [client contract](CLIENT-CONTRACT.md).
4. **Single-TUN Mesh Fusion**: Userspace WireGuard/AmneziaWG/WARP + Tailscale virtual stack (`100.64.0.0/10` + `*.ts.net` MagicDNS) integrated into ClashNext's single `UserspaceTunEngine` and outbound proxy-chaining (`dialer_proxy`) graph.
5. **Dual-Edition Compliance (`direct_edition` vs. `store_edition`)**: Default `store_edition` builds compile 100% pure-Rust `MIT OR Apache-2.0` code with zero external process bridges or executable downloaders.

### Anti-Goals
- Never link GPLv3 code into ClashNext libraries or apps.
- Never require a second OS VPN interface to use Tailscale/WireGuard alongside Clash rules.
- Never block UI main threads on network probes, subscription parsing, or rule compilation.
- Never fabricate multi-region probe matrices that cannot be measured locally unless backed by an explicit user-configured probe data source.

---

## 2. Crate & Binary Responsibilities

| Component | Responsibility |
|---|---|
| `crates/cn-ir` | Canonical Intermediate Representation (`IrProfile`, `OutboundNode`, `OutboundGroup`, `RuleSpec`, `DnsConfig`, `MeshConfig`), Clash YAML / Sing-box JSON / Surge `.conf` / share-URI parsers, 3-layer non-destructive Override Pipeline, and bidirectional Clash YAML ⇄ Sing-box JSON compilers. |
| `crates/cn-rules` | Compiles `RuleSpec` lists into deterministic `CNRB` v1 binary blobs (`magic = b"CNRB"`, version `1`, SHA-256 header digest, indexed domain/suffix/port/IPv4/IPv6 CIDR tables) and evaluates queries via zero-copy `memmap2::Mmap`. |
| `crates/cn-dns` | Bidirectional Fake-IPv4 (`198.18.0.0/15`) & Fake-IPv6 (`fc00::/18`) bounded LRU allocator with `on_memory_warning` eviction, raw DNS wire responder (`hickory-proto`), and Split DNS router (`*.ts.net` MagicDNS ➔ Direct ➔ Verified `tls://` DoT & `https://` RFC 8484 DoH). |
| `crates/cn-mesh` | Userspace WireGuard (`boringtun`), **AmneziaWG 1.5** packet obfuscator (`Jc/Jmin/Jmax`, `S1/S2`, `H1–H4` header rewiring), Cloudflare WARP `reserved` header support, and Tailscale TS2021 control/MagicDNS/route coordinator. |
| `crates/cn-dataplane` | Unified mixed HTTP/SOCKS5/UDP inbound listener, userspace L3 TUN packet engine (`smoltcp` TCP + port-53 DNS intercept + stateful UDP NAT), TLS SNI & HTTP Host sniffer, native Rust outbound connectors with acyclic `dialer-proxy` chaining, `Select`/`Fallback`/`UrlTest`/`LoadBalance`/`SmartEwma` policy groups, active prober, 60s traffic ring buffer, live connection table, loopback HTTP REST & JSON-line controllers, and `#[cfg(feature = "direct_edition")]` `BridgeSupervisor`. |
| `crates/cn-updater` | Ed25519 manifest signature verifier (`ring::signature::ED25519`), SHA-256 payload verification, atomic Slot A / Slot B `CNRB` rule installation, 10-second health observation window, and automatic corruption rollback. |
| `crates/cn-sync` | Client-side zero-knowledge authenticated encryption (`XChaCha20-Poly1305` + `Argon2id` KDF, magic `CNS1`) with atomic local CAS store and HTTPS PUT/GET sync client/server. |
| `crates/cn-client` | Shared versioned JSON contract ([`CLIENT-CONTRACT.md`](CLIENT-CONTRACT.md)) unifying profile inspection, SHA-256 `profile_id`, untruncated rule decisions, redacted error categories, and (Stage S3) live runtime snapshots across CLI and native apps. |
| `crates/cn-ffi` | Cross-platform C ABI (`cn_profile_inspect_json`, `cn_cnrb_query_json`, `cn_compile_cnrb_file`, `cn_runtime_*`, `cn_tun_*`) shared across macOS, iOS, Android NDK, Windows, and Linux with explicit `on_memory_warning` hooks. |
| `bins/cn` | Task-first CLI (`rules`, `profile`, `latency`, `dns`, `proxy`, `doctor`, `sync`) and upcoming interactive node selector (`cn cui`) + `ratatui` full-screen terminal console (`cn tui`). |

---

## 3. Binary Format: `CNRB` v1 (ClashNext Rule Blob)

```text
Offset  Size   Field
0       4      Magic: b"CNRB"
4       2      Version: u16 LE (1)
6       2      Flags: u16 LE
8       4      Rule Count: u32 LE
12      4      Payload Byte Length: u32 LE
16      32     SHA-256 Digest of Payload Bytes
48      N      Indexed Domain/Suffix/CIDR/Port Tables + String Arena
```

- Validated on open via header and full SHA-256 payload verification.
- Loaded in `NEPacketTunnelProvider` and `ProxyRuntime` via `memmap2::MmapOptions::new().map(&file)`, keeping rule tables backed by clean file pages rather than dirty heap allocations.

---

## 4. Visual Design Tokens: "Precision Signal Instrument"

| Token | Light | Dark | Role |
|---|---|---|---|
| `canvas` | `#F7F8FA` | `#0D1015` | Window / Screen root background |
| `plane` | `#FFFFFF` | `#151A22` | Instrument module surface |
| `hairline` | `#E5E8EE` | `#232B38` | 1pt structural rule |
| `inkPrimary` | `#11161F` | `#EDF1F7` | Primary labels & headings |
| `inkMuted` | `#5C6678` | `#8A96AA` | Secondary metadata |
| `signalOptimal` | `#0E9F6E` | `#10B981` | Healthy tunnel / RTT < 80 ms |
| `signalJitter` | `#D97706` | `#F59E0B` | Elevated RTT 80–250 ms / retransmit |
| `signalDrop` | `#E11D48` | `#F43F5E` | Timeout / Reject / Disconnected |
| `controlAccent` | `#2563EB` | `#3B82F6` | Selected route / active toggle / focus ring |

- **Typography**: Native system UI sans (`SF Pro` / `Segoe UI Variable` / `HarmonyOS Sans` / `Inter`) paired with strict `monospacedDigit` / `SF Mono` / `JetBrains Mono` on every numeric telemetry column.
- **Hero Element**: 3-stage **Live Signal Flow Strip** (`Inbound Sessions ➔ Rule Core (μs) ➔ Active Outbound Chain`).
