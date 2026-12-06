# ClashNext target architecture

This document describes the intended system, not the current release. Memory budgets, latency and frame-rate figures are engineering targets, not measured results. For implemented components, test evidence and delivery order, see the [roadmap](ROADMAP.md).

## 1. Design Goals & Non-Goals

### Goals
1. **True Platform-Native UX + Unified 100% Rust Core**: Zero Electron/WebView/Flutter runtime bloat; shared Rust control & fast-path data plane across macOS, iOS, Windows, Linux, Android, HarmonyOS NEXT, and CLI/CUI/TUI.
2. **iOS 50 MB PacketTunnel Survival with 100k+ Rules + Active Mesh**: Memory-mapped binary rule table (`CNRB`) + bounded ring buffers + Darwin memory-pressure eviction keep steady `NEPacketTunnelProvider` RSS below 32 MB.
3. **Full-Generation Protocol Coverage + Day-1 Compatibility**. The native Rust fast path targets `Direct`, `Reject`, `HTTP`, `SOCKS4/5`, `Shadowsocks/SS-2022`, `VMess`, `Trojan`, `VLESS`, `Hysteria2`, `TUIC v5`, `AnyTLS`, padded HTTP/2 `NaiveProxy`, `WireGuard`, `AmneziaWG 1.5`, and `Tailscale`. Native VLESS XHTTP supports `stream-one`, `stream-up`, and `packet-up` over verified TLS with HTTP/2. The HTTP/2 client also supports authenticated REALITY, including separate download endpoints. The out-of-process `BridgeSupervisor` (`direct_edition` only) targets legacy protocols that need an external engine, including `SSR`, `Snell v1–v5`, and `Mieru`. See the [protocol coverage matrix](PROTOCOL-COVERAGE.md) for delivery order and verification scope.
4. **Single-TUN Mesh Fusion**: Userspace WireGuard/AmneziaWG/WARP + Tailscale virtual stack (`100.64.0.0/10` + `*.ts.net` MagicDNS) integrated into ClashNext's single TUN and outbound proxy-chaining (`dialer_proxy`) graph.
5. **Dual-Edition Compliance (`direct_edition` vs. `store_edition`)**: Compile-time Cargo features and Swift compiler flags ensure Store builds contain zero executable downloaders or GPL sidecars.

### Anti-Goals
- Never link GPLv3 code into ClashNext libraries or apps.
- Never require a second OS VPN interface to use Tailscale/WireGuard alongside Clash rules.
- Never block UI main threads on network probes, subscription parsing, or rule compilation.

---

## 2. Crate & Binary Responsibilities

| Component | Responsibility |
|---|---|
| `crates/cn-ir` | Canonical Intermediate Representation (`IrProfile`, `OutboundNode`, `OutboundGroup`, `RuleSpec`, `DnsConfig`, `MeshConfig`), Clash YAML / Sing-box JSON / Surge `.conf` / Base64-URI parsers, 3-layer non-destructive Override Pipeline, and bidirectional Mihomo YAML + Sing-box JSON compilers. |
| `crates/cn-rules` | Compiles `RuleSpec` lists into deterministic `CNRB` v1 binary blobs (`magic = b"CNRB"`, version `1`, SHA-256 header digest, sorted string/domain suffix tables, IPv4/IPv6 CIDR prefix tables); evaluates queries via zero-copy `memmap2::Mmap` and produces microsecond `RouteTrace` (`Why-Route`). |
| `crates/cn-dns` | Bidirectional Fake-IPv4 (`198.18.0.0/15`) & Fake-IPv6 (`fc00::/18`) bounded LRU allocator, raw DNS wire packet responder (`hickory-proto`), and 3-way Split DNS router (`*.ts.net` MagicDNS ➔ Direct Domestic/LAN ➔ Encrypted Upstream). |
| `crates/cn-mesh` | Userspace WireGuard (`boringtun`), **AmneziaWG 1.5** packet obfuscator (`Jc/Jmin/Jmax`, `S1/S2`, `H1–H4` header magic rewiring), Cloudflare WARP `reserved` client-id header injector, and Tailscale peer/MagicDNS/Exit-Node virtual coordinator. |
| `crates/cn-dataplane` | Unified mixed HTTP/SOCKS5 inbound listener, userspace L3 TUN packet engine (`smoltcp`), TLS ClientHello SNI & HTTP Host sniffer, Native Rust Outbound Connectors (with recursive `dialer_proxy` chaining), Smart-EWMA health scorer, 60s traffic ring buffer, live connection table, and `#[cfg(feature = "direct_edition")]` `BridgeSupervisor`. |
| `crates/cn-updater` | Ed25519 signature verifier (`ed25519-dalek`), SHA-256 manifest validator, atomic `CNRB`/Geo asset hot-reloader, and (`direct_edition`) Slot A / Slot B 10-second health-watchdog auto-rollback core/app updater. |
| `crates/cn-sync` | Client-side zero-knowledge authenticated encryption (`XChaCha20-Poly1305` + `Argon2id` KDF, magic `CNS1`) with WebDAV / HTTP PUT-GET / local file & iCloud container sync backends. |
| `crates/cn-core` | Top-level `ClashNextRuntime` orchestrator, SSID/Captive-Portal `ContextAutomationEngine`, 6-probe `NetworkDoctor`, and Clash-compatible + `/v2/*` `axum` REST/WebSocket/Unix-Socket IPC server. |
| `crates/cn-ffi` | `uniffi` proc-macro interface (`ClashNextController`, `PacketTunnelBridge`) with explicit `on_memory_warning()` cache-shrinking hook for iOS/macOS Network Extensions. |
| `bins/clash-nextd` | Headless daemon binary managing runtime lifecycle, signals, PID/Unix socket, and optional HTTP controller. |
| `bins/cn` | CLI + fuzzy CUI node picker + 60fps `ratatui` TUI client + `cn exec --via <node> -- <cmd>` per-command proxy sandbox. |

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
48      N      Aligned Bincode/Compact Rule Index + String Arena
```

- Validated on open in O(1) header check (and optional full SHA-256 verify on profile import).
- Loaded in `NEPacketTunnelProvider` via `memmap2::MmapOptions::new().map(&file)` from the shared App Group (`group.io.routeforge.clashnext`), keeping rule memory backed by clean file pages rather than Jetsam-counted dirty heap!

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
- **Hero Element**: 3-stage **Live Signal Flow Strip** (`Inbound Processes ➔ Rule Core (μs) ➔ Active Outbound Chain`).
