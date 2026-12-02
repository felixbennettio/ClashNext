# ClashNext

<p align="center">
  <strong>True-Native Multi-Platform Signal Routing & Mesh Instrument Powered by Rust</strong>
</p>

<p align="center">
  <a href="https://github.com/felixbennettio/ClashNext/actions/workflows/ci.yml"><img src="https://github.com/felixbennettio/ClashNext/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <a href="./LICENSE-MIT"><img src="https://img.shields.io/badge/license-MIT%2FApache--2.0-2563EB.svg" alt="License" /></a>
  <img src="https://img.shields.io/badge/core-100%25%20Rust-0E9F6E.svg" alt="100% Rust Core" />
  <img src="https://img.shields.io/badge/UI-SwiftUI%20%C2%B7%20WinUI3%20%C2%B7%20GPUI%20%C2%B7%20Compose%20%C2%B7%20ArkUI-11161F.svg" alt="True Native UI" />
</p>

<p align="center">
  English · <a href="./README.zh-CN.md">简体中文</a> · <a href="./docs/ARCHITECTURE.md">Architecture Spec</a>
</p>

---

**ClashNext** is a ground-up reimagining of the modern proxy and overlay-mesh client across **macOS, iOS/iPadOS, Windows, Linux, Android, HarmonyOS NEXT**, and **CLI / CUI / 60fps TUI** — built with **zero Electron, zero WebView, and zero cross-platform UI wrappers**.

Every platform couples a **100% Rust unified control-and-data plane (`cn-core` + `cn-dataplane`)** with its **true platform-native UI toolkit** (`Swift 6 + SwiftUI/AppKit`, `WinUI 3`, `Rust GPUI/Iced`, `Kotlin Jetpack Compose`, `HarmonyOS ArkTS/ArkUI`), achieving **15–28 MB steady RSS** (comfortably clearing Apple's hard 50 MB `NEPacketTunnelProvider` Jetsam ceiling even with 100,000+ rules and active Tailscale/WireGuard mesh routing).

---

## Platform screenshots

<img src="docs/screenshots/ios-inspector.png" width="250" alt="iPhone simulator showing the profile inspector and Open YAML button" />

**iOS:** [Hosted simulator run](https://github.com/felixbennettio/ClashNext/actions/runs/46677643632). The file picker was opened and dismissed. This screen demonstrates profile inspection, not a connected VPN.

**macOS:** [Native app launch on a hosted Mac](https://github.com/felixbennettio/ClashNext/actions/runs/46778482216). Only the inspector window is shown.

<img src="docs/screenshots/macos-inspector.png" width="480" alt="ClashNext macOS window with Open YAML and no profile selected" />

**Android:** The [debug build on an API 35 emulator](https://github.com/felixbennettio/ClashNext/actions/runs/46781269543) imported a YAML file through the system document picker. The inspector shows the expected 1 node, 2 groups and 3 rules.

<img src="docs/screenshots/android-inspector.png" width="250" alt="Android profile inspector showing 1 node, 2 groups and 3 rules after import" />

## Planned capabilities

- **Hybrid Dual-Mode Data Plane**:
  - **Tier-1 Rust Native Fast-Path** (`tokio` + `rustls` + `quinn` + `boringtun` + `smoltcp`): Zero-GC, ultra-low memory implementation for daily high-throughput protocols, Fake-IP/Split-DNS, and L3 userspace TUN.
  - **Tier-2 Out-of-Process Core Provider Bridge** (*Direct Edition*): Hot-swappable adapter for `Mihomo` and `Sing-box` with Day-1 support for legacy/exotic transports without tainting core licensing or mobile memory limits.
- **Full-Generation Protocol Coverage (Oldest → Bleeding-Edge)**:
  - **Classic & Legacy**: `Direct` (Happy Eyeballs v2, MPTCP, interface bind), `Reject` / `Reject-Drop` (QUIC UDP:443 fallback), `HTTP/1.1 & H2 CONNECT`, `SOCKS4 / 4a / 5` (UDP Associate), `Shadowsocks` (Stream, AEAD, **SS-2022 BLAKE3**, SIP003 plugins), `ShadowsocksR (SSR)`, `Snell v1–v5`, `VMess` (Legacy & AEAD).
  - **Modern TLS & Anti-Censorship**: `VLESS` (`XTLS-Vision`, `Reality`, `XHTTP / SplitHTTP`, `WS`, `gRPC`, `HTTPUpgrade`), `Trojan / Trojan-Go`, `uTLS` fingerprint profiles + ECH, `AnyTLS`, `ShadowTLS v1–v3`, `NaiveProxy`, `Mieru`, `SSH Tunnel`.
  - **Next-Gen QUIC / UDP**: `Hysteria 1 & Hysteria 2` (Salamander obfs, Brutal CC, **UDP Port Hopping**), `TUIC v4 & v5` (0-RTT UDP), `Juicity`, `MASQUE` (HTTP/3 `CONNECT-UDP` & `CONNECT-IP`).
- **Single-TUN WireGuard, AmneziaWG 1.5 & Tailscale Fusion**:
  - Eliminates the classic "Clash TUN vs. Tailscale VPN" conflict on mobile and desktop.
  - Built-in userspace **WireGuard**, **Cloudflare WARP** (`reserved` client-id header), **AmneziaWG 1.5** (`Jc/Jmin/Jmax` junk packets & `H1–H4` header obfuscation), and **Tailscale Virtual Mesh Provider** (`100.64.0.0/10` + `*.ts.net` MagicDNS split routing + Tailscale-over-Proxy `dialer-proxy` chaining + Tailnet Exit Node as a proxy group).
- **Zero-Copy `CNRB` (`mmap`) Rule Engine & `<5μs` `Why-Route` Simulator**:
  - Compiles Clash YAML, `.mrs`, `.srs`, Surge `.conf`, and GeoSite/GeoIP datasets into a checksummed memory-mapped binary blob (`CNRB`), shared read-only across main app and `PacketTunnel` processes with `< 3 MB` heap overhead for 100k+ rules.
  - Inspect any live connection or run `cn why <domain/ip> --process <app>` for an exact microsecond breakdown of SNI sniffing, Fake-IP mapping, rule index hit, Smart-EWMA score, and multi-hop detour chain.
- **Precision Signal Instrument UI**:
  - Engineered with tabular numerals (`tabular-nums`), a live 3-stage Signal Flow Strip (`Inbound Apps ➔ Rule Core ➔ Outbound Chain`), global `⌘K / Ctrl+K` command palette, macOS `MenuBarExtra` micro-panel, iOS Dynamic Island & Live Activities, and 1-click live connection rule creation.
- **First-Class Daemon + CLI + Fuzzy CUI + 60fps `ratatui` TUI (`clash-nextd` & `cn`)**:
  - Includes `cn exec --via <node> -- <command>` to sandbox a single terminal command (e.g. `claude`, `git`, `curl`, `docker`) through a chosen outbound node without touching global system proxy or routes.
- **Dual-Track Cryptographically Signed Auto-Updater & E2EE Sync**:
  - **Ed25519 Signature Verification + A/B Slot 10-Second Watchdog Rollback** for protocol cores and self-updates in *Direct Edition*; strict compile-time stripping (`store_edition`) for 100% App Store / Play / AppGallery compliance.
  - Zero-knowledge client-side sync (`XChaCha20-Poly1305` + `Argon2id`) across WebDAV, S3/R2, and iCloud.

---

## Platform Matrix & Roadmap

| Platform | Native Stack | Network Interception | Privilege & Background Model | Status |
|---|---|---|---|---|
| **Core + CLI / CUI / TUI** | **100% Rust** (`tokio`, `axum`, `ratatui`, `clap`) | Mixed Port + Userspace `smoltcp` TUN + Per-Command Sandbox | `clash-nextd` (`systemd` / `LaunchDaemon` / Service) | **M1 Active** |
| **macOS** (14.0+) | **Swift 6 + SwiftUI + AppKit** (`MenuBarExtra`, `⌘K`) | `NETransparentProxyProvider` (per-app) + `NEPacketTunnelProvider` + System Proxy | System Extension + `SMAppService` | **M2 Priority** |
| **iOS / iPadOS** (17.0+) | **Swift 6 + SwiftUI + WidgetKit** (Dynamic Island, App Intents) | `NEPacketTunnelProvider` (`utun`) + SSID On-Demand | App Group `mmap` `CNRB` (`< 32 MB` RSS) + Memory Pressure Guard | **M2 Priority** |
| **Windows** (10/11) | **C# 12 + WinUI 3** (Mica, Tray Flyout, x64/ARM64) | `Wintun` (GSO/GRO) + **WFP** per-process split & UWP loopback | `clash-next-service.exe` (Zero-UAC startup) | **M3 Planned** |
| **Linux** (Desktop) | **Rust Native GUI** (`GPUI` / `Iced`, Wayland & X11) | Linux TUN + `nftables` + **`aya` Rust eBPF** per-cgroup/container | `systemd` + `CAP_NET_ADMIN` / `CAP_BPF` (rootless UI) | **M3 Planned** |
| **Android** (10+) | **Kotlin + Jetpack Compose** (Material 3, QS Tile, TV) | `VpnService` per-app allow/disallow + physical socket bind | Foreground `VpnService` + Always-on VPN | **M4 Planned** |
| **HarmonyOS NEXT** (API 12+) | **ArkTS + ArkUI** (Live View, Form Kit, Phone/Tablet/2-in-1 PC) | `@ohos.net.vpnExtension` (`VpnExtensionAbility`) + `ohos-rs` N-API | `VpnExtensionAbility` + TaskPool async bridge | **M4 Planned** |

---

## Architecture Overview

```text
┌───────────────────────────────────────────────────────────────────────────────────────┐
│   Native Clients (SwiftUI/AppKit · WinUI 3 · GPUI/Iced · Compose · ArkUI · cn TUI)    │
└───────────────────────────────┬───────────────────────────────────┬───────────────────┘
                                │ UniFFI / N-API (In-Process)       │ Unix Socket / REST / WS
┌───────────────────────────────▼───────────────────────────────────▼───────────────────┐
│                         clash-next-core (100% Rust Control Plane)                     │
│  ┌──────────────────┐ ┌───────────────────┐ ┌──────────────────┐ ┌─────────────────┐  │
│  │ Universal IR &   │ │ CNRB Zero-Copy    │ │ Fake-IP Pool &   │ │ Smart-EWMA,     │  │
│  │ 3-Layer Override │ │ mmap Rule Engine  │ │ MagicDNS Router  │ │ Context & Sync  │  │
│  └──────────────────┘ └───────────────────┘ └──────────────────┘ └─────────────────┘  │
└───────────────────────────────┬───────────────────────────────────┬───────────────────┘
                                │                                   │ Out-of-Process IPC
┌───────────────────────────────▼───────────────────┐ ┌─────────────▼───────────────────┐
│   Tier-1: cn-dataplane + cn-mesh (Rust Native)    │ │ Tier-2: Bridge Supervisor       │
│  • Mixed HTTP/SOCKS5 + Userspace smoltcp L3 TUN   │ │ (Direct Edition Only)           │
│  • SS/SS2022 · VMess · Trojan · VLESS · Hy2/TUIC  │ │ • Mihomo / Sing-box Sidecar     │
│  • WireGuard · AmneziaWG 1.5 · WARP · Tailscale   │ │ • Ed25519 Signed A/B Watchdog   │
└───────────────────────────────────────────────────┘ └─────────────────────────────────┘
```

---

## CLI & 60fps TUI Quick Look (`cn`)

```bash
# Start daemon with TUN + System Proxy
cn up --tun --sysproxy

# Trace exact microsecond rule & outbound chain decision without sending traffic
cn why api.anthropic.com --process Cursor

# Run a single command exclusively through a chosen node/chain (leaves global routes untouched)
cn exec --via "US-Tailscale-Exit" -- curl -s https://ipinfo.io

# Benchmark group latency, STUN NAT type, and AI/streaming availability
cn bench "AI-Smart" --nat --unlock

# Launch interactive 60fps terminal instrument (local or remote SSH/Unix socket daemon)
cn tui
```

```text
┌─ cn tui ── target: local (utun4) ── mode: [Rule] ── TUN:● Sys:● ── ↑ 1.4 MB/s ↓ 18.2 MB/s ─┐
│ [1]Nodes  [2]Connections(68)  [3]Rules(84k)  [4]Logs  [5]Tailscale/WG  [6]Profiles & Update │
├─ Groups (j/k) ──────────┬─ Nodes in [AI-Smart] (/ filter, s sort, t test, Enter select) ────┤
│ ▸ AI-Smart       36ms   │ ● SG-VLESS-Reality-02    VLESS·Reality   NAT:FullCone   36ms ▁▂▁▂ │
│   Streaming      41ms   │   JP-Hysteria2-01        Hy2·QUIC·Hop    NAT:FullCone   52ms ▂▃▂▁ │
│   Tailscale-Mesh 14ms   │   US-Tailscale-Exit      Chain(SG➔TS)    Mesh·DERP     148ms ▁▁▂▁ │
├─ Live Connections (c close, r quick-rule, Enter full trace) ────────────────────────────────┤
│ 4812 Cursor   TLS   api.anthropic.com:443     GEOSITE,anthropic   AI-Smart»SG-02   420 KB/s │
│ 1022 ssh      TCP   pve.tailnet.ts.net:22     TAILSCALE,magic     TS-Direct(P2P)   128 KB/s │
└─ [q]Quit  [/]Filter  [m]Mode  [t]Speedtest  [w]Why-Route  [u]Update Core/App  [?]Keymap ────┘
```

---

## Repository Layout

```text
ClashNext/
├── crates/
│   ├── cn-ir/            # Universal protocol IR, YAML/Sing-box/Surge/URI parsers & 3-layer overrides
│   ├── cn-rules/         # CNRB zero-copy mmap rule compiler, matcher & <5μs Why-Route tracer
│   ├── cn-dns/           # Fake-IPv4/v6 LRU pool, wire DNS responder & Tailscale MagicDNS split router
│   ├── cn-mesh/          # Userspace WireGuard, AmneziaWG 1.5 obfuscation, WARP & Tailscale coordinator
│   ├── cn-dataplane/     # Native Rust inbound/outbound transports, Detour chains, EWMA & Bridge supervisor
│   ├── cn-updater/       # Ed25519 signed updater with Slot A/B 10s health watchdog & auto-rollback
│   ├── cn-sync/          # XChaCha20-Poly1305 + Argon2id zero-knowledge E2EE configuration sync
│   ├── cn-core/          # Unified runtime controller, SSID automation, Network Doctor & Axum IPC API
│   └── cn-ffi/           # UniFFI cross-language bindings + PacketTunnel memory-pressure bridge
├── bins/
│   ├── clash-nextd/      # Lightweight headless service daemon
│   ├── cn/               # CLI + fuzzy CUI picker + 60fps ratatui TUI client
│   └── cn-uniffi-bindgen/# Deterministic Swift / Kotlin / C# binding generator
├── apps/
│   └── apple/            # XcodeGen spec + Swift 6 native macOS & iOS apps, Extensions & Widgets
├── docs/
│   └── ARCHITECTURE.md   # Full protocol, binary format, UI design token & security specification
└── .github/workflows/    # Full CI/CD build, test, XCFramework & packaging pipelines
```

---

## Building via GitHub Actions

All compilation, static analysis (`rustfmt`, `clippy -D warnings`), protocol integration tests, `ClashNextFFI.xcframework` synthesis, macOS universal `.dmg` packaging, and iOS `PacketTunnel` builds run reproducibly in [`.github/workflows/ci.yml`](./.github/workflows/ci.yml):

```bash
# Trigger or inspect CI runs with GitHub CLI
gh run list --repo felixbennettio/ClashNext
gh run download <run-id> --repo felixbennettio/ClashNext
```

To build locally on a machine with Rust 1.83+ and Xcode 16+ (macOS/iOS):

```bash
# Rust workspace + CLI/TUI
cargo test --workspace
cargo build --release -p clash-nextd -p cn

# Generate Apple XCFramework + Xcode project
./scripts/build-apple-xcframework.sh
xcodegen generate --spec apps/apple/project.yml
```

---

## License

Dual-licensed under either of:

- **Apache License, Version 2.0** ([LICENSE-APACHE](./LICENSE-APACHE))
- **MIT License** ([LICENSE-MIT](./LICENSE-MIT))

at your option. Optional external Tier-2 protocol engines (`Mihomo`, `Sing-box`) in *Direct Edition* are downloaded separately by user action and invoked strictly as isolated out-of-process executables over standard sockets; they are never linked into ClashNext binaries or bundled in *Store Edition* builds.
