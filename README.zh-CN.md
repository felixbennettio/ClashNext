# ClashNext

<p align="center">
  <strong>基于 100% Rust 控制面与各平台纯原生 UI 的下一代全协议代理与组网路由台</strong>
</p>

<p align="center">
  <a href="https://github.com/felixbennettio/ClashNext/actions/workflows/ci.yml"><img src="https://github.com/felixbennettio/ClashNext/actions/workflows/ci.yml/badge.svg" alt="CI 状态" /></a>
  <a href="./LICENSE-MIT"><img src="https://img.shields.io/badge/license-MIT%2FApache--2.0-2563EB.svg" alt="开源协议" /></a>
  <img src="https://img.shields.io/badge/core-100%25%20Rust-0E9F6E.svg" alt="100% Rust 内核" />
  <img src="https://img.shields.io/badge/UI-SwiftUI%20%C2%B7%20WinUI3%20%C2%B7%20GPUI%20%C2%B7%20Compose%20%C2%B7%20ArkUI-11161F.svg" alt="纯原生界面" />
</p>

<p align="center">
  <a href="./README.md">English</a> · 简体中文 · <a href="./docs/ARCHITECTURE.md">架构设计规范</a>
</p>

---

**ClashNext** 是一款面向 **macOS、iOS/iPadOS、Windows、Linux、Android、HarmonyOS NEXT** 以及 **CLI / CUI / 60fps TUI** 重新设计的全平台代理与组网客户端。项目彻底摒弃 Electron、WebView 与跨端套壳框架，采用 **100% Rust 统一核心 (`cn-core` + `cn-dataplane`) + 各操作系统原生语言与原生渲染框架**，常驻内存仅 **15–28 MB**，在同时加载 10 万条分流规则与用户态 Tailscale/WireGuard 组网时依然稳居 iOS `NEPacketTunnelProvider` 50 MB 内存红线之内。

---

## 各平台运行截图

<img src="docs/screenshots/ios-inspector.png" width="250" alt="iPhone 模拟器中的配置检查器首页，显示打开 YAML 按钮" />

**iOS：**[构建机上的模拟器实测](https://github.com/felixbennettio/ClashNext/actions/runs/46677643632)已打开并取消文件选择器。此界面用于检查配置，不代表 VPN 已连接。

**macOS：**[原生应用在 Mac 构建机上启动](https://github.com/felixbennettio/ClashNext/actions/runs/46778482216)。下图仅截取配置检查器窗口。

<img src="docs/screenshots/macos-inspector.png" width="480" alt="macOS 上的 ClashNext 窗口，显示打开 YAML 按钮，尚未选择配置" />

**Android：**[调试版在 API 35 模拟器上](https://github.com/felixbennettio/ClashNext/actions/runs/46781269543)通过系统文件选择器导入 YAML，配置检查器显示 1 个节点、2 个分组和 3 条规则，与测试配置一致。

<img src="docs/screenshots/android-inspector.png" width="250" alt="Android 配置检查器导入成功，显示 1 个节点、2 个分组和 3 条规则" />

## 规划中的功能

- **双模混合数据面架构**：
  - **Tier-1 纯 Rust 原生高速数据面**（`tokio` + `rustls` + `quinn` + `boringtun` + `smoltcp`）：零 GC 停顿、极低内存占用，原生承载日常高频协议、Fake-IP 分流与 L3 用户态 TUN。
  - **Tier-2 可插拔兼容桥（直发版 Direct Edition 专属）**：通过进程间协议无缝调度 `Mihomo` / `Sing-box` 外部引擎，零日兼容最冷门的远古协议与实验性抗审查传输层，同时严守开源协议隔离与应用商店审核红线。
- **全代际协议栈支持（从远古到前沿）**：
  - **经典与遗留协议**：`Direct`（Happy Eyeballs v2 双栈竞速、指定网卡、MPTCP）、`Reject / Reject-Drop`（支持阻断 QUIC UDP 443 平滑降级 H2）、`HTTP/1.1 & H2 CONNECT`、`SOCKS4 / 4a / 5`（Full-Cone UDP）、`Shadowsocks`（传统流加密、AEAD、**SS-2022 BLAKE3**、SIP003 插件）、`ShadowsocksR (SSR)`、`Snell v1–v5`、`VMess`。
  - **现代抗审查协议**：`VLESS`（`XTLS-Vision`、`Reality`、`XHTTP / SplitHTTP`、`WS`、`gRPC`、`HTTPUpgrade`）、`Trojan / Trojan-Go`、`uTLS` 指纹伪装 + ECH、`AnyTLS`、`ShadowTLS v1–v3`、`NaiveProxy`、`Mieru`、`SSH 隧道`。
  - **下一代 QUIC / UDP 协议**：`Hysteria 1 & Hysteria 2`（Salamander 混淆、Brutal 拥塞控制、**UDP 动态端口跳跃**）、`TUIC v4 & v5`、`Juicity`、`MASQUE`（HTTP/3 `CONNECT-UDP` / `CONNECT-IP`）。
- **单 TUN 融合 WireGuard、AmneziaWG 1.5 与 Tailscale**：
  - 彻底终结移动端“系统只能开一个 VPN”以及桌面端双虚拟网卡抢路由、MagicDNS 与 Fake-IP 互相污染的顽疾。
  - 内置用户态 **WireGuard**、**Cloudflare WARP**（自动 `reserved` 字节注入）、**AmneziaWG 1.5**（`Jc/Jmin/Jmax` 垃圾包与 `H1–H4` 魔数头混淆防 QoS）与 **Tailscale 虚拟出站**（`100.64.0.0/10` 路由融合、`*.ts.net` MagicDNS 无感分流、`dialer-proxy` 前置代理穿透受限网络 DERP，以及把家中 Tailscale Exit Node 直接作为策略组落地节点）。
- **零拷贝 `CNRB` (`mmap`) 规则引擎与 `<5μs` `Why-Route` 决策透视**：
  - 主程序将 YAML、`.mrs`、`.srs`、Surge 规则预编译为带 SHA-256 校验的紧凑二进制规则映像 `CNRB`，网络扩展进程通过只读 `mmap` 零拷贝挂载，10 万级规则堆内存占用不足 3 MB。
  - 点击任意活跃连接或运行 `cn why <域名/IP> --process <应用>`，微秒级还原 SNI 嗅探、Fake-IP 映射、命中规则行号、Smart-EWMA 评分与多跳代理链。
- **“精密信号路由台（Precision Signal Instrument）”原生界面**：
  - 全部延迟、吞吐、IP/端口严格采用等宽表格数字（`tabular-nums`），顶部独创**三段式实时信号流（入站进程 ➔ 分流核 ➔ 出站链路）**，支持全局 `⌘K / Ctrl+K` 命令面板、macOS 状态栏微面板、iOS 灵动岛实时速率与右滑连接一键建规则。
- **一等公民守护进程 + CLI + 模糊速选 CUI + 60fps `ratatui` TUI（`clash-nextd` & `cn`）**：
  - 独创 `cn exec --via <节点> -- <命令>` 单命令透明沙盒，无需改动系统代理即可让单个终端任务（如 `claude`、`git push`、`curl`）独立走指定节点。
- **双轨签名自动更新与零知识加密同步**：
  - **Ed25519 数字签名校验 + A/B 双槽位 10 秒看门狗自动回滚**，更新失败绝不断网锁死；商店版（`store_edition`）编译期物理剥离外部可执行文件下载逻辑，100% 符合 Apple Guideline 2.5.2。
  - 基于 `XChaCha20-Poly1305` + `Argon2id` 的客户端零知识端到端加密，支持 WebDAV / S3 / R2 / iCloud 跨设备同步。

---

## 六大平台技术栈与推进路线

| 平台 | 原生 UI 技术栈 | 网络流量接管机制 | 权限与保活模型 | 当前阶段 |
|---|---|---|---|---|
| **核心 + CLI / CUI / TUI** | **100% Rust** (`tokio`, `axum`, `ratatui`, `clap`) | 混合端口 + 用户态 `smoltcp` TUN + 单命令代理沙盒 | `clash-nextd` 跨平台守护进程 | **M1 核心交付** |
| **macOS** (14.0+) | **Swift 6 + SwiftUI + AppKit** (`MenuBarExtra`, `⌘K`) | `NETransparentProxyProvider`（按应用透明分流）+ `NEPacketTunnelProvider` + 系统代理 | System Extension + `SMAppService` | **M2 优先交付** |
| **iOS / iPadOS** (17.0+) | **Swift 6 + SwiftUI + WidgetKit**（灵动岛、快捷指令） | `NEPacketTunnelProvider` (`utun`) + 按 Wi-Fi SSID 自动按需连接 | App Group `mmap` 只读规则（`< 32 MB`）+ 内存压力回调 | **M2 优先交付** |
| **Windows** (10/11) | **C# 12 + WinUI 3**（Mica 材质、原生托盘、x64/ARM64） | `Wintun` (GSO/GRO) + **WFP** 驱动级按进程分流与反作弊绕过 | `clash-next-service.exe` 常驻零 UAC 弹窗 | **M3 规划** |
| **Linux** (桌面与服务器) | **Rust 原生 GUI** (`GPUI` / `Iced`, Wayland & X11) | Linux TUN + `nftables` + **`aya` 纯 Rust eBPF** 按进程/容器透明分流 | `systemd` + `CAP_NET_ADMIN` / `CAP_BPF` | **M3 规划** |
| **Android** (10+) | **Kotlin + Jetpack Compose** (Material 3, 磁贴, TV) | `VpnService` 原生分应用代理 + 物理网卡 `bindSocket` | 前台服务 + 系统级常驻 VPN | **M4 规划** |
| **HarmonyOS NEXT** (API 12+) | **ArkTS + ArkUI**（鸿蒙实况窗、元服务卡片、手机/平板/PC） | `@ohos.net.vpnExtension` (`VpnExtensionAbility`) + `ohos-rs` N-API | `VpnExtensionAbility` 独立进程 + TaskPool | **M4 规划** |

---

## 开源许可

本项目代码采用 **MIT**（[LICENSE-MIT](./LICENSE-MIT)）与 **Apache-2.0**（[LICENSE-APACHE](./LICENSE-APACHE)）双许可发布。直发版（*Direct Edition*）可选挂载的外部引擎（如 `Mihomo`、`Sing-box`）由用户按需独立拉取并通过标准 Socket 进程隔离通信，绝不静态或动态链接进 ClashNext 二进制，亦不包含在商店合规版（*Store Edition*）中。
