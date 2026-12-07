# 开发路线图 / Delivery roadmap

当前已验收主线基线推进至 `1246aea`（已完成 R0–R3 及阶段 4 全部 P4.1–P4.5 里程碑，累计 #1–#75 线性 PR，每次合入均通过 8 项 PR 检查与 4 项合并后主线工作流）。自研纯 Rust 内核底座（`cn-ir`、`cn-rules`、`cn-dns`、`cn-mesh`、`cn-dataplane`、`cn-updater`、`cn-sync`）已成型。

## 一、当前能力边界（截至阶段 S1）

| 领域 | 已实现并经跨平台 CI 验收 | 待交付或待真机/授权签核 |
|---|---|---|
| **配置、规则与客户端契约** | [cn-ir](../crates/cn-ir) 支持 Clash/Mihomo YAML、Surge `.conf` 子集、Sing-box JSON 子集与分享链接导入及 Clash ⇄ Sing-box 双向互转（`cn profile convert`）；[cn-rules](../crates/cn-rules) 提供确定性 SHA-256 校验的 `CNRB` v1 二进制规则编译（`cn rules compile`）与 `memmap2` 零解析匹配（`cn rules explain --cnrb`，10 万条基准已验）；[cn-updater](../crates/cn-updater) 提供 Ed25519 验签、Slot A/B 10 秒健康检查与损坏自动回滚（`cn rules update` + 运行中代理热跟随）；[cn-client](../crates/cn-client) 统一 CLI 与原生端的离线检查契约（[`CLIENT-CONTRACT.md`](CLIENT-CONTRACT.md)）。 | `RULE-SET`（`rule-providers`）、`GEOIP`、`GEOSITE` 编译进 `CNRB` 列入阶段 S2.3；实时运行态契约 `v2` 与 `RouteTrace` 列入阶段 S3.1。 |
| **自研纯 Rust 数据面与组网** | [cn-dataplane](../crates/cn-dataplane) 与 `cn proxy serve` 提供 Mixed（`SOCKS5` + `UDP ASSOCIATE` + `HTTP CONNECT` + HTTP）监听、`UserspaceTunEngine`（`smoltcp` 双栈 L3 TCP + 53 端口 DNS 劫持 + 有界 UDP NAT）、TLS SNI/HTTP Host 首包嗅探、`Select`/`Fallback`/`UrlTest`/`LoadBalance`/`SmartEwma` 策略组、主动探测（`cn latency`）、无环 8 跳 `dialer-proxy`、活跃连接表与 60s 流量环、REST/JSON 控制器；原生实现 `DIRECT`、`REJECT`、`REJECT-DROP`、`SOCKS4/4a/5`、`HTTP(S)`、`Trojan`、`Shadowsocks AEAD`、`SS-2022`（单/多用户）、`VMess AEAD`、`VLESS`（`Vision`/`REALITY`/`XUDP`/`WS`/`HTTPUpgrade`/`H2`/`gRPC`/`XHTTP` 全模式）、`Hysteria 1 & 2`（`XPlus`/`Salamander`/跳端口/`Brutal`）、`TUIC v4 & v5`、`AnyTLS v2`、`ShadowTLS v1–v3`、`MASQUE`（`CONNECT-UDP`/`CONNECT-IP`）、`Juicity`、`NaiveProxy`（填充 H2）、`SSH`、`Snell v5 QUIC`、[WireGuard / AmneziaWG 1.5 / WARP 与 Tailscale TS2021](PROTOCOL-COVERAGE.md)。`direct_edition` 提供进程外 `BridgeSupervisor` 监管显式指定的 `Mihomo`（`SSR`/`Snell`/`Mieru`）与 `Xray`。[全协议回归矩阵](PROTOCOL-REGRESSION.md) | 当前默认 `DIRECT` 仍受回环测试沙盒限制、非链式节点 `server` 需数字 IP、运行模式仅限 `Rule`，均在阶段 S2 解锁；显式 `Sing-box` 桥接与纯 Rust 原生 `Snell` 列入 S2.4；真实 WARP 与托管 Tailscale 测试网待账号授权。 |
| **DNS、诊断与加密同步** | [cn-dns](../crates/cn-dns) 提供双栈 Fake-IP 分配与内存告警收缩（`on_memory_warning`）、回环 UDP/TCP、`tls://` DoT 与 `https://` RFC 8484 DoH 分流解析（`cn dns serve` / `cn dns query`）；`cn doctor` 提供六维 JSON 诊断；[cn-sync](../crates/cn-sync) 提供 `CNS1`（`XChaCha20-Poly1305` + `Argon2id`）原子本地 CAS 与 HTTPS 零知识同步（`cn sync`）。 | 系统级 DNS 接管随各桌面/移动平台隧道与守护服务在 S4–S5 验收。 |
| **跨端 FFI、终端与原生客户端** | [cn-ffi](../crates/cn-ffi) 为 macOS、iOS、Android 双架构、Linux、Windows 提供统一 C ABI（JSON 离线检查、`CNRB` 编译/查询、`cn_runtime_*`、`cn_tun_*`）；`apps/apple` 免签三目标构建与离线规则试算、`apps/android` 调试包构建与模拟器导入均在 CI 持续验证。 | `cn cui` / `cn tui` 列入 S3.2；双交互原型与 Apple 统一 TUN 正式界面、Android `VpnService` 列入 S4；Windows / Linux / HarmonyOS NEXT 列入 S5；Apple 真机系统 VPN 转发待签名证书按“先 Mac、后 iPhone”实测。 |

---

## 二、后续分阶段交付路线图（S1–S6）

| 阶段 | 核心目标与交付物 | 退出验收条件 |
|---|---|---|
| **S1 契约 v1 与 CLI 正名收口** | 新增 `cn-client` 与共享四例回放样本；CLI 统一为任务导向命令树（移除 `why`/`compile-rules`/`update-rules`/`convert`/`delay` 及裸 `dns`/`proxy`）；FFI 切换无截断 JSON 契约；刷新架构与路线图文档。 | PR 8 项检查与合并后主线 4 项工作流通过；macOS Swift ABI 与 Linux/Windows `cn` 输出逐字段一致。 |
| **S2 自研 Plan A 内核真实日用闭环** | **S2.1** 引入 `NetworkScope::{Standard, LoopbackSandbox}` 解锁生产公网 `DIRECT` 并支持代理节点域名 Bootstrap DNS 解析；**S2.2** 支持 `Rule/Global/Direct` 动态切换并解除控制器与桥接/Tailscale 互斥；**S2.3** 支持 `RULE-SET`、`GEOIP`、`GEOSITE` 编译进确定性 `CNRB`；**S2.4** 统一 `--engine rust-native\|mihomo\|sing-box\|xray`（默认 `rust-native` 自研 Plan A 内核），补齐 `Sing-box` 兼容桥与原生 `Snell`。 | 真实订阅结构（域名节点、`GEOIP,LAN/CN`、`RULE-SET`、三模式热切、多引擎切换与异常回切）在跨平台 CI 完成转发、拒绝与进程回收验证，同时全部回环沙盒测试保持零公网访问。 |
| **S3 实时契约 v2 与终端三件套** | **S3.1** 扩展实时运行快照契约、`cn trace`（区分配置预计与运行时已观测）及本地真实测速（入口 RTT、端到端 HTTP(S)、EWMA 稳定性、出口 IP/ASN）；**S3.2** 交付 `cn cui` 速选器与 `cn tui` 全屏实时面板。 | Ubuntu 与 Windows 伪终端（PTY/ConPTY）通过按键交互、带宽峰值定位、节点切换出口验证、窄屏缩放与终端恢复测试。 |
| **S4 原型定型与 Apple / Android 主力客户端** | **S4.1** 基于“精密信号路由仪器”规范产出状态首页型与连接工作区型两套可操作原型；**S4.2** 清退 Apple 旧单主机 `/32` WireGuard 烟囱，全面接通 `UserspaceTunEngine`、macOS 主窗+状态栏微面板与 iOS/iPadOS 视图；**S4.3** 升级 Android Compose 完整契约界面与 `VpnService` 隧道桥接。 | 原型完成浅/深色可复现走查；Apple 免签三目标构建与 XCUITest、Android API 35 模拟器任务与权限边界检查全绿。 |
| **S5 Windows / Linux / HarmonyOS NEXT** | **S5.1** Windows WinUI 3 主窗与托盘；**S5.2** 通过 Rust 1.82 门禁的 Linux 原生桌面端与 `systemd` 服务；**S5.3** OpenHarmony NDK 原生库交叉编译、符号核验与 ArkUI 工程规范校验。 | Windows/Ubuntu CI 产出可启动桌面程序并通过冒烟测试；HarmonyOS 明确区分开源 NDK 已验项与需真机签名项。 |
| **S6 默认发行验收与回退演练** | 审计 `store_edition` 纯 Rust 零外部进程符号边界与 `direct_edition` 默认 `rust-native` + 显式兼容内核切换/回退演练；汇总全端契约一致性与 10 万规则 `<32 MB` 内存报告。 | 全套工作流全绿，发布默认构建实测证据、回退演练日志与待硬件/证书签核清单完备。 |
