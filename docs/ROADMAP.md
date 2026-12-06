# 开发路线图 / Delivery roadmap

基线是 `84ee378` 的跨平台实现；下表保留可回查的验证证据。原 M1–M4 是平台优先级，不是完成度。继续共享 Rust 核心、Apple 优先、原生界面，不把六端同时开工当作交付。

## 能力边界

| 能力 | 当前实现与证据 | 未交付或未验收 |
|---|---|---|
| 配置、规则 | [cn-ir](../crates/cn-ir) 支持静态 Clash/Mihomo、Surge 子集、Sing-box JSON 子集导入及 Clash YAML ⇄ Sing-box JSON 双向无损互转（`cn convert`），支持非破坏性覆写与部分订阅 URI；[cn-rules](../crates/cn-rules) 提供确定性 SHA-256 校验的 `CNRB` v1 二进制规则编译（`cn compile-rules`）与 `memmap2` 零解析内存映射匹配（`cn why --cnrb`，10 万条规则基准已验）。 | 能导入不等于能转发。远程 Rule-Set 提供方自动拉取未完成。 |
| 转发、组网 | [cn-dataplane](../crates/cn-dataplane) 与 `cn proxy` 提供回环 Mixed（`SOCKS5` + `SOCKS5 UDP ASSOCIATE` + `HTTP CONNECT` + 明文 HTTP 转发）同端口监听与回环 Clash 兼容 HTTP REST 控制器（常量时间 Bearer `secret` 鉴权），支持 `SOCKS5`（TCP/UDP）、`HTTP(S) CONNECT`、`Trojan`（TCP/UDP，支持 `TLS` / `WSS`）、`Shadowsocks AEAD`（TCP/UDP，`aes-128-gcm` / `aes-256-gcm` / `chacha20-ietf-poly1305`）、`VLESS`（TCP / `TLS` / `WS` / `HTTPUpgrade`）出站、用户态 L3 IPv4+UDP 包引擎（`udp::exchange_runtime`）、`dialer-proxy`（`detour`）无环多跳代理链、`Select`/`Fallback`/`UrlTest` 策略组、逐跳遥测与 `ArcSwap` 原子热重载；[WireGuard 独立对端](https://github.com/felixbennettio/ClashNext/actions/runs/46808036357)验证了握手与加密回显。 | VMess/Hysteria2/TUIC、gRPC/Reality 传输层、用户态 L3 TCP `smoltcp` 栈、Tailscale 控制面与外部引擎桥未交付。 |
| DNS、同步 | 回环 UDP/TCP 与 `tls://` DoT 加密上游、共享 Fake-IP 域名反查还原与内存告警收缩钩子（`on_memory_warning`）、`NeedsAddress` 按路由隐私分流解析已通过跨平台进程测试；[cn-sync](../crates/cn-sync) 与 `cn sync` 提供 `CNS1`（`XChaCha20-Poly1305` + `Argon2id`）原子本地 CAS 存储与仅限 `https://`（或回环）的零知识同步客户端/服务端。 | 未接管系统 DNS，DoH/DoQ 与 WebDAV 目录列举未交付。 |
| 平台 | [Apple 扩展嵌入与启动](https://github.com/felixbennettio/ClashNext/actions/runs/46804036291)及 [cn-ffi](../crates/cn-ffi) 跨平台统一控制器 ABI（多格式摘要、`CNRB` mmap 路由求值、L3 UDP 交换、`on_memory_warning`）；[Android 模拟器导入](https://github.com/felixbennettio/ClashNext/actions/runs/46781269543)；Windows/Linux 命令行。 | Apple 系统 VPN 签名设备待验；Android VpnService、桌面原生接管、鸿蒙应用、独立系统守护进程和全屏终端面板未交付。 |

P4.5 提供 `cn doctor` 六项诊断和 `cn update-rules` 双槽签名更新。客户端阶段先固定配置标识、命中和错误分类，再交付各平台客户端和终端工具。独立 Plan A 使用同一组 Plan B 行为记录验证默认切换、回滚和发行包。

阶段 4 的代理出站覆盖范围、分阶段交付与互操作验收见 [P4.4 代理协议交付路线图](PROTOCOL-COVERAGE.md)。

## 里程碑与退出条件

| 优先级 | 交付与原任务 | 怎样算通过 |
|---|---|---|
| R0 仓库基线（已完成） | 已通过 [PR #1](https://github.com/felixbennettio/ClashNext/pull/1) 线性合入 `main` 并清理 `dev/apple-core`，统一双语入口、代码目录、四类 CI 和能力说明（#1、#8）。 | 主线 8 项必需检查全绿；文档指向存在的源文件和测试；合入不是发版。 |
| R1 首个普通代理出站（已完成） | 已通过 [PR #2](https://github.com/felixbennettio/ClashNext/pull/2) 合入 `main`：支持显式配置的静态 `SOCKS5` 上游与 TCP `CONNECT`（`cn proxy`），保持 `DIRECT` 回环限制（#2–#4、#6）。 | 独立客户端经指定上游访问受控目标，服务端确认来源与新载荷；实际目标与 `cn why` 一致，故障零直连泄漏，断开释放资源。 |
| R2 核心路由与加密出站（已完成） | 已通过 [PR #3](https://github.com/felixbennettio/ClashNext/pull/3)–[PR #8](https://github.com/felixbennettio/ClashNext/pull/8) 合入 `main`：`Select`/`Fallback`/`UrlTest` 策略组、逐跳遥测、不断流原子热重载、Fake-IP 与按需解析联动、`tls://` DoT 加密 DNS、`CNRB` v1 `memmap2` 规则索引、Clash/Surge/Sing-box 互转、Mixed 入站、`dialer-proxy` 多跳链，以及 `HTTP(S) CONNECT` / `Trojan` / `Shadowsocks AEAD` / `VLESS` 出站。 | 改配置不中断无关连接；无效配置保留上个可用版本；私有查询不外泄；每条新协议分别具备导入和跨平台真实转发证据。 |
| **R3 平台统一数据面与接管（进行中：已完成无签名核心栈）** | 已通过 [PR #9](https://github.com/felixbennettio/ClashNext/pull/9)、[PR #10](https://github.com/felixbennettio/ClashNext/pull/10) 及当前分支交付：`WebSocket`/`HTTPUpgrade` 传输层、`SOCKS5`/`Shadowsocks`/`Trojan` UDP 出站与用户态 L3 UDP 包引擎、`cn-ffi` 统一运行时与 `on_memory_warning` 内存压力钩子、回环 Clash 兼容 REST 控制面与 `cn-sync` 零知识加密同步；下一步推进用户态 L3 TCP 栈、QUIC 出站，以及待配置签名设备后先 Mac 后 iPhone 验收系统 VPN 与 Android VpnService（#7–#8）。 | 无签名阶段已完成 10 万级 `CNRB` 映射、Swift ABI 与跨平台 CLI/内核对端回归；真机阶段外部客户端执行关→开→关→再开双向核验。功能全部完成后再推进界面视觉设计。 |
| R4 体验与发行 | 功能稳定后再做界面优化；直发/商店的签名、更新、权限边界分别验证（#8–#9）。 | 可安装、升级、回滚；长时间运行、内存压力和断网恢复有报告。独立审查、产物哈希和签名设备证据齐备才称完整可用。 |

**界面设计顺序：** 先打通“导入 → 校验 → 选择节点 → 启停 → 解释命中”。分开显示未授权、系统 VPN 状态、对端握手、真实业务收发与错误。只有获得真实计数和时间戳后才画信号流、连接表和延迟图。原生菜单栏、快捷键、灵动岛和终端面板排在核心操作可用之后；视觉规范见[目标架构](ARCHITECTURE.md)。

**协作与验证：** 从最新 `main` 切 `feat/*`、`fix/*`、`docs/*` 短分支，按功能开 PR；基线分支 `dev/apple-core` 不作为永久集成分支。每个拟自动合并的 PR 需单独启用 GitHub auto-merge，不绕过审查与必需检查。旧分支只在确认已合入、无新增提交、无开放 PR 和其他工作区占用后清理。无签名设备时继续功能开发，绝不以截图、免签构建或握手替代系统转发证据。
