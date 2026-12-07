# ClashNext

[English](README.md) · 简体中文 · [开发路线图](docs/ROADMAP.md) · [目标架构](docs/ARCHITECTURE.md)

[![main 的 Rust 和 Apple 持续集成](https://github.com/routeforge-dev/ClashNext/actions/workflows/cn-ir.yml/badge.svg?branch=main)](https://github.com/routeforge-dev/ClashNext/actions/workflows/cn-ir.yml)

ClashNext 使用 Rust 共享路由核心，并为 Apple 和 Android 提供原生客户端。目前可以检查与互转静态 Clash/Surge/Sing-box 配置、编译并内存映射 `CNRB` v1 二进制规则索引、解释规则命中原因、运行分流 DNS 解析器（支持 `tls://` DoT 加密上游）、通过 `CNS1` 零知识加密容器同步配置，以及在回环 Mixed（`SOCKS5` + `SOCKS5 UDP ASSOCIATE` + `HTTP CONNECT` + 明文 HTTP）同端口监听器上通过 `SOCKS5`（TCP/UDP）、`HTTP(S) CONNECT`、`Trojan`（TLS/WSS TCP 与 UDP）、`Shadowsocks AEAD`（TCP/UDP，`aes-128-gcm` / `aes-256-gcm` / `chacha20-ietf-poly1305`）、`VLESS`（TCP/TLS/WS/HTTPUpgrade）出站、`dialer-proxy`（`detour`）多跳代理链及 `Select` / `Fallback` / `UrlTest` 策略组转发会话，具备 Fake-IP 域名还原、逐跳实时遥测、不断流原子热重载与回环 Clash 兼容 HTTP REST 控制面。Apple 宿主可运行回环 Mixed 监听器，并通过内嵌的分组隧道扩展将 IPv4 和 IPv6 流量交给 `UserspaceTunEngine`。**尚未在已签名的 Mac 或 iPhone 上验证系统 VPN 转发。** 能导入某种未实现协议或传输层的节点，不等于已经能用该节点转发流量。

## 配置诊断与签名规则更新

运行 `cn doctor --profile profile.yaml --cnrb rules.cnrb` 解析配置并校验规则文件。若代理启动时指定了 `--control 127.0.0.1:9091`，给 `doctor` 传入相同地址即可读取 Fake-IP 池使用量与当前激活的执行引擎。`--dns-name` 向分流选定的解析器查询，`--probe-url` 通过 `--node` 指定的出站测量完整 HTTP(S) 请求耗时。直连版默认使用 `--engine rust-native`，并支持在 `cn proxy serve` 与 `cn doctor` 中通过 `--engine <mihomo|sing-box|xray> --engine-bin /path/to/engine` 显式指定可信外部引擎程序。

使用 `cn rules update --manifest manifest.json --public-key "$PUBLIC_KEY_HEX" --state-dir rules-state` 安装签名规则。通过独立渠道获取发布者的 32 字节 Ed25519 公钥。远程 HTTPS 清单使用 `--manifest-url`。请使用仅允许可信进程写入的应用私有目录 `rules-state`。更新器验证签名，随后对已安装的规则槽进行十秒的磁盘健康检查，再提交更新。

首次安装成功后，运行 `cn proxy serve --profile profile.yaml --rule-state-dir rules-state`。后续 `rules update` 命令继续使用同一目录。代理每秒轮询一次，校验已提交规则的 CNRB 摘要，并逐条检查目标是否存在于配置编译出的出站表中。通过检查后，新连接使用新规则，已建立的 TCP 连接继续沿原路径传输。更新失败时，代理保留内存中最后一份可用规则，并将加载错误写入标准错误。若激活中断，事务日志指向上一次已提交的规则槽，下次运行更新器时会修复活动槽标记。启动代理时必须有可读且与配置兼容的已提交规则，且能获取更新锁。

热更新模式支持通过控制器查看状态和选择策略组。为保留签名规则来源，运行时拒绝配置重载请求。`--rule-state-dir` 与 `--cnrb` 以及直连版的桥接或 `--tail-control` 辅助程序互斥。`--cnrb` 适用于独立的只读规则文件；更新器会循环使用两个规则槽。

## macOS 桌面 GUI 概念预览

[![macOS 桌面 GUI 概念图，展示实时信号流、流量曲线、命中解释和连接表](docs/screenshots/desktop-preview.png)](docs/screenshots/desktop-preview.png)

## 使用命令行

有 `cn` 可执行文件后，可用本地配置运行以下命令：

```bash
cn profile inspect --profile profile.yaml
cn rules explain example.org --profile profile.yaml
cn rules compile --profile profile.yaml --output rules.cnrb
cn rules explain example.org --cnrb rules.cnrb
cn profile convert --profile profile.yaml --from clash --to singbox --output config.json
```

`profile inspect` 以 JSON 输出配置标识、来源及规则、策略组和节点数量。`rules explain --profile` 在同一对象内增加 `decision` 字段。两条命令均支持 `--format clash`、`surge` 或 `singbox`。契约错误以 JSON 写入标准输出，退出码非零。规则解释在本地进行，遇到需要地址的 IP 规则时可传 `--ip`。使用 `--cnrb` 时，结果只包含通过 SHA-256 校验的规则表命中信息。`profile convert` 可输出 Clash YAML 或 Sing-box JSON。

```bash
cn dns serve --profile profile.yaml
```

`dns serve` 需要受支持的 `dns` 配置，`nameserver` 与 `direct-nameserver` 各指定一个数字 IP 上游。以下示例假定你已有一个监听 `127.0.0.1:5353` 的解析器：

```yaml
dns:
  enable: true
  listen: '127.0.0.1:1053'
  enhanced-mode: redir-host
  nameserver: ['127.0.0.1:5353']
  direct-nameserver: ['127.0.0.1:5353']
```

在另一终端运行 `cn dns query example.org --resolver 127.0.0.1:1053` 即可向该监听器查询地址。查询使用指定的数字 IP 解析器，先查询 A 记录，必要时再查询 AAAA 记录，每次查询限时两秒。

命令只监听回环地址，不改设备 DNS。UDP 应答截断时向同一上游通过 TCP 重试；`tls://ip[:port][#sni]` 加密上游严格校验服务端证书且绝不降级为明文。

```bash
cn proxy serve --profile profile.yaml --cnrb rules.cnrb --listen 127.0.0.1:1080 --enable-dns --http-controller 127.0.0.1:9090
cn latency --profile profile.yaml --proxy MyNode --url https://example.org/
cn sync push --input profile.yaml --target https://sync.example.org/vault --password-file pass.txt --bearer-token "$TOKEN"
cn sync pull --output profile.yaml --target https://sync.example.org/vault --password-file pass.txt --bearer-token "$TOKEN"
```

`proxy serve` 仅监听回环地址，同端口自动识别 `SOCKS5`（TCP/UDP）、`HTTP CONNECT` 与明文 HTTP 代理请求，并使用配置规则或 `--cnrb` 内存映射规则路由流量。当前支持 `socks5`（TCP/UDP）、`http`（明文或 TLS）、`trojan`（TLS 或 `ws` 下的 TCP/UDP）、`ss`（TCP/UDP `aes-128-gcm` / `aes-256-gcm` / `chacha20-ietf-poly1305`）、`vless`（TCP、TLS、`ws` 或 `httpupgrade`）节点、`dialer-proxy`（`detour`）无环多跳代理链、`select` / `fallback` / `url-test` 策略组、回环 `DIRECT` 与 `REJECT`。`--http-controller` 在回环地址提供常量时间 Bearer `secret` 鉴权的 Clash 兼容 REST 接口（`/version`、`/proxies`、`/rules`、`/traffic`、`/configs`、`/memory-warning`）；`sync` 在本地完成 `XChaCha20-Poly1305` + `Argon2id` 零知识加解密并通过原子本地存储或 `https://`（支持 `If-Match` 并发校验）同步。
## 各平台概念预览

### iOS 与 Android 预览

[![移动客户端概念图，展示 iOS 连接概览和 Android 节点切换](docs/screenshots/mobile-preview.png)](docs/screenshots/mobile-preview.png)

### TUI 预览

[![TUI 概念图，展示流量、路由检查、连接表和键盘快捷键](docs/screenshots/tui-preview.png)](docs/screenshots/tui-preview.png)

### CUI 预览

[![CUI 概念图，展示交互式节点选择器的模糊搜索和延迟](docs/screenshots/cui-preview.png)](docs/screenshots/cui-preview.png)

### CLI 预览

[![CLI 概念图，展示命令行从 YAML 配置和 CNRB 索引读取规则并输出 JSON](docs/screenshots/cli-preview.png)](docs/screenshots/cli-preview.png)

### 现有客户端验证

| iPhone 模拟器 | macOS 窗口 | Android 模拟器 |
|---|---|---|
| [打开并取消文件选择器](https://github.com/felixbennettio/ClashNext/actions/runs/46677643632) | [启动原生应用](https://github.com/felixbennettio/ClashNext/actions/runs/46778482216) | [通过系统选择器导入](https://github.com/felixbennettio/ClashNext/actions/runs/46781269543) |

截图展示配置检查器。Android 尚无 VPN 服务；Windows/Linux 已有命令行，没有原生桌面界面；HarmonyOS NEXT 尚在规划中。

## 代码仓库与验证

[Rust 工作区](Cargo.toml)包括 `cn-ir`（Clash/Surge/Sing-box 导入、双向互转及覆写）、`cn-rules`（有序规则匹配与 `CNRB` v1 `memmap2` 索引）、`cn-dns`（支持内存压力回收的 Fake-IP 与 UDP/TCP/DoT/DoH 分流解析）、`cn-mesh`（WireGuard、AmneziaWG 1.5、WARP 与 Tailscale）、`cn-dataplane`（回环 Mixed TCP/UDP 监听、`UserspaceTunEngine` 用户态 L3 TCP/UDP 栈、`dialer-proxy` 多跳链、策略组、遥测、热重载、HTTP REST 控制器、全代际原生出站与 `direct_edition` 进程外兼容桥）、`cn-updater`（Ed25519 验签双槽规则热更新与自动回滚）、`cn-client`（跨端共享[客户端契约 v1](docs/CLIENT-CONTRACT.md)）、`cn-ffi`（跨平台 JSON/运行时/TUN C ABI）、`cn-sync`（`CNS1` 零知识加密、原子 CAS 存储与 HTTPS 同步）和 [`bins/cn`](bins/cn)。原生工程位于 [`apps/apple`](apps/apple) 与 [`apps/android`](apps/android)。

| 工作流 | 验证内容 | 运行记录 |
|---|---|---|
| [Rust 与 Apple](.github/workflows/cn-ir.yml) | 工作区测试、Swift 实际调用、Apple 构建、扩展嵌入及宿主启动 | [Actions](https://github.com/routeforge-dev/ClashNext/actions/workflows/cn-ir.yml) |
| [桌面命令行](.github/workflows/desktop-cli.yml) | 在 Windows/Linux 启动真实 `cn` 进程 | [Actions](https://github.com/routeforge-dev/ClashNext/actions/workflows/desktop-cli.yml) |
| [Android](.github/workflows/android.yml) | 调试签名、模拟器安装及 YAML 导入 | [Actions](https://github.com/routeforge-dev/ClashNext/actions/workflows/android.yml) |
| [WireGuard 互通](.github/workflows/wireguard-interop.yml) | 与独立 Linux 内核对端完成认证回显 | [Actions](https://github.com/routeforge-dev/ClashNext/actions/workflows/wireguard-interop.yml) |

编译、测试和打包均在 GitHub Actions 上执行。截图不代表已发布可安装的正式版本。[路线图](docs/ROADMAP.md)区分已验证功能、协议和界面规划，以及最终发布条件。

采用 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE) 双许可。
