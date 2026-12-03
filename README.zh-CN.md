# ClashNext

[English](README.md) · 简体中文 · [开发路线图](docs/ROADMAP.md) · [目标架构](docs/ARCHITECTURE.md)

[![main 的 Rust 和 Apple 持续集成](https://github.com/felixbennettio/ClashNext/actions/workflows/cn-ir.yml/badge.svg?branch=main)](https://github.com/felixbennettio/ClashNext/actions/workflows/cn-ir.yml)

ClashNext 使用 Rust 共享路由核心，并为 Apple 和 Android 提供原生客户端。目前可以检查配置、解释规则命中原因、运行分流 DNS 解析器，以及在回环地址按规则将 TCP `CONNECT` 会话转发至显式配置的静态 `SOCKS5` 上游。Apple 宿主已嵌入单对端 WireGuard 扩展，仅为一个私有 IPv4 主机（`/32`）设置路由。**尚未在已签名的 Mac 或 iPhone 上验证系统 VPN 转发。** 能导入某种节点，不等于已经能用该协议转发流量。

## 使用命令行

有 `cn` 可执行文件后，可用本地配置运行以下命令：

```bash
cn why example.org --profile profile.yaml
```

`why` 按顺序匹配静态规则，以 JSON 返回结果，不会为域名自行发起 DNS 查询。遇到需要地址的 IP 规则时可传 `--ip`。本例的最小配置为 `rules: ['DOMAIN,example.org,DIRECT', 'MATCH,REJECT']`。

```bash
cn dns --profile profile.yaml
```

`dns` 需要受支持的 `dns` 配置，`nameserver` 与 `direct-nameserver` 各指定一个数字 IP 上游。以下示例假定你已有一个监听 `127.0.0.1:5353` 的解析器：

```yaml
dns:
  enable: true
  listen: '127.0.0.1:1053'
  enhanced-mode: redir-host
  nameserver: ['127.0.0.1:5353']
  direct-nameserver: ['127.0.0.1:5353']
```

命令只监听回环地址，不改设备 DNS。UDP 应答截断时向同一上游通过 TCP 重试；不支持的加密上游会被拒绝，不会降级为明文。[Windows/Linux 真实进程测试](https://github.com/felixbennettio/ClashNext/actions/runs/46868694369)。

```bash
cn proxy --profile profile.yaml --listen 127.0.0.1:1080
```

`proxy` 仅监听回环地址，使用与 `why` 一致的有序规则路由 TCP `CONNECT` 请求。当前支持静态 `socks5` 上游节点（含可选用户名/密码认证）、回环 `DIRECT` 与 `REJECT`；策略组、非回环直连及尚未实现的出站协议会在启动或连接时明确拒绝，不会静默降级为直连。

## 各平台运行截图

| iPhone 模拟器 | macOS 窗口 | Android 模拟器 |
|---|---|---|
| <img src="docs/screenshots/ios-inspector.png" width="200" alt="iPhone 配置检查器等待选择 YAML"> | <img src="docs/screenshots/macos-inspector.png" width="340" alt="macOS 配置检查器窗口"> | <img src="docs/screenshots/android-inspector.png" width="200" alt="Android 导入后显示一个节点、两个分组、三条规则"> |
| [打开并取消文件选择器](https://github.com/felixbennettio/ClashNext/actions/runs/46677643632) | [启动原生应用](https://github.com/felixbennettio/ClashNext/actions/runs/46778482216) | [通过系统选择器导入](https://github.com/felixbennettio/ClashNext/actions/runs/46781269543) |

截图展示配置检查器。Android 尚无 VPN 服务；Windows/Linux 已有命令行，没有原生桌面界面；HarmonyOS NEXT 尚在规划中。

## 代码仓库与验证

[Rust 工作区](Cargo.toml)包括 `cn-ir`（配置导入及覆写）、`cn-rules`（有序规则匹配）、`cn-dns`、`cn-mesh`（WireGuard）、`cn-dataplane`（回环 SOCKS5 监听与静态 SOCKS5 上游转发）、`cn-ffi`（原生调用接口）、`cn-sync`（离线加密）和 [`bins/cn`](bins/cn)。原生工程位于 [`apps/apple`](apps/apple) 与 [`apps/android`](apps/android)。

| 工作流 | 验证内容 | 运行记录 |
|---|---|---|
| [Rust 与 Apple](.github/workflows/cn-ir.yml) | 工作区测试、Swift 实际调用、Apple 构建、扩展嵌入及宿主启动 | [Actions](https://github.com/felixbennettio/ClashNext/actions/workflows/cn-ir.yml) |
| [桌面命令行](.github/workflows/desktop-cli.yml) | 在 Windows/Linux 启动真实 `cn` 进程 | [Actions](https://github.com/felixbennettio/ClashNext/actions/workflows/desktop-cli.yml) |
| [Android](.github/workflows/android.yml) | 调试签名、模拟器安装及 YAML 导入 | [Actions](https://github.com/felixbennettio/ClashNext/actions/workflows/android.yml) |
| [WireGuard 互通](.github/workflows/wireguard-interop.yml) | 与独立 Linux 内核对端完成认证回显 | [Actions](https://github.com/felixbennettio/ClashNext/actions/workflows/wireguard-interop.yml) |

编译、测试和打包均在 GitHub Actions 上执行。截图不代表已发布可安装的正式版本。[路线图](docs/ROADMAP.md)区分已验证功能、协议和界面规划，以及最终发布条件。

采用 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE) 双许可。
