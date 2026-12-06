# P4.4h 出站回归矩阵

基线为主线 `0c3b65b`。以下证据对应 CI 中运行的配置与对端。`cn proxy` 用例通过回环入站发起请求。表中的 TCP 和 UDP 指有效载荷，外层传输另列。配置导入与导出由 [Clash IR 测试](../crates/cn-ir/src/clash_tests.rs)、[Sing-box IR 测试](../crates/cn-ir/src/singbox.rs) 和 [CLI 转换测试](../bins/cn/tests/convert.rs) 覆盖。

| 出站与配置 | 转发证据 | 失败路径或覆盖边界 | 对端与入口 |
|---|---|---|---|
| DIRECT、REJECT、SOCKS5 | 规则选择、TCP 上游和 UDP ASSOCIATE | 认证失败、上游掉线、拒绝规则；DIRECT 目标限回环 | [受控 CLI 对端](../bins/cn/tests/proxy.rs) |
| SOCKS4、SOCKS4a | IPv4 和代理端域名解析的 TCP 请求 | 上游拒绝传播至客户端 | [受控 CLI 对端](../bins/cn/tests/proxy.rs) |
| HTTP CONNECT、HTTPS CONNECT、Trojan TLS、Shadowsocks classic AEAD | 通过混合入站与配置节点转发 TCP | TLS 和上游错误下的路由隔离 | [受控 CLI 对端](../bins/cn/tests/proxy.rs) |
| SSH | 经身份验证的 SSH TCP 通道 | 主机密钥固定、认证拒绝，TCP only | [SSH 对端脚本](../.github/scripts/ssh_proxy.py) |
| VLESS TCP/TLS、WSS | 链式出站和混合入站，WSS TCP | 链路失败及证书验证 | [受控 CLI 对端](../bins/cn/tests/proxy.rs) |
| VLESS UDP、XUDP、packetaddr | 保留报文边界与目标，含 gRPC XUDP | 错误回复目标、来源过滤与取消读取 | [数据报对端](../crates/cn-dataplane/src/vless_udp/tests.rs) |
| VLESS REALITY Vision | TCP、XUDP；Vision TLS 另有仓库内测试 | 错误 short ID | [Xray v25.10.15](../.github/scripts/vless_xray_peer.py) · [Vision 对端](../crates/cn-dataplane/src/vision/tests.rs) |
| VLESS XHTTP | TLS 上 `stream-one`、`stream-up`、`packet-up` | 上行拒绝；REALITY 与分离下载端点由受控对端覆盖 | [独立 Xray](../.github/scripts/vless_xray_peer.py) · [流测试](../crates/cn-dataplane/src/xhttp/tests.rs) · [分离端点](../crates/cn-dataplane/src/xhttp/tests/split.rs) |
| gRPC 与 HTTP/2 上的 VLESS、Trojan | gRPC 单 Hunk、自定义路径、TCP 和 Trojan UDP；HTTP/2 双向数据与半关闭 | gRPC 消息边界、不可表示的 HTTP/2 配置 | [gRPC](../crates/cn-dataplane/src/grpc/tests.rs) · [HTTP/2](../crates/cn-dataplane/src/http2/tests.rs) |
| Trojan WS、HTTPUpgrade | WebSocket 与 HTTPUpgrade TCP 转发 | 拒绝缺少 Upgrade 头的 101 回复 | [受控升级对端](../crates/cn-dataplane/src/ws/tests.rs) |
| VMess AEAD | TCP 和 UDP；TLS、WS 和 HTTPUpgrade | 损坏头部、截断块和不受信证书 | [密码模式与受控对端](../crates/cn-dataplane/src/vmess/tests.rs) · [Sing-box](../.github/scripts/vmess_singbox_peer.py) |
| SS-2022 | TCP、UDP 与 AES 多用户身份头 | UDP 重放窗口、错序和认证 | [受控 CLI 对端](../crates/cn-dataplane/src/ss2022/tests.rs) |
| Hysteria 1 | 文本或 Base64 认证、TCP、分片 UDP、XPlus、端口轮换与 Brutal | 密码、CA 和 XPlus 密钥错误，来源端口过滤 | [官方 v1.3.5](../.github/scripts/hysteria1_peer.py) |
| Hysteria 2 | TCP/UDP、Salamander、同一流跨两个 UDP 端口 | 密码、CA、SNI；受控对端验证分片与会话复用 | [Sing-box](../.github/scripts/hysteria2_singbox_peer.py) · [受控对端](../crates/cn-dataplane/src/hysteria2/tests.rs) |
| TUIC v4 token | TCP、`native` 数据报、`quic` 单向流；Ubuntu IPv4/IPv6、Windows IPv6 | 错误 token、CA、上游拒绝；Windows 官方 IPv4 UDP 对端返回 WSAEFAULT | [官方 0.8.5](../.github/scripts/tuic4_peer.py) |
| TUIC v5 UUID/password | TCP、`native` 与 `quic` UDP | 密码及 TLS 失败时目标收不到请求 | [Sing-box](../.github/scripts/tuic5_singbox_peer.py) |
| AnyTLS | TCP 多路复用；受控对端覆盖 UDP-over-TCP | CA、认证与流拒绝 | [Sing-box TCP](../.github/scripts/anytls_singbox_peer.py) · [受控对端](../crates/cn-dataplane/src/anytls/tests.rs) |
| ShadowTLS v3 | classic AES-GCM 与 SS-2022 上的 TCP | 错误密码、证书拒绝 | [Sing-box](../.github/scripts/shadowtls_singbox_peer.py) · [受控对端](../crates/cn-dataplane/src/shadowtls/tests.rs) |
| MASQUE CONNECT-UDP、CONNECT-IP | H3 DATAGRAM 与 Capsule、IP 路由授权后的 TCP | 认证状态、消息边界、IPv6 MTU、来源检查、路由撤回 | [CONNECT-UDP](../crates/cn-dataplane/src/masque/tests.rs) · [CONNECT-IP](../crates/cn-dataplane/src/masque/tests/connect_ip.rs) |
| Juicity v0 | 经验证 QUIC 上的 TCP 和按目标分流的 UDP | 密码、CA 和证书链固定值错误 | [独立 v0.5.0](../.github/scripts/juicity_peer.py) |
| SSR `origin/plain`，AES-128/192/256-CFB | 直装版 TCP 与显式 UDP | 上游离线、子进程退出、独立 DIRECT 继续转发 | [Mihomo 与受控 SSR 对端](../.github/scripts/ssr_mihomo_peer.py) |
| Mieru | Mihomo v1.19.15 转发 TCP 和显式启用的 UDP，支持端口或端口范围 | Ubuntu 和 Windows 对错误凭据均拒绝 TCP 与 UDP | [回环脚本](../.github/scripts/mieru_mihomo_peer.py) · [基于 Mieru v3.20.0 库的对端](../.github/scripts/mieru_peer/main.go) |
| Snell v1/v2/v3 | 直装版三个版本的 TCP 与 v3 UDP | 错误 PSK、无直连回退，v1/v2 拒绝 UDP 配置 | [Mihomo 与受控 Snell 对端](../.github/scripts/snell_mihomo_peer.py) |
| WireGuard、AmneziaWG 1.5、WARP | 标准 WireGuard Linux 内核对端 TCP/UDP，AWG 配对转发，WARP reserved 字段 | AllowedIPs 拒绝；真实 WARP 服务需要授权 | [内核互通](../.github/workflows/wireguard-interop.yml) · [AWG 配对](../crates/cn-dataplane/src/wg_outbound/tests.rs) |

## 验收记录

Ubuntu、Windows 的 CLI 任务运行协议对端。Rust 与 Apple 工作流覆盖工作区与未签名应用构建，Android 任务覆盖离线配置检查器，WireGuard 任务在 Linux 网络命名空间内运行。签名 NetworkExtension 转发由授权设备另行验收。[桌面工作流](../.github/workflows/desktop-cli.yml) · [Rust 与 Apple](../.github/workflows/cn-ir.yml) · [Android](../.github/workflows/android.yml)

REJECT-DROP、Tailscale、其余兼容出站与变体随对应主线验收补录。完整阶段要求见[协议路线图](PROTOCOL-COVERAGE.md)。
