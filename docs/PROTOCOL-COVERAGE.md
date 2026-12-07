# P4.4 代理协议交付路线图

P4.4 补齐 ClashNext 的代理出站。覆盖清单以协议与传输 IR 和目标架构为基线。每一项记录可用版本、传输组合、TCP/UDP 能力、导入格式和发行版本。IR 新增协议时同步更新清单。[协议与传输 IR](../crates/cn-ir/src/model.rs) · [目标架构](ARCHITECTURE.md)

各出站的配置、成功转发、失败路径和对端入口见[回归矩阵](PROTOCOL-REGRESSION.md)。

## 已合入的基线

- R1–R3 已交付回环 Mixed 入站、SOCKS5、HTTP(S) CONNECT、Trojan、Shadowsocks AEAD 和 VLESS 出站，以及策略组、代理链和 Fake-IP。
- P4.3 已将 WireGuard、AmneziaWG 1.5 与 WARP 接入统一 TUN。标准 WireGuard 已通过 Linux 内核独立对端的 TCP/UDP 测试。AmneziaWG 双端测试与 WARP 保留字节测试已通过，独立 AmneziaWG 对端与真实 WARP 服务仍列入验收清单。[PR #14](https://github.com/felixbennettio/ClashNext/pull/14)

## 子阶段

| 阶段 | 交付 | 专项验收 |
|---|---|---|
| P4.4a | 原生 VMess AEAD 与 Hysteria2。VMess 复用 TCP、TLS、WebSocket 和 HTTPUpgrade。Hysteria2 接入 HTTP/3、QUIC TCP 流、UDP 数据报和 Salamander。 | 认证成功和失败、TLS 信任检查、TCP/UDP 转发、数据报边界与超时。将带宽、跳端口和 VMess 变体逐项列入能力矩阵。 |
| P4.4b | SOCKS4/4a、SSH TCP 转发、SS-2022。SSH 校验对端主机密钥，SS-2022 明确单用户和多用户支持范围。 | SOCKS4a 域名地址、SSH 错误主机密钥、SS-2022 会话密钥和 UDP 防重放。 |
| P4.4c | TUIC v5、AnyTLS 和 ShadowTLS v3。接入对应的会话、认证和传输层组合。 | 并发流、断连回收、协议版本与对端认证。按协议核验 UDP 和组合代理出站。 |
| P4.4d | VLESS 与 VMess 传输补齐。核对 gRPC、HTTP/2、XHTTP、Reality、Vision、UDP/XUDP，以及 Trojan 与 Shadowsocks 在模型中声明的传输组合。 | 每个承诺的组合都用对应对端验收握手与转发。配置转换保留影响线协议的字段。 |
| P4.4e | MASQUE 与 Juicity。MASQUE 覆盖当前 IR 表示的 CONNECT-UDP 与 CONNECT-IP。 | 数据报上下文、地址和路由边界、QUIC 认证、MTU 与双栈转发。 |
| P4.4f | Hysteria 1、TUIC v4、ShadowsocksR、Snell v1–v5、NaiveProxy、Mieru 及旧版 ShadowTLS。用原生实现或受支持的外部引擎覆盖对应版本。 | 各版本用对应对端验证。外部引擎由 `direct_edition` 的 `BridgeSupervisor` 单独启动，验证配置投递、进程回收、故障隔离及商店版构建边界。 |
| P4.4g | Tailscale 控制面、节点和出口路由、MagicDNS 及 WireGuard 家族的剩余互操作。 | 在授权测试网验证登录、节点更新、路由发布和回收。补齐独立 AmneziaWG 对端与真实 WARP 服务验收。 |
| P4.4h | 全协议回归。覆盖 DIRECT、REJECT、REJECT-DROP，以及上表各协议、版本和传输组合。 | 发布覆盖矩阵，为每个受支持条目附配置、转发和失败路径证据，并标记待取得的对端或设备授权。 |

P4.4d 的 Clash/Mihomo 和 Sing-box gRPC 适配器使用单 Hunk 消息格式，保留支持的服务名与 Clash 自定义请求路径。Xray 的 `TunMulti` 使用多 Hunk 消息格式，属于当前适配器覆盖范围之外的 Xray 扩展。

Ubuntu 和 Windows 上的独立 Xray v25.10.15 对端验证了 VLESS REALITY Vision TCP、XUDP 和错误 short ID 拒绝，以及普通 TLS HTTP/2 上同端点 XHTTP 的 `stream-one`、`stream-up` 和 `packet-up`。XHTTP 的 REALITY 和独立下载端点组合由仓库内对端验证，两条连接分别校验对端身份和 `h2` ALPN。明文、HTTP/3、XMUX、自定义填充和扩展传输头仍在当前覆盖范围之外。

两平台的独立 Sing-box v1.12.13 对端验证了 ShadowTLS v3 上的 classic `aes-128-gcm` 和 SS-2022 `2022-blake3-aes-128-gcm` TCP 转发，以及错误 ShadowTLS 密码时目标不可达。

原生 SS-2022 仓库内对端覆盖 AES-128-GCM、AES-256-GCM 和 ChaCha20-Poly1305 单用户 TCP/UDP，以及两种 AES 方法的多用户 TCP/UDP。Ubuntu 和 Windows 桌面 CI 新增独立 Sing-box v1.12.13 多用户用例：两种 AES 方法分别验证两个用户的双向 TCP/UDP 转发，并检查未知用户密钥、错误服务端密钥均无法到达回环目标。独立对端结果待 CI 确认。

WebSocket 配置转换保留显式 early data 上限和头字段。原生出站在编译配置时拒绝启用 early data。Sing-box 转换保留已启用的 uTLS 指纹和 `chrome` 默认值，原生 uTLS 握手仍待实现。

MASQUE CONNECT-UDP 使用经过证书验证的 HTTP/3。CONNECT-IP 复用这一通道，并在应用地址分配和路由通告后转发 IPv4／IPv6 的 TCP 和 UDP。每条 CONNECT-IP 会话限定到目标地址、端口和协议，地址或路由撤回时关闭会话。支持固定 HTTPS URI 或含 `{target}`、`{ipproto}` 简单变量的模板，双栈 MTU 为 1280。原始 IP、分片和 IPv6 扩展头仍待扩展。

Juicity v0 使用经验证的 QUIC TLS 1.3 与 h3 ALPN。原生出站支持 TCP 和按目标分流的 UDP over QUIC stream，可选证书链 SHA-256 固定值。配置支持 Clash YAML 与官方格式的 `juicity://` 分享链接。运行时要求数字 IP 上游，可显式配置 SNI。原生 UDP 旁路和上游代理链暂未覆盖。

NaiveProxy 原生出站在两个版本中均可用。支持 Sing-box 1.13 格式的 `type: naive`、用户名／密码和可选 `tls.server_name`。直连上游使用数字 IP，TLS 验证证书链、服务器名称和 `h2` ALPN。每个 TCP 目标使用单独的 HTTP/2 CONNECT 连接，协商填充类型 1（兼容旧版 `Padding` 响应头），双向各前八条记录带填充。Ubuntu 和 Windows CI 配置了独立 Sing-box v1.12.13 入站，检查配置往返、跨填充边界的收发、错误密码、证书名称不匹配和不受信证书时目标不可达。尚未覆盖 QUIC／HTTP/3、UDP-over-TCP、HTTP/1.1、无填充、其他填充模式、连接复用、Chromium TLS／HTTP 指纹、Clash／Surge 配置、官方 Caddy 对端和多跳互操作。

直装版外部桥接支持 SSR TCP 和显式开启的 UDP。用 `cargo build -p cn --features direct_edition` 构建 CLI 后，通过 `cn proxy serve --profile profile.yaml --engine mihomo --engine-bin /path/to/mihomo` 显式选择 Mihomo v1.19.15（同样支持 `--engine sing-box --engine-bin /path/to/sing-box` 与 `--engine xray --engine-bin /path/to/xray`；默认 `--engine rust-native` 不启动外部进程）。每个进入已编译策略的桥接节点使用独立进程和认证回环 SOCKS5。启用 UDP 时，同一子进程使用独立随机密钥的回环 AES-128-GCM 入口。SSR 出站要求数字 IP，保留 `cipher`、`protocol`、`obfs` 及其参数。SSR 上游 detour、自定义 socket 参数和桥接配置热重载待后续覆盖。

SSR 桌面 CI 配置如下。新增用例的转发结果以 Ubuntu 和 Windows 两项工作流为准。

| 用例 | 组合 | 对端与检查项 |
|---|---|---|
| TCP 协议 × 混淆 | `origin`、`auth_sha1_v4`、`auth_aes128_md5`、`auth_aes128_sha1`、`auth_chain_a`、`auth_chain_b` 各配 `plain`、`http_simple`、`http_post`、`random_head`、`tls1.2_ticket_auth`、`tls1.2_ticket_fastauth`。36 对均使用 `aes-128-cfb`。 | 独立 SSR 服务端编解码器检查目标和双向数据。AES／chain 认证传递 `protocol-param` 的用户 ID 与密钥。Mihomo 的两种 TLS ticket 名称共用一个客户端实现。 |
| UDP 协议 | 上述六种协议各配 `aes-128-cfb`。配置选 `plain`，Mihomo 的 UDP 数据路径跳过 obfs。 | 独立编解码器检查每包协议和双向数据。两种 `auth_aes128_*` 另测错误用户密钥时，目标与客户端均收不到数据。 |
| 出站加密 | `origin/plain` 单独覆盖 AES-128/192/256-CFB、AES-128/192/256-CTR、`rc4-md5`、`chacha20`、`chacha20-ietf`、`xchacha20`、`none` 和等价的 `dummy`，均测 TCP 与 UDP。 | CFB 保留仓库内的受控对端，其他方法接入独立编解码器。`none`／`dummy` 无外层加密。桥在启动子进程前拒绝 AEAD、未知 cipher／protocol／obfs。 |

独立编解码器取自 [shadowsocksrr/shadowsocksr 的固定提交](https://github.com/shadowsocksrr/shadowsocksr/tree/fd723a92c488d202b407323f0512987346944136)。测试使用其服务端协议和混淆代码，以跨平台密码库提供底层算法。受控套接字只连接预设的 IPv4 回环目标。各用例检查上游不可达、子进程退出时无直连降级，以及回环 DIRECT 仍可用。完整的 cipher × protocol × obfs 笛卡尔积、IPv6 和公网部署不在此矩阵内。

Snell v1–v5 在商店版和直装版中均由默认 `rust-native` 引擎原生支持（覆盖 v1 ChaCha20-Poly1305、v2–v5 AES-128-GCM、simple-obfs `http`/`tls`、v3–v5 UDP over TCP 及 v5 QUIC UDP），直装版也可显式通过 `--engine mihomo --engine-bin /path/to/mihomo` 切换至 Mihomo v1.19.34 兼容路径。`udp: true` 默认使用 UDP over TCP。需要 v5 QUIC 中继时，为 QUIC 流量配置独立节点，在 Clash YAML 节点上同时指定 `version: 5`、`udp: true` 和 ClashNext 扩展 `udp-mode: quic`。例如：

```yaml
proxies:
  - {name: quic-edge, type: snell, server: 192.0.2.1, port: 2333, psk: "replace-me", version: 5, udp: true, udp-mode: quic}
```

服务端需在同端口启用 QUIC UDP 监听（OpenSnell 的 `quic = true`）。常规 UDP 可路由到省略 `udp-mode` 或指定 `udp-mode: over-tcp` 的节点。QUIC 模式仅为 QUIC v1/v2 Initial 形态且至少 1200 字节的首包建立映射，不按端口猜测，也不在失败时改走直连。首包携带加密的目标和报文，后续双向数据报按原样中继，内层 QUIC 的认证由应用负责。SOCKS5 UDP ASSOCIATE 中每个客户端端点和目标使用独立的已连接 UDP 套接字，每个关联最多 16 条流，空闲 120 秒回收。

Ubuntu/Windows 的 `snell45_peer.py` 使用固定 SHA-256 的 OpenSnell v1.0.4 发布程序。报文级用例验证解封装、连续报文、反向多包、错误来源端口和错误 PSK。独立的流用例让 Quinn 0.11.9 客户端经 cn 的 SOCKS5 UDP ASSOCIATE 和专用 Snell 中继连接回环 Quinn 服务端，使用本次签发的 CA 和证书 DNS 名称完成 QUIC/TLS 1.3 握手，并校验双向流上的请求和响应。测试核对 OpenSnell 记录的目标与 Initial 长度，并核实目标看到的 UDP 来源端口属于本次 OpenSnell 进程。HTTP/3 应用协议仍待验证。[OpenSnell v1.0.4 线格式](https://github.com/missuo/opensnell/tree/v1.0.4#quic-envelope-layout-v5-only--client--server-first-packet-of-a-flow)

Hysteria 2 的 Clash `up` / `down` 和 sing-box `up_mbps` / `down_mbps` 使用整数 Mbps（1 Mbps = 125000 字节/秒）。客户端在认证时通告 `down`，省略或零表示接收速率未知。服务端回复 `auto` 或客户端未设正的 `up` 时，上传使用 Quinn BBR。服务端回复 `0` 时采用客户端 `up`，回复正数时采用两端较小的速率。Brutal 对同一 QUIC 会话的 TCP 和 UDP 统一控制发包节奏。缺失、重复、越界或格式错误的速率响应使认证会话关闭。[上游 v2.6.4 客户端协商](https://github.com/apernet/hysteria/blob/app/v2.6.4/core/client/client.go)

Ubuntu / Windows 的 Desktop CLI 夹具使用带校验和的 sing-box v1.12.13。在回环上分别测量 512 KiB 的上传和下载，对照 `auto` 和 1 Mbps 协商结果，另测服务端回复 `0` 时客户端自己的上传限制，并检查固定速率会话的 UDP 回显、服务端拒绝未知下载速率时目标未收到连接。运行结果以对应提交的 CI 日志为准。[独立对端夹具](../.github/scripts/hysteria2_singbox_peer.py)

Hysteria 1 原生出站支持协议 v3 的 TCP 流和 UDP 数据报，使用经过证书校验的 QUIC TLS 1.3，并支持可选 XPlus 外层混淆。Clash YAML 保留文本或 Base64 认证、SNI、ALPN 和握手带宽字段。运行时要求数字 IP 端点。UDP 按目标保留独立会话和控制流，支持有界分片重组并校验会话、来源和端口。`ports` 支持逗号分隔的端口和闭区间，最多 4096 个不同端口。`hop-interval` 默认 10 秒，最短 8 秒。端口轮换可与 XPlus 组合使用。Brutal 按服务端协商的上传速率、平滑 RTT 和近期交付比例调整发送窗口与发包节奏。

Desktop CLI 的 TUIC v4 回环验收要求 `native`（QUIC 数据报）和 `quic`（QUIC 单向流）均完成 SOCKS5 UDP 往返，并丢弃源端口不符的响应。官方 TUIC 0.8.5 发行版用于两平台的 TCP、IPv6 UDP 和 Ubuntu 的 IPv4 UDP。该版 UDP 中继绑定 IPv6 通配地址，在 Windows 上发送到 IPv4 目标会返回 `WSAEFAULT`。Windows 的 IPv4 用例另启 Mihomo v1.19.15 官方发行版，以 `token` 入站接收原生 `cn` 的流量，并将目标限制到 `127.0.0.1`。脚本复用现有下载器校验发行包大小和 SHA-256。验收时核对两种模式各自的对端、目标地址和来源过滤日志。[TUIC v4 用例](../.github/scripts/tuic4_peer.py) · [Mihomo 发行包固定值](../.github/scripts/ssr_mihomo_peer.py)

在各子阶段内按协议或依赖拆分 PR，合并后核对 `main` 的四条 GitHub Actions 工作流。验收从 `cn proxy serve` 或统一 TUN 走实际路由，按协议能力检查 TCP、UDP、IPv4/IPv6、认证失败以及配置转换。CI 记录区分字节向量、仓库内对端与独立实现。运行时遵守回环 DIRECT 限制、证书验证和失败后无直连降级的约束。

外部引擎桥随 P4.4f 交付。P4.5 交付签名规则更新、回滚和 `cn doctor`，并在 `cn doctor` 中加入桥接诊断。签名 Apple 系统转发按 Mac、iPhone 的顺序验收。
