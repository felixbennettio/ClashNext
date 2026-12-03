# 开发路线图 / Delivery roadmap

基线是 `84ee378` 的跨平台实现；下表保留可回查的验证证据。原 M1–M4 是平台优先级，不是完成度。继续共享 Rust 核心、Apple 优先、原生界面，不把六端同时开工当作交付。

## 能力边界

| 能力 | 当前实现与证据 | 未交付或未验收 |
|---|---|---|
| 配置、规则 | [cn-ir](../crates/cn-ir) 导入静态 Clash/Mihomo、Surge 子集与部分订阅 URI，支持非破坏性覆写；[cn-rules](../crates/cn-rules) 和 `cn why` 按顺序解释首条命中。 | 能导入不等于能转发。Sing-box 互转、完整提供方、CNRB 内存映射未完成。 |
| 转发、组网 | [cn-dataplane](../crates/cn-dataplane) 与 `cn proxy` 支持按规则将 TCP `CONNECT` 转发至显式静态 `SOCKS5` 上游（保持 `DIRECT` 回环限制且故障零直连泄漏）；IPv4 UDP 仅验证受限回环收发；[WireGuard 独立对端](https://github.com/felixbennettio/ClashNext/actions/runs/46808036357)验证了握手与加密回显。 | 尚非通用多协议代理；策略组选择、加密出站协议、Tailscale 控制面、出站链与外部引擎桥未交付。 |
| DNS、同步 | [DNS 进程级验收](https://github.com/felixbennettio/ClashNext/actions/runs/46868694369)：回环 UDP/TCP、地址池、按域名分流、同上游大应答回退；[cn-sync](../crates/cn-sync) 提供离线加密容器。 | 未接管系统 DNS，未提供加密 DNS 或跨设备同步后端。 |
| 平台 | [Apple 扩展嵌入与启动](https://github.com/felixbennettio/ClashNext/actions/runs/46804036291)；[Android 模拟器导入](https://github.com/felixbennettio/ClashNext/actions/runs/46781269543)；Windows/Linux 命令行。 | Apple 系统 VPN 签名设备待验；Android VpnService、桌面原生接管、鸿蒙应用、守护进程和全屏终端面板未交付。 |

## 里程碑与退出条件

| 优先级 | 交付与原任务 | 怎样算通过 |
|---|---|---|
| R0 仓库基线（已完成） | 已通过 [PR #1](https://github.com/felixbennettio/ClashNext/pull/1) 线性合入 `main` 并清理 `dev/apple-core`，统一双语入口、代码目录、四类 CI 和能力说明（#1、#8）。 | 主线 8 项必需检查全绿；文档指向存在的源文件和测试；合入不是发版。 |
| R1 首个普通代理出站（当前交付） | 分支 `feat/socks5-upstream`：支持显式配置的静态 `SOCKS5` 上游与 TCP `CONNECT`（`cn proxy`），复用节点模型、`RuleTable` 及监听/超时/关闭机制，保持 `DIRECT` 回环限制（#2–#4、#6）。 | 独立客户端经指定上游访问受控目标，服务端返回新载荷并确认来源；实际目标与 `cn why` 一致。认证失败、规则拒绝及掉线均不偷走直连路径；断开释放资源。 |
| **R2 路由与运维（下一阶段）** | 按依赖依次实现组选择、DNS 与真实出站的一致性、连接统计、故障原因及原子热重载（#2–#6）。再补加密 DNS、主流加密代理（HTTP/Trojan/SS）、互转、规则索引；守护进程、更新、同步分别交付。 | 改配置不中断无关连接；无效配置保留上个可用版本；私有查询不外泄；每条新协议分别记录导入和转发证据。性能结论须附数据集、设备、版本和测量结果。 |
| R3 平台接管 | Apple 无签名期间继续模拟器和内核对端回归。签名设备就绪后先 Mac 后 iPhone；共享接口稳定后接 Android VpnService（#7–#8）。Windows/Linux 原生桌面与鸿蒙单独立项。 | 外部客户端执行关→开→关→再开；仅 `/32` 目标的可达性随隧道变化，对端核对来源及随机回显，网段外对照始终直连。缺设备就保持待验。 |
| R4 体验与发行 | 功能稳定后再做界面优化；直发/商店的签名、更新、权限边界分别验证（#8–#9）。 | 可安装、升级、回滚；长时间运行、内存压力和断网恢复有报告。独立审查、产物哈希和签名设备证据齐备才称完整可用。 |

**界面设计顺序：** 先打通“导入 → 校验 → 选择节点 → 启停 → 解释命中”。分开显示未授权、系统 VPN 状态、对端握手、真实业务收发与错误。只有获得真实计数和时间戳后才画信号流、连接表和延迟图。原生菜单栏、快捷键、灵动岛和终端面板排在核心操作可用之后；视觉规范见[目标架构](ARCHITECTURE.md)。

**协作与验证：** 从最新 `main` 切 `feat/*`、`fix/*`、`docs/*` 短分支，按功能开 PR；基线分支 `dev/apple-core` 不作为永久集成分支。每个拟自动合并的 PR 需单独启用 GitHub auto-merge，不绕过审查与必需检查。旧分支只在确认已合入、无新增提交、无开放 PR 和其他工作区占用后清理。无签名设备时继续功能开发，绝不以截图、免签构建或握手替代系统转发证据。
