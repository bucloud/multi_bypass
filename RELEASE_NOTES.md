## v0.1.9
- **修复 WeakNetBoost 下选不出 QUIC / HTTP/3**：将 `weak_net_boost` 加权下沉至 `pureProtoScore()`，开启弱网增强后对无队头阻塞的 `HTTP/3 (QUIC)` 给予 `-300ms` 评分优待；并在 `SmartDialHTTP3` 日志中输出 `0rtt_allowed` 与 `did_resume` 状态，便于在 Debug 页确认命中情况。
- **修复 WireGuard “包大小过大 / message too long”导致无法上网**：默认 MTU 调整为 WireGuard 官方跨网最稳妥值 **`1280`**，并在 `VirtualTUN.MTU()` 中钳制上限为 `1280`，防止外层封装（+60~80B）在蜂窝网/PPPoE/IPv6 上触发 `EMSGSIZE`。
- **客户端集成 WG-over-KCP（+Reed-Solomon FEC 10/3）**：新增 `go_core/core/kcp_tunnel.go` 与 `NodeConfig.kcp_endpoint`。未配置 `kcp_endpoint` 或 VPS 侧暂未启用 KCP 服务时会自动超时跳过并无感回退到 WG / WG-over-WSS / Pure(H3/H2/WSS)，零副作用。

> 完整历史变更见仓库 [`CHANGELOG.md`](https://github.com/bucloud/multi_bypass/blob/master/CHANGELOG.md)。
