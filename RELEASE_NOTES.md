## v0.1.8
- **多方位网络质量检测与一键调优**：新增 `RunNetworkQualityCheck`（Go 内核 + Android/iOS/macOS/Windows/OHOS 全端桥接），在状态页提供「网络质量检测」按钮，一站式测量 **丢包率 (%)、延迟 (Avg/Min/Max RTT)、抖动 (Jitter ms) 与下载速率 (Mbps)**，并自动评级（`EXCELLENT / GOOD / FAIR / POOR / SEVERE`）、生成参数调整建议与支持 **「一键应用建议」**。
- **弱网络协议增强（QUIC / HTTP/3 0-RTT & 优先加权）**：新增 `weak_net_boost`（「弱网增强」开关），启用后 `SmartDialHTTP3` 开启 **TLS 1.3 会话缓存 + QUIC 0-RTT**、10s 保活及大接收窗口（2MB/8MB 流控、8MB/16MB 连接流控），并在自动优选模式下对无队头阻塞的 `HTTP/3 (QUIC)` 优先加权，显著改善高丢包/高抖动弱网体验。

> 完整历史变更见仓库 [`CHANGELOG.md`](https://github.com/bucloud/multi_bypass/blob/master/CHANGELOG.md)。
