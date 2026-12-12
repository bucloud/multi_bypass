## 更新说明 (v0.0.18)

### 新增 (Added)
- **真正的「自动优选」并发测速**：并发探测 WireGuard、WG-over-WSS 与纯代理 (H3/H2/WSS)，综合延迟与协议完整性自动选择最优通道，并在内核日志输出各通道对比结果。
- **设备真实路由信息展示**：首页网络诊断新增默认网关 (`default_gateway_v4`) 与系统路由表展示，并支持 iOS IPv6 `excludedRoutes` (`parseCIDRv6`)。
- **全平台构建与安装包支持**：新增 macOS / Windows x64 桌面端与 iPadOS 适配支持，提供 VPS 独立精简包 (`wg-wss-proxy-mini.tar.gz`)。

### 修复 (Bugfix)
- **修复纯代理 (Pure Proxy) 连接后 100% 闪退与泄漏**：修复 `gVisor` 转发回调、`bridgeViaWSS` / `bridgeViaHTTPConnect` 双向关闭死锁导致的 goroutine/连接泄漏，补充协程 `recover()` 保护并将纯代理 DoH 解析改为异步与复用连接池，同时为所有拨号路径绑定 Android `protect(fd)`。
- **修复纯代理探测总是退化为 WSS 的问题**：为 HTTP/2 (`h2`) 与 HTTP/3 (`h3`) 客户端补齐 ALPN `NextProtos` 协商，新增 `X-Pure-Probe` 快速探测头并按多路复用优先级评分（H3 > H2 > WSS），不再因缺少 ALPN 或探测不对称而恒选 WSS。
- **修复 Android 原地升级签名失效**：修正 Flutter 3.22 `build.gradle` 中 `signingConfig = signingConfigs.debug` 未被替换为正式签名的正则缺陷，并加入构建后证书校验与单调递增 `versionCode`。（注：若手机当前为早期随机 Debug 签名旧版，需卸载重装一次，此后版本均可直接原地覆盖升级）
- **修复高级参数不生效**：打通 `MTU` 到 Android `VpnService.Builder` / iOS `NEPacketTunnelNetworkSettings`，并让 `DialTimeoutSec` 实际作用于 WG 握手、WSS/H2 探测与节点测速。
- **修复 WireGuard 空闲误判重连 & WSS 引用计数双减**：新增出站活跃发包时间校验避免空闲误重连；为每条 WSS 连接增加 `sync.Once` 保护防止单链断开提前关闭隧道。
- **修复纯 IPv4 环境、节点租约与桌面/iOS 构建**：纯 IPv4 网络自动跳过 IPv6 解析；修复 Worker 二次租约清空缓存及无 IPv6 子网时 VPS `wg set` 报错；修复 Windows (`windows-2022`) 与 iOS (`VpnCore` 搜索路径) CI 构建失败。

### 优化与增强 (Improvements)
- 纯代理连接状态准确上报为 `CONNECTED_PURE`，连接前自动保存并下发高级参数，内核启动日志直接回显生效参数。
- 默认白名单 CIDR 补齐 `172.16.0.0/12,fc00::/7,fe80::/10`；Worker 透传 VPS `/admin/lease` 真实错误信息，客户端补充完整 API 请求地址与状态码日志。
