## 更新说明 (v0.1.0)

### 新增 (Added)
- **手动配置路由（`manual_tunnel`）**：默认流量直接通过物理网卡送出，仅命中「代理路由段 CIDR (`tunnel_cidrs`)」或「代理域名 (`tunnel_domains`)」的流量进入加速通道。
- **在线获取特定路由段配置**：支持从任意远程 CIDR 列表 URL（如 Cloudflare IPv4/IPv6、Telegram CIDR 或自定义规则集）一键拉取、解析去重并追加/覆盖到代理路由段。
- **自动路由（`auto_route`）**：默认全部流量直接送出，内核 `DirectStack` 实时测量每次直连握手 RTT 与超时/失败次数；当直连 `RTT >= 阈值 (ms)` 或连续超时达到设定次数时自动升级走通道（支持在触发超时的当次连接直接通过兜底通道救活），并提供实时状态弹窗与缓存重置。

### 修复 (Bugfix)
- **WireGuard 选路优化**：`probeWireGuardChannels` 不再无条件优先选择 IPv6 端点，改为对比 IPv4 与 IPv6 实测 RTT 择优，避免因 IPv6 UDP 绕路或限速导致裸 WG 吞吐骤降。
- 包含 `v0.0.18` 全部修复（纯代理闪退与 H2/H3 ALPN 协商修复、Android 正式签名与原地升级修复、Windows/iOS CI 构建修复）。

### 优化与增强 (Improvements)
- `Engine` 新增内置受保护直连协议栈 (`DirectStack`)，支持 TCP + 非 DNS UDP 直连转发，在非全量代理模式下实现真正无感知直连送出与流量统计。
