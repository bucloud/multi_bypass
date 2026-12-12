## 更新说明 (v0.1.1)

### 新增 (Added)
- **实时流量速率曲线图与统计升级**：状态页新增 60 秒下行/上行速率双线面积图、实时速率与历史峰值面板、在线时长徽章及 WG/兜底通道发包占比条。
- **主页「当前网络与路由」路由列表展示**：直观展示当前分流策略（绕过白名单/手动路由段/自动路由）、规则条数统计，并可展开查看代理路由、直连白名单、自动路由实时探测/升级列表与系统路由表。
- **Cloudflare Worker 自动部署工作流**：新增 `.github/workflows/deploy-worker.yml`，支持配置 `CLOUDFLARE_API_TOKEN` 后在发布或手动触发时自动部署 Worker。

### 优化与修复 (Improvements & Bugfix)
- **配置页模块化整理**：重构配置页为「节点与连接通道」「路由与分流规则」「网络自动化」三大卡片分组，折叠高频以外的 API 源、兜底覆盖、内核参数与白名单输入框，减少页面杂乱感。
- **统一域名匹配规则**：`router.go` 与 `dns.go` 共用同一套匹配引擎，白名单域名、代理域名、DNS 改写三处均同时兼容后缀匹配（`qq.com`）与通配符写法（`*.qq.com`）。

---

## 更新说明 (v0.1.0)

### 新增 (Added)
- **手动配置路由（`manual_tunnel`）**：默认流量直接通过物理网卡送出，仅命中「代理路由段 CIDR (`tunnel_cidrs`)」或「代理域名 (`tunnel_domains`)」的流量进入加速通道。
- **API 下发精选白名单/代理路由**：Worker 新增 `GET /api/v1/routes` 接口（支持 KV `routes_presets_v1` 自定义覆盖），App 支持一键拉取精选直连白名单路由与精选代理路由段并追加或覆盖。
- **在线获取特定路由段配置**：支持从任意远程 CIDR 列表 URL（如 Cloudflare IPv4/IPv6、Telegram CIDR 或自定义规则集）一键拉取、解析去重并追加/覆盖到代理路由段。
- **自动路由（`auto_route`）**：默认全部流量直接送出，内核 `DirectStack` 实时测量每次直连握手 RTT 与超时/失败次数；当直连 `RTT >= 阈值 (ms)` 或连续超时达到设定次数时自动升级走通道（支持在触发超时的当次连接直接通过兜底通道救活），并提供实时状态弹窗与缓存重置。

### 修复 (Bugfix)
- **更新弹窗可滚动查看详细**：移除版本更新弹窗中更新说明的 `maxLines: 6` 截断限制，改为带滚动条的可滑动区域。
- **代理域名与 IP 联动修复**：修复 `manual_tunnel` / `auto_route` 模式下仅配置 `tunnel_domains` 时，DNS 返回的 IP 未加入隧道路由导致后续连接走直连的问题，以及 WG 模式下命中代理域名的 DNS 查询被 `DirectStack` 截走的问题。
- **WireGuard 选路优化**：`probeWireGuardChannels` 不再无条件优先选择 IPv6 端点，改为对比 IPv4 与 IPv6 实测 RTT 择优，避免因 IPv6 UDP 绕路或限速导致裸 WG 吞吐骤降。
- 包含 `v0.0.18` 全部修复（纯代理闪退与 H2/H3 ALPN 协商修复、Android 正式签名与原地升级修复、Windows/iOS CI 构建修复）。

### 优化与增强 (Improvements)
- `Engine` 新增内置受保护直连协议栈 (`DirectStack`)，支持 TCP + 非 DNS UDP 直连转发，在非全量代理模式下实现真正无感知直连送出与流量统计。
