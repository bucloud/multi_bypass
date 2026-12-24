# Changelog

## v0.1.13

## 新功能
- **内置上游代理模式（Tun2Socks / Tun2Http 全局接管）**：无需安装第三方工具，本机（macOS / Windows / Android / iOS）可直接将模式切换为 **`上游代理 Tun2Proxy (全局)`**（`mode=5`），填入另一台设备的 `socks5://<IP>:10809` 或 `http://...`，即可通过本 App 的 TUN 虚拟网卡让 SSH、浏览器、curl 等全系统流量全局走上游代理。
- **DNS 解析模式与自定义 DNS 服务器**：
  - 新增 **`本地 DNS 解析（默认）`** 与 **`远程 DNS 解析（防泄露 / 避免被分流到 .cn）`** 切换开关。
  - 新增自定义 DNS 输入框（如 `8.8.8.8`），并将 Android / iOS / Windows 隧道与 Go 核心兜底 DNS 默认值从写死的 `1.1.1.1` 调整为优先使用用户自定义 DNS 或 `8.8.8.8`，解决 Google 频繁跳转到 `.cn` 的问题。

## v0.1.12

## 新功能
- **局域网共享代理（增强版）**：同端口（默认 `10809`）混合支持 **HTTP / HTTPS CONNECT / SOCKS4 / SOCKS4a / SOCKS5（TCP + UDP ASSOCIATE）**，内置 **`/proxy.pac` 自动配置服务**（自动绕过局域网及 `DIRECT` 规则）与 **`multivpn.local` mDNS 广播**，无需额外桥接 App 即可将本机 VPN 隧道共享给 PC、Mac、Switch、PS5、iOS 等同局域网设备。
- **鉴权与访问控制**：支持 HTTP Basic / SOCKS5 RFC 1929 / SOCKS4 用户名密码鉴权、客户端 IP/CIDR 白名单、内网 SSRF 防护开关、多网卡绑定（`0.0.0.0` / `::` / `127.0.0.1` / Wi-Fi / 热点）与路由模式切换（智能跟随 VPN / 强制隧道 / 仅分享直连）。
- **自定义路由规则与热更新**：支持 `PROXY` / `DIRECT` / `BLOCK` / `REDIRECT`（含通配符域名与 `host:port`），无需重启连接即时生效。
- **实时诊断与流量图**：内置上下行实时速率/峰值曲线图、活跃连接列表、200 条诊断历史及一键导出 JSON。

## v0.1.11

## 新功能
- 新增基础局域网共享代理（同端口混合 HTTP/HTTPS CONNECT + SOCKS5），支持在手机端一键开启并提供局域网设备接入。

## v0.1.10
- **补齐 VPS 端 WG-over-KCP(+FEC 10/3) 内嵌服务**：在 `scripts/wg-wss-proxy` 新增 `kcp.go` 与 `-kcp-listen :10811` 参数（无需额外安装 `kcptun`），解包后直连转发给本地 `wg0`。
- **移除 KCP 外层冗余 AES 加密**：因内层 WireGuard 已提供端到端 ChaCha20-Poly1305 加密，客户端与服务端统一改为 `block = nil`，消除二次加解密 CPU 开销。
- **`install_vps.sh` 同步放行 `10811/udp`** 并默认启用 `-kcp-listen :10811`；Worker KV `node_list_v1` 中给节点补充 `"kcp_endpoint": "<host>:10811"` 即可启用。

## v0.1.9
- **修复 WeakNetBoost 下选不出 QUIC / HTTP/3**：将 `weak_net_boost` 加权下沉至 `pureProtoScore()`，开启弱网增强后对无队头阻塞的 `HTTP/3 (QUIC)` 给予 `-300ms` 评分优待；并在 `SmartDialHTTP3` 日志中输出 `0rtt_allowed` 与 `did_resume` 状态，便于在 Debug 页确认命中情况。
- **修复 WireGuard “包大小过大 / message too long”导致无法上网**：默认 MTU 调整为 WireGuard 官方跨网最稳妥值 **`1280`**，并在 `VirtualTUN.MTU()` 中钳制上限为 `1280`，防止外层封装（+60~80B）在蜂窝网/PPPoE/IPv6 上触发 `EMSGSIZE`。
- **客户端集成 WG-over-KCP（+Reed-Solomon FEC 10/3）**：新增 `go_core/core/kcp_tunnel.go` 与 `NodeConfig.kcp_endpoint`。未配置 `kcp_endpoint` 或 VPS 侧暂未启用 KCP 服务时会自动超时跳过并无感回退到 WG / WG-over-WSS / Pure(H3/H2/WSS)，零副作用。

## v0.1.8
- **多方位网络质量检测与一键调优**：新增 `RunNetworkQualityCheck`（Go 内核 + Android/iOS/macOS/Windows/OHOS 全端桥接），在状态页提供「网络质量检测」按钮，一站式测量 **丢包率 (%)、延迟 (Avg/Min/Max RTT)、抖动 (Jitter ms) 与下载速率 (Mbps)**，并自动评级（`EXCELLENT / GOOD / FAIR / POOR / SEVERE`）、生成参数调整建议与支持 **「一键应用建议」**。
- **弱网络协议增强（QUIC / HTTP/3 0-RTT & 优先加权）**：新增 `weak_net_boost`（「弱网增强」开关），启用后 `SmartDialHTTP3` 开启 **TLS 1.3 会话缓存 + QUIC 0-RTT**、10s 保活及大接收窗口（2MB/8MB 流控、8MB/16MB 连接流控），并在自动优选模式下对无队头阻塞的 `HTTP/3 (QUIC)` 优先加权，显著改善高丢包/高抖动弱网体验。

## v0.1.7
- **WSS 默认并发数提升**：将 `WSSConns` 默认并发通道数由 `4` 提升至 `6`（可调上限放宽至 `16`），进一步降低高丢包下的单 TCP 队头阻塞。
- **5MB 滚动日志缓存**：Go 内核日志缓冲从固定 300 行升级为默认 **5MB** 字节级滚动覆盖，支持保留完整排查上下文。
- **可选通道转发失败日志**：在高级配置与 Debug 页新增「记录转发失败」开关，开启后输出 `[tunnel-err]`（Pure H3/H2/WSS、直连 TCP/UDP、DNS 解析失败原因），并可在 Debug 页按「失败原因」一键筛选。

## v0.1.6
- **WG-over-WSS 多 IP 并发与会话复用**：服务端 `wg-wss-proxy` 新增 `X-Session-ID` 共享 UDP 会话池，多条 WSS 共用同一后端 `wg0` UDP 端口（零端点漂移）；客户端将多条 WSS 分散绑定到同族全部可用 IP 并发收发，并增加 4s 写超时剔除与自动重连补齐。
- **纯代理多 IP Hash 连接池 & H3 并发竞速**：`PureProxy` 为 H2/H3/WSS 建立同族多 IP 连接池并按目标五元组 Hash 分流与失败自动顺延重试；`SmartDialHTTP3` 改为多 IP 并发 QUIC 竞速拨号。

## v0.1.5
- **H2 / H3 纯代理与兜底探测修复**：修复 `CONNECT` 探测与转发中 `tls.Config.ServerName` 被目标地址（如 `1.1.1.1`）覆盖导致证书校验失败的问题；修复 `bridgeViaHTTPConnect` 连接池按目标域名隔离的问题，实现 H2/H3 单连接多路复用，并补充 H2 PING 保活与 H3 QUIC KeepAlive。
- **状态统计与选路展示**：`StatsSnapshot` 实时回传内核节点罚分 `node_penalty`，并将纯代理模式流量计入兜底包统计。
- **连接卡片整合**：将连接状态、系统调度信息、60 秒实时速率曲线与紧凑节点/模式切换控件整合为统一卡片。

## 更新说明 (v0.1.4)

### 新增与增强 (Added & Improvements)
- **VPS 端内置 Cloudflare 自动注册 DNS 与多域名证书 goroutine 热更新 (`wg-wss-proxy`)**：
  - 新增 `-zone`（支持逗号分隔多个 Zone，如 `a.com,b.com`，或环境变量 `CF_ZONES`）、`-name`（单个子域名前缀，如 `hk1`，或环境变量 `CF_NAME`）以及 `-cf-token`（或 `CF_API_TOKEN` / `CF_Token`）。
  - 启动及后台巡检自动探测本机公网 IPv4 与 IPv6（亦支持 `-ipv4` / `-ipv6` 或 `CF_IPV4` / `CF_IPV6` 手动覆盖），并向 Cloudflare 各 Zone 同时注册/更新 `<name>.<zone>` 的 `A` 和 `AAAA` 记录（`proxied: false`）。
  - 自动通过 Cloudflare DNS-01 申请覆盖所有 `<name>.<zone>`（及 `-domain`）的多域名 SAN 证书，无需占用 80 端口；内置后台 goroutine 每小时巡检并在过期前 30 天内自动续签，通过 `atomic.Pointer` + `GetCertificate` 原子热加载，**全程不断线、无需重启服务**。
  - `install_vps.sh` 同步支持 `--zone`、`--name`、`--cf-token`、`--ipv4`、`--ipv6` 参数。
- **4 页签结构重构（状态 / 路由 / 配置 / Debug）**：
  - **状态页**：顶部置顶「按网络自动启停 VPN」开关；将目标节点选择、通道加速模式选择、节点刷新与实时流量统计/60 秒速率曲线整合进同一张连接卡片，一屏总览核心状态。
  - **路由页（独立页签）**：整合分流模式、可搜索规则编辑器、在线/精选路由拉取与生效路由/系统路由表展示。
  - **配置页**：收敛为纯基础配置（API 源与手动节点、内核高级参数、网络自动化规则与检查更新）。
  - **Debug 页**：新增按服务筛选标签（`全部`、`App`、`WG`、`WSS/H2`、`Pure`、`路由/DNS`、`测速`）与日志关键词搜索框。

---

## 更新说明 (v0.1.3)

### 修复 (Bugfix)
- **白名单模式直连协议栈补齐**：`bypass_whitelist` 模式现同样启动 `DirectStack`，命中 `ShouldBypassAddr` 的流量（如白名单域名或 Android 端静态白名单 CIDR）不再直接丢弃，而是通过受保护的物理网卡直连送出。
- **DNS 改写同步屏蔽 AAAA**：命中本地 DNS 改写规则的域名在收到 `AAAA` 查询时同步返回空 `NOERROR` 响应，防止广告或屏蔽域名通过 IPv6 绕过改写。

### 优化 (Improvements)
- **内置常见广告拦截 DNS 改写规则**：默认 DNS 改写列表预置 46 条常见海内外广告与追踪域名（统一改写至 `127.0.0.1`），并支持通过规则列表编辑器随时增删或搜索。

---

## 更新说明 (v0.1.2)

### 修复 (Bugfix)
- **客户端侧 IPv6 避坑修复（无需 VPS 端 46NAT）**：
  - 默认关闭隧道 IPv6（可在「内核高级参数」中按需开启 `启用隧道 IPv6`），关闭时不再为 TUN 网卡分配隧道 IPv6 地址与默认路由，防止无物理 IPv6 设备在连接 VPN 后出现 IPv6 黑洞或卡顿。
  - DNS 引擎同时接管 IPv4/IPv6 UDP 53 查询，针对本机无物理 IPv6 连通性或未启用隧道 IPv6 的场景，对 `AAAA` 查询直接返回空 `NOERROR` 响应，促使系统零延迟回退 IPv4。
  - `DirectStack` 直连协议栈遇到无物理 IPv6 连通性的 IPv6 目标时直接快速断开，不计入直连失败与自动路由升级惩罚。

### 优化 (Improvements)
- **路由与白名单规则列表编辑器**：重构代理路由段、代理域名、直连白名单 CIDR/域名与 DNS 改写的编辑体验，点击规则卡片即可打开支持搜索筛选、批量添加、单条删除、去重排序及「批量文本」切换的弹窗编辑器，避免规则较多时在多行文本框内难以编辑的问题。

---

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
