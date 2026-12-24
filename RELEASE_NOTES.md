# v0.1.12

## 新功能
- **局域网共享代理（Every Proxy+ 增强版）**：同端口（默认 `10809`）混合支持 **HTTP / HTTPS CONNECT / SOCKS4 / SOCKS4a / SOCKS5（TCP + UDP ASSOCIATE）**，内置 **`/proxy.pac` 自动配置服务**（自动绕过局域网及 `DIRECT` 规则）与 **`multivpn.local` mDNS 广播**，无需额外桥接 App 即可将本机 VPN 隧道共享给 PC、Mac、Switch、PS5、iOS 等同局域网设备。
- **鉴权与访问控制**：支持 HTTP Basic / SOCKS5 RFC 1929 / SOCKS4 用户名密码鉴权、客户端 IP/CIDR 白名单、内网 SSRF 防护开关、多网卡绑定（`0.0.0.0` / `::` / `127.0.0.1` / Wi-Fi / 热点）与路由模式切换（智能跟随 VPN / 强制隧道 / 仅分享直连）。
- **自定义路由规则与热更新**：支持 `PROXY` / `DIRECT` / `BLOCK` / `REDIRECT`（含通配符域名与 `host:port`），无需重启连接即时生效。
- **实时诊断与流量图**：内置上下行实时速率/峰值曲线图、活跃连接列表、200 条诊断历史及一键导出 JSON。
