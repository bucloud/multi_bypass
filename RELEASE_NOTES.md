## v0.1.11
- **新增手机端局域网共享代理（HTTP + SOCKS5 混合端口）**：新增 `go_core/core/local_proxy.go`，默认监听 `0.0.0.0:10809`（同一端口通过首字节探测同时支持 **HTTP/HTTPS CONNECT** 与 **SOCKS5**）。
- **智能出站路由不绕过隧道**：在 `Pure (H3/H2/WSS)` 模式下直接复用活跃连接池转发；在 `WG / WG-over-WSS / WG-over-KCP` 模式下自动通过同步 WSS 代理转发至服务端出口（避免 Android 包名排除导致的绕过/回环）。
- **配置页集成共享代理卡片**：支持开关启停、自定义端口、局域网接入开关，自动列出本机局域网 IP 并支持一键复制 `http://` 与 `socks5://` 代理地址。

> 完整历史变更见仓库 [`CHANGELOG.md`](https://github.com/bucloud/multi_bypass/blob/master/CHANGELOG.md)。
