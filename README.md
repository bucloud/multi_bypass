# Multi-Channel WireGuard + HTTP/2 Fallback VPN

跨平台（Android + iOS）多通道加速 VPN 完整源码工程，已集成：
- **多通道 WireGuard + HTTP/2 兜底**：`go_core/core/tunnel_manager.go`（支持自动降级与强制通道测试，双通道均不通返回 `ErrAllChannelsUnreachable`）
- **节点测速与单元测试**：`go_core/core/tester.go`、`go_core/core/core_test.go`
- **实时流量与通道统计**：`go_core/core/stats.go`（上下行速率、累计流量、WG/H2/直连包计数、兜底次数）
- **DNS 改写与白名单分流**：`go_core/core/dns.go`（拦截 TUN 53 端口报文，支持域名->IP 改写规则、白名单直连 DNS、非白名单隧道 DNS）
- **Cloudflare Worker 节点下发**：`worker/index.js`
- **Flutter + Android/iOS 原生桥接**：`flutter_app/`
- **GitHub Actions 云端自动编译**：`.github/workflows/build.yml`

## 本地运行单元测试
```bash
cd go_core
go test -v ./core/...
```

## 编译与运行
1. 执行 `./scripts/build_core.sh` 生成 `.aar` 与 `.xcframework`。
2. 进入 `flutter_app` 执行 `flutter pub get && flutter build apk --debug`。
