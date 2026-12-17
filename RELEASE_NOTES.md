## v0.1.10
- **补齐 VPS 端 WG-over-KCP(+FEC 10/3) 内嵌服务**：在 `scripts/wg-wss-proxy` 新增 `kcp.go` 与 `-kcp-listen :10811` 参数（无需额外安装 `kcptun`），解包后直连转发给本地 `wg0`。
- **移除 KCP 外层冗余 AES 加密**：因内层 WireGuard 已提供端到端 ChaCha20-Poly1305 加密，客户端与服务端统一改为 `block = nil`，消除二次加解密 CPU 开销。
- **`install_vps.sh` 同步放行 `10811/udp`** 并默认启用 `-kcp-listen :10811`；Worker KV `node_list_v1` 中给节点补充 `"kcp_endpoint": "<host>:10811"` 即可启用。

> 完整历史变更见仓库 [`CHANGELOG.md`](https://github.com/bucloud/multi_bypass/blob/master/CHANGELOG.md)。
