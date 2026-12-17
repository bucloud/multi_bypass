## v0.1.7
- **WSS 默认并发数提升**：将 `WSSConns` 默认并发通道数由 `4` 提升至 `6`（可调上限放宽至 `16`），进一步降低高丢包下的单 TCP 队头阻塞。
- **5MB 滚动日志缓存**：Go 内核日志缓冲从固定 300 行升级为默认 **5MB** 字节级滚动覆盖，支持保留完整排查上下文。
- **可选通道转发失败日志**：在高级配置与 Debug 页新增「记录转发失败」开关，开启后输出 `[tunnel-err]`（Pure H3/H2/WSS、直连 TCP/UDP、DNS 解析失败原因），并可在 Debug 页按「失败原因」一键筛选。
- **WG 域名端点解析与去重**：`wg_endpoints` 中的域名会自动解析为 `ip:port` 后再去重探测与连接，避免 WireGuard UAPI `ParseAddr` 报错。
- **macOS 签名与提权启动修复**：修正 `osascript` 双重转义与 stdin 阻塞问题；构建后重新签名内嵌 `multivpn-core` 与 `.app` 包并改用 `ditto` 打包。
- **UI 交互修复**：修复切换节点/模式后因 `IndexedStack` 隐藏输入框恢复焦点弹出数字键盘的问题；移除每次保存时的「配置已保存到本地」成功提示，仅在保存失败时弹出提醒。

> 完整历史变更见仓库 [`CHANGELOG.md`](https://github.com/bucloud/multi_bypass/blob/master/CHANGELOG.md)。
