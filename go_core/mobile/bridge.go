package mobile

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime/debug"
	"sync"
	"syscall"
	"time"

	"multi-vpn/core"
)

type PlatformBridge interface {
	ProtectSocket(fd int32) bool
	OnStateChanged(state string, detail string)
	WritePacketToTUN(pkt []byte)
}

var (
	mu     sync.Mutex
	cancel context.CancelFunc
	engine *core.Engine
	stats  *core.TrafficStats
	mgrRef *core.TunnelManager
)

func InitMemoryLimit(limitMB int) {
	debug.SetMemoryLimit(int64(limitMB) * 1024 * 1024)
	debug.SetGCPercent(60)
}

func StartAndroidVPN(tunFd int32, nodeJSON string, whitelistJSON string, forceMode int32, bridge PlatformBridge) error {
	return startEngine(int(tunFd), nodeJSON, whitelistJSON, core.ForceMode(forceMode), bridge)
}

func StartIOSVPN(nodeJSON string, whitelistJSON string, forceMode int32, bridge PlatformBridge) error {
	InitMemoryLimit(35)
	return startEngine(-1, nodeJSON, whitelistJSON, core.ForceMode(forceMode), bridge)
}

func PushPacketFromTUN(pkt []byte) {
	mu.Lock()
	e := engine
	mu.Unlock()
	if e != nil {
		e.InjectPacket(pkt)
	}
}

func TestNode(nodeJSON string) string {
	ctx, c := context.WithTimeout(context.Background(), 12*time.Second)
	defer c()
	return core.TestNodeConnectivityJSON(ctx, nodeJSON)
}

func CheckNetworkQuality(nodeJSON string) string {
	ctx, c := context.WithTimeout(context.Background(), 20*time.Second)
	defer c()
	return core.RunNetworkQualityCheckJSON(ctx, nodeJSON)
}

func GetStatsJSON() string {
	mu.Lock()
	s := stats
	m := mgrRef
	mu.Unlock()
	if s == nil || m == nil {
		return "{}"
	}
	return s.SnapshotJSON(m.ActiveMode(), m.NodeID(), m.NodeName(), m.ActiveEndpoint(), m.ClientIP(), m.LastRttMs())
}

func GetLogs() string                        { return core.DumpLogs() }
func ClearLogs()                             { core.ClearLogs() }
func GetDeviceNetworkInfoJSON() string       { return core.GetDeviceNetworkInfoJSON() }
func RankNodesJSON(nodesJSON string) string  { return core.RankNodesJSON(nodesJSON) }
func ResetPenalties()                        { core.ResetNodePenalties() }
func GetAutoRouteStatusJSON() string         { return core.GetAutoRouteStatusJSON() }
func ResetAutoRoutes()                       { core.ResetAutoRoutes() }
func StartLocalProxy(port int32, allowLAN bool) string {
	if err := core.StartLocalProxy(int(port), allowLAN); err != nil {
		return err.Error()
	}
	return ""
}
func StartLocalProxyWithConfig(cfgJSON string) string {
	if err := core.StartLocalProxyWithConfigJSON(cfgJSON); err != nil {
		return err.Error()
	}
	return ""
}
func StopLocalProxy()                        { core.StopLocalProxy() }
func GetLocalProxyStatusJSON() string        { return core.GetLocalProxyStatusJSON() }
func GetLocalProxyInterfacesJSON() string    { return core.GetLocalProxyInterfacesJSON() }
func GetLocalProxyConnsJSON() string         { return core.GetLocalProxyConnsJSON() }
func GetLocalProxyHistoryJSON() string       { return core.GetLocalProxyHistoryJSON() }
func UpdateLocalProxyRules(rulesJSON string) string {
	if err := core.UpdateLocalProxyRulesJSON(rulesJSON); err != nil {
		return err.Error()
	}
	return ""
}
func SetTuningConfig(cfgJSON string) string {
	if err := core.SetTuningConfigJSON(cfgJSON); err != nil {
		return err.Error()
	}
	return ""
}
func GetTuningConfig() string { return core.GetTuningConfigJSON() }
func EncryptShareConfig(apiURL, token string, ttlSeconds int64) string {
	return core.EncryptShareConfigJSON(apiURL, token, ttlSeconds)
}
func DecryptShareConfig(cipherText string) string {
	return core.DecryptShareConfigJSON(cipherText)
}

func StopVPN() {
	mu.Lock()
	c := cancel
	e := engine
	cancel = nil
	engine = nil
	stats = nil
	mgrRef = nil
	mu.Unlock()

	core.SetActiveTunnelManager(nil)
	core.Logf("[bridge] StopVPN called")
	if c != nil {
		c()
	}
	if e != nil {
		e.Close()
	}
}

func PrecheckConnection(nodeJSON string, forceMode int32) (errMsg string) {
	defer func() {
		if r := recover(); r != nil {
			core.Logf("[bridge] PrecheckConnection panic: %v\n%s", r, string(debug.Stack()))
			errMsg = fmt.Sprintf("通道预检异常: %v", r)
		}
	}()
	var node core.NodeConfig
	if err := json.Unmarshal([]byte(nodeJSON), &node); err != nil {
		return "节点 JSON 解析失败: " + err.Error()
	}
	force := core.ForceMode(forceMode)
	if force == core.ForceWireGuard && node.ClientPrivKey == "" {
		return "client_privkey 为空，无法发起 WireGuard 握手"
	}
	ctx, c := context.WithTimeout(context.Background(), 12*time.Second)
	defer c()
	mgr := core.NewTunnelManager(node, nil, force)
	mode, err := mgr.ConnectWithFallback(ctx)
	if err != nil {
		core.ApplyNodePenalty(node.ID, 30)
		return err.Error()
	}
	if mode == core.ModeWireGuard && node.ClientPrivKey == "" {
		return "client_privkey 为空，无法发起 WireGuard 握手"
	}
	return ""
}

func closeRawFd(fd int) {
	if fd >= 0 {
		_ = syscall.Close(fd)
	}
}

func startEngine(tunFd int, nodeJSON string, whitelistJSON string, force core.ForceMode, bridge PlatformBridge) (retErr error) {
	defer func() {
		if r := recover(); r != nil {
			core.Logf("[bridge] startEngine panic: %v\n%s", r, string(debug.Stack()))
			closeRawFd(tunFd)
			msg := fmt.Sprintf("内核启动异常: %v", r)
			if bridge != nil {
				bridge.OnStateChanged("ERROR", msg)
			}
			retErr = fmt.Errorf("%s", msg)
		}
	}()
	// 先无死锁停止旧实例
	StopVPN()

	var node core.NodeConfig
	if err := json.Unmarshal([]byte(nodeJSON), &node); err != nil {
		closeRawFd(tunFd)
		bridge.OnStateChanged("ERROR", "节点 JSON 解析失败: "+err.Error())
		return err
	}
	var wl core.WhitelistConfig
	if err := json.Unmarshal([]byte(whitelistJSON), &wl); err != nil {
		closeRawFd(tunFd)
		bridge.OnStateChanged("ERROR", "白名单 JSON 解析失败: "+err.Error())
		return err
	}

	core.Logf("[bridge] 启动内核 node=%s endpoints=%v hasPriv=%v clientIP=%s",
		node.ID, node.WGEndpoints, node.ClientPrivKey != "", node.ClientIP)

	ctx, c := context.WithCancel(context.Background())
	newStats := core.NewTrafficStats()
	mgr := core.NewTunnelManager(node, newStats, force)

	mu.Lock()
	cancel = c
	stats = newStats
	mgrRef = mgr
	mu.Unlock()

	bridge.OnStateChanged("CONNECTING", node.Name+" ("+node.ID+")")

	mode, err := mgr.ConnectWithFallback(ctx)
	if err != nil {
		core.ApplyNodePenalty(node.ID, 30)
		c()
		closeRawFd(tunFd)
		bridge.OnStateChanged("ERROR", err.Error())
		return err
	}
	core.ApplyNodePenalty(node.ID, -5)
	if ctx.Err() != nil {
		mgr.Close()
		closeRawFd(tunFd)
		return ctx.Err()
	}

	eng, err := core.NewEngine(ctx, tunFd, mgr, wl, newStats, bridge.ProtectSocket, bridge.WritePacketToTUN, bridge.OnStateChanged)
	if err != nil {
		c()
		core.Logf("[bridge] 引擎启动失败: %v", err)
		bridge.OnStateChanged("ERROR", err.Error())
		return err
	}

	mu.Lock()
	if ctx.Err() != nil {
		mu.Unlock()
		eng.Close()
		return ctx.Err()
	}
	engine = eng
	mu.Unlock()

	detail := node.Name + " (" + node.ID + ") -> " + mgr.ActiveEndpoint()
	switch mode {
	case core.ModeWireGuard:
		bridge.OnStateChanged("CONNECTED_WG", detail)
	case core.ModePureProxy:
		bridge.OnStateChanged("CONNECTED_PURE", detail)
	default:
		bridge.OnStateChanged("CONNECTED_H2", detail)
	}

	go eng.Run()
	return nil
}
