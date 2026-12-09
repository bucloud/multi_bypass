package mobile

import (
	"context"
	"encoding/json"
	"runtime/debug"
	"sync"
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
	debug.SetGCPercent(20)
}

func StartAndroidVPN(tunFd int32, nodeJSON string, whitelistJSON string, forceMode int32, bridge PlatformBridge) error {
	return startEngine(int(tunFd), nodeJSON, whitelistJSON, core.ForceMode(forceMode), bridge)
}

func StartIOSVPN(nodeJSON string, whitelistJSON string, forceMode int32, bridge PlatformBridge) error {
	InitMemoryLimit(25)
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
	ctx, c := context.WithTimeout(context.Background(), 6*time.Second)
	defer c()
	return core.TestNodeConnectivityJSON(ctx, nodeJSON)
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

func GetLogs() string  { return core.DumpLogs() }
func ClearLogs()       { core.ClearLogs() }

func StopVPN() {
	mu.Lock()
	c := cancel
	e := engine
	cancel = nil
	engine = nil
	stats = nil
	mgrRef = nil
	mu.Unlock()

	core.Logf("[bridge] StopVPN called")
	if c != nil {
		c()
	}
	if e != nil {
		e.Close()
	}
}

func startEngine(tunFd int, nodeJSON string, whitelistJSON string, force core.ForceMode, bridge PlatformBridge) error {
	// 先无死锁停止旧实例
	StopVPN()

	var node core.NodeConfig
	if err := json.Unmarshal([]byte(nodeJSON), &node); err != nil {
		bridge.OnStateChanged("ERROR", "节点 JSON 解析失败: "+err.Error())
		return err
	}
	var wl core.WhitelistConfig
	if err := json.Unmarshal([]byte(whitelistJSON), &wl); err != nil {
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
		c()
		bridge.OnStateChanged("ERROR", err.Error())
		return err
	}
	if ctx.Err() != nil {
		mgr.Close()
		return ctx.Err()
	}

	eng, err := core.NewEngine(ctx, tunFd, mgr, wl, newStats, bridge.ProtectSocket, bridge.WritePacketToTUN)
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
	if mode == core.ModeWireGuard {
		bridge.OnStateChanged("CONNECTED_WG", detail)
	} else {
		bridge.OnStateChanged("CONNECTED_H2", detail)
	}

	go eng.Run()
	return nil
}
