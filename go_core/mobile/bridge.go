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
	return s.SnapshotJSON(m.ActiveMode())
}

func StopVPN() {
	mu.Lock()
	defer mu.Unlock()
	if cancel != nil {
		cancel()
		cancel = nil
	}
	if engine != nil {
		engine.Close()
		engine = nil
	}
	stats = nil
	mgrRef = nil
}

func startEngine(tunFd int, nodeJSON string, whitelistJSON string, force core.ForceMode, bridge PlatformBridge) error {
	mu.Lock()
	defer mu.Unlock()
	if cancel != nil {
		cancel()
	}

	var node core.NodeConfig
	if err := json.Unmarshal([]byte(nodeJSON), &node); err != nil {
		return err
	}
	var wl core.WhitelistConfig
	if err := json.Unmarshal([]byte(whitelistJSON), &wl); err != nil {
		return err
	}

	ctx, c := context.WithCancel(context.Background())
	cancel = c
	stats = core.NewTrafficStats()

	bridge.OnStateChanged("CONNECTING", node.ID)

	mgr := core.NewTunnelManager(node, stats, force)
	mgrRef = mgr
	mode, err := mgr.ConnectWithFallback(ctx)
	if err != nil {
		bridge.OnStateChanged("ERROR", err.Error())
		return err
	}

	if mode == core.ModeWireGuard {
		bridge.OnStateChanged("CONNECTED_WG", node.ID)
	} else {
		bridge.OnStateChanged("CONNECTED_H2", node.ID)
	}

	engine = core.NewEngine(ctx, tunFd, mgr, wl, stats, bridge.ProtectSocket, bridge.WritePacketToTUN)
	go engine.Run()
	return nil
}
