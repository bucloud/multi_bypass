package main

/*
#include <stdlib.h>
#include <stdint.h>

typedef int (*protect_cb_t)(int32_t fd);
typedef void (*state_cb_t)(const char* state, const char* detail);

static int call_protect_cb(uintptr_t fn, int32_t fd) {
	if (fn == 0) return 1;
	return ((protect_cb_t)fn)(fd);
}

static void call_state_cb(uintptr_t fn, const char* s, const char* d) {
	if (fn == 0) return;
	((state_cb_t)fn)(s, d);
}
*/
import "C"
import (
	"context"
	"encoding/json"
	"runtime/debug"
	"sync"
	"time"
	"unsafe"

	"multi-vpn/core"
)

var (
	ohosMu     sync.Mutex
	ohosCancel context.CancelFunc
	ohosEngine *core.Engine
	ohosStats  *core.TrafficStats
	ohosMgr    *core.TunnelManager
)

func main() {}

//export FreeCString
func FreeCString(p *C.char) {
	if p != nil {
		C.free(unsafe.Pointer(p))
	}
}

//export StartOhosVPN
func StartOhosVPN(tunFd C.int32_t, nodeJSON *C.char, whitelistJSON *C.char, forceMode C.int32_t, protectFn C.uintptr_t, stateFn C.uintptr_t) *C.char {
	StopOhosVPN()

	debug.SetMemoryLimit(64 * 1024 * 1024)

	var node core.NodeConfig
	if err := json.Unmarshal([]byte(C.GoString(nodeJSON)), &node); err != nil {
		return C.CString("节点 JSON 解析失败: " + err.Error())
	}
	var wl core.WhitelistConfig
	if err := json.Unmarshal([]byte(C.GoString(whitelistJSON)), &wl); err != nil {
		return C.CString("白名单 JSON 解析失败: " + err.Error())
	}

	notify := func(st, dt string) {
		cs := C.CString(st)
		cd := C.CString(dt)
		C.call_state_cb(stateFn, cs, cd)
		C.free(unsafe.Pointer(cs))
		C.free(unsafe.Pointer(cd))
	}

	protect := func(fd int32) bool {
		return C.call_protect_cb(protectFn, C.int32_t(fd)) != 0
	}

	ctx, c := context.WithCancel(context.Background())
	newStats := core.NewTrafficStats()
	mgr := core.NewTunnelManager(node, newStats, core.ForceMode(forceMode))

	ohosMu.Lock()
	ohosCancel = c
	ohosStats = newStats
	ohosMgr = mgr
	ohosMu.Unlock()

	notify("CONNECTING", node.Name+" ("+node.ID+")")

	mode, err := mgr.ConnectWithFallback(ctx)
	if err != nil {
		core.ApplyNodePenalty(node.ID, 30)
		c()
		notify("ERROR", err.Error())
		return C.CString(err.Error())
	}
	core.ApplyNodePenalty(node.ID, -5)

	eng, err := core.NewEngine(ctx, int(tunFd), mgr, wl, newStats, protect, nil, notify)
	if err != nil {
		c()
		notify("ERROR", err.Error())
		return C.CString(err.Error())
	}

	ohosMu.Lock()
	if ctx.Err() != nil {
		ohosMu.Unlock()
		eng.Close()
		return C.CString(ctx.Err().Error())
	}
	ohosEngine = eng
	ohosMu.Unlock()

	detail := node.Name + " (" + node.ID + ") -> " + mgr.ActiveEndpoint()
	if mode == core.ModeWireGuard {
		notify("CONNECTED_WG", detail)
	} else {
		notify("CONNECTED_H2", detail)
	}

	go eng.Run()
	return C.CString("")
}

//export StopOhosVPN
func StopOhosVPN() {
	ohosMu.Lock()
	c := ohosCancel
	e := ohosEngine
	ohosCancel = nil
	ohosEngine = nil
	ohosStats = nil
	ohosMgr = nil
	ohosMu.Unlock()

	if c != nil {
		c()
	}
	if e != nil {
		e.Close()
	}
}

//export TestOhosNode
func TestOhosNode(nodeJSON *C.char) *C.char {
	ctx, c := context.WithTimeout(context.Background(), 6*time.Second)
	defer c()
	return C.CString(core.TestNodeConnectivityJSON(ctx, C.GoString(nodeJSON)))
}

//export CheckOhosNetworkQuality
func CheckOhosNetworkQuality(nodeJSON *C.char) *C.char {
	ctx, c := context.WithTimeout(context.Background(), 20*time.Second)
	defer c()
	return C.CString(core.RunNetworkQualityCheckJSON(ctx, C.GoString(nodeJSON)))
}

//export GetOhosStatsJSON
func GetOhosStatsJSON() *C.char {
	ohosMu.Lock()
	s := ohosStats
	m := ohosMgr
	ohosMu.Unlock()
	if s == nil || m == nil {
		return C.CString("{}")
	}
	return C.CString(s.SnapshotJSON(m.ActiveMode(), m.NodeID(), m.NodeName(), m.ActiveEndpoint(), m.ClientIP(), m.LastRttMs()))
}

//export GetOhosLogs
func GetOhosLogs() *C.char {
	return C.CString(core.DumpLogs())
}

//export ClearOhosLogs
func ClearOhosLogs() {
	core.ClearLogs()
}

//export GetOhosNetworkInfoJSON
func GetOhosNetworkInfoJSON() *C.char {
	return C.CString(core.GetDeviceNetworkInfoJSON())
}

//export RankOhosNodesJSON
func RankOhosNodesJSON(nodesJSON *C.char) *C.char {
	return C.CString(core.RankNodesJSON(C.GoString(nodesJSON)))
}

//export ResetOhosPenalties
func ResetOhosPenalties() {
	core.ResetNodePenalties()
}

//export StartOhosLocalProxy
func StartOhosLocalProxy(port int32, allowLAN int32) *C.char {
	if err := core.StartLocalProxy(int(port), allowLAN != 0); err != nil {
		return C.CString(err.Error())
	}
	return C.CString("")
}

//export StopOhosLocalProxy
func StopOhosLocalProxy() {
	core.StopLocalProxy()
}

//export StartOhosLocalProxyWithConfig
func StartOhosLocalProxyWithConfig(cfgJSON *C.char) *C.char {
	if err := core.StartLocalProxyWithConfigJSON(C.GoString(cfgJSON)); err != nil {
		return C.CString(err.Error())
	}
	return C.CString("")
}

//export GetOhosLocalProxyStatusJSON
func GetOhosLocalProxyStatusJSON() *C.char {
	return C.CString(core.GetLocalProxyStatusJSON())
}

//export GetOhosLocalProxyInterfacesJSON
func GetOhosLocalProxyInterfacesJSON() *C.char {
	return C.CString(core.GetLocalProxyInterfacesJSON())
}

//export GetOhosLocalProxyConnsJSON
func GetOhosLocalProxyConnsJSON() *C.char {
	return C.CString(core.GetLocalProxyConnsJSON())
}

//export GetOhosLocalProxyHistoryJSON
func GetOhosLocalProxyHistoryJSON() *C.char {
	return C.CString(core.GetLocalProxyHistoryJSON())
}

//export UpdateOhosLocalProxyRules
func UpdateOhosLocalProxyRules(rulesJSON *C.char) *C.char {
	if err := core.UpdateLocalProxyRulesJSON(C.GoString(rulesJSON)); err != nil {
		return C.CString(err.Error())
	}
	return C.CString("")
}
