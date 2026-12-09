package core

import (
	"context"
	"encoding/json"
	"net"
	"time"
)

type NodeTestResult struct {
	NodeID  string `json:"node_id"`
	WGOK    bool   `json:"wg_ok"`
	WGRttMs int64  `json:"wg_rtt_ms"`
	H2OK    bool   `json:"h2_ok"`
	H2RttMs int64  `json:"h2_rtt_ms"`
	Error   string `json:"error,omitempty"`
}

func TestNodeConnectivity(ctx context.Context, node NodeConfig) NodeTestResult {
	res := NodeTestResult{NodeID: node.ID, WGRttMs: -1, H2RttMs: -1}
	mgr := NewTunnelManager(node, nil, ForceAuto)

	// 1. 测试 WireGuard 多通道最快 RTT
	wgStart := time.Now()
	if len(node.WGEndpoints) > 0 {
		d := net.Dialer{Timeout: 2500 * time.Millisecond}
		for _, ep := range node.WGEndpoints {
			t0 := time.Now()
			c, err := d.DialContext(ctx, "udp", ep)
			if err == nil {
				_ = c.Close()
				rtt := time.Since(t0).Milliseconds()
				if !res.WGOK || rtt < res.WGRttMs {
					res.WGOK = true
					res.WGRttMs = rtt
				}
			}
		}
	}
	_ = wgStart

	// 2. 测试 HTTP/2 兜底通道 RTT
	h2Start := time.Now()
	if err := mgr.probeHTTP2Fallback(ctx); err == nil {
		res.H2OK = true
		res.H2RttMs = time.Since(h2Start).Milliseconds()
	} else if !res.WGOK {
		res.Error = err.Error()
	}
	return res
}

func TestNodeConnectivityJSON(ctx context.Context, nodeJSON string) string {
	var node NodeConfig
	if err := json.Unmarshal([]byte(nodeJSON), &node); err != nil {
		b, _ := json.Marshal(NodeTestResult{Error: err.Error()})
		return string(b)
	}
	b, _ := json.Marshal(TestNodeConnectivity(ctx, node))
	return string(b)
}
