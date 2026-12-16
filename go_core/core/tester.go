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

	if len(node.WGEndpoints) > 0 {
		hasKeys := node.ClientPrivKey != "" && node.WGPublicKey != ""
		dialTimeout := time.Duration(GetTuningConfig().DialTimeoutSec) * time.Second
		if dialTimeout <= 0 {
			dialTimeout = 6 * time.Second
		}
		d := net.Dialer{Timeout: dialTimeout}
		allowV6 := HasIPv6Connectivity()
		for _, ep := range ResolveAndDedupeWGEndpoints(ctx, node.WGEndpoints) {
			if !allowV6 {
				if h, _, e := net.SplitHostPort(ep); e == nil {
					if ip := net.ParseIP(h); ip != nil && ip.To4() == nil {
						continue
					}
				}
			}
			if hasKeys {
				pCtx, pCancel := context.WithTimeout(ctx, dialTimeout)
				rtt, err := ProbeWGHandshake(pCtx, node.ClientPrivKey, node.WGPublicKey, ep)
				pCancel()
				if err == nil {
					if !res.WGOK || rtt < res.WGRttMs {
						res.WGOK = true
						res.WGRttMs = rtt
					}
				}
				continue
			}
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
