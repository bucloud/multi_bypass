package core

import (
	"context"
	"encoding/json"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// NodeHealthSnapshot 记录单个节点的实时探测结果
type NodeHealthSnapshot struct {
	NodeID        string `json:"node_id"`
	Alive         bool   `json:"alive"`
	RTTMs         int64  `json:"rtt_ms"`
	Endpoint      string `json:"endpoint"`
	CheckedAtUnix int64  `json:"checked_at_unix"`
}

var (
	nodeHealthMu     sync.RWMutex
	nodeHealthCache  = make(map[string]NodeHealthSnapshot)
)

// ProbeNodeHealth 主动探测节点可用性与延迟（类似 url-test/fallback 的轻量实现）
func ProbeNodeHealth(ctx context.Context, node NodeConfig) NodeHealthSnapshot {
	snap := NodeHealthSnapshot{
		NodeID:        node.ID,
		Alive:         false,
		RTTMs:         -1,
		CheckedAtUnix: time.Now().Unix(),
	}
	candidates := make([]string, 0, len(node.WGEndpoints)+2)
	candidates = append(candidates, node.WGEndpoints...)
	if strings.TrimSpace(node.UpstreamProxy) != "" {
		if up, err := parseUpstreamProxyURL(node.UpstreamProxy); err == nil {
			candidates = append(candidates, up.addr)
		}
	}
	if strings.TrimSpace(node.H2Fallback) != "" {
		ep := strings.TrimSpace(node.H2Fallback)
		if idx := strings.Index(ep, "://"); idx >= 0 {
			ep = ep[idx+3:]
		}
		if slash := strings.Index(ep, "/"); slash >= 0 {
			ep = ep[:slash]
		}
		if _, _, err := net.SplitHostPort(ep); err != nil {
			ep = net.JoinHostPort(strings.Trim(ep, "[]"), "443")
		}
		candidates = append(candidates, ep)
	}

	var bestRTT int64 = -1
	var bestEP string
	for _, ep := range candidates {
		ep = strings.TrimSpace(ep)
		if ep == "" {
			continue
		}
		t0 := time.Now()
		dCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		conn, err := protectedDialer(2*time.Second, nil).DialContext(dCtx, "tcp", ep)
		cancel()
		if err == nil {
			_ = conn.Close()
			rtt := time.Since(t0).Milliseconds()
			if bestRTT < 0 || rtt < bestRTT {
				bestRTT = rtt
				bestEP = ep
			}
		}
	}
	if bestRTT >= 0 {
		snap.Alive = true
		snap.RTTMs = bestRTT
		snap.Endpoint = bestEP
	}
	nodeHealthMu.Lock()
	nodeHealthCache[node.ID] = snap
	nodeHealthMu.Unlock()
	return snap
}

// SelectBestNode 综合 Priority、Penalty 与实时探测 RTT 自动优选节点
func SelectBestNode(nodes []NodeConfig, health map[string]NodeHealthSnapshot) *NodeConfig {
	if len(nodes) == 0 {
		return nil
	}
	type ranked struct {
		idx   int
		alive bool
		score int64
	}
	list := make([]ranked, 0, len(nodes))
	for i, n := range nodes {
		h, ok := health[n.ID]
		alive := !ok || h.Alive
		rtt := int64(500)
		if ok && h.Alive && h.RTTMs >= 0 {
			rtt = h.RTTMs
		}
		// 优先级与惩罚权重折算为综合分，越低越优
		score := int64(n.Priority)*10 + int64(n.Penalty)*50 + rtt
		if !alive {
			score += 1_000_000
		}
		list = append(list, ranked{idx: i, alive: alive, score: score})
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].alive != list[j].alive {
			return list[i].alive
		}
		return list[i].score < list[j].score
	})
	chosen := nodes[list[0].idx]
	return &chosen
}

// GetNodeHealthSnapshotJSON 返回所有节点最近一次健康探测快照
func GetNodeHealthSnapshotJSON() string {
	nodeHealthMu.RLock()
	defer nodeHealthMu.RUnlock()
	list := make([]NodeHealthSnapshot, 0, len(nodeHealthCache))
	for _, v := range nodeHealthCache {
		list = append(list, v)
	}
	b, _ := json.Marshal(list)
	return string(b)
}
