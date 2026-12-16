package core

import (
	"encoding/json"
	"sync/atomic"
	"time"
)

type TrafficStats struct {
	txBytes       atomic.Uint64
	rxBytes       atomic.Uint64
	wgPackets     atomic.Uint64
	h2Packets     atomic.Uint64
	bypassPackets atomic.Uint64
	dnsRewrites   atomic.Uint64
	fallbackCount atomic.Uint64
	startUnix     int64

	lastTxBytes uint64
	lastRxBytes uint64
	lastTick    time.Time
}

type StatsSnapshot struct {
	TxBytes        uint64 `json:"tx_bytes"`
	RxBytes        uint64 `json:"rx_bytes"`
	TxBps          uint64 `json:"tx_bps"`
	RxBps          uint64 `json:"rx_bps"`
	WGPackets      uint64 `json:"wg_packets"`
	H2Packets      uint64 `json:"h2_packets"`
	BypassPackets  uint64 `json:"bypass_packets"`
	DNSRewrites    uint64 `json:"dns_rewrites"`
	FallbackCount  uint64 `json:"fallback_count"`
	UptimeSec      int64  `json:"uptime_sec"`
	ActiveMode     string `json:"active_mode"`
	NodeID         string `json:"node_id"`
	NodeName       string `json:"node_name"`
	ActiveEndpoint string `json:"active_endpoint"`
	ClientIP       string `json:"client_ip"`
	RttMs          int64  `json:"rtt_ms"`
	NodePenalty    int    `json:"node_penalty"`
}

func NewTrafficStats() *TrafficStats {
	now := time.Now()
	return &TrafficStats{startUnix: now.Unix(), lastTick: now}
}

func (s *TrafficStats) AddTx(n uint64, mode ChannelMode) {
	s.txBytes.Add(n)
	if mode == ModeWireGuard {
		s.wgPackets.Add(1)
	} else if mode == ModeHTTP2Fallback || mode == ModePureProxy {
		s.h2Packets.Add(1)
	}
}

func (s *TrafficStats) AddRx(n uint64)   { s.rxBytes.Add(n) }
func (s *TrafficStats) IncBypass()     { s.bypassPackets.Add(1) }
func (s *TrafficStats) IncDNSRewrite() { s.dnsRewrites.Add(1) }
func (s *TrafficStats) IncFallback()   { s.fallbackCount.Add(1) }

func (s *TrafficStats) SnapshotJSON(mode ChannelMode, nodeID, nodeName, activeEndpoint, clientIP string, rttMs int64) string {
	now := time.Now()
	tx := s.txBytes.Load()
	rx := s.rxBytes.Load()
	elapsed := now.Sub(s.lastTick).Seconds()
	var txBps, rxBps uint64
	if elapsed >= 0.2 {
		if tx >= s.lastTxBytes {
			txBps = uint64(float64(tx-s.lastTxBytes) / elapsed)
		}
		if rx >= s.lastRxBytes {
			rxBps = uint64(float64(rx-s.lastRxBytes) / elapsed)
		}
		s.lastTxBytes = tx
		s.lastRxBytes = rx
		s.lastTick = now
	}
	snap := StatsSnapshot{
		TxBytes:        tx,
		RxBytes:        rx,
		TxBps:          txBps,
		RxBps:          rxBps,
		WGPackets:      s.wgPackets.Load(),
		H2Packets:      s.h2Packets.Load(),
		BypassPackets:  s.bypassPackets.Load(),
		DNSRewrites:    s.dnsRewrites.Load(),
		FallbackCount:  s.fallbackCount.Load(),
		UptimeSec:      now.Unix() - s.startUnix,
		ActiveMode:     mode.String(),
		NodeID:         nodeID,
		NodeName:       nodeName,
		ActiveEndpoint: activeEndpoint,
		ClientIP:       clientIP,
		RttMs:          rttMs,
		NodePenalty:    GetNodePenalty(nodeID),
	}
	b, _ := json.Marshal(snap)
	return string(b)
}
