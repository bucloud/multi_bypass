package core

import (
	"encoding/json"
	"sync"
)

// CoreTuningConfig 核心性能与缓冲参数，支持 UI 实时调整
type CoreTuningConfig struct {
	MTU               int  `json:"mtu"`
	WGKeepaliveSec    int  `json:"wg_keepalive"`
	WSSConns          int  `json:"wss_conns"`
	TxQueueSize       int  `json:"tx_queue"`
	WSBufferKB        int  `json:"ws_buf_kb"`
	DialTimeoutSec    int  `json:"dial_timeout_s"`
	MaxLogMB          int  `json:"max_log_mb"`
	LogTunnelFailures bool `json:"log_tunnel_failures"`
	WeakNetBoost      bool   `json:"weak_net_boost"`
	DNSMode           string `json:"dns_mode"`
	CustomDNS         string `json:"custom_dns"`
}

func DefaultTuningConfig() CoreTuningConfig {
	return CoreTuningConfig{
		MTU:               1280,
		WGKeepaliveSec:    25,
		WSSConns:          6,
		TxQueueSize:       4096,
		WSBufferKB:        128,
		DialTimeoutSec:    6,
		MaxLogMB:          5,
		LogTunnelFailures: false,
		WeakNetBoost:      false,
		DNSMode:           "local",
		CustomDNS:         "",
	}
}

func (c CoreTuningConfig) normalized() CoreTuningConfig {
	def := DefaultTuningConfig()
	if c.MTU < 1200 || c.MTU > 1500 {
		c.MTU = def.MTU
	}
	if c.WGKeepaliveSec < 5 || c.WGKeepaliveSec > 120 {
		c.WGKeepaliveSec = def.WGKeepaliveSec
	}
	if c.WSSConns < 1 || c.WSSConns > 16 {
		c.WSSConns = def.WSSConns
	}
	if c.TxQueueSize < 512 || c.TxQueueSize > 16384 {
		c.TxQueueSize = def.TxQueueSize
	}
	if c.WSBufferKB < 32 || c.WSBufferKB > 512 {
		c.WSBufferKB = def.WSBufferKB
	}
	if c.DialTimeoutSec < 3 || c.DialTimeoutSec > 20 {
		c.DialTimeoutSec = def.DialTimeoutSec
	}
	if c.MaxLogMB < 1 || c.MaxLogMB > 50 {
		c.MaxLogMB = def.MaxLogMB
	}
	if c.DNSMode != "remote" {
		c.DNSMode = "local"
	}
	return c
}

var (
	tuningMu  sync.RWMutex
	tuningCfg = DefaultTuningConfig()
)

func SetTuningConfigJSON(raw string) error {
	var cfg CoreTuningConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return err
	}
	tuningMu.Lock()
	tuningCfg = cfg.normalized()
	tuningMu.Unlock()
	Logf("[cfg] 已更新核心参数: mtu=%d keepalive=%ds wss_conns=%d tx_queue=%d ws_buf=%dKB timeout=%ds log=%dMB fail_log=%v weak_net=%v",
		tuningCfg.MTU, tuningCfg.WGKeepaliveSec, tuningCfg.WSSConns,
		tuningCfg.TxQueueSize, tuningCfg.WSBufferKB, tuningCfg.DialTimeoutSec,
		tuningCfg.MaxLogMB, tuningCfg.LogTunnelFailures, tuningCfg.WeakNetBoost)
	return nil
}

func GetTuningConfig() CoreTuningConfig {
	tuningMu.RLock()
	defer tuningMu.RUnlock()
	return tuningCfg
}

func GetTuningConfigJSON() string {
	b, _ := json.Marshal(GetTuningConfig())
	return string(b)
}
