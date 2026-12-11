package core

import (
	"encoding/json"
	"sync"
)

// CoreTuningConfig 核心性能与缓冲参数，支持 UI 实时调整
type CoreTuningConfig struct {
	MTU            int `json:"mtu"`
	WGKeepaliveSec int `json:"wg_keepalive"`
	WSSConns       int `json:"wss_conns"`
	TxQueueSize    int `json:"tx_queue"`
	WSBufferKB     int `json:"ws_buf_kb"`
	DialTimeoutSec int `json:"dial_timeout_s"`
}

func DefaultTuningConfig() CoreTuningConfig {
	return CoreTuningConfig{
		MTU:            1380,
		WGKeepaliveSec: 25,
		WSSConns:       4,
		TxQueueSize:    4096,
		WSBufferKB:     128,
		DialTimeoutSec: 6,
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
	if c.WSSConns < 1 || c.WSSConns > 8 {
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
	Logf("[cfg] 已更新核心参数: mtu=%d keepalive=%ds wss_conns=%d tx_queue=%d ws_buf=%dKB timeout=%ds",
		tuningCfg.MTU, tuningCfg.WGKeepaliveSec, tuningCfg.WSSConns,
		tuningCfg.TxQueueSize, tuningCfg.WSBufferKB, tuningCfg.DialTimeoutSec)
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
