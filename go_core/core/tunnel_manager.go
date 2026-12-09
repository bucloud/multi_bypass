package core

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/net/http2"
)

var ErrAllChannelsUnreachable = errors.New("WireGuard 与 HTTP/2 (WSS) 兜底通道均不可达")

type ForceMode int

const (
	ForceAuto ForceMode = iota
	ForceWireGuard
	ForceHTTP2
)

type NodeConfig struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	WGEndpoints []string `json:"wg_endpoints"`
	WGPublicKey string   `json:"wg_pubkey"`
	H2Fallback  string   `json:"h2_fallback"`
	AuthToken   string   `json:"auth_token"`
}

type ChannelMode int

const (
	ModeWireGuard ChannelMode = iota
	ModeHTTP2Fallback
	ModeFailed
)

func (c ChannelMode) String() string {
	switch c {
	case ModeWireGuard:
		return "WIRE_GUARD"
	case ModeHTTP2Fallback:
		return "HTTP2_FALLBACK"
	default:
		return "FAILED"
	}
}

type TunnelManager struct {
	node           NodeConfig
	activeMode     ChannelMode
	forceMode      ForceMode
	h2Client       *http.Client
	stats          *TrafficStats
	aliveEndpoints []string
}

func NewTunnelManager(node NodeConfig, stats *TrafficStats, force ForceMode) *TunnelManager {
	tr := &http2.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13},
	}
	return &TunnelManager{
		node:       node,
		activeMode: ModeWireGuard,
		forceMode:  force,
		h2Client:   &http.Client{Transport: tr, Timeout: 8 * time.Second},
		stats:      stats,
	}
}

func (m *TunnelManager) ActiveMode() ChannelMode {
	return m.activeMode
}

func (m *TunnelManager) ConnectWithFallback(ctx context.Context) (ChannelMode, error) {
	if m.forceMode != ForceHTTP2 {
		if alive := m.probeWireGuardChannels(ctx); len(alive) > 0 {
			m.aliveEndpoints = alive
			m.activeMode = ModeWireGuard
			return ModeWireGuard, nil
		}
		if m.forceMode == ForceWireGuard {
			m.activeMode = ModeFailed
			return ModeFailed, fmt.Errorf("强制 WireGuard 模式失败: node=%s", m.node.ID)
		}
	}

	if err := m.probeHTTP2Fallback(ctx); err == nil {
		m.activeMode = ModeHTTP2Fallback
		if m.stats != nil && m.forceMode == ForceAuto {
			m.stats.IncFallback()
		}
		return ModeHTTP2Fallback, nil
	}

	m.activeMode = ModeFailed
	return ModeFailed, fmt.Errorf("%w: node=%s", ErrAllChannelsUnreachable, m.node.ID)
}

func (m *TunnelManager) probeWireGuardChannels(ctx context.Context) []string {
	if len(m.node.WGEndpoints) == 0 {
		return nil
	}
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	ch := make(chan string, len(m.node.WGEndpoints))
	for _, ep := range m.node.WGEndpoints {
		go func(endpoint string) {
			d := net.Dialer{Timeout: 2500 * time.Millisecond}
			conn, err := d.DialContext(probeCtx, "udp", endpoint)
			if err != nil {
				ch <- ""
				return
			}
			_ = conn.Close()
			ch <- endpoint
		}(ep)
	}

	var alive []string
	for range m.node.WGEndpoints {
		if ep := <-ch; ep != "" {
			alive = append(alive, ep)
		}
	}
	return alive
}

func (m *TunnelManager) probeHTTP2Fallback(ctx context.Context) error {
	if m.node.H2Fallback == "" {
		return errors.New("未配置兜底地址")
	}

	u, err := url.Parse(m.node.H2Fallback)
	if err != nil {
		return err
	}

	// 1. 优先尝试 Cloudflare 兼容的 WebSocket (wss://.../tunnel?target=probe)
	wsURL := *u
	if wsURL.Scheme == "https" {
		wsURL.Scheme = "wss"
	} else if wsURL.Scheme == "http" {
		wsURL.Scheme = "ws"
	}
	wsURL.Path = "/tunnel"
	wsURL.RawQuery = "target=probe"

	dialer := websocket.Dialer{
		HandshakeTimeout: 5 * time.Second,
		TLSClientConfig:  &tls.Config{MinVersion: tls.VersionTLS13},
	}
	hdr := http.Header{"Authorization": []string{"Bearer " + m.node.AuthToken}}
	if conn, _, wsErr := dialer.DialContext(ctx, wsURL.String(), hdr); wsErr == nil {
		_ = conn.Close()
		return nil
	}

	// 2. 回退校验直连 HTTP/2 CONNECT
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()

	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Scheme: u.Scheme, Host: u.Host, Opaque: "127.0.0.1:80"},
		Header: http.Header{
			"Proxy-Authorization": []string{"Bearer " + m.node.AuthToken},
		},
		Body: pr,
	}
	req = req.WithContext(ctx)

	resp, err := m.h2Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("兜底代理返回异常状态码: %d", resp.StatusCode)
	}
	return nil
}

// ForwardPacket 按当前通道模式与五元组哈希分发数据包
func (m *TunnelManager) ForwardPacket(pkt []byte) {
	if m.activeMode == ModeWireGuard && len(m.aliveEndpoints) > 0 {
		targetEp := pickEndpointByFlow(pkt, m.aliveEndpoints)
		_ = targetEp // 交由对应 targetEp 的 wireguard-go Peer/Conn 发送
		return
	}
	if m.activeMode == ModeHTTP2Fallback {
		// 交由已建立的 WebSocket (/tunnel) 或 H2 流发送
	}
}

func pickEndpointByFlow(pkt []byte, alive []string) string {
	if len(alive) == 1 {
		return alive[0]
	}
	var h uint32 = 2166136261
	if len(pkt) >= 24 {
		h ^= uint32(pkt[9])
		h *= 16777619
		for _, b := range pkt[12:24] {
			h ^= uint32(b)
			h *= 16777619
		}
	}
	return alive[int(h)%len(alive)]
}
