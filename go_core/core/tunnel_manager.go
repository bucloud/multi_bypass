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
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	WGEndpoints   []string `json:"wg_endpoints"`
	WGPublicKey   string   `json:"wg_pubkey"`
	ClientPrivKey string   `json:"client_privkey"`
	ClientIP      string   `json:"client_ip"`
	H2Fallback    string   `json:"h2_fallback"`
	AuthToken     string   `json:"auth_token"`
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
	wgTunnel       *WGTunnel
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

func (m *TunnelManager) StartRealTunnel(onRx func([]byte)) error {
	if m.activeMode == ModeWireGuard && len(m.aliveEndpoints) > 0 && m.node.ClientPrivKey != "" {
		wg, err := StartWGTunnel(m.node.ClientPrivKey, m.node.WGPublicKey, m.aliveEndpoints[0], onRx)
		if err != nil {
			return err
		}
		m.wgTunnel = wg
	}
	return nil
}

func (m *TunnelManager) Close() {
	if m.wgTunnel != nil {
		m.wgTunnel.Close()
		m.wgTunnel = nil
	}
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

	var v6Alive, v4Alive []string
	for range m.node.WGEndpoints {
		ep := <-ch
		if ep == "" {
			continue
		}
		host, _, err := net.SplitHostPort(ep)
		if err == nil {
			if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
				v6Alive = append(v6Alive, ep)
				continue
			}
		}
		v4Alive = append(v4Alive, ep)
	}

	// 只要当前环境任意 IPv6 通道可用，就完全不走 IPv4
	if len(v6Alive) > 0 {
		return v6Alive
	}
	return v4Alive
}

func (m *TunnelManager) probeHTTP2Fallback(ctx context.Context) error {
	if m.node.H2Fallback == "" {
		return errors.New("未配置兜底地址")
	}

	u, err := url.Parse(m.node.H2Fallback)
	if err != nil {
		return err
	}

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

func (m *TunnelManager) ForwardPacket(pkt []byte) {
	if m.activeMode == ModeWireGuard && m.wgTunnel != nil {
		m.wgTunnel.SendPacket(pkt)
		return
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