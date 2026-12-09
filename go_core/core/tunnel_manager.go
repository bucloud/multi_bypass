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
	"sync"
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
	mu             sync.RWMutex
	node           NodeConfig
	activeMode     ChannelMode
	activeEndpoint string
	lastRttMs      int64
	forceMode      ForceMode
	h2Client       *http.Client
	stats          *TrafficStats
	aliveEndpoints []string
	wgTunnel       *WGTunnel
	wssTunnel      *WSSTunnel
}

func NewTunnelManager(node NodeConfig, stats *TrafficStats, force ForceMode) *TunnelManager {
	tr := &http2.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13},
	}
	return &TunnelManager{
		node:       node,
		activeMode: ModeWireGuard,
		lastRttMs:  -1,
		forceMode:  force,
		h2Client:   &http.Client{Transport: tr, Timeout: 8 * time.Second},
		stats:      stats,
	}
}

func (m *TunnelManager) ActiveMode() ChannelMode {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.activeMode
}
func (m *TunnelManager) NodeID() string   { return m.node.ID }
func (m *TunnelManager) NodeName() string { return m.node.Name }
func (m *TunnelManager) ActiveEndpoint() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.activeEndpoint
}
func (m *TunnelManager) ClientIP() string { return m.node.ClientIP }
func (m *TunnelManager) LastRttMs() int64 {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.lastRttMs
}

func (m *TunnelManager) StartRealTunnel(onRx func([]byte)) error {
	if m.activeMode == ModeWireGuard {
		if len(m.aliveEndpoints) == 0 {
			return errors.New("没有可用的 WireGuard 端点")
		}
		wg, err := StartWGTunnel(m.node.ClientPrivKey, m.node.WGPublicKey, m.aliveEndpoints[0], onRx)
		if err != nil {
			Logf("[mgr] StartWGTunnel 失败: %v", err)
			return err
		}
		m.wgTunnel = wg
		m.activeEndpoint = m.aliveEndpoints[0]
		return nil
	}
	if m.activeMode == ModeHTTP2Fallback {
		wt, err := StartWSSTunnel(m.node.H2Fallback, m.node.AuthToken, onRx)
		if err != nil {
			Logf("[mgr] StartWSSTunnel 失败: %v", err)
			return err
		}
		m.wssTunnel = wt
		m.activeEndpoint = m.node.H2Fallback
		return nil
	}
	return errors.New("无效的通道状态")
}

func (m *TunnelManager) Close() {
	m.mu.Lock()
	wg := m.wgTunnel
	wss := m.wssTunnel
	m.wgTunnel = nil
	m.wssTunnel = nil
	m.mu.Unlock()
	if wg != nil {
		wg.Close()
	}
	if wss != nil {
		wss.Close()
	}
}

func (m *TunnelManager) ConnectWithFallback(ctx context.Context) (ChannelMode, error) {
	if m.forceMode != ForceHTTP2 {
		if alive, rtt := m.probeWireGuardChannels(ctx); len(alive) > 0 {
			m.aliveEndpoints = alive
			m.activeEndpoint = alive[0]
			m.lastRttMs = rtt
			m.activeMode = ModeWireGuard
			Logf("[probe] 选中 WireGuard 端点: %v (rtt=%dms)", alive, rtt)
			return ModeWireGuard, nil
		}
		if m.forceMode == ForceWireGuard {
			m.activeMode = ModeFailed
			return ModeFailed, fmt.Errorf("强制 WireGuard 模式失败: node=%s", m.node.ID)
		}
	}

	t0 := time.Now()
	if err := m.probeHTTP2Fallback(ctx); err == nil {
		m.activeMode = ModeHTTP2Fallback
		m.activeEndpoint = m.node.H2Fallback
		m.lastRttMs = time.Since(t0).Milliseconds()
		if m.stats != nil && m.forceMode == ForceAuto {
			m.stats.IncFallback()
		}
		Logf("[probe] 切换至兜底通道: %s (rtt=%dms)", m.node.H2Fallback, m.lastRttMs)
		return ModeHTTP2Fallback, nil
	} else {
		Logf("[probe] 兜底通道失败: %v", err)
	}

	m.activeMode = ModeFailed
	return ModeFailed, fmt.Errorf("%w: node=%s", ErrAllChannelsUnreachable, m.node.ID)
}

func (m *TunnelManager) probeWireGuardChannels(ctx context.Context) ([]string, int64) {
	if len(m.node.WGEndpoints) == 0 {
		return nil, -1
	}
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	type probeRes struct {
		ep  string
		rtt int64
	}
	ch := make(chan probeRes, len(m.node.WGEndpoints))
	for _, ep := range m.node.WGEndpoints {
		go func(endpoint string) {
			t0 := time.Now()
			d := net.Dialer{Timeout: 2500 * time.Millisecond}
			conn, err := d.DialContext(probeCtx, "udp", endpoint)
			if err != nil {
				Logf("[probe] WG %s 不通: %v", endpoint, err)
				ch <- probeRes{}
				return
			}
			_ = conn.Close()
			ch <- probeRes{ep: endpoint, rtt: time.Since(t0).Milliseconds()}
		}(ep)
	}

	var v6Alive, v4Alive []string
	var minRtt int64 = -1
	for range m.node.WGEndpoints {
		r := <-ch
		if r.ep == "" {
			continue
		}
		if minRtt < 0 || r.rtt < minRtt {
			minRtt = r.rtt
		}
		host, _, err := net.SplitHostPort(r.ep)
		if err == nil {
			if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
				v6Alive = append(v6Alive, r.ep)
				continue
			}
		}
		v4Alive = append(v4Alive, r.ep)
	}

	if len(v6Alive) > 0 {
		return v6Alive, minRtt
	}
	return v4Alive, minRtt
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
	m.mu.RLock()
	mode := m.activeMode
	wg := m.wgTunnel
	wss := m.wssTunnel
	m.mu.RUnlock()
	if mode == ModeWireGuard && wg != nil {
		wg.SendPacket(pkt)
		return
	}
	if mode == ModeHTTP2Fallback && wss != nil {
		wss.SendPacket(pkt)
	}
}
