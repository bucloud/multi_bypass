package core

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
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
	ForcePureProxy
)

type NodeConfig struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	WGEndpoints   []string `json:"wg_endpoints"`
	WGPublicKey   string   `json:"wg_pubkey"`
	ClientPrivKey string   `json:"client_privkey"`
	ClientIP      string   `json:"client_ip"`
	H2Fallback    string   `json:"h2_fallback"`
	H2Insecure    bool     `json:"h2_insecure"`
	AuthToken     string   `json:"auth_token"`
	Priority      int      `json:"priority"`
	Weight        int      `json:"weight"`
	Penalty       int      `json:"penalty"`
}

type ChannelMode int

const (
	ModeWireGuard ChannelMode = iota
	ModeHTTP2Fallback
	ModeFailed
	ModePureProxy
)

func (c ChannelMode) String() string {
	switch c {
	case ModeWireGuard:
		return "WIRE_GUARD"
	case ModeHTTP2Fallback:
		return "HTTP2_FALLBACK"
	case ModePureProxy:
		return "PURE_PROXY"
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
	pureProxy      *PureProxyTunnel
	pureProto      PureProto
	fastMode       atomic.Int32
	fastWG         atomic.Pointer[WGTunnel]
	fastWSS        atomic.Pointer[WSSTunnel]
	fastPure       atomic.Pointer[PureProxyTunnel]
}

func NewTunnelManager(node NodeConfig, stats *TrafficStats, force ForceMode) *TunnelManager {
	tr := &http2.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
			raw, err := SmartDialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			c := cfg.Clone()
			if c.ServerName == "" {
				if h, _, e := net.SplitHostPort(addr); e == nil {
					c.ServerName = h
				}
			}
			tlsConn := tls.Client(raw, c)
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				_ = raw.Close()
				return nil, err
			}
			return tlsConn, nil
		},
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
		m.fastWG.Store(wg)
		m.fastMode.Store(int32(ModeWireGuard))
		m.activeEndpoint = m.aliveEndpoints[0]
		return nil
	}
	if m.activeMode == ModePureProxy {
		pt, err := StartPureProxy(m.node.H2Fallback, m.node.AuthToken, m.pureProto, m.node.H2Insecure, onRx)
		if err != nil {
			Logf("[mgr] StartPureProxy 失败: %v", err)
			return err
		}
		m.pureProxy = pt
		m.fastPure.Store(pt)
		m.fastMode.Store(int32(ModePureProxy))
		return nil
	}
	if m.activeMode == ModeHTTP2Fallback {
		wt, err := StartWSSTunnel(m.node.H2Fallback, m.node.AuthToken, m.node.H2Insecure, nil)
		if err != nil {
			Logf("[mgr] StartWSSTunnel 失败: %v", err)
			return err
		}
		wg, err := StartWGTunnel(m.node.ClientPrivKey, m.node.WGPublicKey, wt.LocalEndpoint(), onRx)
		if err != nil {
			wt.Close()
			Logf("[mgr] WG-over-WSS 启动失败: %v", err)
			return err
		}
		m.wssTunnel = wt
		m.wgTunnel = wg
		m.fastWSS.Store(wt)
		m.fastWG.Store(wg)
		m.fastMode.Store(int32(ModeHTTP2Fallback))
		m.activeEndpoint = m.node.H2Fallback
		return nil
	}
	return errors.New("无效的通道状态")
}

func (m *TunnelManager) Close() {
	m.mu.Lock()
	wg := m.wgTunnel
	wss := m.wssTunnel
	pure := m.pureProxy
	m.wgTunnel = nil
	m.wssTunnel = nil
	m.pureProxy = nil
	m.fastWG.Store(nil)
	m.fastWSS.Store(nil)
	m.fastPure.Store(nil)
	m.mu.Unlock()
	if wg != nil {
		wg.Close()
	}
	if wss != nil {
		wss.Close()
	}
	if pure != nil {
		pure.Close()
	}
}

func (m *TunnelManager) ConnectWithFallback(ctx context.Context) (ChannelMode, error) {
	if m.forceMode == ForcePureProxy {
		res, err := ProbeBestPureProtocol(ctx, m.node.H2Fallback, m.node.AuthToken, m.node.H2Insecure)
		if err != nil {
			m.activeMode = ModeFailed
			return ModeFailed, err
		}
		m.activeMode = ModePureProxy
		m.pureProto = res.Proto
		m.activeEndpoint = fmt.Sprintf("%s [%s]", m.node.H2Fallback, strings.ToUpper(string(res.Proto)))
		m.lastRttMs = res.RTTMs
		return ModePureProxy, nil
	}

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
	hasKeys := m.node.ClientPrivKey != "" && m.node.WGPublicKey != ""
	for _, ep := range m.node.WGEndpoints {
		go func(endpoint string) {
			if hasKeys {
				rtt, err := ProbeWGHandshake(probeCtx, m.node.ClientPrivKey, m.node.WGPublicKey, endpoint)
				if err != nil {
					Logf("[probe] WG 握手 %s 超时/不通: %v", endpoint, err)
					ch <- probeRes{}
					return
				}
				ch <- probeRes{ep: endpoint, rtt: rtt}
				return
			}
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
	raw := strings.TrimSpace(m.node.H2Fallback)
	if raw == "" {
		return errors.New("未配置兜底地址")
	}

	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("兜底地址格式错误: %w", err)
	}

	tlsCfg := buildFallbackTLSConfig(u, m.node.H2Insecure)
	wsURL := *u
	if wsURL.Scheme == "https" {
		wsURL.Scheme = "wss"
	} else if wsURL.Scheme == "http" {
		wsURL.Scheme = "ws"
	}
	wsURL.Path = "/tunnel"
	q := wsURL.Query()
	q.Set("target", "probe")
	q.Del("insecure")
	q.Del("skip_verify")
	wsURL.RawQuery = q.Encode()

	dialer := websocket.Dialer{
		NetDialContext:   SmartDialContext,
		HandshakeTimeout: 5 * time.Second,
		TLSClientConfig:  tlsCfg,
	}
	hdr := http.Header{"Authorization": []string{"Bearer " + m.node.AuthToken}}
	conn, wsResp, wsErr := dialer.DialContext(ctx, wsURL.String(), hdr)
	if wsErr == nil {
		_ = conn.Close()
		return nil
	}
	wsCode := 0
	if wsResp != nil {
		wsCode = wsResp.StatusCode
	}
	Logf("[probe] WSS 探测失败 (%s) http=%d: %v", wsURL.String(), wsCode, wsErr)
	wsHint := wsErr.Error()
	if strings.Contains(wsHint, "x509:") {
		wsHint = fmt.Sprintf("TLS证书校验失败(%v)，请在配置页开启「跳过兜底 TLS 证书校验」", wsErr)
	}

	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()

	hostPort := u.Host
	if !strings.Contains(hostPort, ":") {
		hostPort = net.JoinHostPort(u.Hostname(), "443")
	}
	h2Client := &http.Client{
		Transport: newH2Transport(tlsCfg, hostPort),
		Timeout:   8 * time.Second,
	}

	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: "1.1.1.1:443"},
		Host:   "1.1.1.1:443",
		Header: http.Header{
			"Proxy-Authorization": []string{"Bearer " + m.node.AuthToken},
		},
		Body: pr,
	}
	req = req.WithContext(ctx)

	resp, err := h2Client.Do(req)
	if err != nil {
		return fmt.Errorf("WSS失败(%s)且CONNECT失败(%v)", wsHint, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("WSS失败(%s)，CONNECT返回状态码 %d", wsHint, resp.StatusCode)
	}
	return nil
}

func (m *TunnelManager) ForwardPacket(pkt []byte) {
	if ChannelMode(m.fastMode.Load()) == ModePureProxy {
		if pure := m.fastPure.Load(); pure != nil {
			pure.PushPacket(pkt)
		}
		return
	}
	// WG-over-WSS 模式下同样必须先经过 WGTunnel 加密，再由本地 UDP 转发至 WSSTunnel
	if wg := m.fastWG.Load(); wg != nil {
		wg.SendPacket(pkt)
	}
}

func (m *TunnelManager) NeedsReconnect() bool {
	m.mu.RLock()
	mode := m.activeMode
	wg := m.wgTunnel
	wss := m.wssTunnel
	pure := m.pureProxy
	m.mu.RUnlock()

	if mode == ModePureProxy {
		return pure == nil || pure.IsClosed()
	}
	if mode == ModeHTTP2Fallback {
		return wss == nil || wss.IsClosed()
	}
	if mode == ModeWireGuard {
		if wg == nil {
			return true
		}
		// 若已有出站发包但连续 30 秒无回包，触发重连/切换
		if m.stats != nil && m.stats.txBytes.Load() > 4096 && wg.LastRxAgeSec() > 30 {
			return true
		}
	}
	return false
}

func (m *TunnelManager) Reconnect(ctx context.Context, onRx func([]byte)) (ChannelMode, error) {
	Logf("[mgr] 检测到通道异常，记惩罚 +20 并开始自动重连...")
	ApplyNodePenalty(m.node.ID, 20)
	m.Close()
	mode, err := m.ConnectWithFallback(ctx)
	if err != nil {
		ApplyNodePenalty(m.node.ID, 30)
		return mode, err
	}
	if err := m.StartRealTunnel(onRx); err != nil {
		ApplyNodePenalty(m.node.ID, 30)
		return ModeFailed, err
	}
	return mode, nil
}

var (
	penaltyMu  sync.RWMutex
	penaltyMap = map[string]int{}
)

func ApplyNodePenalty(nodeID string, delta int) int {
	if nodeID == "" {
		return 0
	}
	penaltyMu.Lock()
	defer penaltyMu.Unlock()
	v := penaltyMap[nodeID] + delta
	if v < 0 {
		v = 0
	}
	if v > 500 {
		v = 500
	}
	penaltyMap[nodeID] = v
	return v
}

func GetNodePenalty(nodeID string) int {
	penaltyMu.RLock()
	defer penaltyMu.RUnlock()
	return penaltyMap[nodeID]
}

func ResetNodePenalties() {
	penaltyMu.Lock()
	defer penaltyMu.Unlock()
	penaltyMap = map[string]int{}
}

func RankNodesJSON(nodesJSON string) string {
	var nodes []NodeConfig
	if err := json.Unmarshal([]byte(nodesJSON), &nodes); err != nil {
		return "[]"
	}
	for i := range nodes {
		if nodes[i].Priority <= 0 {
			nodes[i].Priority = 100
		}
		if nodes[i].Weight <= 0 {
			nodes[i].Weight = 100
		}
		nodes[i].Penalty += GetNodePenalty(nodes[i].ID)
	}
	sort.SliceStable(nodes, func(i, j int) bool {
		return (nodes[i].Priority*10 + nodes[i].Weight - nodes[i].Penalty) >
			(nodes[j].Priority*10 + nodes[j].Weight - nodes[j].Penalty)
	})
	b, _ := json.Marshal(nodes)
	return string(b)
}

