package core

import (
	"context"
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
)

var ErrAllChannelsUnreachable = errors.New("WireGuard 与 HTTP/2 (WSS) 兜底通道均不可达")

type ForceMode int

const (
	ForceAuto ForceMode = iota
	ForceWireGuard
	ForceHTTP2
	ForcePureProxy
	ForceKCP
	ForceUpstream
)

type NodeConfig struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	WGEndpoints   []string `json:"wg_endpoints"`
	KCPEndpoint   string   `json:"kcp_endpoint,omitempty"`
	UpstreamProxy string   `json:"upstream_proxy,omitempty"`
	WGPublicKey   string   `json:"wg_pubkey"`
	ClientPrivKey string   `json:"client_privkey"`
	ClientIP      string   `json:"client_ip"`
	ClientIPv6    string   `json:"client_ipv6"`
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
	kcpTunnel      *KCPTunnel
	useKCP         bool
	pureProxy      *PureProxyTunnel
	pureProto      PureProto
	fastMode       atomic.Int32
	fastWG         atomic.Pointer[WGTunnel]
	fastWSS        atomic.Pointer[WSSTunnel]
	fastPure       atomic.Pointer[PureProxyTunnel]
}

func NewTunnelManager(node NodeConfig, stats *TrafficStats, force ForceMode) *TunnelManager {
	return &TunnelManager{
		node:       node,
		activeMode: ModeWireGuard,
		lastRttMs:  -1,
		forceMode:  force,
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
	SetNodeFakeIPBypass(m.node)
	if m.activeMode == ModePureProxy && m.pureProto == PureProtoUpstream {
		pt, err := StartUpstreamProxyTunnel(m.node.UpstreamProxy, onRx)
		if err != nil {
			Logf("[mgr] StartUpstreamProxyTunnel 失败: %v", err)
			return err
		}
		m.pureProxy = pt
		m.fastPure.Store(pt)
		m.fastMode.Store(int32(ModePureProxy))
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
	if m.activeMode == ModeHTTP2Fallback && m.useKCP && strings.TrimSpace(m.node.KCPEndpoint) != "" {
		kt, err := StartKCPTunnel(context.Background(), m.node.KCPEndpoint, m.node.AuthToken)
		if err != nil {
			Logf("[mgr] StartKCPTunnel 失败，回退 WG-over-WSS: %v", err)
		} else {
			wg, wgErr := StartWGTunnel(m.node.ClientPrivKey, m.node.WGPublicKey, kt.LocalEndpoint(), onRx)
			if wgErr != nil {
				kt.Close()
				Logf("[mgr] WG-over-KCP 启动失败，回退 WG-over-WSS: %v", wgErr)
			} else {
				m.kcpTunnel = kt
				m.wgTunnel = wg
				m.fastWG.Store(wg)
				m.fastMode.Store(int32(ModeHTTP2Fallback))
				m.activeEndpoint = m.node.KCPEndpoint + " [KCP+FEC]"
				return nil
			}
		}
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
	kcpT := m.kcpTunnel
	pure := m.pureProxy
	m.wgTunnel = nil
	m.wssTunnel = nil
	m.kcpTunnel = nil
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
	fakeIPPool.Reset()
	if kcpT != nil {
		kcpT.Close()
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

	if m.forceMode == ForceWireGuard {
		if alive, rtt := m.probeWireGuardChannels(ctx); len(alive) > 0 {
			m.aliveEndpoints = alive
			m.activeEndpoint = alive[0]
			m.lastRttMs = rtt
			m.activeMode = ModeWireGuard
			Logf("[probe] 强制 WireGuard 选中端点: %v (rtt=%dms)", alive, rtt)
			return ModeWireGuard, nil
		}
		m.activeMode = ModeFailed
		return ModeFailed, fmt.Errorf("强制 WireGuard 模式失败: node=%s", m.node.ID)
	}

	if m.forceMode == ForceUpstream {
		if strings.TrimSpace(m.node.UpstreamProxy) == "" {
			m.activeMode = ModeFailed
			return ModeFailed, errors.New("上游代理模式失败: 未配置 upstream_proxy")
		}
		uCtx, uCancel := context.WithTimeout(ctx, 8*time.Second)
		defer uCancel()
		rtt, err := ProbeUpstreamProxy(uCtx, m.node.UpstreamProxy)
		if err != nil {
			Logf("[probe] 上游代理探测失败: %v", err)
			m.activeMode = ModeFailed
			return ModeFailed, fmt.Errorf("上游代理探测失败: %w", err)
		}
		m.activeMode = ModePureProxy
		m.pureProto = PureProtoUpstream
		m.activeEndpoint = m.node.UpstreamProxy + " [Tun2Proxy]"
		m.lastRttMs = rtt
		Logf("[probe] 上游代理模式就绪: %s (rtt=%dms)", m.node.UpstreamProxy, rtt)
		return ModePureProxy, nil
	}

	if m.forceMode == ForceKCP {
		if strings.TrimSpace(m.node.KCPEndpoint) == "" {
			m.activeMode = ModeFailed
			return ModeFailed, errors.New("强制 WG-over-KCP 失败: 节点未配置 kcp_endpoint")
		}
		kCtx, kCancel := context.WithTimeout(ctx, 8*time.Second)
		defer kCancel()
		rtt, err := ProbeKCP(kCtx, m.node)
		if err != nil {
			Logf("[probe] 强制 WG-over-KCP 失败: %v", err)
			m.activeMode = ModeFailed
			return ModeFailed, fmt.Errorf("强制 WG-over-KCP 失败: %w", err)
		}
		m.activeMode = ModeHTTP2Fallback
		m.useKCP = true
		m.activeEndpoint = m.node.KCPEndpoint + " [KCP+FEC]"
		m.lastRttMs = rtt
		Logf("[probe] 强制 WG-over-KCP 就绪: %s (rtt=%dms)", m.node.KCPEndpoint, rtt)
		return ModeHTTP2Fallback, nil
	}

	if m.forceMode == ForceHTTP2 {
		t0 := time.Now()
		if err := m.probeHTTP2Fallback(ctx); err == nil {
			m.activeMode = ModeHTTP2Fallback
			m.activeEndpoint = m.node.H2Fallback
			m.lastRttMs = time.Since(t0).Milliseconds()
			Logf("[probe] 强制 WG-over-WSS 就绪: %s (rtt=%dms)", m.node.H2Fallback, m.lastRttMs)
			return ModeHTTP2Fallback, nil
		} else {
			Logf("[probe] 强制 WG-over-WSS 失败: %v", err)
			m.activeMode = ModeFailed
			return ModeFailed, fmt.Errorf("强制 WG-over-WSS 失败: %w", err)
		}
	}

	// ForceAuto: 并发探测 WG、WG-over-WSS 与纯代理 (H3/H2/WSS)，综合延迟与协议完整性择优
	type cand struct {
		mode      ChannelMode
		rtt       int64
		score     int64
		alive     []string
		pureProto PureProto
		label     string
		useKCP    bool
	}
	var wgSync sync.WaitGroup
	var mu sync.Mutex
	var cands []cand
	var summary []string

	if len(m.node.WGEndpoints) > 0 {
		wgSync.Add(1)
		go func() {
			defer wgSync.Done()
			alive, rtt := m.probeWireGuardChannels(ctx)
			mu.Lock()
			defer mu.Unlock()
			if len(alive) > 0 {
				summary = append(summary, fmt.Sprintf("WG=%dms", rtt))
				cands = append(cands, cand{mode: ModeWireGuard, rtt: rtt, score: rtt, alive: alive, label: "WG"})
			} else {
				summary = append(summary, "WG=不可达")
			}
		}()
	}

	if strings.TrimSpace(m.node.KCPEndpoint) != "" {
		wgSync.Add(1)
		go func() {
			defer wgSync.Done()
			kCtx, kCancel := context.WithTimeout(ctx, 4*time.Second)
			defer kCancel()
			rtt, err := ProbeKCP(kCtx, m.node)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				summary = append(summary, fmt.Sprintf("WG-over-KCP=%dms", rtt))
				score := rtt + 15
				if GetTuningConfig().WeakNetBoost {
					score = rtt - 15
				}
				cands = append(cands, cand{mode: ModeHTTP2Fallback, rtt: rtt, score: score, label: "WG-over-KCP", useKCP: true})
			} else {
				summary = append(summary, "WG-over-KCP=不可达")
			}
		}()
	}

	if strings.TrimSpace(m.node.H2Fallback) != "" {
		wgSync.Add(1)
		go func() {
			defer wgSync.Done()
			t0 := time.Now()
			if err := m.probeHTTP2Fallback(ctx); err == nil {
				rtt := time.Since(t0).Milliseconds()
				mu.Lock()
				summary = append(summary, fmt.Sprintf("WG-over-WSS=%dms", rtt))
				cands = append(cands, cand{mode: ModeHTTP2Fallback, rtt: rtt, score: rtt + 25, label: "WG-over-WSS"})
				mu.Unlock()
			} else {
				Logf("[probe] 兜底通道失败: %v", err)
				mu.Lock()
				summary = append(summary, "WG-over-WSS=不可达")
				mu.Unlock()
			}
		}()

		if m.h2Client == nil {
			wgSync.Add(1)
			go func() {
				defer wgSync.Done()
				res, err := ProbeBestPureProtocol(ctx, m.node.H2Fallback, m.node.AuthToken, m.node.H2Insecure)
				mu.Lock()
				defer mu.Unlock()
				if err == nil {
					lbl := fmt.Sprintf("Pure(%s)", strings.ToUpper(string(res.Proto)))
					summary = append(summary, fmt.Sprintf("%s=%dms", lbl, res.RTTMs))
					bonus := int64(40)
					if GetTuningConfig().WeakNetBoost && res.Proto == PureProtoH3 {
						bonus = -10
					}
					cands = append(cands, cand{mode: ModePureProxy, rtt: res.RTTMs, score: res.RTTMs + bonus, pureProto: res.Proto, label: lbl})
				} else {
					summary = append(summary, "Pure=不可达")
				}
			}()
		}
	}

	wgSync.Wait()
	if len(cands) > 0 {
		sort.SliceStable(cands, func(i, j int) bool {
			return cands[i].score < cands[j].score
		})
		best := cands[0]
		Logf("[auto] 并发优选结果: %s -> 选中 %s (rtt=%dms, score=%d)", strings.Join(summary, " | "), best.label, best.rtt, best.score)
		m.activeMode = best.mode
		m.lastRttMs = best.rtt
		switch best.mode {
		case ModeWireGuard:
			m.aliveEndpoints = best.alive
			m.activeEndpoint = best.alive[0]
		case ModeHTTP2Fallback:
			m.useKCP = best.useKCP
			if best.useKCP {
				m.activeEndpoint = m.node.KCPEndpoint + " [KCP+FEC]"
			} else {
				m.activeEndpoint = m.node.H2Fallback
			}
			if m.stats != nil && len(m.node.WGEndpoints) > 0 {
				m.stats.IncFallback()
			}
		case ModePureProxy:
			m.pureProto = best.pureProto
			m.activeEndpoint = fmt.Sprintf("%s [%s]", m.node.H2Fallback, strings.ToUpper(string(best.pureProto)))
			if m.stats != nil && len(m.node.WGEndpoints) > 0 {
				m.stats.IncFallback()
			}
		}
		return best.mode, nil
	}

	m.activeMode = ModeFailed
	return ModeFailed, fmt.Errorf("%w: node=%s", ErrAllChannelsUnreachable, m.node.ID)
}

// ResolveAndDedupeWGEndpoints 将 WireGuard 端点中的域名解析为 ip:port 并规范化去重
func ResolveAndDedupeWGEndpoints(ctx context.Context, endpoints []string) []string {
	if len(endpoints) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(endpoints)*2)
	out := make([]string, 0, len(endpoints)*2)
	addEp := func(ep string) {
		if _, ok := seen[ep]; !ok {
			seen[ep] = struct{}{}
			out = append(out, ep)
		}
	}

	for _, raw := range endpoints {
		ep := strings.TrimSpace(raw)
		if ep == "" {
			continue
		}
		host, port, err := net.SplitHostPort(ep)
		if err != nil {
			addEp(ep)
			continue
		}
		if ip := net.ParseIP(host); ip != nil {
			addEp(net.JoinHostPort(ip.String(), port))
			continue
		}
		ips, rErr := ResolveHostMulti(ctx, host)
		if rErr != nil || len(ips) == 0 {
			Logf("[probe] WG 域名端点解析失败 %s: %v", ep, rErr)
			addEp(ep)
			continue
		}
		resolvedCount := 0
		for _, ipStr := range ips {
			if ip := net.ParseIP(strings.TrimSpace(ipStr)); ip != nil {
				addEp(net.JoinHostPort(ip.String(), port))
				resolvedCount++
			}
		}
		if resolvedCount == 0 {
			addEp(ep)
		}
	}
	return out
}

func (m *TunnelManager) probeWireGuardChannels(ctx context.Context) ([]string, int64) {
	if len(m.node.WGEndpoints) == 0 {
		return nil, -1
	}
	dialTimeout := time.Duration(GetTuningConfig().DialTimeoutSec) * time.Second
	if dialTimeout <= 0 {
		dialTimeout = 6 * time.Second
	}
	probeCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()

	endpoints := ResolveAndDedupeWGEndpoints(probeCtx, m.node.WGEndpoints)
	if len(endpoints) == 0 {
		return nil, -1
	}

	type probeRes struct {
		ep  string
		rtt int64
	}
	ch := make(chan probeRes, len(endpoints))
	hasKeys := m.node.ClientPrivKey != "" && m.node.WGPublicKey != ""
	allowV6 := HasIPv6Connectivity()
	for _, ep := range endpoints {
		go func(endpoint string) {
			if !allowV6 {
				if h, _, e := net.SplitHostPort(endpoint); e == nil {
					if ip := net.ParseIP(h); ip != nil && ip.To4() == nil {
						ch <- probeRes{}
						return
					}
				}
			}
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
			d := net.Dialer{Timeout: dialTimeout}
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
	var v4Min int64 = -1
	var v6Min int64 = -1
	for range endpoints {
		r := <-ch
		if r.ep == "" {
			continue
		}
		host, _, err := net.SplitHostPort(r.ep)
		if err == nil {
			if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
				if v6Min < 0 || r.rtt < v6Min {
					v6Min = r.rtt
				}
				v6Alive = append(v6Alive, r.ep)
				continue
			}
		}
		if v4Min < 0 || r.rtt < v4Min {
			v4Min = r.rtt
		}
		v4Alive = append(v4Alive, r.ep)
	}

	if len(v6Alive) > 0 && (len(v4Alive) == 0 || v6Min <= v4Min+15) {
		return v6Alive, v6Min
	}
	if len(v4Alive) > 0 {
		return v4Alive, v4Min
	}
	return v6Alive, v6Min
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

	dialTimeout := time.Duration(GetTuningConfig().DialTimeoutSec) * time.Second
	if dialTimeout <= 0 {
		dialTimeout = 6 * time.Second
	}
	dialer := websocket.Dialer{
		NetDialContext:   SmartDialContext,
		HandshakeTimeout: dialTimeout,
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

	hostPort := u.Host
	if u.Port() == "" {
		hostPort = net.JoinHostPort(u.Hostname(), "443")
	}
	if h := u.Hostname(); h != "" {
		tlsCfg.ServerName = h
	}
	h2Client := m.h2Client
	reqURL := &url.URL{Scheme: u.Scheme, Host: u.Host, Opaque: "1.1.1.1:443"}
	reqHost := ""
	var reqBody io.ReadCloser
	reqHdr := http.Header{
		"Proxy-Authorization": []string{"Bearer " + m.node.AuthToken},
	}
	if h2Client == nil || tlsCfg.InsecureSkipVerify {
		h2Client = &http.Client{
			Transport: newH2Transport(tlsCfg, hostPort),
			Timeout:   dialTimeout,
		}
		reqURL = &url.URL{Scheme: "https", Host: hostPort}
		reqHost = "1.1.1.1:443"
		reqHdr.Set("X-Pure-Probe", "1")
	} else {
		pr, pw := io.Pipe()
		defer pr.Close()
		defer pw.Close()
		reqBody = pr
	}

	req := &http.Request{
		Method: http.MethodConnect,
		URL:    reqURL,
		Host:   reqHost,
		Header: reqHdr,
		Body:   reqBody,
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
		// 仅当最近 15 秒有活跃出站发包且超过 35 秒无任何回包时，才判定为黑洞断线（避免空闲误杀）
		if m.stats != nil && m.stats.txBytes.Load() > 4096 && wg.LastTxAgeSec() < 15 && wg.LastRxAgeSec() > 35 {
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

