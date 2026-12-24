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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

type PureProto string

const (
	PureProtoWSS PureProto = "wss"
	PureProtoH2  PureProto = "h2"
	PureProtoH3  PureProto = "h3"
)

type PureProbeResult struct {
	Proto PureProto
	RTTMs int64
}

func pureProtoScore(proto PureProto, rttMs int64) int64 {
	weak := GetTuningConfig().WeakNetBoost
	switch proto {
	case PureProtoH3:
		if weak {
			// 开启弱网增强时大幅优待无队头阻塞的 QUIC/HTTP3，避免因首包握手慢 20~200ms 而总被 H2 挤掉
			return rttMs - 300
		}
		return rttMs
	case PureProtoH2:
		return rttMs + 10
	default:
		return rttMs + 35
	}
}

// ProbeBestPureProtocol 并发探测 fallback 服务器的 H3 / H2 / WSS 三种纯代理协议，以实际探测结果（综合多路复用与延迟）为准
func ProbeBestPureProtocol(ctx context.Context, fallbackURL, authToken string, insecureTLS bool) (PureProbeResult, error) {
	u, err := url.Parse(strings.TrimSpace(fallbackURL))
	if err != nil {
		return PureProbeResult{}, fmt.Errorf("兜底地址格式错误: %w", err)
	}
	hostPort := u.Host
	if u.Port() == "" {
		hostPort = net.JoinHostPort(u.Hostname(), "443")
	}
	baseTLS := buildFallbackTLSConfig(u, insecureTLS)
	if h := u.Hostname(); h != "" {
		baseTLS.ServerName = h
	}

	timeout := time.Duration(GetTuningConfig().DialTimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	pCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	type probeOutcome struct {
		proto PureProto
		rtt   int64
		score int64
		err   error
	}
	ch := make(chan probeOutcome, 3)

	// 1. 探测 WSS
	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- probeOutcome{proto: PureProtoWSS, err: fmt.Errorf("panic: %v", r)}
			}
		}()
		t0 := time.Now()
		wsURL := *u
		wsURL.Scheme = "wss"
		wsURL.Path = "/tunnel"
		q := wsURL.Query()
		q.Set("target", "probe")
		q.Del("insecure")
		q.Del("skip_verify")
		wsURL.RawQuery = q.Encode()

		bufBytes := GetTuningConfig().WSBufferKB * 1024
		wsTLS := baseTLS.Clone()
		wsTLS.NextProtos = []string{"http/1.1"}
		dialer := websocket.Dialer{
			NetDialContext:   SmartDialContext,
			HandshakeTimeout: timeout,
			ReadBufferSize:   bufBytes,
			WriteBufferSize:  bufBytes,
			TLSClientConfig:  wsTLS,
		}
		hdr := http.Header{"Authorization": []string{"Bearer " + authToken}}
		c, _, wErr := dialer.DialContext(pCtx, wsURL.String(), hdr)
		if wErr != nil {
			ch <- probeOutcome{proto: PureProtoWSS, err: wErr}
			return
		}
		_ = c.Close()
		rtt := time.Since(t0).Milliseconds()
		ch <- probeOutcome{proto: PureProtoWSS, rtt: rtt, score: pureProtoScore(PureProtoWSS, rtt)}
	}()

	// 2. 探测 HTTP/2 CONNECT
	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- probeOutcome{proto: PureProtoH2, err: fmt.Errorf("panic: %v", r)}
			}
		}()
		t0 := time.Now()
		tr := newH2Transport(baseTLS, hostPort)
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: timeout}
		req := &http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Scheme: "https", Host: hostPort},
			Host:   "1.1.1.1:443",
			Header: http.Header{
				"Proxy-Authorization": []string{"Bearer " + authToken},
				"X-Pure-Probe":        []string{"1"},
			},
		}
		req = req.WithContext(pCtx)
		resp, hErr := client.Do(req)
		if hErr != nil {
			ch <- probeOutcome{proto: PureProtoH2, err: hErr}
			return
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			ch <- probeOutcome{proto: PureProtoH2, err: fmt.Errorf("HTTP %d", resp.StatusCode)}
			return
		}
		rtt := time.Since(t0).Milliseconds()
		ch <- probeOutcome{proto: PureProtoH2, rtt: rtt, score: pureProtoScore(PureProtoH2, rtt)}
	}()

	// 3. 探测 HTTP/3 (QUIC) CONNECT
	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- probeOutcome{proto: PureProtoH3, err: fmt.Errorf("panic: %v", r)}
			}
		}()
		t0 := time.Now()
		rt := newH3Transport(baseTLS, hostPort)
		defer rt.Close()
		client := &http.Client{Transport: rt, Timeout: timeout}
		req := &http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Scheme: "https", Host: hostPort},
			Host:   "1.1.1.1:443",
			Header: http.Header{
				"Proxy-Authorization": []string{"Bearer " + authToken},
				"X-Pure-Probe":        []string{"1"},
			},
		}
		req = req.WithContext(pCtx)
		resp, qErr := client.Do(req)
		if qErr != nil {
			ch <- probeOutcome{proto: PureProtoH3, err: qErr}
			return
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			ch <- probeOutcome{proto: PureProtoH3, err: fmt.Errorf("HTTP %d", resp.StatusCode)}
			return
		}
		rtt := time.Since(t0).Milliseconds()
		ch <- probeOutcome{proto: PureProtoH3, rtt: rtt, score: pureProtoScore(PureProtoH3, rtt)}
	}()

	var best *probeOutcome
	var errs []string
	summary := make([]string, 0, 3)
	for i := 0; i < 3; i++ {
		r := <-ch
		if r.err == nil {
			summary = append(summary, fmt.Sprintf("%s=%dms", r.proto, r.rtt))
			if best == nil || r.score < best.score {
				copyR := r
				best = &copyR
			}
		} else {
			summary = append(summary, fmt.Sprintf("%s=失败(%v)", r.proto, r.err))
			errs = append(errs, fmt.Sprintf("%s: %v", r.proto, r.err))
		}
	}

	if best == nil {
		Logf("[pure] 协议探测全军覆没: %s", strings.Join(summary, " | "))
		return PureProbeResult{}, errors.New("纯代理 H3/H2/WSS 均不可达: " + strings.Join(errs, "; "))
	}
	Logf("[pure] 协议探测: %s -> 选用 %s (%dms)", strings.Join(summary, " | "), strings.ToUpper(string(best.proto)), best.rtt)
	return PureProbeResult{Proto: best.proto, RTTMs: best.rtt}, nil
}

func hashTargetIdx(target string, n int) int {
	if n <= 1 {
		return 0
	}
	var h uint32 = 2166136261
	for i := 0; i < len(target); i++ {
		h ^= uint32(target[i])
		h *= 16777619
	}
	return int(h % uint32(n))
}

func newH2Transport(tlsCfg *tls.Config, proxyHostPort string) *http2.Transport {
	return newH2TransportPinned(tlsCfg, proxyHostPort, "")
}

func newH2TransportPinned(tlsCfg *tls.Config, proxyHostPort, preferredIP string) *http2.Transport {
	var h2TLS *tls.Config
	if tlsCfg != nil {
		h2TLS = tlsCfg.Clone()
	} else {
		h2TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	h2TLS.NextProtos = []string{"h2"}
	return &http2.Transport{
		TLSClientConfig: h2TLS,
		ReadIdleTimeout: 20 * time.Second,
		PingTimeout:     10 * time.Second,
		DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
			dialAddr := proxyHostPort
			if dialAddr == "" {
				dialAddr = addr
			}
			raw, err := SmartDialContextPinned(ctx, network, dialAddr, preferredIP)
			if err != nil {
				return nil, err
			}
			var c *tls.Config
			if cfg != nil {
				c = cfg.Clone()
			} else if h2TLS != nil {
				c = h2TLS.Clone()
			} else {
				c = &tls.Config{MinVersion: tls.VersionTLS12}
			}
			c.NextProtos = []string{"h2"}
			if h, _, e := net.SplitHostPort(dialAddr); e == nil && h != "" {
				c.ServerName = h
			}
			tlsConn := tls.Client(raw, c)
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				_ = raw.Close()
				return nil, err
			}
			return tlsConn, nil
		},
	}
}

func newH3Transport(tlsCfg *tls.Config, proxyHostPort string) *http3.RoundTripper {
	return newH3TransportPinned(tlsCfg, proxyHostPort, "")
}

func newH3TransportPinned(tlsCfg *tls.Config, proxyHostPort, preferredIP string) *http3.RoundTripper {
	var h3TLS *tls.Config
	if tlsCfg != nil {
		h3TLS = tlsCfg.Clone()
	} else {
		h3TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	h3TLS.NextProtos = []string{http3.NextProtoH3}
	return &http3.RoundTripper{
		TLSClientConfig: h3TLS,
		QUICConfig: &quic.Config{
			KeepAlivePeriod: 15 * time.Second,
			MaxIdleTimeout:  45 * time.Second,
		},
		Dial: func(ctx context.Context, addr string, cfg *tls.Config, quicCfg *quic.Config) (quic.EarlyConnection, error) {
			dialAddr := proxyHostPort
			if dialAddr == "" {
				dialAddr = addr
			}
			var c *tls.Config
			if cfg != nil {
				c = cfg.Clone()
			} else if h3TLS != nil {
				c = h3TLS.Clone()
			} else {
				c = &tls.Config{MinVersion: tls.VersionTLS12}
			}
			if h, _, e := net.SplitHostPort(dialAddr); e == nil && h != "" {
				c.ServerName = h
			}
			if preferredIP != "" {
				if _, port, e := net.SplitHostPort(dialAddr); e == nil {
					if conn, qErr := SmartDialHTTP3(ctx, net.JoinHostPort(preferredIP, port), c, quicCfg); qErr == nil {
						return conn, nil
					}
				}
			}
			return SmartDialHTTP3(ctx, dialAddr, c, quicCfg)
		},
	}
}

// PureProxyTunnel 基于 gVisor 用户态协议栈的无 WG 纯套转代理（支持 H3 / H2 / WSS）
type PureProxyTunnel struct {
	proto      PureProto
	baseURL    *url.URL
	hostPort   string
	authToken  string
	tlsCfg     *tls.Config
	h2Tr       *http2.Transport
	h3Tr       *http3.RoundTripper
	h2Pool     []*http2.Transport
	h3Pool     []*http3.RoundTripper
	ips        []string
	ep         *channel.Endpoint
	stack      *stack.Stack
	ctx        context.Context
	cancel     context.CancelFunc
	once       sync.Once
	closed     atomic.Bool
	upstreamURL string
	lastRxUnix atomic.Int64
}

func StartPureProxy(fallbackURL, authToken string, proto PureProto, insecureTLS bool, onRx func([]byte)) (*PureProxyTunnel, error) {
	u, err := url.Parse(strings.TrimSpace(fallbackURL))
	if err != nil {
		return nil, err
	}
	hostPort := u.Host
	if u.Port() == "" {
		hostPort = net.JoinHostPort(u.Hostname(), "443")
	}
	tlsCfg := buildFallbackTLSConfig(u, insecureTLS)
	if h := u.Hostname(); h != "" {
		tlsCfg.ServerName = h
	}
	cfg := GetTuningConfig()
	mtu := cfg.MTU
	if mtu < 1200 {
		mtu = 1380
	}

	ctx, cancel := context.WithCancel(context.Background())
	ep := channel.New(1024, uint32(mtu), "")
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	if tcpipErr := s.CreateNIC(1, ep); tcpipErr != nil {
		cancel()
		return nil, fmt.Errorf("创建虚拟网卡失败: %v", tcpipErr)
	}
	_ = s.SetPromiscuousMode(1, true)
	_ = s.SetSpoofing(1, true)
	sackOpt := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sackOpt)
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: 1},
		{Destination: header.IPv6EmptySubnet, NIC: 1},
	})

	pt := &PureProxyTunnel{
		proto:     proto,
		baseURL:   u,
		hostPort:  hostPort,
		authToken: authToken,
		tlsCfg:    tlsCfg,
		ep:        ep,
		stack:     s,
		ctx:       ctx,
		cancel:    cancel,
	}
	var resolvedIPs []string
	if h := u.Hostname(); h != "" && net.ParseIP(h) == nil {
		rCtx, rCancel := context.WithTimeout(ctx, 3*time.Second)
		if ips, rErr := ResolveHostMulti(rCtx, h); rErr == nil && len(ips) > 0 {
			if len(ips) > 4 {
				ips = ips[:4]
			}
			resolvedIPs = ips
		}
		rCancel()
	}
	pt.ips = resolvedIPs
	if proto == PureProtoH2 {
		if len(resolvedIPs) > 1 {
			for _, ip := range resolvedIPs {
				pt.h2Pool = append(pt.h2Pool, newH2TransportPinned(tlsCfg, hostPort, ip))
			}
			pt.h2Tr = pt.h2Pool[0]
		} else {
			pt.h2Tr = newH2Transport(tlsCfg, hostPort)
		}
	} else if proto == PureProtoH3 {
		if len(resolvedIPs) > 1 {
			for _, ip := range resolvedIPs {
				pt.h3Pool = append(pt.h3Pool, newH3TransportPinned(tlsCfg, hostPort, ip))
			}
			pt.h3Tr = pt.h3Pool[0]
		} else {
			pt.h3Tr = newH3Transport(tlsCfg, hostPort)
		}
	}
	pt.lastRxUnix.Store(time.Now().Unix())

	tcpFwd := tcp.NewForwarder(s, 0, 2048, func(r *tcp.ForwarderRequest) {
		defer func() {
			if rec := recover(); rec != nil {
				Logf("[pure] tcpFwd panic recovered: %v", rec)
			}
		}()
		id := r.ID()
		var wq waiter.Queue
		tcpEP, fErr := r.CreateEndpoint(&wq)
		if fErr != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)
		target := net.JoinHostPort(id.LocalAddress.String(), strconv.Itoa(int(id.LocalPort)))
		clientConn := gonet.NewTCPConn(&wq, tcpEP)
		if clientConn == nil {
			return
		}
		go pt.bridgeTCPConn(clientConn, target)
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	// 从 gVisor 读取回包写回手机 TUN
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				Logf("[pure] ReadContext panic recovered: %v", rec)
			}
		}()
		for {
			pkt := ep.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			if v != nil {
				raw := v.AsSlice()
				if len(raw) > 0 && onRx != nil {
					cp := make([]byte, len(raw))
					copy(cp, raw)
					pt.lastRxUnix.Store(time.Now().Unix())
					onRx(cp)
				}
				v.Release()
			}
			pkt.DecRef()
		}
	}()

	Logf("[pure] 纯代理隧道已启动 proto=%s server=%s mtu=%d", strings.ToUpper(string(proto)), u.Host, mtu)
	return pt, nil
}

func (p *PureProxyTunnel) PushPacket(pkt []byte) {
	if p == nil || p.closed.Load() || len(pkt) < 20 {
		return
	}
	defer func() {
		if rec := recover(); rec != nil {
			Logf("[pure] PushPacket panic recovered: %v", rec)
		}
	}()
	var netProto tcpip.NetworkProtocolNumber
	switch pkt[0] >> 4 {
	case 4:
		netProto = header.IPv4ProtocolNumber
	case 6:
		netProto = header.IPv6ProtocolNumber
	default:
		return
	}
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(cp),
	})
	defer pb.DecRef()
	p.ep.InjectInbound(netProto, pb)
}

func (p *PureProxyTunnel) bridgeTCPConn(local net.Conn, target string) {
	defer func() {
		if rec := recover(); rec != nil {
			Logf("[pure] bridgeTCPConn panic recovered (%s): %v", target, rec)
		}
		_ = local.Close()
	}()

	target = ResolveFakeIPTarget(target)

	switch p.proto {
	case PureProtoUpstream:
		p.bridgeViaUpstream(local, target)
	case PureProtoWSS:
		p.bridgeViaWSS(local, target)
	case PureProtoH3:
		p.bridgeViaHTTPConnect(local, target, true)
	default:
		p.bridgeViaHTTPConnect(local, target, false)
	}
}

func (p *PureProxyTunnel) bridgeViaWSS(local net.Conn, target string) {
	wsURL := *p.baseURL
	wsURL.Scheme = "wss"
	wsURL.Path = "/tunnel"
	q := wsURL.Query()
	q.Set("target", target)
	q.Del("insecure")
	q.Del("skip_verify")
	wsURL.RawQuery = q.Encode()

	cfg := GetTuningConfig()
	bufBytes := cfg.WSBufferKB * 1024
	wsTLS := p.tlsCfg.Clone()
	wsTLS.NextProtos = []string{"http/1.1"}
	prefIP := ""
	if len(p.ips) > 0 {
		prefIP = p.ips[hashTargetIdx(target, len(p.ips))]
	}
	dialer := websocket.Dialer{
		NetDialContext: func(dCtx context.Context, network, addr string) (net.Conn, error) {
			return SmartDialContextPinned(dCtx, network, addr, prefIP)
		},
		HandshakeTimeout: time.Duration(cfg.DialTimeoutSec) * time.Second,
		ReadBufferSize:   bufBytes,
		WriteBufferSize:  bufBytes,
		TLSClientConfig:  wsTLS,
	}
	hdr := http.Header{"Authorization": []string{"Bearer " + p.authToken}}
	ws, _, err := dialer.DialContext(p.ctx, wsURL.String(), hdr)
	if err != nil {
		if GetTuningConfig().LogTunnelFailures {
			Logf("[tunnel-err] [pure-wss] %s 失败: %v", target, err)
		}
		return
	}
	defer ws.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer ws.Close()
		defer func() {
			if rec := recover(); rec != nil {
				Logf("[pure-wss] tx panic recovered: %v", rec)
			}
		}()
		buf := make([]byte, 32*1024)
		for {
			n, rErr := local.Read(buf)
			if n > 0 {
				if wErr := ws.WriteMessage(websocket.BinaryMessage, buf[:n]); wErr != nil {
					return
				}
			}
			if rErr != nil {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		defer local.Close()
		defer func() {
			if rec := recover(); rec != nil {
				Logf("[pure-wss] rx panic recovered: %v", rec)
			}
		}()
		for {
			mt, data, rErr := ws.ReadMessage()
			if rErr != nil {
				return
			}
			if mt == websocket.BinaryMessage && len(data) > 0 {
				if _, wErr := local.Write(data); wErr != nil {
					return
				}
			}
		}
	}()
	wg.Wait()
}

func (p *PureProxyTunnel) bridgeViaHTTPConnect(local net.Conn, target string, useH3 bool) {
	if p == nil || p.closed.Load() {
		return
	}
	var pr *io.PipeReader
	var pw *io.PipeWriter
	var resp *http.Response
	var err error

	attempt := func(rt http.RoundTripper) (*http.Response, error) {
		if rt == nil {
			return nil, errors.New("transport is nil")
		}
		if pr != nil {
			_ = pr.Close()
		}
		if pw != nil {
			_ = pw.Close()
		}
		pr, pw = io.Pipe()
		req := &http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Scheme: "https", Host: p.hostPort},
			Host:   target,
			Header: http.Header{"Proxy-Authorization": []string{"Bearer " + p.authToken}},
			Body:   pr,
		}
		req = req.WithContext(p.ctx)
		return rt.RoundTrip(req)
	}

	defer func() {
		if pr != nil {
			_ = pr.Close()
		}
		if pw != nil {
			_ = pw.Close()
		}
	}()

	if useH3 {
		if len(p.h3Pool) > 1 {
			start := hashTargetIdx(target, len(p.h3Pool))
			for i := 0; i < len(p.h3Pool); i++ {
				resp, err = attempt(p.h3Pool[(start+i)%len(p.h3Pool)])
				if err == nil && resp != nil && resp.StatusCode == http.StatusOK {
					break
				}
				if resp != nil && resp.Body != nil {
					_ = resp.Body.Close()
					resp = nil
				}
			}
		} else {
			resp, err = attempt(p.h3Tr)
		}
	} else {
		if len(p.h2Pool) > 1 {
			start := hashTargetIdx(target, len(p.h2Pool))
			for i := 0; i < len(p.h2Pool); i++ {
				resp, err = attempt(p.h2Pool[(start+i)%len(p.h2Pool)])
				if err == nil && resp != nil && resp.StatusCode == http.StatusOK {
					break
				}
				if resp != nil && resp.Body != nil {
					_ = resp.Body.Close()
					resp = nil
				}
			}
		} else {
			resp, err = attempt(p.h2Tr)
		}
	}
	if err != nil || resp == nil || resp.Body == nil {
		if err == nil {
			err = errors.New("empty response")
		}
		if GetTuningConfig().LogTunnelFailures {
			protoLabel := "h2"
			if useH3 {
				protoLabel = "h3"
			}
			Logf("[tunnel-err] [pure-%s] %s 失败: %v", protoLabel, target, err)
		}
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if GetTuningConfig().LogTunnelFailures {
			protoLabel := "h2"
			if useH3 {
				protoLabel = "h3"
			}
			Logf("[tunnel-err] [pure-%s] %s 返回 HTTP %d", protoLabel, target, resp.StatusCode)
		}
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer pw.Close()
		defer func() {
			if rec := recover(); rec != nil {
				Logf("[pure-http] tx panic recovered (%s): %v", target, rec)
			}
		}()
		_, _ = io.Copy(pw, local)
	}()
	go func() {
		defer wg.Done()
		defer local.Close()
		defer resp.Body.Close()
		defer func() {
			if rec := recover(); rec != nil {
				Logf("[pure-http] rx panic recovered (%s): %v", target, rec)
			}
		}()
		_, _ = io.Copy(local, resp.Body)
	}()
	wg.Wait()
}

func (p *PureProxyTunnel) IsClosed() bool {
	if p == nil {
		return true
	}
	return p.closed.Load()
}

func (p *PureProxyTunnel) Close() {
	if p == nil {
		return
	}
	p.once.Do(func() {
		p.closed.Store(true)
		p.cancel()
		if p.ep != nil {
			p.ep.Close()
		}
		if p.stack != nil {
			p.stack.Close()
		}
		for _, tr := range p.h2Pool {
			if tr != nil {
				tr.CloseIdleConnections()
			}
		}
		if p.h2Tr != nil {
			p.h2Tr.CloseIdleConnections()
		}
		for _, tr := range p.h3Pool {
			if tr != nil {
				_ = tr.Close()
			}
		}
		if p.h3Tr != nil {
			_ = p.h3Tr.Close()
		}
	})
}

func StartPureProxyOneShotWSS(ctx context.Context, fallbackURL, authToken string, insecureTLS bool, target string, local net.Conn) (*PureProxyTunnel, error) {
	u, err := url.Parse(strings.TrimSpace(fallbackURL))
	if err != nil {
		return nil, err
	}
	wsURL := *u
	wsURL.Scheme = "wss"
	wsURL.Path = "/tunnel"
	q := wsURL.Query()
	q.Set("target", target)
	q.Del("insecure")
	q.Del("skip_verify")
	wsURL.RawQuery = q.Encode()

	cfg := GetTuningConfig()
	bufBytes := cfg.WSBufferKB * 1024
	wsTLS := buildFallbackTLSConfig(u, insecureTLS)
	wsTLS.NextProtos = []string{"http/1.1"}
	dialer := websocket.Dialer{
		NetDialContext:   SmartDialContext,
		HandshakeTimeout: time.Duration(cfg.DialTimeoutSec) * time.Second,
		ReadBufferSize:   bufBytes,
		WriteBufferSize:  bufBytes,
		TLSClientConfig:  wsTLS,
	}
	hdr := http.Header{"Authorization": []string{"Bearer " + authToken}}
	ws, _, err := dialer.DialContext(ctx, wsURL.String(), hdr)
	if err != nil {
		return nil, err
	}
	go func() {
		defer ws.Close()
		defer local.Close()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			defer ws.Close()
			buf := make([]byte, 32*1024)
			for {
				n, rErr := local.Read(buf)
				if n > 0 {
					if wErr := ws.WriteMessage(websocket.BinaryMessage, buf[:n]); wErr != nil {
						return
					}
				}
				if rErr != nil {
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			defer local.Close()
			for {
				mt, data, rErr := ws.ReadMessage()
				if rErr != nil {
					return
				}
				if mt == websocket.BinaryMessage && len(data) > 0 {
					if _, wErr := local.Write(data); wErr != nil {
						return
					}
				}
			}
		}()
		wg.Wait()
	}()
	return nil, nil
}
