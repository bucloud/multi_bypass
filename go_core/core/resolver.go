package core

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

var (
	v6CheckMu  sync.Mutex
	v6CheckOK  bool
	v6CheckExp time.Time

	protectMu     sync.RWMutex
	activeProtect ProtectFunc

	dohClientOnce sync.Once
	dohClient     *http.Client
)

func SetActiveProtect(fn ProtectFunc) {
	protectMu.Lock()
	activeProtect = fn
	protectMu.Unlock()
}

func getActiveProtect() ProtectFunc {
	protectMu.RLock()
	fn := activeProtect
	protectMu.RUnlock()
	return fn
}

func protectedDialer(timeout time.Duration, protect ProtectFunc) *net.Dialer {
	d := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	if protect == nil {
		protect = getActiveProtect()
	}
	if protect != nil {
		d.Control = func(network, address string, c syscall.RawConn) error {
			_ = c.Control(func(fd uintptr) { protect(int32(fd)) })
			return nil
		}
	}
	return d
}

// HasIPv6Connectivity 通过内核路由表快速判断本机是否具备公网 IPv6 出站能力（无发包）
func HasIPv6Connectivity() bool {
	v6CheckMu.Lock()
	defer v6CheckMu.Unlock()
	if time.Now().Before(v6CheckExp) {
		return v6CheckOK
	}
	ok := false
	c, err := protectedDialer(300*time.Millisecond, nil).Dial("udp6", "[2001:4860:4860::8888]:53")
	if err == nil {
		if la, isUDP := c.LocalAddr().(*net.UDPAddr); isUDP && la.IP != nil && !la.IP.IsLoopback() && !la.IP.IsLinkLocalUnicast() {
			ok = true
		}
		_ = c.Close()
	}
	v6CheckOK = ok
	v6CheckExp = time.Now().Add(10 * time.Second)
	return ok
}

func filterIPsByStack(ips []string, allowV6 bool) []string {
	if allowV6 {
		return ips
	}
	out := make([]string, 0, len(ips))
	for _, s := range ips {
		if ip := net.ParseIP(strings.TrimSpace(s)); ip != nil && ip.To4() != nil {
			out = append(out, s)
		}
	}
	return out
}

var (
	dnsCacheMu sync.RWMutex
	dnsCache   = make(map[string]dnsCacheEntry)
)

type dnsCacheEntry struct {
	ips []string
	exp time.Time
}

// SmartDialContextPinned 优先直连指定 IP，失败后回退到 SmartDialContext
func SmartDialContextPinned(ctx context.Context, network, addr, preferredIP string) (net.Conn, error) {
	if preferredIP != "" {
		if _, port, err := net.SplitHostPort(addr); err == nil {
			timeout := time.Duration(GetTuningConfig().DialTimeoutSec) * time.Second
			if timeout <= 0 {
				timeout = 6 * time.Second
			}
			c, dErr := protectedDialer(timeout, nil).DialContext(ctx, network, net.JoinHostPort(preferredIP, port))
			if dErr == nil {
				return c, nil
			}
		}
	}
	return SmartDialContext(ctx, network, addr)
}

// SmartDialContext 解决 Android/iOS gomobile DNS 依赖 /etc/resolv.conf 失败，并使用 Happy Eyeballs 并发竞速拨号
func SmartDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	timeout := time.Duration(GetTuningConfig().DialTimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return protectedDialer(timeout, nil).DialContext(ctx, network, addr)
	}
	if net.ParseIP(host) != nil {
		return protectedDialer(timeout, nil).DialContext(ctx, network, addr)
	}

	ips, err := ResolveHostMulti(ctx, host)
	if err != nil || len(ips) == 0 {
		return protectedDialer(timeout, nil).DialContext(ctx, network, addr)
	}

	if len(ips) == 1 {
		return protectedDialer(timeout, nil).DialContext(ctx, network, net.JoinHostPort(ips[0], port))
	}

	// Happy Eyeballs 并发竞速：避免不可达的 IPv6/IPv4 串行超时拖死握手
	raceCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	type dialRes struct {
		conn net.Conn
		err  error
	}
	ch := make(chan dialRes, len(ips))
	for _, ip := range ips {
		go func(targetIP string) {
			defer func() {
				if rec := recover(); rec != nil {
					Logf("[dns] SmartDialContext panic recovered (%s): %v", targetIP, rec)
					select {
					case ch <- dialRes{err: fmt.Errorf("dial panic: %v", rec)}:
					default:
					}
				}
			}()
			d := protectedDialer(timeout, nil)
			c, dErr := d.DialContext(raceCtx, network, net.JoinHostPort(targetIP, port))
			select {
			case ch <- dialRes{conn: c, err: dErr}:
			default:
				if c != nil {
					_ = c.Close()
				}
			}
		}(ip)
	}

	var lastErr error
	for range ips {
		select {
		case <-raceCtx.Done():
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, raceCtx.Err()
		case r := <-ch:
			if r.err == nil && r.conn != nil {
				cancel()
				return r.conn, nil
			}
			if r.err != nil {
				lastErr = r.err
			}
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("无法连接 %s", addr)
}

func ResolveHostMulti(ctx context.Context, host string) ([]string, error) {
	allowV6 := HasIPv6Connectivity()
	dnsCacheMu.RLock()
	if ent, ok := dnsCache[host]; ok && time.Now().Before(ent.exp) && len(ent.ips) > 0 {
		dnsCacheMu.RUnlock()
		if filtered := filterIPsByStack(ent.ips, allowV6); len(filtered) > 0 {
			return filtered, nil
		}
	} else {
		dnsCacheMu.RUnlock()
	}

	sysCtx, c1 := context.WithTimeout(ctx, 1500*time.Millisecond)
	ips, err := net.DefaultResolver.LookupHost(sysCtx, host)
	c1()
	if err == nil {
		if filtered := filterIPsByStack(ips, allowV6); len(filtered) > 0 {
			cacheDNS(host, filtered)
			return filtered, nil
		}
	}

	dnsServers := []string{"8.8.8.8:53", "1.1.1.1:53"}
	if cd := strings.TrimSpace(GetTuningConfig().CustomDNS); cd != "" {
		if _, _, err := net.SplitHostPort(cd); err != nil {
			cd = net.JoinHostPort(strings.Trim(cd, "[]"), "53")
		}
		dnsServers = append([]string{cd}, dnsServers...)
	}
	for _, dnsServer := range dnsServers {
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(dCtx context.Context, network, address string) (net.Conn, error) {
				return protectedDialer(1500*time.Millisecond, nil).DialContext(dCtx, "udp", dnsServer)
			},
		}
		qCtx, c2 := context.WithTimeout(ctx, 2*time.Second)
		ips, err = r.LookupHost(qCtx, host)
		c2()
		if err == nil {
			if filtered := filterIPsByStack(ips, allowV6); len(filtered) > 0 {
				Logf("[dns] 通过 %s 解析 %s -> %v", dnsServer, host, filtered)
				cacheDNS(host, filtered)
				return filtered, nil
			}
		}
	}

	if dohIPs, dohErr := lookupDoH(ctx, host); dohErr == nil && len(dohIPs) > 0 {
		Logf("[dns] 通过 DoH 解析 %s -> %v", host, dohIPs)
		cacheDNS(host, dohIPs)
		return dohIPs, nil
	}

	if err != nil {
		return nil, err
	}
	return nil, errors.New("DNS 解析无结果")
}

func cacheDNS(host string, ips []string) {
	dnsCacheMu.Lock()
	dnsCache[host] = dnsCacheEntry{ips: ips, exp: time.Now().Add(2 * time.Minute)}
	dnsCacheMu.Unlock()
}

func sharedDoHClient() *http.Client {
	dohClientOnce.Do(func() {
		dohClient = &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					return protectedDialer(3*time.Second, nil).DialContext(ctx, network, addr)
				},
				MaxIdleConns:        16,
				IdleConnTimeout:     30 * time.Second,
				TLSHandshakeTimeout: 3 * time.Second,
			},
		}
	})
	return dohClient
}

func lookupDoH(ctx context.Context, host string) ([]string, error) {
	dCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()

	req, err := http.NewRequestWithContext(dCtx, http.MethodGet, "https://1.1.1.1/dns-query?name="+host+"&type=A", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-json")
	resp, err := sharedDoHClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var body struct {
		Answer []struct {
			Type int    `json:"type"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, err
	}
	var out []string
	for _, a := range body.Answer {
		if a.Type == 1 && net.ParseIP(strings.TrimSpace(a.Data)) != nil {
			out = append(out, strings.TrimSpace(a.Data))
		}
	}
	if len(out) == 0 {
		return nil, errors.New("DoH 无 A 记录")
	}
	return out, nil
}

// SmartDialHTTP3 使用 ResolveHostMulti 解析域名后拨号 QUIC，避免 Android/iOS 下 quic-go 读取 /etc/resolv.conf 失败
func SmartDialHTTP3(ctx context.Context, addr string, tlsCfg *tls.Config, quicCfg *quic.Config) (quic.EarlyConnection, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips := []string{host}
	if net.ParseIP(host) == nil {
		resolved, rErr := ResolveHostMulti(ctx, host)
		if rErr != nil || len(resolved) == 0 {
			return nil, fmt.Errorf("HTTP/3 DNS 解析失败 %s: %v", host, rErr)
		}
		ips = resolved
	}

	dialSingleIP := func(dCtx context.Context, ipStr string) (quic.EarlyConnection, error) {
		udpAddr, aErr := net.ResolveUDPAddr("udp", net.JoinHostPort(ipStr, port))
		if aErr != nil {
			return nil, aErr
		}
		udpConn, lErr := net.ListenUDP("udp", nil)
		if lErr != nil {
			return nil, lErr
		}
		if p := getActiveProtect(); p != nil {
			if sc, sErr := udpConn.SyscallConn(); sErr == nil {
				_ = sc.Control(func(fd uintptr) { p(int32(fd)) })
			}
		}
		var c *tls.Config
		if tlsCfg != nil {
			c = tlsCfg.Clone()
		} else {
			c = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		if c.ServerName == "" {
			c.ServerName = host
		}
		if c.ClientSessionCache == nil {
			c.ClientSessionCache = quicSessionCache
		}
		c.NextProtos = []string{http3.NextProtoH3}
		qCfg := quicCfg
		if qCfg == nil {
			qCfg = &quic.Config{}
		} else {
			cp := *qCfg
			qCfg = &cp
		}
		if qCfg.KeepAlivePeriod == 0 {
			qCfg.KeepAlivePeriod = 10 * time.Second
		}
		if qCfg.MaxIdleTimeout == 0 {
			qCfg.MaxIdleTimeout = 30 * time.Second
		}
		if GetTuningConfig().WeakNetBoost {
			qCfg.Allow0RTT = true
			if qCfg.InitialStreamReceiveWindow == 0 {
				qCfg.InitialStreamReceiveWindow = 2 * 1024 * 1024
			}
			if qCfg.InitialConnectionReceiveWindow == 0 {
				qCfg.InitialConnectionReceiveWindow = 8 * 1024 * 1024
			}
			if qCfg.MaxStreamReceiveWindow == 0 {
				qCfg.MaxStreamReceiveWindow = 8 * 1024 * 1024
			}
			if qCfg.MaxConnectionReceiveWindow == 0 {
				qCfg.MaxConnectionReceiveWindow = 16 * 1024 * 1024
			}
		}
		conn, qErr := quic.DialEarly(dCtx, udpConn, udpAddr, c, qCfg)
		if qErr != nil {
			_ = udpConn.Close()
			return nil, qErr
		}
		didResume := false
		select {
		case <-conn.HandshakeComplete():
			didResume = conn.ConnectionState().TLS.DidResume
		default:
		}
		Logf("[h3] QUIC 已连接 %s (weak_net=%v, 0rtt_allowed=%v, did_resume=%v)", ipStr, GetTuningConfig().WeakNetBoost, qCfg.Allow0RTT, didResume)
		return conn, nil
	}

	if len(ips) == 1 {
		return dialSingleIP(ctx, ips[0])
	}

	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	type h3Res struct {
		conn quic.EarlyConnection
		err  error
	}
	ch := make(chan h3Res, len(ips))
	for _, ipStr := range ips {
		go func(targetIP string) {
			defer func() {
				if rec := recover(); rec != nil {
					ch <- h3Res{err: fmt.Errorf("h3 dial panic: %v", rec)}
				}
			}()
			c, dErr := dialSingleIP(raceCtx, targetIP)
			select {
			case ch <- h3Res{conn: c, err: dErr}:
			default:
				if c != nil {
					_ = c.CloseWithError(0, "lost race")
				}
			}
		}(ipStr)
	}
	var lastErr error
	for range ips {
		select {
		case <-raceCtx.Done():
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, raceCtx.Err()
		case r := <-ch:
			if r.err == nil && r.conn != nil {
				cancel()
				return r.conn, nil
			}
			if r.err != nil {
				lastErr = r.err
			}
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("HTTP/3 连接失败 %s", addr)
}

var quicSessionCache = tls.NewLRUClientSessionCache(64)
var dohSemaphore = make(chan struct{}, 16)
var _ atomic.Bool

// ResolveDNSWireOverHTTPS 通过 RFC 8484 DoH 解析二进制 DNS 请求，供纯代理模式使用
func ResolveDNSWireOverHTTPS(ctx context.Context, query []byte, protect ProtectFunc) ([]byte, error) {
	if protect != nil && getActiveProtect() == nil {
		SetActiveProtect(protect)
	}
	select {
	case dohSemaphore <- struct{}{}:
		defer func() { <-dohSemaphore }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	var lastErr error
	for _, endpoint := range []string{"https://8.8.8.8/dns-query", "https://1.1.1.1/dns-query", "https://223.5.5.5/dns-query"} {
		dCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		req, err := http.NewRequestWithContext(dCtx, http.MethodPost, endpoint, bytes.NewReader(query))
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := sharedDoHClient().Do(req)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		data, rErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		cancel()
		if resp.StatusCode != http.StatusOK || rErr != nil || len(data) == 0 {
			lastErr = fmt.Errorf("DoH %s HTTP %d: %v", endpoint, resp.StatusCode, rErr)
			continue
		}
		return data, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("DoH 无响应")
}
