package core

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

const (
	localProxyDefaultPort = 10809
	localProxyHistoryCap  = 200
)

// LocalProxyRule 自定义路由/过滤规则（支持热更新）
// Action: PROXY（强制走隧道） | DIRECT（强制直连） | BLOCK（阻断） | REDIRECT（重定向到 RedirectTo）
type LocalProxyRule struct {
	Pattern    string `json:"pattern"`
	Action     string `json:"action"`
	RedirectTo string `json:"redirect_to,omitempty"`
	Enabled    bool   `json:"enabled"`
}

// LocalProxyConfig 局域网共享代理完整配置
type LocalProxyConfig struct {
	Port       int              `json:"port"`
	AllowLAN   bool             `json:"allow_lan"`
	BindIP     string           `json:"bind_ip,omitempty"`
	Username   string           `json:"username,omitempty"`
	Password   string           `json:"password,omitempty"`
	AllowCIDRs []string         `json:"allow_cidrs,omitempty"`
	EnableMDNS bool             `json:"enable_mdns"`
	MDNSHost   string           `json:"mdns_host,omitempty"`
	RouteMode  string           `json:"route_mode,omitempty"` // auto | tunnel | direct
	BlockLocal bool             `json:"block_local"`
	Rules      []LocalProxyRule `json:"rules,omitempty"`
}

// LocalProxyInterface 本机可选网络接口
type LocalProxyInterface struct {
	Name   string `json:"name"`
	IP     string `json:"ip"`
	IsIPv6 bool   `json:"is_ipv6"`
	Label  string `json:"label"`
}

// LocalProxyActiveConn 活跃连接详情
type LocalProxyActiveConn struct {
	ID         int64  `json:"id"`
	ClientIP   string `json:"client_ip"`
	Proto      string `json:"proto"`
	Target     string `json:"target"`
	OrigTarget string `json:"orig_target,omitempty"`
	Route      string `json:"route"`
	RxBytes    int64  `json:"rx_bytes"`
	TxBytes    int64  `json:"tx_bytes"`
	StartMs    int64  `json:"start_ms"`
}

// LocalProxyHistoryEntry 连接诊断历史
type LocalProxyHistoryEntry struct {
	ID         int64  `json:"id"`
	ClientIP   string `json:"client_ip"`
	Proto      string `json:"proto"`
	Target     string `json:"target"`
	OrigTarget string `json:"orig_target,omitempty"`
	Route      string `json:"route"`
	Status     string `json:"status"` // ok | blocked | auth_fail | error | denied
	LatencyMs  int64  `json:"latency_ms"`
	RxBytes    int64  `json:"rx_bytes"`
	TxBytes    int64  `json:"tx_bytes"`
	Error      string `json:"error,omitempty"`
	TsMs       int64  `json:"ts_ms"`
}

// LocalProxyStatus 局域网共享代理运行状态与实时统计
type LocalProxyStatus struct {
	Running      bool     `json:"running"`
	Port         int      `json:"port"`
	AllowLAN     bool     `json:"allow_lan"`
	BindAddr     string   `json:"bind_addr"`
	BindIP       string   `json:"bind_ip"`
	LANIPs       []string `json:"lan_ips"`
	LANIPv6s     []string `json:"lan_ipv6s"`
	AuthEnabled  bool     `json:"auth_enabled"`
	MDNSEnabled  bool     `json:"mdns_enabled"`
	MDNSHost     string   `json:"mdns_host"`
	RouteMode    string   `json:"route_mode"`
	BlockLocal   bool     `json:"block_local"`
	RulesCount   int      `json:"rules_count"`
	PACURL       string   `json:"pac_url"`
	Active       int64    `json:"active_conns"`
	Total        int64    `json:"total_conns"`
	Blocked      int64    `json:"blocked_conns"`
	UDPPackets   int64    `json:"udp_packets"`
	RxBytes      int64    `json:"rx_bytes"`
	TxBytes      int64    `json:"tx_bytes"`
	RxBps        int64    `json:"rx_bps"`
	TxBps        int64    `json:"tx_bps"`
	PeakRxBps    int64    `json:"peak_rx_bps"`
	PeakTxBps    int64    `json:"peak_tx_bps"`
	UptimeSec    int64    `json:"uptime_sec"`
}

type parsedRule struct {
	pattern    string
	action     string
	redirectTo string
	hostOnly   string
	portOnly   string
}

type activeConnRecord struct {
	id         int64
	clientIP   string
	proto      string
	target     string
	origTarget string
	route      string
	start      time.Time
	rx         atomic.Int64
	tx         atomic.Int64
}

type localProxyServer struct {
	ln       net.Listener
	cfg      LocalProxyConfig
	bindAddr string
	startAt  time.Time

	closed     atomic.Bool
	active     atomic.Int64
	total      atomic.Int64
	blocked    atomic.Int64
	udpPackets atomic.Int64
	rxBytes    atomic.Int64
	txBytes    atomic.Int64
	rxBps      atomic.Int64
	txBps      atomic.Int64
	peakRxBps  atomic.Int64
	peakTxBps  atomic.Int64
	nextConnID atomic.Int64

	allowNets []*net.IPNet

	rulesMu sync.RWMutex
	rules   []parsedRule

	connsMu sync.Mutex
	conns   map[int64]*activeConnRecord

	histMu  sync.Mutex
	history []LocalProxyHistoryEntry

	mdnsStop   chan struct{}
	beaconStop chan struct{}
}

var (
	lpMu     sync.Mutex
	lpServer *localProxyServer
	lpMgrPtr atomic.Pointer[TunnelManager]
)

// SetActiveTunnelManager 供本地共享代理感知当前活跃隧道并路由流量
func SetActiveTunnelManager(mgr *TunnelManager) {
	lpMgrPtr.Store(mgr)
}

func normalizeLocalProxyConfig(cfg LocalProxyConfig) LocalProxyConfig {
	if cfg.Port < 1024 || cfg.Port > 65535 {
		cfg.Port = localProxyDefaultPort
	}
	cfg.BindIP = strings.TrimSpace(cfg.BindIP)
	cfg.Username = strings.TrimSpace(cfg.Username)
	cfg.MDNSHost = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(cfg.MDNSHost)), ".local")
	if cfg.MDNSHost == "" {
		cfg.MDNSHost = "multivpn"
	}
	switch strings.ToLower(strings.TrimSpace(cfg.RouteMode)) {
	case "tunnel", "direct":
		cfg.RouteMode = strings.ToLower(strings.TrimSpace(cfg.RouteMode))
	default:
		cfg.RouteMode = "auto"
	}
	return cfg
}

func compileAllowCIDRs(raw []string) []*net.IPNet {
	var out []*net.IPNet
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			if _, ipn, err := net.ParseCIDR(s); err == nil {
				out = append(out, ipn)
			}
			continue
		}
		ip := net.ParseIP(s)
		if ip == nil {
			continue
		}
		bits := 128
		if ip.To4() != nil {
			ip = ip.To4()
			bits = 32
		}
		out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
	}
	return out
}

func compileRules(rules []LocalProxyRule) []parsedRule {
	var out []parsedRule
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		pat := strings.ToLower(strings.TrimSpace(r.Pattern))
		act := strings.ToUpper(strings.TrimSpace(r.Action))
		if pat == "" {
			continue
		}
		switch act {
		case "PROXY", "DIRECT", "BLOCK", "REDIRECT":
		default:
			continue
		}
		pr := parsedRule{
			pattern:    pat,
			action:     act,
			redirectTo: strings.TrimSpace(r.RedirectTo),
		}
		if h, p, err := net.SplitHostPort(pat); err == nil {
			pr.hostOnly = h
			pr.portOnly = p
		} else {
			pr.hostOnly = pat
		}
		out = append(out, pr)
	}
	return out
}

func collectLANInterfaces() []LocalProxyInterface {
	var out []LocalProxyInterface
	out = append(out, LocalProxyInterface{Name: "all", IP: "0.0.0.0", IsIPv6: false, Label: "全部 IPv4 接口 (0.0.0.0)"})
	out = append(out, LocalProxyInterface{Name: "all6", IP: "::", IsIPv6: true, Label: "全部双栈 IPv4/IPv6 (::)"})
	out = append(out, LocalProxyInterface{Name: "lo", IP: "127.0.0.1", IsIPv6: false, Label: "仅本机 (127.0.0.1)"})

	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, aErr := iface.Addrs()
		if aErr != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP == nil || ipn.IP.IsLoopback() || ipn.IP.IsLinkLocalUnicast() {
				continue
			}
			isV6 := ipn.IP.To4() == nil
			label := fmt.Sprintf("%s (%s)", iface.Name, ipn.IP.String())
			if isV6 {
				label = fmt.Sprintf("%s [IPv6] (%s)", iface.Name, ipn.IP.String())
			}
			out = append(out, LocalProxyInterface{
				Name:   iface.Name,
				IP:     ipn.IP.String(),
				IsIPv6: isV6,
				Label:  label,
			})
		}
	}
	return out
}

func collectLANIPs() (v4 []string, v6 []string) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, aErr := iface.Addrs()
		if aErr != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP == nil || ipn.IP.IsLoopback() || ipn.IP.IsLinkLocalUnicast() {
				continue
			}
			if ip4 := ipn.IP.To4(); ip4 != nil {
				v4 = append(v4, ip4.String())
			} else {
				v6 = append(v6, ipn.IP.String())
			}
		}
	}
	return
}

func collectLANIPv4s() []string {
	v4, _ := collectLANIPs()
	return v4
}

// StartLocalProxy 兼容旧版入口：启动混合协议局域网代理
func StartLocalProxy(port int, allowLAN bool) error {
	return StartLocalProxyWithConfig(LocalProxyConfig{
		Port:       port,
		AllowLAN:   allowLAN,
		EnableMDNS: allowLAN,
		MDNSHost:   "multivpn",
		RouteMode:  "auto",
	})
}

// StartLocalProxyWithConfigJSON 从 JSON 启动局域网共享代理
func StartLocalProxyWithConfigJSON(cfgJSON string) error {
	var cfg LocalProxyConfig
	if err := json.Unmarshal([]byte(cfgJSON), &cfg); err != nil {
		return fmt.Errorf("解析代理配置失败: %w", err)
	}
	return StartLocalProxyWithConfig(cfg)
}

// StartLocalProxyWithConfig 启动混合协议局域网代理（HTTP/HTTPS CONNECT + SOCKS4/4a + SOCKS5 TCP/UDP + PAC + mDNS）
func StartLocalProxyWithConfig(cfg LocalProxyConfig) error {
	cfg = normalizeLocalProxyConfig(cfg)
	host := cfg.BindIP
	if host == "" {
		if cfg.AllowLAN {
			host = "0.0.0.0"
		} else {
			host = "127.0.0.1"
		}
	} else {
		cfg.AllowLAN = host != "127.0.0.1" && host != "::1"
	}
	bindAddr := net.JoinHostPort(host, strconv.Itoa(cfg.Port))
	network := "tcp"
	if host == "0.0.0.0" {
		network = "tcp4"
	}

	lpMu.Lock()
	if lpServer != nil {
		stopServerLocked(lpServer)
		lpServer = nil
	}
	ln, err := net.Listen(network, bindAddr)
	if err != nil {
		lpMu.Unlock()
		return fmt.Errorf("监听 %s 失败: %w", bindAddr, err)
	}
	srv := &localProxyServer{
		ln:        ln,
		cfg:       cfg,
		bindAddr:  bindAddr,
		startAt:   time.Now(),
		allowNets: compileAllowCIDRs(cfg.AllowCIDRs),
		rules:     compileRules(cfg.Rules),
		conns:     make(map[int64]*activeConnRecord),
		history:   make([]LocalProxyHistoryEntry, 0, localProxyHistoryCap),
	}
	if cfg.EnableMDNS && cfg.AllowLAN {
		srv.mdnsStop = startMDNSResponder(cfg.MDNSHost)
	}
	if cfg.AllowLAN {
		srv.beaconStop = startLANDiscoveryBeacon(cfg)
	}
	lpServer = srv
	lpMu.Unlock()

	go srv.runSpeedSampler()

	go func() {
		defer func() {
			if r := recover(); r != nil {
				Logf("[lan-proxy] accept loop panic recovered: %v", r)
			}
		}()
		for !srv.closed.Load() {
			conn, aErr := ln.Accept()
			if aErr != nil {
				if srv.closed.Load() {
					return
				}
				continue
			}
			srv.total.Add(1)
			srv.active.Add(1)
			go func(c net.Conn) {
				defer func() {
					srv.active.Add(-1)
					_ = c.Close()
					if r := recover(); r != nil {
						Logf("[lan-proxy] handler panic recovered: %v", r)
					}
				}()
				srv.handleConn(c)
			}(conn)
		}
	}()

	Logf("[lan-proxy] 增强混合代理已启动 (HTTP/HTTPS + SOCKS4/4a + SOCKS5 TCP/UDP + PAC) -> %s (mode=%s, auth=%v, mdns=%v, rules=%d)",
		bindAddr, cfg.RouteMode, cfg.Username != "", cfg.EnableMDNS, len(srv.rules))
	return nil
}

func stopServerLocked(srv *localProxyServer) {
	srv.closed.Store(true)
	_ = srv.ln.Close()
	if srv.mdnsStop != nil {
		close(srv.mdnsStop)
		srv.mdnsStop = nil
	}
	if srv.beaconStop != nil {
		close(srv.beaconStop)
		srv.beaconStop = nil
	}
}

func StopLocalProxy() {
	lpMu.Lock()
	srv := lpServer
	lpServer = nil
	lpMu.Unlock()
	if srv != nil {
		stopServerLocked(srv)
		Logf("[lan-proxy] 混合代理已停止 (%s)", srv.bindAddr)
	}
}

func UpdateLocalProxyRulesJSON(rulesJSON string) error {
	var rules []LocalProxyRule
	if err := json.Unmarshal([]byte(rulesJSON), &rules); err != nil {
		return fmt.Errorf("解析规则失败: %w", err)
	}
	lpMu.Lock()
	srv := lpServer
	lpMu.Unlock()
	if srv == nil {
		return nil
	}
	compiled := compileRules(rules)
	srv.rulesMu.Lock()
	srv.rules = compiled
	srv.rulesMu.Unlock()
	Logf("[lan-proxy] 已热更新路由规则: %d 条生效", len(compiled))
	return nil
}

func (s *localProxyServer) runSpeedSampler() {
	t := time.NewTicker(1 * time.Second)
	defer t.Stop()
	var lastRx, lastTx int64
	for !s.closed.Load() {
		<-t.C
		if s.closed.Load() {
			return
		}
		rx := s.rxBytes.Load()
		tx := s.txBytes.Load()
		rxBps := rx - lastRx
		txBps := tx - lastTx
		if rxBps < 0 {
			rxBps = 0
		}
		if txBps < 0 {
			txBps = 0
		}
		lastRx, lastTx = rx, tx
		s.rxBps.Store(rxBps)
		s.txBps.Store(txBps)
		if rxBps > s.peakRxBps.Load() {
			s.peakRxBps.Store(rxBps)
		}
		if txBps > s.peakTxBps.Load() {
			s.peakTxBps.Store(txBps)
		}
	}
}

func (s *localProxyServer) buildStatus() LocalProxyStatus {
	v4, v6 := collectLANIPs()
	st := LocalProxyStatus{
		LANIPs:   v4,
		LANIPv6s: v6,
	}
	if s == nil || s.closed.Load() {
		return st
	}
	s.rulesMu.RLock()
	rulesCount := len(s.rules)
	s.rulesMu.RUnlock()

	pacHost := "127.0.0.1"
	if s.cfg.AllowLAN && len(v4) > 0 {
		pacHost = v4[0]
	}
	st.Running = true
	st.Port = s.cfg.Port
	st.AllowLAN = s.cfg.AllowLAN
	st.BindAddr = s.bindAddr
	st.BindIP = s.cfg.BindIP
	st.AuthEnabled = s.cfg.Username != ""
	st.MDNSEnabled = s.cfg.EnableMDNS && s.cfg.AllowLAN
	st.MDNSHost = s.cfg.MDNSHost + ".local"
	st.RouteMode = s.cfg.RouteMode
	st.BlockLocal = s.cfg.BlockLocal
	st.RulesCount = rulesCount
	st.PACURL = fmt.Sprintf("http://%s:%d/proxy.pac", pacHost, s.cfg.Port)
	st.Active = s.active.Load()
	st.Total = s.total.Load()
	st.Blocked = s.blocked.Load()
	st.UDPPackets = s.udpPackets.Load()
	st.RxBytes = s.rxBytes.Load()
	st.TxBytes = s.txBytes.Load()
	st.RxBps = s.rxBps.Load()
	st.TxBps = s.txBps.Load()
	st.PeakRxBps = s.peakRxBps.Load()
	st.PeakTxBps = s.peakTxBps.Load()
	st.UptimeSec = int64(time.Since(s.startAt).Seconds())
	return st
}

func GetLocalProxyStatusJSON() string {
	lpMu.Lock()
	srv := lpServer
	lpMu.Unlock()
	b, _ := json.Marshal(srv.buildStatus())
	return string(b)
}

func GetLocalProxyInterfacesJSON() string {
	b, _ := json.Marshal(collectLANInterfaces())
	return string(b)
}

func GetLocalProxyConnsJSON() string {
	lpMu.Lock()
	srv := lpServer
	lpMu.Unlock()
	if srv == nil {
		return "[]"
	}
	srv.connsMu.Lock()
	out := make([]LocalProxyActiveConn, 0, len(srv.conns))
	for _, r := range srv.conns {
		out = append(out, LocalProxyActiveConn{
			ID:         r.id,
			ClientIP:   r.clientIP,
			Proto:      r.proto,
			Target:     r.target,
			OrigTarget: r.origTarget,
			Route:      r.route,
			RxBytes:    r.rx.Load(),
			TxBytes:    r.tx.Load(),
			StartMs:    r.start.UnixMilli(),
		})
	}
	srv.connsMu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	b, _ := json.Marshal(out)
	return string(b)
}

func GetLocalProxyHistoryJSON() string {
	lpMu.Lock()
	srv := lpServer
	lpMu.Unlock()
	if srv == nil {
		return "[]"
	}
	srv.histMu.Lock()
	out := make([]LocalProxyHistoryEntry, len(srv.history))
	for i := range srv.history {
		// newest first
		out[i] = srv.history[len(srv.history)-1-i]
	}
	srv.histMu.Unlock()
	b, _ := json.Marshal(out)
	return string(b)
}

func (s *localProxyServer) clientAllowed(remoteAddr net.Addr) (string, bool) {
	host := ""
	if remoteAddr != nil {
		h, _, err := net.SplitHostPort(remoteAddr.String())
		if err == nil {
			host = h
		} else {
			host = remoteAddr.String()
		}
	}
	if len(s.allowNets) == 0 {
		return host, true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return host, false
	}
	if ip.IsLoopback() {
		return host, true
	}
	for _, n := range s.allowNets {
		if n.Contains(ip) {
			return host, true
		}
	}
	return host, false
}

func (s *localProxyServer) checkAuth(user, pass string) bool {
	if s.cfg.Username == "" {
		return true
	}
	uOK := subtle.ConstantTimeCompare([]byte(user), []byte(s.cfg.Username)) == 1
	pOK := subtle.ConstantTimeCompare([]byte(pass), []byte(s.cfg.Password)) == 1
	return uOK && pOK
}

func (s *localProxyServer) matchRule(target string) (action string, resolvedTarget string) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		host = target
		port = ""
	}
	hostL := strings.ToLower(strings.TrimSuffix(host, "."))

	s.rulesMu.RLock()
	rules := s.rules
	s.rulesMu.RUnlock()

	for _, r := range rules {
		if r.portOnly != "" && r.portOnly != "*" && r.portOnly != port {
			continue
		}
		if matchHostPattern(hostL, r.hostOnly) {
			if r.action == "REDIRECT" && r.redirectTo != "" {
				rt := r.redirectTo
				if !strings.Contains(rt, ":") && port != "" {
					rt = net.JoinHostPort(rt, port)
				}
				return "REDIRECT", rt
			}
			return r.action, target
		}
	}
	return "", target
}

func matchHostPattern(host, pattern string) bool {
	if pattern == "*" || host == pattern {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".example.com"
		return strings.HasSuffix(host, suffix) || host == pattern[2:]
	}
	if strings.HasPrefix(pattern, ".") {
		return strings.HasSuffix(host, pattern) || host == pattern[1:]
	}
	return false
}

func isPrivateOrLoopbackTarget(target string) bool {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		host = target
	}
	hostL := strings.ToLower(strings.TrimSuffix(host, "."))
	if hostL == "localhost" || strings.HasSuffix(hostL, ".local") {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}

func (s *localProxyServer) beginConn(clientIP, proto, target, origTarget, route string) *activeConnRecord {
	id := s.nextConnID.Add(1)
	rec := &activeConnRecord{
		id:         id,
		clientIP:   clientIP,
		proto:      proto,
		target:     target,
		origTarget: origTarget,
		route:      route,
		start:      time.Now(),
	}
	s.connsMu.Lock()
	s.conns[id] = rec
	s.connsMu.Unlock()
	return rec
}

func (s *localProxyServer) endConn(rec *activeConnRecord, status, errMsg string) {
	s.connsMu.Lock()
	delete(s.conns, rec.id)
	s.connsMu.Unlock()

	s.histMu.Lock()
	entry := LocalProxyHistoryEntry{
		ID:         rec.id,
		ClientIP:   rec.clientIP,
		Proto:      rec.proto,
		Target:     rec.target,
		OrigTarget: rec.origTarget,
		Route:      rec.route,
		Status:     status,
		LatencyMs:  time.Since(rec.start).Milliseconds(),
		RxBytes:    rec.rx.Load(),
		TxBytes:    rec.tx.Load(),
		Error:      errMsg,
		TsMs:       time.Now().UnixMilli(),
	}
	if len(s.history) >= localProxyHistoryCap {
		copy(s.history, s.history[1:])
		s.history[len(s.history)-1] = entry
	} else {
		s.history = append(s.history, entry)
	}
	s.histMu.Unlock()
}

func (s *localProxyServer) recordSimpleHistory(clientIP, proto, target, route, status, errMsg string) {
	s.histMu.Lock()
	entry := LocalProxyHistoryEntry{
		ID:       s.nextConnID.Add(1),
		ClientIP: clientIP,
		Proto:    proto,
		Target:   target,
		Route:    route,
		Status:   status,
		Error:    errMsg,
		TsMs:     time.Now().UnixMilli(),
	}
	if len(s.history) >= localProxyHistoryCap {
		copy(s.history, s.history[1:])
		s.history[len(s.history)-1] = entry
	} else {
		s.history = append(s.history, entry)
	}
	s.histMu.Unlock()
}

type countingConn struct {
	net.Conn
	r      io.Reader
	srv    *localProxyServer
	rec    *activeConnRecord
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.srv.txBytes.Add(int64(n)) // client -> upstream
		if c.rec != nil {
			c.rec.tx.Add(int64(n))
		}
	}
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.srv.rxBytes.Add(int64(n)) // upstream -> client
		if c.rec != nil {
			c.rec.rx.Add(int64(n))
		}
	}
	return n, err
}

func (s *localProxyServer) handleConn(conn net.Conn) {
	clientIP, ok := s.clientAllowed(conn.RemoteAddr())
	if !ok {
		s.blocked.Add(1)
		s.recordSimpleHistory(clientIP, "ACL", "-", "acl", "denied", "client IP not in allow_cidrs")
		return
	}

	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
		_ = tc.SetNoDelay(true)
	}
	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(conn)
	first, err := br.Peek(1)
	if err != nil || len(first) == 0 {
		return
	}
	switch first[0] {
	case 0x05:
		s.handleSOCKS5Conn(conn, br, clientIP)
	case 0x04:
		s.handleSOCKS4Conn(conn, br, clientIP)
	default:
		s.handleHTTPProxyConn(conn, br, clientIP)
	}
}

func (s *localProxyServer) evaluateTarget(clientIP, proto, target string) (finalTarget string, routeHint string, blocked bool, reason string) {
	origTarget := target
	action, resolved := s.matchRule(target)
	if action == "BLOCK" {
		s.blocked.Add(1)
		s.recordSimpleHistory(clientIP, proto, origTarget, "block", "blocked", "matched BLOCK rule")
		return "", "block", true, "blocked by rule"
	}
	if action == "REDIRECT" {
		target = resolved
	}
	if s.cfg.BlockLocal && action != "DIRECT" && isPrivateOrLoopbackTarget(target) {
		s.blocked.Add(1)
		s.recordSimpleHistory(clientIP, proto, origTarget, "block", "blocked", "private/local target blocked")
		return "", "block", true, "private target blocked"
	}
	switch action {
	case "DIRECT":
		routeHint = "direct"
	case "PROXY":
		routeHint = "tunnel"
	default:
		routeHint = s.cfg.RouteMode
	}
	return target, routeHint, false, ""
}

func (s *localProxyServer) bridgeViaRoute(local net.Conn, br io.Reader, clientIP, proto, target, origTarget, routeHint string, afterConnect func() error) {
	_ = local.SetDeadline(time.Time{})

	mgr := lpMgrPtr.Load()
	forceDirect := routeHint == "direct"
	forceTunnel := routeHint == "tunnel"

	recTarget := target
	recOrig := ""
	if origTarget != target {
		recOrig = origTarget
	}

	if !forceDirect && mgr != nil {
		// 1. 纯代理模式：直接复用活跃 H3 / H2 / WSS 连接池，零 gVisor 开销且不走回环
		if pure := mgr.fastPure.Load(); pure != nil && !pure.IsClosed() {
			rec := s.beginConn(clientIP, proto, recTarget, recOrig, "pure-tunnel")
			cc := &countingConn{Conn: local, r: br, srv: s, rec: rec}
			if afterConnect != nil {
				if err := afterConnect(); err != nil {
					s.endConn(rec, "error", err.Error())
					return
				}
			}
			pure.bridgeTCPConn(cc, target)
			s.endConn(rec, "ok", "")
			return
		}
		// 2. WG / WG-over-WSS / WG-over-KCP 模式：若节点配置了 H2Fallback，同步走 WSS 代理确保不绕过 VPN
		if strings.TrimSpace(mgr.node.H2Fallback) != "" {
			rec := s.beginConn(clientIP, proto, recTarget, recOrig, "wss-tunnel")
			cc := &countingConn{Conn: local, r: br, srv: s, rec: rec}
			if bridgeLocalViaWSSSync(cc, target, mgr.node, afterConnect) {
				s.endConn(rec, "ok", "")
				return
			}
			s.endConn(rec, "error", "wss dial failed")
			if GetTuningConfig().LogTunnelFailures {
				Logf("[tunnel-err] [lan-proxy->wss] %s 失败", target)
			}
			if forceTunnel {
				return
			}
		}
	}

	if forceTunnel {
		s.recordSimpleHistory(clientIP, proto, target, "tunnel", "error", "no active tunnel available")
		return
	}

	// 3. 未连接 VPN 或明确 DIRECT：走直连出口
	rec := s.beginConn(clientIP, proto, recTarget, recOrig, "direct")
	d := net.Dialer{Timeout: 8 * time.Second}
	remote, err := d.Dial("tcp", target)
	if err != nil {
		s.endConn(rec, "error", err.Error())
		if GetTuningConfig().LogTunnelFailures {
			Logf("[tunnel-err] [lan-proxy-direct] %s 失败: %v", target, err)
		}
		return
	}
	defer remote.Close()

	if afterConnect != nil {
		if err := afterConnect(); err != nil {
			s.endConn(rec, "error", err.Error())
			return
		}
	}

	cc := &countingConn{Conn: local, r: br, srv: s, rec: rec}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(remote, cc)
		if tc, ok := remote.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(cc, remote)
	}()
	wg.Wait()
	s.endConn(rec, "ok", "")
}

// ---------- SOCKS4 / SOCKS4a ----------

func (s *localProxyServer) handleSOCKS4Conn(conn net.Conn, br *bufio.Reader, clientIP string) {
	hdr := make([]byte, 8)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x04 {
		return
	}
	cmd := hdr[1]
	if cmd != 0x01 {
		_, _ = conn.Write([]byte{0x00, 0x5B, 0, 0, 0, 0, 0, 0})
		return
	}
	port := binary.BigEndian.Uint16(hdr[2:4])
	ipBytes := hdr[4:8]
	userID, err := br.ReadString(0x00)
	if err != nil {
		return
	}
	userID = strings.TrimSuffix(userID, "\x00")
	if s.cfg.Username != "" && subtle.ConstantTimeCompare([]byte(userID), []byte(s.cfg.Username)) != 1 {
		_, _ = conn.Write([]byte{0x00, 0x5D, 0, 0, 0, 0, 0, 0})
		s.recordSimpleHistory(clientIP, "SOCKS4", "-", "auth", "auth_fail", "socks4 userid mismatch")
		return
	}
	proto := "SOCKS4"
	var host string
	if ipBytes[0] == 0 && ipBytes[1] == 0 && ipBytes[2] == 0 && ipBytes[3] != 0 {
		// SOCKS4a domain
		domain, dErr := br.ReadString(0x00)
		if dErr != nil {
			return
		}
		host = strings.TrimSuffix(domain, "\x00")
		proto = "SOCKS4a"
	} else {
		host = net.IP(ipBytes).String()
	}
	origTarget := net.JoinHostPort(host, strconv.Itoa(int(port)))
	target, routeHint, blocked, _ := s.evaluateTarget(clientIP, proto, origTarget)
	if blocked {
		_, _ = conn.Write([]byte{0x00, 0x5B, 0, 0, 0, 0, 0, 0})
		return
	}
	s.bridgeViaRoute(conn, br, clientIP, proto, target, origTarget, routeHint, func() error {
		_, wErr := conn.Write([]byte{0x00, 0x5A, 0, 0, 0, 0, 0, 0})
		return wErr
	})
}

// ---------- SOCKS5 (CONNECT + RFC1929 Auth + UDP ASSOCIATE) ----------

func (s *localProxyServer) handleSOCKS5Conn(conn net.Conn, br *bufio.Reader, clientIP string) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	nMethods := int(hdr[1])
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}

	if s.cfg.Username != "" {
		hasUserPass := false
		for _, m := range methods {
			if m == 0x02 {
				hasUserPass = true
				break
			}
		}
		if !hasUserPass {
			_, _ = conn.Write([]byte{0x05, 0xFF})
			s.recordSimpleHistory(clientIP, "SOCKS5", "-", "auth", "auth_fail", "client offered no user/pass method")
			return
		}
		if _, err := conn.Write([]byte{0x05, 0x02}); err != nil {
			return
		}
		verLen := make([]byte, 2)
		if _, err := io.ReadFull(br, verLen); err != nil || verLen[0] != 0x01 {
			return
		}
		uBuf := make([]byte, int(verLen[1]))
		if _, err := io.ReadFull(br, uBuf); err != nil {
			return
		}
		pLen := make([]byte, 1)
		if _, err := io.ReadFull(br, pLen); err != nil {
			return
		}
		pBuf := make([]byte, int(pLen[0]))
		if _, err := io.ReadFull(br, pBuf); err != nil {
			return
		}
		if !s.checkAuth(string(uBuf), string(pBuf)) {
			_, _ = conn.Write([]byte{0x01, 0x01})
			s.recordSimpleHistory(clientIP, "SOCKS5", "-", "auth", "auth_fail", "invalid credentials")
			return
		}
		if _, err := conn.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
	} else {
		if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil || req[0] != 0x05 {
		return
	}
	cmd := req[1]
	atyp := req[3]

	host, port, err := readSOCKS5Addr(br, atyp)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	origTarget := net.JoinHostPort(host, strconv.Itoa(int(port)))

	if cmd == 0x03 { // UDP ASSOCIATE
		s.handleSOCKS5UDPAssociate(conn, clientIP)
		return
	}
	if cmd != 0x01 { // CONNECT
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	target, routeHint, blocked, _ := s.evaluateTarget(clientIP, "SOCKS5", origTarget)
	if blocked {
		_, _ = conn.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	s.bridgeViaRoute(conn, br, clientIP, "SOCKS5", target, origTarget, routeHint, func() error {
		_, wErr := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return wErr
	})
}

func readSOCKS5Addr(r io.Reader, atyp byte) (string, uint16, error) {
	var host string
	switch atyp {
	case 0x01:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(r, ip); err != nil {
			return "", 0, err
		}
		host = net.IP(ip).String()
	case 0x03:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(r, lenBuf); err != nil {
			return "", 0, err
		}
		d := make([]byte, int(lenBuf[0]))
		if _, err := io.ReadFull(r, d); err != nil {
			return "", 0, err
		}
		host = string(d)
	case 0x04:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(r, ip); err != nil {
			return "", 0, err
		}
		host = net.IP(ip).String()
	default:
		return "", 0, errors.New("unsupported atyp")
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(r, portBuf); err != nil {
		return "", 0, err
	}
	return host, binary.BigEndian.Uint16(portBuf), nil
}

func (s *localProxyServer) handleSOCKS5UDPAssociate(tcpConn net.Conn, clientIP string) {
	_ = tcpConn.SetDeadline(time.Time{})
	localIP := "0.0.0.0"
	if la, ok := tcpConn.LocalAddr().(*net.TCPAddr); ok && la.IP != nil {
		localIP = la.IP.String()
	}
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(localIP), Port: 0})
	if err != nil {
		_, _ = tcpConn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer udpConn.Close()

	bindAddr := udpConn.LocalAddr().(*net.UDPAddr)
	reply := make([]byte, 10)
	reply[0], reply[1], reply[2], reply[3] = 0x05, 0x00, 0x00, 0x01
	ip4 := bindAddr.IP.To4()
	if ip4 == nil {
		ip4 = net.IPv4(0, 0, 0, 0).To4()
	}
	copy(reply[4:8], ip4)
	binary.BigEndian.PutUint16(reply[8:10], uint16(bindAddr.Port))
	if _, err := tcpConn.Write(reply); err != nil {
		return
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 64)
		for {
			if _, rErr := tcpConn.Read(buf); rErr != nil {
				return
			}
		}
	}()

	upstream, err := net.ListenUDP("udp", &net.UDPAddr{Port: 0})
	if err != nil {
		return
	}
	defer upstream.Close()

	var clientUDPAddr atomic.Pointer[net.UDPAddr]
	rec := s.beginConn(clientIP, "SOCKS5-UDP", fmt.Sprintf(":%d", bindAddr.Port), "", "udp-direct")
	defer s.endConn(rec, "ok", "")

	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, rErr := upstream.ReadFromUDP(buf)
			if rErr != nil {
				return
			}
			cli := clientUDPAddr.Load()
			if cli == nil {
				continue
			}
			hdr := encodeSOCKS5UDPHeader(from.IP, uint16(from.Port))
			pkt := append(hdr, buf[:n]...)
			_, _ = udpConn.WriteToUDP(pkt, cli)
			s.udpPackets.Add(1)
			s.rxBytes.Add(int64(n))
			rec.rx.Add(int64(n))
		}
	}()

	go func() {
		buf := make([]byte, 65535)
		for {
			n, cliAddr, rErr := udpConn.ReadFromUDP(buf)
			if rErr != nil {
				return
			}
			if n < 4 || buf[2] != 0x00 { // skip fragmented UDP
				continue
			}
			clientUDPAddr.Store(cliAddr)
			r := bytes.NewReader(buf[4:n])
			host, port, hErr := readSOCKS5Addr(r, buf[3])
			if hErr != nil {
				continue
			}
			payload := make([]byte, r.Len())
			_, _ = io.ReadFull(r, payload)
			origTarget := net.JoinHostPort(host, strconv.Itoa(int(port)))
			target, _, blocked, _ := s.evaluateTarget(clientIP, "SOCKS5-UDP", origTarget)
			if blocked {
				continue
			}
			dst, rErr2 := net.ResolveUDPAddr("udp", target)
			if rErr2 != nil {
				continue
			}
			_, _ = upstream.WriteToUDP(payload, dst)
			s.udpPackets.Add(1)
			s.txBytes.Add(int64(len(payload)))
			rec.tx.Add(int64(len(payload)))
		}
	}()

	<-done
}

func encodeSOCKS5UDPHeader(ip net.IP, port uint16) []byte {
	if ip4 := ip.To4(); ip4 != nil {
		out := make([]byte, 10)
		out[3] = 0x01
		copy(out[4:8], ip4)
		binary.BigEndian.PutUint16(out[8:10], port)
		return out
	}
	ip16 := ip.To16()
	out := make([]byte, 22)
	out[3] = 0x04
	copy(out[4:20], ip16)
	binary.BigEndian.PutUint16(out[20:22], port)
	return out
}

// ---------- HTTP / HTTPS CONNECT + Built-in PAC Server ----------

func (s *localProxyServer) checkHTTPAuth(req *http.Request) bool {
	if s.cfg.Username == "" {
		return true
	}
	h := req.Header.Get("Proxy-Authorization")
	if !strings.HasPrefix(h, "Basic ") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(h, "Basic ")))
	if err != nil {
		return false
	}
	parts := strings.SplitN(string(raw), ":", 2)
	if len(parts) != 2 {
		return false
	}
	return s.checkAuth(parts[0], parts[1])
}

func (s *localProxyServer) servePAC(conn net.Conn, req *http.Request) {
	host := req.Host
	if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
		host = h
	}
	if host == "" {
		if v4 := collectLANIPv4s(); len(v4) > 0 {
			host = v4[0]
		} else {
			host = "127.0.0.1"
		}
	}
	port := s.cfg.Port

	var directChecks []string
	directChecks = append(directChecks,
		`isPlainHostName(host)`,
		`shExpMatch(host, "*.local")`,
		`isInNet(dnsResolve(host), "127.0.0.0", "255.0.0.0")`,
		`isInNet(dnsResolve(host), "10.0.0.0", "255.0.0.0")`,
		`isInNet(dnsResolve(host), "172.16.0.0", "255.240.0.0")`,
		`isInNet(dnsResolve(host), "192.168.0.0", "255.255.0.0")`,
	)
	s.rulesMu.RLock()
	for _, r := range s.rules {
		if r.action == "DIRECT" && r.hostOnly != "" {
			directChecks = append(directChecks, fmt.Sprintf(`shExpMatch(host, %q)`, r.hostOnly))
		}
	}
	s.rulesMu.RUnlock()

	script := fmt.Sprintf(`function FindProxyForURL(url, host) {
  if (%s) {
    return "DIRECT";
  }
  return "PROXY %s:%d; SOCKS5 %s:%d; SOCKS %s:%d; DIRECT";
}
`, strings.Join(directChecks, " ||\n      "), host, port, host, port, host, port)

	resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: no-cache\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(script), script)
	_, _ = io.WriteString(conn, resp)
}

func (s *localProxyServer) handleHTTPProxyConn(conn net.Conn, br *bufio.Reader, clientIP string) {
	req, err := http.ReadRequest(br)
	if err != nil {
		s.recordSimpleHistory(clientIP, "HTTP", "-", "parse", "error", err.Error())
		return
	}
	defer func() {
		if req.Body != nil {
			_ = req.Body.Close()
		}
	}()

	// 内置 PAC 自动配置与健康检查（无需鉴权，方便 iOS / macOS / Switch / Windows 一键自动配置）
	if req.Method == http.MethodGet && req.URL != nil && req.URL.Host == "" {
		if req.URL.Path == "/proxy.pac" || req.URL.Path == "/wpad.dat" {
			s.servePAC(conn, req)
			return
		}
		if req.URL.Path == "/__proxy/status" || req.URL.Path == "/__proxy/health" {
			body := GetLocalProxyStatusJSON()
			resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			_, _ = io.WriteString(conn, resp)
			return
		}
	}

	if !s.checkHTTPAuth(req) {
		_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"MultiVPN Proxy\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		s.recordSimpleHistory(clientIP, "HTTP", req.Host, "auth", "auth_fail", "missing or invalid Basic auth")
		return
	}

	target := req.Host
	if req.Method == http.MethodConnect {
		if !strings.Contains(target, ":") {
			target = net.JoinHostPort(target, "443")
		}
		origTarget := target
		finalTarget, routeHint, blocked, _ := s.evaluateTarget(clientIP, "HTTPS-CONNECT", origTarget)
		if blocked {
			_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		s.bridgeViaRoute(conn, br, clientIP, "HTTPS-CONNECT", finalTarget, origTarget, routeHint, func() error {
			_, wErr := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			return wErr
		})
		return
	}

	if target == "" && req.URL != nil {
		target = req.URL.Host
	}
	if target == "" {
		s.recordSimpleHistory(clientIP, "HTTP", "-", "parse", "error", "empty target host")
		return
	}
	if !strings.Contains(target, ":") {
		target = net.JoinHostPort(target, "80")
	}
	origTarget := target
	finalTarget, routeHint, blocked, _ := s.evaluateTarget(clientIP, "HTTP", origTarget)
	if blocked {
		_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}

	var buf strings.Builder
	reqURI := req.URL.RequestURI()
	if reqURI == "" {
		reqURI = "/"
	}
	fmt.Fprintf(&buf, "%s %s %s\r\n", req.Method, reqURI, req.Proto)
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	req.Header.Set("Connection", "close")
	if req.Host != "" {
		fmt.Fprintf(&buf, "Host: %s\r\n", req.Host)
	}
	_ = req.Header.Write(&buf)
	buf.WriteString("\r\n")

	pr, pw := io.Pipe()
	go func() {
		defer pw.Close()
		_, _ = io.WriteString(pw, buf.String())
		if req.Body != nil {
			_, _ = io.Copy(pw, req.Body)
		}
		_, _ = io.Copy(pw, br)
	}()

	s.bridgeViaRoute(conn, pr, clientIP, "HTTP", finalTarget, origTarget, routeHint, nil)
}

// ---------- Zero-Dep Pure-Go mDNS Responder (<mdns_host>.local) ----------

func startMDNSResponder(hostLabel string) chan struct{} {
	stop := make(chan struct{})
	fqdn := strings.ToLower(strings.TrimSuffix(hostLabel, ".local")) + ".local."
	go func() {
		defer func() {
			if r := recover(); r != nil {
				Logf("[lan-proxy-mdns] panic recovered: %v", r)
			}
		}()
		addr := &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
		conn, err := net.ListenMulticastUDP("udp4", nil, addr)
		if err != nil {
			Logf("[lan-proxy-mdns] 监听 multicast 5353 失败（忽略）: %v", err)
			return
		}
		defer conn.Close()
		go func() {
			<-stop
			_ = conn.Close()
		}()
		buf := make([]byte, 1500)
		for {
			n, from, rErr := conn.ReadFromUDP(buf)
			if rErr != nil {
				return
			}
			if n < 12 {
				continue
			}
			// Must be a query (QR == 0) with QDCOUNT >= 1
			if buf[2]&0x80 != 0 {
				continue
			}
			qdCount := int(binary.BigEndian.Uint16(buf[4:6]))
			if qdCount < 1 {
				continue
			}
			qName, off := parseDNSName(buf[:n], 12)
			if off+4 > n || strings.ToLower(qName) != fqdn {
				continue
			}
			qType := binary.BigEndian.Uint16(buf[off : off+2])
			if qType != 1 && qType != 255 { // A or ANY
				continue
			}
			v4s := collectLANIPv4s()
			if len(v4s) == 0 {
				continue
			}
			ip := net.ParseIP(v4s[0]).To4()
			if ip == nil {
				continue
			}
			resp := buildMDNSAResponse(buf[0:2], fqdn, ip)
			_, _ = conn.WriteToUDP(resp, addr)
			if from != nil {
				_, _ = conn.WriteToUDP(resp, from)
			}
		}
	}()
	return stop
}

func parseDNSName(pkt []byte, offset int) (string, int) {
	var labels []string
	i := offset
	for i < len(pkt) {
		l := int(pkt[i])
		if l == 0 {
			return strings.Join(labels, ".") + ".", i + 1
		}
		if l&0xC0 == 0xC0 || i+1+l > len(pkt) {
			return "", len(pkt)
		}
		labels = append(labels, string(pkt[i+1:i+1+l]))
		i += 1 + l
	}
	return "", len(pkt)
}

func buildMDNSAResponse(txID []byte, fqdn string, ip4 net.IP) []byte {
	var out bytes.Buffer
	out.Write(txID)
	out.Write([]byte{0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00})
	for _, label := range strings.Split(strings.TrimSuffix(fqdn, "."), ".") {
		out.WriteByte(byte(len(label)))
		out.WriteString(label)
	}
	out.WriteByte(0x00)
	// Type A (1), Class IN + cache-flush (0x8001), TTL 120s, RDLENGTH 4
	out.Write([]byte{0x00, 0x01, 0x80, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04})
	out.Write(ip4.To4())
	return out.Bytes()
}

// ---------- WSS Sync Bridge (WG / WSS / KCP modes) ----------

func bridgeLocalViaWSSSync(local net.Conn, target string, node NodeConfig, afterConnect func() error) bool {
	u, err := url.Parse(strings.TrimSpace(node.H2Fallback))
	if err != nil {
		return false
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
	wsTLS := buildFallbackTLSConfig(u, node.H2Insecure)
	wsTLS.NextProtos = []string{"http/1.1"}
	dialer := websocket.Dialer{
		NetDialContext:   SmartDialContext,
		HandshakeTimeout: time.Duration(cfg.DialTimeoutSec) * time.Second,
		ReadBufferSize:   bufBytes,
		WriteBufferSize:  bufBytes,
		TLSClientConfig:  wsTLS,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	hdr := http.Header{"Authorization": []string{"Bearer " + node.AuthToken}}
	ws, _, err := dialer.DialContext(ctx, wsURL.String(), hdr)
	cancel()
	if err != nil {
		return false
	}
	defer ws.Close()

	if afterConnect != nil {
		if err := afterConnect(); err != nil {
			return true
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer ws.Close()
		defer func() {
			if rec := recover(); rec != nil {
				Logf("[lan-proxy-wss] tx panic recovered: %v", rec)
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
				Logf("[lan-proxy-wss] rx panic recovered: %v", rec)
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
	return true
}
