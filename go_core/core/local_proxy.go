package core

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"github.com/gorilla/websocket"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// LocalProxyStatus 局域网共享代理运行状态
type LocalProxyStatus struct {
	Running  bool     `json:"running"`
	Port     int      `json:"port"`
	AllowLAN bool     `json:"allow_lan"`
	BindAddr string   `json:"bind_addr"`
	LANIPs   []string `json:"lan_ips"`
	Active   int64    `json:"active_conns"`
	Total    int64    `json:"total_conns"`
}

type localProxyServer struct {
	ln       net.Listener
	port     int
	allowLAN bool
	bindAddr string
	closed   atomic.Bool
	active   atomic.Int64
	total    atomic.Int64
}

var (
	lpMu      sync.Mutex
	lpServer  *localProxyServer
	lpMgrPtr  atomic.Pointer[TunnelManager]
)

// SetActiveTunnelManager 供本地共享代理感知当前活跃隧道并路由流量
func SetActiveTunnelManager(mgr *TunnelManager) {
	lpMgrPtr.Store(mgr)
}

func collectLANIPv4s() []string {
	var ips []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return ips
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
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP != nil {
				if ip4 := ipn.IP.To4(); ip4 != nil && !ip4.IsLoopback() && !ip4.IsLinkLocalUnicast() {
					ips = append(ips, ip4.String())
				}
			}
		}
	}
	return ips
}

// StartLocalProxy 启动混合协议局域网代理（同一端口同时支持 HTTP/HTTPS CONNECT 与 SOCKS5）
func StartLocalProxy(port int, allowLAN bool) error {
	if port < 1024 || port > 65535 {
		port = 10809
	}
	host := "127.0.0.1"
	if allowLAN {
		host = "0.0.0.0"
	}
	bindAddr := net.JoinHostPort(host, strconv.Itoa(port))

	lpMu.Lock()
	if lpServer != nil {
		old := lpServer
		lpServer = nil
		old.closed.Store(true)
		_ = old.ln.Close()
	}
	ln, err := net.Listen("tcp", bindAddr)
	if err != nil {
		lpMu.Unlock()
		return fmt.Errorf("监听 %s 失败: %w", bindAddr, err)
	}
	srv := &localProxyServer{
		ln:       ln,
		port:     port,
		allowLAN: allowLAN,
		bindAddr: bindAddr,
	}
	lpServer = srv
	lpMu.Unlock()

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
				handleLocalProxyConn(c)
			}(conn)
		}
	}()

	Logf("[lan-proxy] 混合代理已启动 (HTTP+SOCKS5) -> %s (LAN IPs: %v)", bindAddr, collectLANIPv4s())
	return nil
}

func StopLocalProxy() {
	lpMu.Lock()
	srv := lpServer
	lpServer = nil
	lpMu.Unlock()
	if srv != nil {
		srv.closed.Store(true)
		_ = srv.ln.Close()
		Logf("[lan-proxy] 混合代理已停止 (%s)", srv.bindAddr)
	}
}

func GetLocalProxyStatusJSON() string {
	lpMu.Lock()
	srv := lpServer
	lpMu.Unlock()
	st := LocalProxyStatus{
		LANIPs: collectLANIPv4s(),
	}
	if srv != nil && !srv.closed.Load() {
		st.Running = true
		st.Port = srv.port
		st.AllowLAN = srv.allowLAN
		st.BindAddr = srv.bindAddr
		st.Active = srv.active.Load()
		st.Total = srv.total.Load()
	}
	b, _ := json.Marshal(st)
	return string(b)
}

func handleLocalProxyConn(conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(conn)
	first, err := br.Peek(1)
	if err != nil || len(first) == 0 {
		return
	}
	if first[0] == 0x05 {
		handleSOCKS5Conn(conn, br)
		return
	}
	handleHTTPProxyConn(conn, br)
}

func bridgeViaBestRoute(local net.Conn, target string, afterConnect func() error) {
	_ = local.SetDeadline(time.Time{})

	mgr := lpMgrPtr.Load()
	if mgr != nil {
		// 1. 纯代理模式：直接复用活跃 H3 / H2 / WSS 连接池，零 gVisor 开销且不走回环
		if pure := mgr.fastPure.Load(); pure != nil && !pure.IsClosed() {
			if afterConnect != nil {
				if err := afterConnect(); err != nil {
					return
				}
			}
			pure.bridgeTCPConn(local, target)
			return
		}
		// 2. WG / WG-over-WSS / WG-over-KCP 模式：若节点配置了 H2Fallback，同步走 WSS 代理确保不绕过 VPN
		if strings.TrimSpace(mgr.node.H2Fallback) != "" {
			if bridgeLocalViaWSSSync(local, target, mgr.node, afterConnect) {
				return
			}
			if GetTuningConfig().LogTunnelFailures {
				Logf("[tunnel-err] [lan-proxy->wss] %s 失败，尝试直连", target)
			}
		}
	}

	// 3. 未连接 VPN 或回退：走直连出口
	d := net.Dialer{Timeout: 8 * time.Second}
	remote, err := d.Dial("tcp", target)
	if err != nil {
		if GetTuningConfig().LogTunnelFailures {
			Logf("[tunnel-err] [lan-proxy-direct] %s 失败: %v", target, err)
		}
		return
	}
	defer remote.Close()

	if afterConnect != nil {
		if err := afterConnect(); err != nil {
			return
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(remote, local)
		if tc, ok := remote.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(local, remote)
	}()
	wg.Wait()
}

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func handleSOCKS5Conn(conn net.Conn, br *bufio.Reader) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	nMethods := int(hdr[1])
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	// 无认证回应: VER=5, METHOD=0
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil || req[0] != 0x05 {
		return
	}
	cmd := req[1]
	atyp := req[3]
	if cmd != 0x01 { // 仅支持 CONNECT
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch atyp {
	case 0x01: // IPv4
		ip := make([]byte, 4)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 0x03: // Domain
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(br, lenBuf); err != nil {
			return
		}
		d := make([]byte, int(lenBuf[0]))
		if _, err := io.ReadFull(br, d); err != nil {
			return
		}
		host = string(d)
	case 0x04: // IPv6
		ip := make([]byte, 16)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(br, portBuf); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf)
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))

	bc := &bufferedConn{Conn: conn, r: br}
	bridgeViaBestRoute(bc, target, func() error {
		_, wErr := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return wErr
	})
}

func handleHTTPProxyConn(conn net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	defer func() {
		if req.Body != nil {
			_ = req.Body.Close()
		}
	}()

	target := req.Host
	if req.Method == http.MethodConnect {
		if !strings.Contains(target, ":") {
			target = net.JoinHostPort(target, "443")
		}
		bc := &bufferedConn{Conn: conn, r: br}
		bridgeViaBestRoute(bc, target, func() error {
			_, wErr := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			return wErr
		})
		return
	}

	// 普通 HTTP 代理请求：通过当前隧道建立到目标端口的 TCP 连接并转发原始请求
	if target == "" && req.URL != nil {
		target = req.URL.Host
	}
	if target == "" {
		return
	}
	if !strings.Contains(target, ":") {
		target = net.JoinHostPort(target, "80")
	}

	var buf strings.Builder
	reqURI := req.URL.RequestURI()
	if reqURI == "" {
		reqURI = "/"
	}
	fmt.Fprintf(&buf, "%s %s %s\r\n", req.Method, reqURI, req.Proto)
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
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

	bc := &bufferedConn{Conn: conn, r: pr}
	bridgeViaBestRoute(bc, target, nil)
}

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
