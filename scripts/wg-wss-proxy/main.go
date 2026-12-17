package main

import (
	"context"
	"crypto/subtle"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
)

var (
	bufPool64K = sync.Pool{New: func() any { b := make([]byte, 64*1024); return &b }}
	bufPool2K  = sync.Pool{New: func() any { b := make([]byte, 2048); return &b }}
)

var upgrader = websocket.Upgrader{
	ReadBufferSize:  128 * 1024,
	WriteBufferSize: 128 * 1024,
	CheckOrigin:     func(r *http.Request) bool { return true },
}

func authOK(r *http.Request, token string) bool {
	if token == "" {
		return true
	}
	for _, h := range []string{"Authorization", "Proxy-Authorization"} {
		v := strings.TrimSpace(r.Header.Get(h))
		if v == "" {
			continue
		}
		v = strings.TrimPrefix(v, "Bearer ")
		if subtle.ConstantTimeCompare([]byte(v), []byte(token)) == 1 {
			return true
		}
	}
	return false
}

func closeWrite(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
		return
	}
	_ = c.Close()
}


type wgSessionConn struct {
	ws      *websocket.Conn
	writeMu sync.Mutex
}

type wgSession struct {
	id      string
	udpConn net.Conn
	mu      sync.Mutex
	conns   []*wgSessionConn
	rr      atomic.Uint64
	closed  atomic.Bool
}

var (
	wgSessionsMu sync.Mutex
	wgSessions   = map[string]*wgSession{}
)

func getOrCreateWGSession(sid, wgTarget string) (*wgSession, error) {
	wgSessionsMu.Lock()
	defer wgSessionsMu.Unlock()
	if s, ok := wgSessions[sid]; ok && !s.closed.Load() {
		return s, nil
	}
	udpConn, err := net.DialTimeout("udp", wgTarget, 3*time.Second)
	if err != nil {
		return nil, err
	}
	s := &wgSession{id: sid, udpConn: udpConn}
	wgSessions[sid] = s
	go s.rxLoop()
	return s, nil
}

func (s *wgSession) addConn(c *wgSessionConn) {
	s.mu.Lock()
	s.conns = append(s.conns, c)
	s.mu.Unlock()
}

func (s *wgSession) removeConn(c *wgSessionConn) {
	s.mu.Lock()
	out := s.conns[:0]
	for _, item := range s.conns {
		if item != c {
			out = append(out, item)
		}
	}
	s.conns = out
	empty := len(s.conns) == 0
	s.mu.Unlock()
	_ = c.ws.Close()
	if empty {
		s.close()
	}
}

func (s *wgSession) close() {
	if s.closed.Swap(true) {
		return
	}
	wgSessionsMu.Lock()
	if cur, ok := wgSessions[s.id]; ok && cur == s {
		delete(wgSessions, s.id)
	}
	wgSessionsMu.Unlock()
	_ = s.udpConn.Close()
	s.mu.Lock()
	for _, c := range s.conns {
		_ = c.ws.Close()
	}
	s.conns = nil
	s.mu.Unlock()
}

func (s *wgSession) rxLoop() {
	defer s.close()
	bp := bufPool2K.Get().(*[]byte)
	defer bufPool2K.Put(bp)
	buf := *bp
	for {
		n, err := s.udpConn.Read(buf)
		if err != nil {
			return
		}
		if n <= 0 {
			continue
		}
		pkt := buf[:n]
		s.mu.Lock()
		nConns := len(s.conns)
		snapshot := make([]*wgSessionConn, nConns)
		copy(snapshot, s.conns)
		s.mu.Unlock()
		if nConns == 0 {
			return
		}
		start := int(s.rr.Add(1) % uint64(nConns))
		for i := 0; i < nConns; i++ {
			c := snapshot[(start+i)%nConns]
			c.writeMu.Lock()
			_ = c.ws.SetWriteDeadline(time.Now().Add(4 * time.Second))
			wErr := c.ws.WriteMessage(websocket.BinaryMessage, pkt)
			c.writeMu.Unlock()
			if wErr == nil {
				break
			}
			s.removeConn(c)
		}
	}
}

func serveSharedWGSession(sid, wgTarget string, ws *websocket.Conn) {
	sess, err := getOrCreateWGSession(sid, wgTarget)
	if err != nil {
		log.Printf("[wg-ws] session %s dial udp %s err: %v", sid, wgTarget, err)
		return
	}
	sc := &wgSessionConn{ws: ws}
	sess.addConn(sc)
	defer sess.removeConn(sc)
	for {
		mt, data, rErr := ws.ReadMessage()
		if rErr != nil {
			return
		}
		if mt == websocket.BinaryMessage && len(data) > 0 {
			if _, wErr := sess.udpConn.Write(data); wErr != nil {
				return
			}
		}
	}
}

func handleTunnelWS(w http.ResponseWriter, r *http.Request, wgTarget, token string) {
	if !authOK(r, token) {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	if target == "probe" {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err == nil {
			_ = ws.Close()
		}
		return
	}

	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer ws.Close()

	// 1. WG-over-WSS (UDP): 若携带 X-Session-ID，则多条 WSS 共享同一 UDP socket，避免 wg0 端点漂移
	if target == "" || target == "wg" {
		if sid := strings.TrimSpace(r.Header.Get("X-Session-ID")); sid != "" {
			serveSharedWGSession(sid, wgTarget, ws)
			return
		}
		udpConn, err := net.DialTimeout("udp", wgTarget, 3*time.Second)
		if err != nil {
			log.Printf("[wg-ws] dial udp %s err: %v", wgTarget, err)
			return
		}
		defer udpConn.Close()

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			defer udpConn.Close()
			for {
				mt, data, rErr := ws.ReadMessage()
				if rErr != nil {
					return
				}
				if mt == websocket.BinaryMessage && len(data) > 0 {
					if _, wErr := udpConn.Write(data); wErr != nil {
						return
					}
				}
			}
		}()
		go func() {
			defer wg.Done()
			defer ws.Close()
			bp := bufPool2K.Get().(*[]byte)
			defer bufPool2K.Put(bp)
			buf := *bp
			for {
				n, rErr := udpConn.Read(buf)
				if rErr != nil {
					return
				}
				if n > 0 {
					if wErr := ws.WriteMessage(websocket.BinaryMessage, buf[:n]); wErr != nil {
						return
					}
				}
			}
		}()
		wg.Wait()
		return
	}

	// 2. Pure WSS TCP stream (target=host:port)
	if _, _, err := net.SplitHostPort(target); err != nil {
		return
	}
	dialer := &net.Dialer{Timeout: 6 * time.Second, KeepAlive: 30 * time.Second}
	tcpConn, err := dialer.DialContext(r.Context(), "tcp", target)
	if err != nil {
		return
	}
	defer tcpConn.Close()
	if tc, ok := tcpConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer closeWrite(tcpConn)
		for {
			mt, data, rErr := ws.ReadMessage()
			if rErr != nil {
				return
			}
			if mt == websocket.BinaryMessage && len(data) > 0 {
				if _, wErr := tcpConn.Write(data); wErr != nil {
					return
				}
			}
		}
	}()
	go func() {
		defer wg.Done()
		defer ws.Close()
		bp := bufPool64K.Get().(*[]byte)
		defer bufPool64K.Put(bp)
		buf := *bp
		for {
			n, rErr := tcpConn.Read(buf)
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
	wg.Wait()
}

func handleConnect(w http.ResponseWriter, r *http.Request, token string) {
	if !authOK(r, token) {
		http.Error(w, "Proxy Authentication Required", http.StatusProxyAuthRequired)
		return
	}
	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	if _, _, err := net.SplitHostPort(host); err != nil {
		http.Error(w, "Invalid CONNECT target", http.StatusBadRequest)
		return
	}
	if r.Header.Get("X-Pure-Probe") == "1" {
		w.WriteHeader(http.StatusOK)
		return
	}

	dialer := &net.Dialer{Timeout: 6 * time.Second, KeepAlive: 30 * time.Second}
	targetConn, err := dialer.DialContext(r.Context(), "tcp", host)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer targetConn.Close()
	if tc, ok := targetConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	// HTTP/1.1 Hijack
	if hj, ok := w.(http.Hijacker); ok {
		clientConn, _, hErr := hj.Hijack()
		if hErr != nil {
			return
		}
		defer clientConn.Close()
		if _, wErr := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); wErr != nil {
			return
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			defer closeWrite(targetConn)
			bp := bufPool64K.Get().(*[]byte)
			defer bufPool64K.Put(bp)
			_, _ = io.CopyBuffer(targetConn, clientConn, *bp)
		}()
		go func() {
			defer wg.Done()
			defer closeWrite(clientConn)
			bp := bufPool64K.Get().(*[]byte)
			defer bufPool64K.Put(bp)
			_, _ = io.CopyBuffer(clientConn, targetConn, *bp)
		}()
		wg.Wait()
		return
	}

	// HTTP/2 & HTTP/3 Streaming CONNECT
	w.WriteHeader(http.StatusOK)
	flusher, canFlush := w.(http.Flusher)
	if canFlush {
		flusher.Flush()
	}

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	// 若客户端取消流，立刻关闭目标连接以解除阻塞读
	go func() {
		<-ctx.Done()
		_ = targetConn.Close()
	}()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer closeWrite(targetConn)
		bp := bufPool64K.Get().(*[]byte)
		defer bufPool64K.Put(bp)
		_, _ = io.CopyBuffer(targetConn, r.Body, *bp)
	}()

	bp := bufPool64K.Get().(*[]byte)
	defer bufPool64K.Put(bp)
	buf := *bp
	for {
		n, rErr := targetConn.Read(buf)
		if n > 0 {
			if _, wErr := w.Write(buf[:n]); wErr != nil {
				cancel()
				break
			}
			if canFlush {
				flusher.Flush()
			}
		}
		if rErr != nil {
			break
		}
	}
	wg.Wait()
}



func main() {
	listen := flag.String("listen", ":443,:10810", "Comma-separated HTTPS/H2/H3/WSS dual-stack listen addresses")
	httpAddr := flag.String("http", ":80", "HTTP-01 ACME challenge listen address")
	domain := flag.String("domain", "", "Comma-separated domains for ACME (e.g. s.example.com,*.example.com)")
	certFile := flag.String("cert", "", "Optional static TLS cert PEM path")
	keyFile := flag.String("key", "", "Optional static TLS key PEM path")
	cacheDir := flag.String("cert-dir", "/var/lib/wg-wss-proxy/certs", "ACME/TLS cert cache directory")
	cfZones := flag.String("zone", "", "Comma-separated Cloudflare zones for auto DNS + cert (also reads CF_ZONES)")
	cfName := flag.String("name", "", "Single DNS record name under -zone, e.g. hk1 (also reads CF_NAME)")
	cfIPv4 := flag.String("ipv4", "", "Optional manual IPv4 override for DNS registration (also reads CF_IPV4)")
	cfIPv6 := flag.String("ipv6", "", "Optional manual IPv6 override for DNS registration (also reads CF_IPV6)")
	cfToken := flag.String("cf-token", "", "Cloudflare API Token for DNS-01 auto-renew (also reads CF_API_TOKEN / CF_Token)")
	wgTarget := flag.String("wg", "127.0.0.1:10808", "WireGuard UDP target")
	kcpListen := flag.String("kcp-listen", ":10811", "Optional WG-over-KCP(+FEC) UDP listen address (set off to disable)")
	token := flag.String("token", "", "Client Bearer auth token")
	adminToken := flag.String("admin-token", "", "Independent Admin Bearer token for Worker/CLI")
	wgIface := flag.String("wg-iface", "wg0", "WireGuard interface name")
	wgSubnet := flag.String("wg-subnet", "10.172.96", "IPv4 /24 prefix for auto peer allocation")
	wgSubnet6 := flag.String("wg-subnet6", "fd00:10:172:96", "IPv6 /64 prefix for auto peer allocation")
	dataDir := flag.String("data-dir", "/var/lib/wg-wss-proxy", "Persistent state directory")
	srcDir := flag.String("src-dir", "/usr/local/src/wg-wss-proxy", "Local mini source directory for self-update")
	tarURL := flag.String("tar-url", "", "Optional mini source tarball URL for self-update")
	selfUpdate := flag.Bool("self-update", false, "Update binary from mini source/tarball and exit")
	flag.Parse()

	if *selfUpdate {
		if err := SelfUpdate(*srcDir, *tarURL); err != nil {
			log.Fatalf("self-update failed: %v", err)
		}
		return
	}

	wgMgr := NewWGManager(*wgIface, *wgSubnet, *wgSubnet6, *dataDir, *srcDir, *adminToken)

	effZones := strings.TrimSpace(*cfZones)
	if effZones == "" {
		effZones = strings.TrimSpace(os.Getenv("CF_ZONES"))
	}
	effName := strings.TrimSpace(*cfName)
	if effName == "" {
		effName = strings.TrimSpace(os.Getenv("CF_NAME"))
	}
	effCFToken := strings.TrimSpace(*cfToken)
	if effCFToken == "" {
		effCFToken = strings.TrimSpace(os.Getenv("CF_API_TOKEN"))
	}
	if effCFToken == "" {
		effCFToken = strings.TrimSpace(os.Getenv("CF_Token"))
	}

	if *domain == "" && (effZones == "" || effName == "") && (*certFile == "" || *keyFile == "") {
		log.Fatal("must specify -domain, or (-zone and -name), or (-cert & -key)")
	}

	rootCtx, rootCancel := context.WithCancel(context.Background())
	defer rootCancel()

	effIPv4 := strings.TrimSpace(*cfIPv4)
	if effIPv4 == "" {
		effIPv4 = strings.TrimSpace(os.Getenv("CF_IPV4"))
	}
	effIPv6 := strings.TrimSpace(*cfIPv6)
	if effIPv6 == "" {
		effIPv6 = strings.TrimSpace(os.Getenv("CF_IPV6"))
	}

	tlsCfg, acmeHTTPHandler, err := buildTLSConfig(rootCtx, *domain, effZones, effName, effIPv4, effIPv6, *certFile, *keyFile, *cacheDir, effCFToken)
	if err != nil {
		log.Fatalf("TLS init failed: %v", err)
	}

	if acmeHTTPHandler != nil && *httpAddr != "" {
		go func() {
			log.Printf("ACME HTTP-01 challenge listening on %s", *httpAddr)
			if hErr := (&http.Server{
				Addr:              *httpAddr,
				Handler:           acmeHTTPHandler,
				ReadHeaderTimeout: 10 * time.Second,
			}).ListenAndServe(); hErr != nil && hErr != http.ErrServerClosed {
				log.Printf("HTTP-01 server err: %v", hErr)
			}
		}()
	}

	mainHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			handleConnect(w, r, *token)
			return
		}
		if r.URL.Path == "/tunnel" {
			handleTunnelWS(w, r, *wgTarget, *token)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/admin/") {
			wgMgr.HandleAdmin(w, r)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})

	var addrs []string
	for _, a := range strings.Split(*listen, ",") {
		a = strings.TrimSpace(a)
		if a != "" {
			addrs = append(addrs, a)
		}
	}
	if len(addrs) == 0 {
		log.Fatal("no listen addresses specified")
	}

	h3TLSCfg := http3.ConfigureTLSConfig(tlsCfg)
	var tcpSrvs []*http.Server
	var h3Srvs []*http3.Server
	var srvWG sync.WaitGroup

	for _, addr := range addrs {
		listenAddr := addr
		// 注意：长连接隧道不可设置全局 ReadTimeout/WriteTimeout，否则活跃连接会被误杀
		tcpSrv := &http.Server{
			Addr:              listenAddr,
			Handler:           mainHandler,
			TLSConfig:         tlsCfg,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		_ = http2.ConfigureServer(tcpSrv, &http2.Server{
			MaxConcurrentStreams: 1024,
			MaxReadFrameSize:     1 << 20,
		})
		tcpSrvs = append(tcpSrvs, tcpSrv)

		h3Srv := &http3.Server{
			Addr:      listenAddr,
			Handler:   mainHandler,
			TLSConfig: h3TLSCfg,
			QUICConfig: &quic.Config{
				MaxIncomingStreams: 1024,
				KeepAlivePeriod:    20 * time.Second,
			},
		}
		h3Srvs = append(h3Srvs, h3Srv)

		srvWG.Add(1)
		go func() {
			defer srvWG.Done()
			log.Printf("Unified Go proxy TCP (H1/WSS + H2) listening on %s", listenAddr)
			if tErr := tcpSrv.ListenAndServeTLS("", ""); tErr != nil && tErr != http.ErrServerClosed {
				log.Printf("TCP server %s stopped: %v", listenAddr, tErr)
			}
		}()

		go func() {
			log.Printf("Unified Go proxy UDP (HTTP/3) listening on %s", listenAddr)
			if h3Err := h3Srv.ListenAndServe(); h3Err != nil {
				log.Printf("HTTP/3 server %s stopped: %v", listenAddr, h3Err)
			}
		}()
	}

	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		rootCancel()
		for _, s := range h3Srvs {
			_ = s.Close()
		}
		for _, s := range tcpSrvs {
			_ = s.Close()
		}
	}()

	startKCPServer(rootCtx, *kcpListen, *wgTarget)
	log.Printf("Unified Go proxy started on %v (domain=%s wg=%s kcp=%s)", addrs, *domain, *wgTarget, *kcpListen)
	srvWG.Wait()
}
