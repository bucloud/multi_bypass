package core

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

func buildFallbackTLSConfig(u *url.URL, insecureFlag bool) *tls.Config {
	q := u.Query()
	insecure := insecureFlag || q.Get("insecure") == "1" || q.Get("skip_verify") == "1"
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecure,
	}
}

func randomSessionID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return hex.EncodeToString([]byte(time.Now().Format("20060102150405.000")))
}

type WSSTunnel struct {
	conns     []*websocket.Conn
	connsMu   sync.Mutex
	udpConn   net.PacketConn
	localAddr string
	peerMu    sync.RWMutex
	peerAddr  net.Addr
	txChan    chan []byte
	done      chan struct{}
	once      sync.Once
	closed    atomic.Bool
	activeCnt atomic.Int32
}

func StartWSSTunnel(h2FallbackURL, authToken string, insecureTLS bool, _ func([]byte)) (*WSSTunnel, error) {
	u, err := url.Parse(strings.TrimSpace(h2FallbackURL))
	if err != nil {
		return nil, err
	}
	tlsCfg := buildFallbackTLSConfig(u, insecureTLS)
	if h := u.Hostname(); h != "" {
		tlsCfg.ServerName = h
	}
	if u.Scheme == "https" || u.Scheme == "h3" {
		u.Scheme = "wss"
	} else if u.Scheme == "http" {
		u.Scheme = "ws"
	}
	u.Path = "/tunnel"
	q := u.Query()
	q.Set("target", "wg")
	q.Del("insecure")
	q.Del("skip_verify")
	u.RawQuery = q.Encode()

	cfg := GetTuningConfig()
	bufBytes := cfg.WSBufferKB * 1024
	sessionID := randomSessionID()
	hdr := http.Header{
		"Authorization": []string{"Bearer " + authToken},
		"X-Session-ID":  []string{sessionID},
	}

	var ips []string
	if host := u.Hostname(); host != "" && net.ParseIP(host) == nil {
		rCtx, rCancel := context.WithTimeout(context.Background(), 3*time.Second)
		if resolved, rErr := ResolveHostMulti(rCtx, host); rErr == nil && len(resolved) > 0 {
			ips = resolved
		}
		rCancel()
	}

	dialForIP := func(preferredIP string) (*websocket.Conn, error) {
		dialer := websocket.Dialer{
			NetDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return SmartDialContextPinned(ctx, network, addr, preferredIP)
			},
			HandshakeTimeout: time.Duration(cfg.DialTimeoutSec) * time.Second,
			ReadBufferSize:   bufBytes,
			WriteBufferSize:  bufBytes,
			TLSClientConfig:  tlsCfg.Clone(),
		}
		c, _, dErr := dialer.Dial(u.String(), hdr)
		return c, dErr
	}

	// 并发建立多条 WSS 连接（按同族多 IP 轮询分散，配合服务端 X-Session-ID 共享 UDP 池实现真正多 IP 并发加速）
	targetConns := cfg.WSSConns
	if targetConns <= 0 {
		targetConns = 4
	}
	type dialRes struct {
		c   *websocket.Conn
		ip  string
		err error
	}
	ch := make(chan dialRes, targetConns)
	for i := 0; i < targetConns; i++ {
		prefIP := ""
		if len(ips) > 0 {
			prefIP = ips[i%len(ips)]
		}
		go func(targetIP string) {
			defer func() {
				if rec := recover(); rec != nil {
					Logf("[wss] dial panic recovered: %v", rec)
					ch <- dialRes{err: errors.New("dial panic")}
				}
			}()
			c, dErr := dialForIP(targetIP)
			ch <- dialRes{c: c, ip: targetIP, err: dErr}
		}(prefIP)
	}

	var conns []*websocket.Conn
	var connIPs []string
	var lastErr error
	for i := 0; i < targetConns; i++ {
		r := <-ch
		if r.err == nil && r.c != nil {
			conns = append(conns, r.c)
			connIPs = append(connIPs, r.ip)
		} else if r.err != nil {
			lastErr = r.err
		}
	}
	if len(conns) == 0 {
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, errors.New("无法建立 WSS 隧道连接")
	}

	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		for _, c := range conns {
			_ = c.Close()
		}
		return nil, err
	}
	localAddr := udpConn.LocalAddr().String()
	Logf("[wss] WG-over-WSS 多IP并发隧道已连接 (%d/%d 条, IPs=%d, sid=%s) -> %s (local=%s)",
		len(conns), targetConns, len(ips), sessionID[:8], u.String(), localAddr)

	wt := &WSSTunnel{
		conns:     conns,
		udpConn:   udpConn,
		localAddr: localAddr,
		txChan:    make(chan []byte, cfg.TxQueueSize),
		done:      make(chan struct{}),
	}
	wt.activeCnt.Store(int32(len(conns)))

	// 本地 WireGuard UDP -> 共享发送队列
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				Logf("[wss] udp ReadFrom panic recovered: %v", rec)
				wt.Close()
			}
		}()
		buf := make([]byte, 2048)
		for {
			n, addr, rErr := wt.udpConn.ReadFrom(buf)
			if rErr != nil {
				wt.Close()
				return
			}
			if n > 0 {
				wt.peerMu.Lock()
				wt.peerAddr = addr
				wt.peerMu.Unlock()
				cp := make([]byte, n)
				copy(cp, buf[:n])
				select {
				case wt.txChan <- cp:
				case <-wt.done:
					return
				default:
				}
			}
		}
	}()

	var attachConn func(idx int, wsConn *websocket.Conn, prefIP string)
	attachConn = func(idx int, wsConn *websocket.Conn, prefIP string) {
		var dropOnce sync.Once
		var writeMu sync.Mutex
		dropConn := func() {
			dropOnce.Do(func() {
				_ = wsConn.Close()
				rem := wt.activeCnt.Add(-1)
				if rem <= 0 {
					wt.Close()
					return
				}
				// 后台补齐掉线/劣化连接，维持多 IP 并发数
				go func() {
					defer func() {
						if rec := recover(); rec != nil {
							Logf("[wss#%d] redial panic recovered: %v", idx, rec)
						}
					}()
					for _, wait := range []time.Duration{time.Second, 2 * time.Second, 5 * time.Second} {
						select {
						case <-wt.done:
							return
						case <-time.After(wait):
						}
						if wt.closed.Load() {
							return
						}
						newWS, rErr := dialForIP(prefIP)
						if rErr == nil && newWS != nil {
							if wt.closed.Load() {
								_ = newWS.Close()
								return
							}
							wt.connsMu.Lock()
							wt.conns = append(wt.conns, newWS)
							wt.connsMu.Unlock()
							wt.activeCnt.Add(1)
							Logf("[wss#%d] 劣化通道已自动重连补齐 (ip=%s)", idx, prefIP)
							attachConn(idx, newWS, prefIP)
							return
						}
					}
				}()
			})
		}

		// 并发发送协程（各条 WSS 共享 txChan 并发发包 + 4s 写超时剔除劣化连接）
		go func() {
			defer func() {
				if rec := recover(); rec != nil {
					Logf("[wss#%d] tx panic recovered: %v", idx, rec)
					dropConn()
				}
			}()
			ticker := time.NewTicker(20 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-wt.done:
					return
				case pkt := <-wt.txChan:
					writeMu.Lock()
					_ = wsConn.SetWriteDeadline(time.Now().Add(4 * time.Second))
					wErr := wsConn.WriteMessage(websocket.BinaryMessage, pkt)
					writeMu.Unlock()
					if wErr != nil {
						Logf("[wss#%d] 写异常/阻塞超时，切换通道: %v", idx, wErr)
						dropConn()
						return
					}
				case <-ticker.C:
					writeMu.Lock()
					_ = wsConn.SetWriteDeadline(time.Now().Add(4 * time.Second))
					pErr := wsConn.WriteControl(websocket.PingMessage, []byte("ping"), time.Now().Add(4*time.Second))
					writeMu.Unlock()
					if pErr != nil {
						dropConn()
						return
					}
				}
			}
		}()

		// 接收协程
		go func() {
			defer func() {
				if rec := recover(); rec != nil {
					Logf("[wss#%d] rx panic recovered: %v", idx, rec)
					dropConn()
				}
			}()
			for {
				msgType, data, rErr := wsConn.ReadMessage()
				if rErr != nil {
					Logf("[wss#%d] 读流结束: %v", idx, rErr)
					dropConn()
					return
				}
				if msgType == websocket.BinaryMessage && len(data) > 0 && !wt.closed.Load() {
					wt.peerMu.RLock()
					pa := wt.peerAddr
					wt.peerMu.RUnlock()
					if pa != nil {
						_, _ = wt.udpConn.WriteTo(data, pa)
					}
				}
			}
		}()
	}

	for idx, c := range conns {
		attachConn(idx, c, connIPs[idx])
	}

	return wt, nil
}

func (w *WSSTunnel) LocalEndpoint() string {
	if w == nil {
		return ""
	}
	return w.localAddr
}

func (w *WSSTunnel) SendPacket(pkt []byte) {
	if w == nil || w.closed.Load() {
		return
	}
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case w.txChan <- cp:
	default:
	}
}

func (w *WSSTunnel) IsClosed() bool {
	if w == nil {
		return true
	}
	return w.closed.Load() || w.activeCnt.Load() <= 0
}

func (w *WSSTunnel) Close() {
	if w == nil {
		return
	}
	w.once.Do(func() {
		w.closed.Store(true)
		close(w.done)
		if w.udpConn != nil {
			_ = w.udpConn.Close()
		}
		w.connsMu.Lock()
		for _, c := range w.conns {
			if c != nil {
				_ = c.Close()
			}
		}
		w.connsMu.Unlock()
	})
}
