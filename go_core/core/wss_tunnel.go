package core

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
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

type WSSTunnel struct {
	conn      *websocket.Conn
	udpConn   net.PacketConn
	localAddr string
	peerMu    sync.RWMutex
	peerAddr  net.Addr
	txChan    chan []byte
	done      chan struct{}
	once      sync.Once
	closed    bool
	mu        sync.Mutex
}

func StartWSSTunnel(h2FallbackURL, authToken string, insecureTLS bool, _ func([]byte)) (*WSSTunnel, error) {
	u, err := url.Parse(strings.TrimSpace(h2FallbackURL))
	if err != nil {
		return nil, err
	}
	tlsCfg := buildFallbackTLSConfig(u, insecureTLS)
	if u.Scheme == "https" {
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

	dialer := websocket.Dialer{
		NetDialContext:   SmartDialContext,
		HandshakeTimeout: 6 * time.Second,
		ReadBufferSize:   65536,
		WriteBufferSize:  65536,
		TLSClientConfig:  tlsCfg,
	}
	hdr := http.Header{"Authorization": []string{"Bearer " + authToken}}
	c, _, err := dialer.Dial(u.String(), hdr)
	if err != nil {
		return nil, err
	}

	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	localAddr := udpConn.LocalAddr().String()
	Logf("[wss] WG-over-WSS 隧道已连接 -> %s (local=%s)", u.String(), localAddr)

	wt := &WSSTunnel{
		conn:      c,
		udpConn:   udpConn,
		localAddr: localAddr,
		txChan:    make(chan []byte, 2048),
		done:      make(chan struct{}),
	}

	// 本地 WireGuard UDP -> WebSocket 发送队列
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := wt.udpConn.ReadFrom(buf)
			if err != nil {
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

	// WebSocket 发送协程
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-wt.done:
				return
			case pkt := <-wt.txChan:
				if err := wt.conn.WriteMessage(websocket.BinaryMessage, pkt); err != nil {
					wt.Close()
					return
				}
			case <-ticker.C:
				_ = wt.conn.WriteControl(websocket.PingMessage, []byte("ping"), time.Now().Add(5*time.Second))
			}
		}
	}()

	// WebSocket 接收 -> 本地 WireGuard UDP
	go func() {
		for {
			msgType, data, err := wt.conn.ReadMessage()
			if err != nil {
				Logf("[wss] 读流结束: %v", err)
				wt.Close()
				return
			}
			if msgType == websocket.BinaryMessage && len(data) > 0 {
				wt.peerMu.RLock()
				pa := wt.peerAddr
				wt.peerMu.RUnlock()
				if pa != nil {
					_, _ = wt.udpConn.WriteTo(data, pa)
				}
			}
		}
	}()

	return wt, nil
}

func (w *WSSTunnel) LocalEndpoint() string {
	if w == nil {
		return ""
	}
	return w.localAddr
}

func (w *WSSTunnel) SendPacket(pkt []byte) {
	if w == nil {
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
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.closed
}

func (w *WSSTunnel) Close() {
	if w == nil {
		return
	}
	w.once.Do(func() {
		w.mu.Lock()
		w.closed = true
		w.mu.Unlock()
		close(w.done)
		if w.udpConn != nil {
			_ = w.udpConn.Close()
		}
		_ = w.conn.Close()
	})
}
