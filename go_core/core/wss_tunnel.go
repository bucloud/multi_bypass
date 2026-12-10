package core

import (
	"crypto/tls"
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
	conn   *websocket.Conn
	txChan chan []byte
	done   chan struct{}
	once   sync.Once
	closed bool
	mu     sync.Mutex
}

func StartWSSTunnel(h2FallbackURL, authToken string, insecureTLS bool, onRx func([]byte)) (*WSSTunnel, error) {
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
	q.Set("target", "tun")
	q.Del("insecure")
	q.Del("skip_verify")
	u.RawQuery = q.Encode()

	dialer := websocket.Dialer{
		NetDialContext:   SmartDialContext,
		HandshakeTimeout: 6 * time.Second,
		TLSClientConfig:  tlsCfg,
	}
	hdr := http.Header{"Authorization": []string{"Bearer " + authToken}}
	c, _, err := dialer.Dial(u.String(), hdr)
	if err != nil {
		return nil, err
	}
	Logf("[wss] 兜底隧道已连接 -> %s", u.String())

	wt := &WSSTunnel{
		conn:   c,
		txChan: make(chan []byte, 256),
		done:   make(chan struct{}),
	}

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

	go func() {
		for {
			msgType, data, err := wt.conn.ReadMessage()
			if err != nil {
				Logf("[wss] 读流结束: %v", err)
				wt.Close()
				return
			}
			if msgType == websocket.BinaryMessage && len(data) > 0 && onRx != nil {
				onRx(data)
			}
		}
	}()

	return wt, nil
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
		_ = w.conn.Close()
	})
}
