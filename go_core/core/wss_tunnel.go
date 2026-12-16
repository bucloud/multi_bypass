package core

import (
	"crypto/tls"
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

type WSSTunnel struct {
	conns     []*websocket.Conn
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
	dialer := websocket.Dialer{
		NetDialContext:   SmartDialContext,
		HandshakeTimeout: time.Duration(cfg.DialTimeoutSec) * time.Second,
		ReadBufferSize:   bufBytes,
		WriteBufferSize:  bufBytes,
		TLSClientConfig:  tlsCfg,
	}
	hdr := http.Header{"Authorization": []string{"Bearer " + authToken}}

	// 并发建立多条 WSS 连接（默认 4 条），避免单条 TCP 慢启动和队头阻塞
	targetConns := cfg.WSSConns
	type dialRes struct {
		c   *websocket.Conn
		err error
	}
	ch := make(chan dialRes, targetConns)
	for i := 0; i < targetConns; i++ {
		go func() {
			defer func() {
				if rec := recover(); rec != nil {
					Logf("[wss] dial panic recovered: %v", rec)
					ch <- dialRes{err: errors.New("dial panic")}
				}
			}()
			c, _, dErr := dialer.Dial(u.String(), hdr)
			ch <- dialRes{c: c, err: dErr}
		}()
	}

	var conns []*websocket.Conn
	var lastErr error
	for i := 0; i < targetConns; i++ {
		r := <-ch
		if r.err == nil && r.c != nil {
			conns = append(conns, r.c)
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
	Logf("[wss] WG-over-WSS 多链隧道已连接 (%d/%d 条) -> %s (local=%s buf=%dKB queue=%d timeout=%ds)",
		len(conns), targetConns, u.String(), localAddr, cfg.WSBufferKB, cfg.TxQueueSize, cfg.DialTimeoutSec)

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

	writeMus := make([]sync.Mutex, len(conns))
	alive := make([]atomic.Bool, len(conns))
	dropFns := make([]func(), len(conns))
	for i := range conns {
		alive[i].Store(true)
		idx := i
		wsConn := conns[i]
		var dropOnce sync.Once
		dropFns[i] = func() {
			dropOnce.Do(func() {
				alive[idx].Store(false)
				_ = wsConn.Close()
				if wt.activeCnt.Add(-1) <= 0 {
					wt.Close()
				}
			})
		}
	}

	// 单主用发送调度协程（热备故障秒切，避免多连接导致服务端 wg0 端点频繁漂移）
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				Logf("[wss] tx dispatcher panic recovered: %v", rec)
				wt.Close()
			}
		}()
		primary := 0
		for {
			select {
			case <-wt.done:
				return
			case pkt := <-wt.txChan:
				sent := false
				for attempt := 0; attempt < len(conns); attempt++ {
					idx := (primary + attempt) % len(conns)
					if !alive[idx].Load() {
						continue
					}
					writeMus[idx].Lock()
					_ = conns[idx].SetWriteDeadline(time.Now().Add(5 * time.Second))
					wErr := conns[idx].WriteMessage(websocket.BinaryMessage, pkt)
					writeMus[idx].Unlock()
					if wErr == nil {
						primary = idx
						sent = true
						break
					}
					dropFns[idx]()
				}
				if !sent && wt.IsClosed() {
					return
				}
			}
		}
	}()

	// 每条 WSS 连接独立保活与接收协程
	for idx, c := range conns {
		connIdx := idx
		wsConn := c
		dropConn := dropFns[idx]

		go func() {
			defer func() {
				if rec := recover(); rec != nil {
					Logf("[wss#%d] ping panic recovered: %v", connIdx, rec)
					dropConn()
				}
			}()
			ticker := time.NewTicker(25 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-wt.done:
					return
				case <-ticker.C:
					if !alive[connIdx].Load() {
						return
					}
					writeMus[connIdx].Lock()
					_ = wsConn.WriteControl(websocket.PingMessage, []byte("ping"), time.Now().Add(5*time.Second))
					writeMus[connIdx].Unlock()
				}
			}
		}()

		go func() {
			defer func() {
				if rec := recover(); rec != nil {
					Logf("[wss#%d] rx panic recovered: %v", connIdx, rec)
					dropConn()
				}
			}()
			for {
				msgType, data, rErr := wsConn.ReadMessage()
				if rErr != nil {
					Logf("[wss#%d] 读流结束: %v", connIdx, rErr)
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
		for _, c := range w.conns {
			if c != nil {
				_ = c.Close()
			}
		}
	})
}
