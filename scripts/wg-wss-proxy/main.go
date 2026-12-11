package main

import (
	"crypto/subtle"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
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
		v = strings.TrimPrefix(v, "Bearer ")
		if subtle.ConstantTimeCompare([]byte(v), []byte(token)) == 1 {
			return true
		}
	}
	return false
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

	// 1. WG-over-WSS (UDP)
	if target == "" || target == "wg" {
		udpConn, err := net.DialTimeout("udp", wgTarget, 3*time.Second)
		if err != nil {
			return
		}
		defer udpConn.Close()

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for {
				mt, data, err := ws.ReadMessage()
				if err != nil {
					return
				}
				if mt == websocket.BinaryMessage && len(data) > 0 {
					if _, err := udpConn.Write(data); err != nil {
						return
					}
				}
			}
		}()
		go func() {
			defer wg.Done()
			buf := make([]byte, 2048)
			for {
				n, err := udpConn.Read(buf)
				if err != nil {
					return
				}
				if n > 0 {
					if err := ws.WriteMessage(websocket.BinaryMessage, buf[:n]); err != nil {
						return
					}
				}
			}
		}()
		wg.Wait()
		return
	}

	// 2. Pure WSS TCP stream (target=host:port)
	tcpConn, err := net.DialTimeout("tcp", target, 6*time.Second)
	if err != nil {
		return
	}
	defer tcpConn.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			mt, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			if mt == websocket.BinaryMessage && len(data) > 0 {
				if _, err := tcpConn.Write(data); err != nil {
					return
				}
			}
		}
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			n, err := tcpConn.Read(buf)
			if n > 0 {
				if wErr := ws.WriteMessage(websocket.BinaryMessage, buf[:n]); wErr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	wg.Wait()
}

func handleConnect(w http.ResponseWriter, r *http.Request, token string) {
	if !authOK(r, token) {
		http.Error(w, "Unauthorized", http.StatusProxyAuthRequired)
		return
	}
	targetConn, err := net.DialTimeout("tcp", r.Host, 6*time.Second)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer targetConn.Close()

	if hj, ok := w.(http.Hijacker); ok {
		clientConn, _, err := hj.Hijack()
		if err != nil {
			return
		}
		defer clientConn.Close()
		_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(targetConn, clientConn)
		}()
		go func() {
			defer wg.Done()
			_, _ = io.Copy(clientConn, targetConn)
		}()
		wg.Wait()
		return
	}

	// HTTP/2 & HTTP/3 streaming CONNECT
	w.WriteHeader(http.StatusOK)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(targetConn, r.Body)
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			n, err := targetConn.Read(buf)
			if n > 0 {
				if _, wErr := w.Write(buf[:n]); wErr != nil {
					return
				}
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
			}
			if err != nil {
				return
			}
		}
	}()
	wg.Wait()
}

func main() {
	listen := flag.String("listen", "127.0.0.1:8443", "listen address")
	wgTarget := flag.String("wg", "127.0.0.1:10808", "WireGuard UDP target")
	token := flag.String("token", "", "Bearer auth token")
	flag.Parse()

	srv := &http.Server{
		Addr: *listen,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodConnect {
				handleConnect(w, r, *token)
				return
			}
			if r.URL.Path == "/tunnel" {
				handleTunnelWS(w, r, *wgTarget, *token)
				return
			}
			http.NotFound(w, r)
		}),
	}
	log.Printf("wg-wss-proxy listening on %s (wg=%s)", *listen, *wgTarget)
	log.Fatal(srv.ListenAndServe())
}
