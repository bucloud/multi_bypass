package main

import (
	"context"
	"encoding/binary"
	"io"
	"log"
	"net"
	"strings"
	"time"

	"github.com/xtaci/kcp-go/v5"
)

const (
	kcpDataShards   = 10
	kcpParityShards = 3
)

func startKCPServer(ctx context.Context, listenAddr, wgTarget string) {
	addr := strings.TrimSpace(listenAddr)
	if addr == "" || addr == "off" || addr == "none" {
		return
	}
	// 内层 WireGuard 已提供 ChaCha20-Poly1305 端到端加密，外层 KCP 仅负责 FEC 纠错与 ARQ 快速重传（block=nil 避免二次加密开销）
	listener, err := kcp.ListenWithOptions(addr, nil, kcpDataShards, kcpParityShards)
	if err != nil {
		log.Printf("[kcp] listen %s failed: %v", addr, err)
		return
	}
	log.Printf("[kcp] WG-over-KCP(+FEC %d/%d, no outer crypt) listening on %s/udp -> %s", kcpDataShards, kcpParityShards, addr, wgTarget)

	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()

	go func() {
		for {
			sess, err := listener.AcceptKCP()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				continue
			}
			sess.SetNoDelay(1, 10, 2, 1)
			sess.SetWindowSize(1024, 1024)
			sess.SetACKNoDelay(true)
			sess.SetStreamMode(false)
			_ = sess.SetDSCP(46)
			go handleKCPSession(sess, wgTarget)
		}
	}()
}

func handleKCPSession(sess *kcp.UDPSession, wgTarget string) {
	defer sess.Close()
	udpConn, err := net.DialTimeout("udp", wgTarget, 3*time.Second)
	if err != nil {
		log.Printf("[kcp] dial wg %s err: %v", wgTarget, err)
		return
	}
	defer udpConn.Close()

	done := make(chan struct{})
	// wg0 -> KCP
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		frame := make([]byte, 2050)
		for {
			_ = udpConn.SetReadDeadline(time.Now().Add(120 * time.Second))
			n, rErr := udpConn.Read(buf)
			if rErr != nil {
				return
			}
			if n <= 0 || n > 2048 {
				continue
			}
			binary.BigEndian.PutUint16(frame[:2], uint16(n))
			copy(frame[2:], buf[:n])
			_ = sess.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, wErr := sess.Write(frame[:2+n]); wErr != nil {
				return
			}
		}
	}()

	// KCP -> wg0
	hdr := make([]byte, 2)
	payload := make([]byte, 2048)
	for {
		_ = sess.SetReadDeadline(time.Now().Add(120 * time.Second))
		if _, rErr := io.ReadFull(sess, hdr); rErr != nil {
			break
		}
		l := int(binary.BigEndian.Uint16(hdr))
		if l <= 0 || l > len(payload) {
			break
		}
		if _, rErr := io.ReadFull(sess, payload[:l]); rErr != nil {
			break
		}
		if _, wErr := udpConn.Write(payload[:l]); wErr != nil {
			break
		}
	}
	<-done
}
