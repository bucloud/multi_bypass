package core

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/kcp-go/v5"
)

const (
	kcpDataShards   = 10
	kcpParityShards = 3
)

func deriveKCPBlock(authToken string) kcp.BlockCrypt {
	if strings.TrimSpace(authToken) == "" {
		return nil
	}
	sum := sha256.Sum256([]byte("multivpn-kcp-v1:" + authToken))
	block, err := kcp.NewAESBlockCrypt(sum[:16])
	if err != nil {
		return nil
	}
	return block
}

// KCPTunnel 在本地 UDP 回环口与远端 KCP+FEC 服务端之间桥接 WireGuard UDP 数据报
type KCPTunnel struct {
	session   *kcp.UDPSession
	udpConn   net.PacketConn
	localAddr string
	peerMu    sync.RWMutex
	peerAddr  net.Addr
	closed    atomic.Bool
	once      sync.Once
}

func (k *KCPTunnel) LocalEndpoint() string {
	return k.localAddr
}

func normalizeKCPEndpoint(raw string) string {
	ep := strings.TrimSpace(raw)
	if ep == "" {
		return ""
	}
	if strings.Contains(ep, "://") {
		if u, err := url.Parse(ep); err == nil && u.Host != "" {
			ep = u.Host
		} else if i := strings.Index(ep, "://"); i >= 0 {
			ep = ep[i+3:]
		}
	}
	if slash := strings.IndexAny(ep, "/?#"); slash >= 0 {
		ep = ep[:slash]
	}
	ep = strings.TrimSpace(ep)
	if ep == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(ep); err != nil {
		ep = net.JoinHostPort(strings.Trim(ep, "[]"), "10811")
	}
	return ep
}

func StartKCPTunnel(ctx context.Context, kcpEndpoint, authToken string) (*KCPTunnel, error) {
	ep := normalizeKCPEndpoint(kcpEndpoint)
	if ep == "" {
		return nil, errors.New("kcp_endpoint 为空")
	}
	eps := ResolveAndDedupeWGEndpoints(ctx, []string{ep})
	if len(eps) == 0 {
		return nil, fmt.Errorf("无法解析 KCP 端点: %s", ep)
	}
	target := eps[0]

	// 内层 WireGuard 已提供端到端加密，外层 KCP 不再重复做 AES 加密
	_ = authToken
	sess, err := kcp.DialWithOptions(target, nil, kcpDataShards, kcpParityShards)
	if err != nil {
		return nil, fmt.Errorf("KCP 连接失败 %s: %w", target, err)
	}
	// 极速低延迟 KCP 参数（适合跨境高丢包 WG 隧道）
	sess.SetNoDelay(1, 10, 2, 1)
	sess.SetWindowSize(1024, 1024)
	sess.SetACKNoDelay(true)
	sess.SetStreamMode(false)
	_ = sess.SetDSCP(46)

	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		_ = sess.Close()
		return nil, err
	}

	kt := &KCPTunnel{
		session:   sess,
		udpConn:   udpConn,
		localAddr: udpConn.LocalAddr().String(),
	}

	// 本地 WG -> KCP（2 字节大端长度前缀分帧）
	go func() {
		buf := make([]byte, 2048)
		frame := make([]byte, 2050)
		for !kt.closed.Load() {
			n, addr, rErr := udpConn.ReadFrom(buf)
			if rErr != nil {
				return
			}
			kt.peerMu.Lock()
			kt.peerAddr = addr
			kt.peerMu.Unlock()
			if n <= 0 || n > 2048 {
				continue
			}
			binary.BigEndian.PutUint16(frame[:2], uint16(n))
			copy(frame[2:], buf[:n])
			_ = sess.SetWriteDeadline(time.Now().Add(3 * time.Second))
			if _, wErr := sess.Write(frame[:2+n]); wErr != nil {
				Logf("[kcp] 写流失败: %v", wErr)
				kt.Close()
				return
			}
		}
	}()

	// KCP -> 本地 WG
	go func() {
		hdr := make([]byte, 2)
		payload := make([]byte, 2048)
		for !kt.closed.Load() {
			if _, rErr := io.ReadFull(sess, hdr); rErr != nil {
				if !kt.closed.Load() {
					Logf("[kcp] 读流结束: %v", rErr)
				}
				kt.Close()
				return
			}
			l := int(binary.BigEndian.Uint16(hdr))
			if l <= 0 || l > len(payload) {
				kt.Close()
				return
			}
			if _, rErr := io.ReadFull(sess, payload[:l]); rErr != nil {
				kt.Close()
				return
			}
			kt.peerMu.RLock()
			peer := kt.peerAddr
			kt.peerMu.RUnlock()
			if peer != nil {
				_, _ = udpConn.WriteTo(payload[:l], peer)
			}
		}
	}()

	Logf("[kcp] WG-over-KCP(+FEC %d/%d) 隧道已启动 -> %s (local=%s)", kcpDataShards, kcpParityShards, target, kt.localAddr)
	return kt, nil
}

func (k *KCPTunnel) Close() {
	if k == nil {
		return
	}
	k.once.Do(func() {
		k.closed.Store(true)
		if k.udpConn != nil {
			_ = k.udpConn.Close()
		}
		if k.session != nil {
			_ = k.session.Close()
		}
	})
}

// ProbeKCP 探测远端 KCP+FEC 端点是否可达并完成一次 WireGuard 握手（VPS 未集成 KCP 时会安全超时返回错误）
func ProbeKCP(ctx context.Context, node NodeConfig) (int64, error) {
	if strings.TrimSpace(node.KCPEndpoint) == "" {
		return -1, errors.New("未配置 kcp_endpoint")
	}
	kt, err := StartKCPTunnel(ctx, node.KCPEndpoint, node.AuthToken)
	if err != nil {
		return -1, err
	}
	defer kt.Close()
	if node.ClientPrivKey == "" || node.WGPublicKey == "" {
		return -1, errors.New("缺少 WG 密钥，无法探测 KCP 握手")
	}
	return ProbeWGHandshake(ctx, node.ClientPrivKey, node.WGPublicKey, kt.LocalEndpoint())
}
