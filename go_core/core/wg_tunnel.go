package core

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

type pooledPkt struct {
	data [2048]byte
	n    int
}

var pktPool = sync.Pool{
	New: func() any { return new(pooledPkt) },
}

type VirtualTUN struct {
	txChan     chan *pooledPkt
	done       chan struct{}
	events     chan tun.Event
	onRx       func([]byte)
	lastRxUnix atomic.Int64
	lastTxUnix atomic.Int64
	closed     atomic.Bool
	closeOnce  sync.Once
}

func NewVirtualTUN(onRx func([]byte)) *VirtualTUN {
	ev := make(chan tun.Event, 1)
	ev <- tun.EventUp
	vt := &VirtualTUN{
		txChan: make(chan *pooledPkt, GetTuningConfig().TxQueueSize),
		done:   make(chan struct{}),
		events: ev,
		onRx:   onRx,
	}
	now := time.Now().Unix()
	vt.lastRxUnix.Store(now)
	vt.lastTxUnix.Store(now)
	return vt
}

func (v *VirtualTUN) File() *os.File           { return nil }
func (v *VirtualTUN) MTU() (int, error) {
	m := GetTuningConfig().MTU
	if m <= 0 || m > 1280 {
		// WireGuard 外层封装会增加 60~80B 开销（IPv4/IPv6 + UDP + WG 头），钳制在 1280 避免触发 EMSGSIZE/包大小过大
		return 1280, nil
	}
	return m, nil
}
func (v *VirtualTUN) Name() (string, error)    { return "utun-wg", nil }
func (v *VirtualTUN) Events() <-chan tun.Event { return v.events }
func (v *VirtualTUN) BatchSize() int           { return 64 }

func (v *VirtualTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	var first *pooledPkt
	select {
	case <-v.done:
		return 0, os.ErrClosed
	case first = <-v.txChan:
	}

	count := 0
	copyOne := func(p *pooledPkt) bool {
		defer pktPool.Put(p)
		if count >= len(bufs) || len(bufs[count]) < offset+p.n {
			return false
		}
		n := copy(bufs[count][offset:], p.data[:p.n])
		sizes[count] = n
		count++
		return true
	}

	if !copyOne(first) {
		return 0, errors.New("buffer too small")
	}

	for count < len(bufs) {
		select {
		case p := <-v.txChan:
			if !copyOne(p) {
				return count, nil
			}
		default:
			return count, nil
		}
	}
	return count, nil
}

func (v *VirtualTUN) Write(bufs [][]byte, offset int) (int, error) {
	now := time.Now().Unix()
	for _, b := range bufs {
		if len(b) > offset && v.onRx != nil {
			v.lastRxUnix.Store(now)
			v.onRx(b[offset:])
		}
	}
	return len(bufs), nil
}

func (v *VirtualTUN) Close() error {
	v.closeOnce.Do(func() {
		v.closed.Store(true)
		close(v.done)
		close(v.events)
		for {
			select {
			case p := <-v.txChan:
				pktPool.Put(p)
			default:
				return
			}
		}
	})
	return nil
}

func (v *VirtualTUN) PushOutbound(pkt []byte) {
	if len(pkt) > 2048 || v.closed.Load() {
		return
	}
	v.lastTxUnix.Store(time.Now().Unix())
	p := pktPool.Get().(*pooledPkt)
	p.n = copy(p.data[:], pkt)
	select {
	case <-v.done:
		pktPool.Put(p)
	case v.txChan <- p:
	default:
		pktPool.Put(p)
	}
}

type WGTunnel struct {
	dev  *device.Device
	vtun *VirtualTUN
	once sync.Once
}

func StartWGTunnel(clientPrivB64, serverPubB64, endpoint string, onRx func([]byte)) (*WGTunnel, error) {
	if clientPrivB64 == "" {
		return nil, errors.New("client_privkey 为空，无法发起 WireGuard 握手")
	}
	if serverPubB64 == "" {
		return nil, errors.New("wg_pubkey 为空，无法识别服务端")
	}
	privHex, err := b64ToHex(clientPrivB64)
	if err != nil {
		return nil, fmt.Errorf("client_privkey 无效: %w", err)
	}
	pubHex, err := b64ToHex(serverPubB64)
	if err != nil {
		return nil, fmt.Errorf("wg_pubkey 无效: %w", err)
	}

	vtun := NewVirtualTUN(onRx)
	logger := &device.Logger{
		Verbosef: func(format string, args ...any) { Logf("[wg-v] "+format, args...) },
		Errorf:   func(format string, args ...any) { Logf("[wg-e] "+format, args...) },
	}
	dev := device.NewDevice(vtun, conn.NewDefaultBind(), logger)

	ipc := fmt.Sprintf(
		"private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\npersistent_keepalive_interval=%d\n",
		privHex, pubHex, endpoint, GetTuningConfig().WGKeepaliveSec,
	)
	if err := dev.IpcSet(ipc); err != nil {
		dev.Close()
		return nil, fmt.Errorf("WireGuard IpcSet 失败: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("WireGuard 启动失败: %w", err)
	}
	cfg := GetTuningConfig()
	Logf("[wg] 隧道已启动 -> endpoint=%s (mtu=%d keepalive=%ds tx_queue=%d)", endpoint, cfg.MTU, cfg.WGKeepaliveSec, cfg.TxQueueSize)
	return &WGTunnel{dev: dev, vtun: vtun}, nil
}

func (w *WGTunnel) SendPacket(pkt []byte) {
	if w != nil && w.vtun != nil {
		w.vtun.PushOutbound(pkt)
	}
}

func (w *WGTunnel) LastRxAgeSec() int64 {
	if w == nil || w.vtun == nil {
		return 0
	}
	return time.Now().Unix() - w.vtun.lastRxUnix.Load()
}

func (w *WGTunnel) LastTxAgeSec() int64 {
	if w == nil || w.vtun == nil {
		return 9999
	}
	return time.Now().Unix() - w.vtun.lastTxUnix.Load()
}

func (w *WGTunnel) Close() {
	if w == nil {
		return
	}
	w.once.Do(func() {
		if w.dev != nil {
			w.dev.Close()
		}
	})
}

// ProbeWGHandshake 发送真实 WireGuard 握手包并等待服务端加密回包，返回真实 RTT (ms)
func ProbeWGHandshake(ctx context.Context, clientPrivB64, serverPubB64, endpoint string) (int64, error) {
	privHex, err := b64ToHex(clientPrivB64)
	if err != nil {
		return -1, err
	}
	pubHex, err := b64ToHex(serverPubB64)
	if err != nil {
		return -1, err
	}
	vtun := NewVirtualTUN(nil)
	silentLogger := &device.Logger{
		Verbosef: func(string, ...any) {},
		Errorf:   func(string, ...any) {},
	}
	dev := device.NewDevice(vtun, conn.NewDefaultBind(), silentLogger)
	defer dev.Close()

	ipc := fmt.Sprintf(
		"private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\npersistent_keepalive_interval=5\n",
		privHex, pubHex, endpoint,
	)
	if err := dev.IpcSet(ipc); err != nil {
		return -1, err
	}
	t0 := time.Now()
	if err := dev.Up(); err != nil {
		return -1, err
	}
	dummyPkt := make([]byte, 20)
	dummyPkt[0] = 0x45
	dummyPkt[3] = 20
	vtun.PushOutbound(dummyPkt)

	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return -1, ctx.Err()
		case <-ticker.C:
			state, err := dev.IpcGet()
			if err == nil {
				for _, line := range strings.Split(state, "\n") {
					if strings.HasPrefix(line, "last_handshake_time_sec=") {
						sec, _ := strconv.ParseInt(strings.TrimPrefix(line, "last_handshake_time_sec="), 10, 64)
						if sec > 0 {
							return time.Since(t0).Milliseconds(), nil
						}
					}
				}
			}
		}
	}
}

func b64ToHex(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", err
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("expected 32-byte key, got %d", len(raw))
	}
	return hex.EncodeToString(raw), nil
}
