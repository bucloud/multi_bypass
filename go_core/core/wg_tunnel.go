package core

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

type VirtualTUN struct {
	txChan chan []byte
	events chan tun.Event
	onRx   func([]byte)
	closed bool
	mu     sync.Mutex
}

func NewVirtualTUN(onRx func([]byte)) *VirtualTUN {
	ev := make(chan tun.Event, 1)
	ev <- tun.EventUp
	return &VirtualTUN{
		txChan: make(chan []byte, 512),
		events: ev,
		onRx:   onRx,
	}
}

func (v *VirtualTUN) File() *os.File           { return nil }
func (v *VirtualTUN) MTU() (int, error)        { return 1280, nil }
func (v *VirtualTUN) Name() (string, error)    { return "utun-wg", nil }
func (v *VirtualTUN) Events() <-chan tun.Event { return v.events }
func (v *VirtualTUN) BatchSize() int           { return 1 }

func (v *VirtualTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	pkt, ok := <-v.txChan
	if !ok {
		return 0, os.ErrClosed
	}
	if len(bufs) == 0 || len(bufs[0]) < offset+len(pkt) {
		return 0, errors.New("buffer too small")
	}
	n := copy(bufs[0][offset:], pkt)
	sizes[0] = n
	return 1, nil
}

func (v *VirtualTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		if len(b) > offset && v.onRx != nil {
			pkt := make([]byte, len(b)-offset)
			copy(pkt, b[offset:])
			v.onRx(pkt)
		}
	}
	return len(bufs), nil
}

func (v *VirtualTUN) Close() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.closed {
		v.closed = true
		close(v.txChan)
		close(v.events)
	}
	return nil
}

func (v *VirtualTUN) PushOutbound(pkt []byte) {
	v.mu.Lock()
	closed := v.closed
	v.mu.Unlock()
	if closed {
		return
	}
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case v.txChan <- cp:
	default:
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
		"private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\npersistent_keepalive_interval=25\n",
		privHex, pubHex, endpoint,
	)
	if err := dev.IpcSet(ipc); err != nil {
		dev.Close()
		return nil, fmt.Errorf("WireGuard IpcSet 失败: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("WireGuard 启动失败: %w", err)
	}
	Logf("[wg] 隧道已启动 -> endpoint=%s", endpoint)
	return &WGTunnel{dev: dev, vtun: vtun}, nil
}

func (w *WGTunnel) SendPacket(pkt []byte) {
	if w != nil && w.vtun != nil {
		w.vtun.PushOutbound(pkt)
	}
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
