package main

import (
	"context"
	"net"
	"net/url"
	"strings"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
	"multi-vpn/core"
)

const tunPacketOffset = 16

type desktopTUN struct {
	dev       tun.Device
	ifaceName string
	cleanup   func()
	closeOnce sync.Once
	writeMu   sync.Mutex
}

func collectBypassIPs(node core.NodeConfig) []string {
	seen := make(map[string]bool)
	var ips []string
	addHost := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" {
			return
		}
		if ip := net.ParseIP(h); ip != nil {
			if !seen[ip.String()] {
				seen[ip.String()] = true
				ips = append(ips, ip.String())
			}
			return
		}
		if resolved, err := net.LookupIP(h); err == nil {
			for _, ip := range resolved {
				s := ip.String()
				if !seen[s] {
					seen[s] = true
					ips = append(ips, s)
				}
			}
		}
	}

	for _, ep := range node.WGEndpoints {
		host, _, err := net.SplitHostPort(strings.TrimSpace(ep))
		if err == nil {
			addHost(host)
		} else {
			addHost(ep)
		}
	}
	if node.H2Fallback != "" {
		if u, err := url.Parse(node.H2Fallback); err == nil && u.Hostname() != "" {
			addHost(u.Hostname())
		}
	}
	return ips
}

func openDesktopTUN(clientIPv4, clientIPv6 string, mtu int, node core.NodeConfig, excludedCIDRs []string) (*desktopTUN, error) {
	if mtu <= 0 {
		mtu = 1380
	}
	dev, err := tun.CreateTUN(defaultTUNName(), mtu)
	if err != nil {
		return nil, err
	}
	name, err := dev.Name()
	if err != nil {
		_ = dev.Close()
		return nil, err
	}

	bypassIPs := collectBypassIPs(node)
	cleanup, err := configureTUNNetwork(name, clientIPv4, clientIPv6, mtu, bypassIPs, excludedCIDRs)
	if err != nil {
		_ = dev.Close()
		return nil, err
	}

	return &desktopTUN{
		dev:       dev,
		ifaceName: name,
		cleanup:   cleanup,
	}, nil
}

func (t *desktopTUN) ReadLoop(ctx context.Context, inject func([]byte)) {
	bufs := [][]byte{make([]byte, tunPacketOffset+65535)}
	sizes := []int{0}
	for {
		select {
		case <-ctx.Done():
			return
		default:
			n, err := t.dev.Read(bufs, sizes, tunPacketOffset)
			if err != nil {
				return
			}
			for i := 0; i < n; i++ {
				sz := sizes[i]
				if sz > 0 {
					inject(bufs[i][tunPacketOffset : tunPacketOffset+sz])
				}
			}
		}
	}
}

func (t *desktopTUN) WritePacket(pkt []byte) {
	if len(pkt) == 0 {
		return
	}
	buf := make([]byte, tunPacketOffset+len(pkt))
	copy(buf[tunPacketOffset:], pkt)
	t.writeMu.Lock()
	_, _ = t.dev.Write([][]byte{buf}, tunPacketOffset)
	t.writeMu.Unlock()
}

func (t *desktopTUN) Close() {
	t.closeOnce.Do(func() {
		if t.cleanup != nil {
			t.cleanup()
		}
		if t.dev != nil {
			_ = t.dev.Close()
		}
	})
}
