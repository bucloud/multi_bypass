package core

import (
	"encoding/json"
	"net"
	"os"
	"sort"
	"strings"
	"time"
)

const (
	// LANDiscoveryPort 用于局域网共享代理的轻量 UDP 广播信标发现（零依赖、跨端通用）
	LANDiscoveryPort  = 18899
	lanBeaconMagicV1  = "multivpn-beacon-v1"
	lanBeaconInterval = 3 * time.Second
)

// LANDiscoveryBeacon 描述一个局域网内正在广播的共享代理节点
type LANDiscoveryBeacon struct {
	Magic        string `json:"magic"`
	Host         string `json:"host"`
	IP           string `json:"ip"`
	Port         int    `json:"port"`
	RouteMode    string `json:"route_mode"`
	AuthRequired bool   `json:"auth_required"`
	TSUnix       int64  `json:"ts_unix"`
}

func buildLANDiscoveryBeacon(cfg LocalProxyConfig) LANDiscoveryBeacon {
	host := strings.TrimSpace(cfg.MDNSHost)
	if host == "" {
		if hn, err := os.Hostname(); err == nil && strings.TrimSpace(hn) != "" {
			host = strings.TrimSpace(hn)
		} else {
			host = "multi-vpn"
		}
	}
	ip := ""
	if cfg.BindIP != "" && cfg.BindIP != "0.0.0.0" && cfg.BindIP != "::" && cfg.BindIP != "127.0.0.1" && cfg.BindIP != "::1" {
		ip = cfg.BindIP
	}
	mode := strings.TrimSpace(cfg.RouteMode)
	if mode == "" {
		mode = "auto"
	}
	return LANDiscoveryBeacon{
		Magic:        lanBeaconMagicV1,
		Host:         host,
		IP:           ip,
		Port:         cfg.Port,
		RouteMode:    mode,
		AuthRequired: strings.TrimSpace(cfg.Username) != "",
		TSUnix:       time.Now().Unix(),
	}
}

func parseLANDiscoveryBeacon(raw []byte, srcIP string) (LANDiscoveryBeacon, bool) {
	var b LANDiscoveryBeacon
	if err := json.Unmarshal(raw, &b); err != nil {
		return LANDiscoveryBeacon{}, false
	}
	if b.Magic != lanBeaconMagicV1 || b.Port <= 0 || b.Port > 65535 {
		return LANDiscoveryBeacon{}, false
	}
	if strings.TrimSpace(b.IP) == "" {
		b.IP = strings.TrimSpace(srcIP)
	}
	if strings.TrimSpace(b.IP) == "" {
		return LANDiscoveryBeacon{}, false
	}
	if b.Host == "" {
		b.Host = b.IP
	}
	return b, true
}

func lanBroadcastTargets() []*net.UDPAddr {
	seen := make(map[string]struct{})
	var out []*net.UDPAddr
	add := func(ipStr string) {
		ip := net.ParseIP(strings.TrimSpace(ipStr))
		if ip == nil || ip.To4() == nil {
			return
		}
		key := ip.To4().String()
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, &net.UDPAddr{IP: ip.To4(), Port: LANDiscoveryPort})
	}
	add("255.255.255.255")

	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, iface := range ifaces {
		if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil || ipNet.IP.To4() == nil || len(ipNet.Mask) != 4 {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4.IsLoopback() || ip4.IsLinkLocalUnicast() {
				continue
			}
			bcast := make(net.IP, 4)
			for i := 0; i < 4; i++ {
				bcast[i] = ip4[i] | ^ipNet.Mask[i]
			}
			add(bcast.String())
		}
	}
	return out
}

// startLANDiscoveryBeacon 在局域网共享代理启动时定期发送轻量 UDP 广播信标
func startLANDiscoveryBeacon(cfg LocalProxyConfig) chan struct{} {
	stop := make(chan struct{})
	go func() {
		defer func() {
			if r := recover(); r != nil {
				Logf("[lan-discovery] beacon panic recovered: %v", r)
			}
		}()
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if err != nil {
			Logf("[lan-discovery] 广播 socket 打开失败（忽略）: %v", err)
			return
		}
		defer conn.Close()

		sendOnce := func() {
			b := buildLANDiscoveryBeacon(cfg)
			payload, err := json.Marshal(b)
			if err != nil {
				return
			}
			for _, dst := range lanBroadcastTargets() {
				_, _ = conn.WriteToUDP(payload, dst)
			}
		}

		sendOnce()
		ticker := time.NewTicker(lanBeaconInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				sendOnce()
			}
		}
	}()
	return stop
}

// ScanLANDiscovery 在指定超时内监听局域网 UDP 广播信标，返回去重后的共享代理列表
func ScanLANDiscovery(timeoutMs int) ([]LANDiscoveryBeacon, error) {
	if timeoutMs <= 0 {
		timeoutMs = 2000
	}
	if timeoutMs < 300 {
		timeoutMs = 300
	}
	if timeoutMs > 8000 {
		timeoutMs = 8000
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: LANDiscoveryPort})
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	deadline := time.Now().Add(time.Duration(timeoutMs) * time.Millisecond)
	_ = conn.SetReadDeadline(deadline)

	found := make(map[string]LANDiscoveryBeacon)
	buf := make([]byte, 1024)
	for {
		n, raddr, rErr := conn.ReadFromUDP(buf)
		if rErr != nil {
			if ne, ok := rErr.(net.Error); ok && ne.Timeout() {
				break
			}
			break
		}
		if n <= 0 || raddr == nil {
			continue
		}
		if b, ok := parseLANDiscoveryBeacon(buf[:n], raddr.IP.String()); ok {
			key := b.IP + ":" + itoaSimple(b.Port)
			found[key] = b
		}
	}

	out := make([]LANDiscoveryBeacon, 0, len(found))
	for _, b := range found {
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		if out[i].IP != out[j].IP {
			return out[i].IP < out[j].IP
		}
		return out[i].Port < out[j].Port
	})
	return out, nil
}

func itoaSimple(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// ScanLANDiscoveryJSON 供 Flutter/原生端直接调用的局域网代理扫描 JSON 接口
func ScanLANDiscoveryJSON(timeoutMs int) string {
	list, err := ScanLANDiscovery(timeoutMs)
	if err != nil {
		return "[]"
	}
	b, err := json.Marshal(list)
	if err != nil {
		return "[]"
	}
	return string(b)
}
