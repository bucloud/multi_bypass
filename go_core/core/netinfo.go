package core

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type InterfaceInfo struct {
	Name  string   `json:"name"`
	MTU   int      `json:"mtu"`
	IPv4  []string `json:"ipv4"`
	IPv6  []string `json:"ipv6"`
	Flags string   `json:"flags"`
}

type DeviceNetworkInfo struct {
	OutboundIPv4     string          `json:"outbound_ipv4"`
	OutboundIPv6     string          `json:"outbound_ipv6"`
	IPv6Ready        bool            `json:"ipv6_ready"`
	DefaultGatewayV4 string          `json:"default_gateway_v4"`
	Routes           []string        `json:"routes"`
	Interfaces       []InterfaceInfo `json:"interfaces"`
	UpdatedAt        string          `json:"updated_at"`
}

func probeOutboundIP(network, target string) string {
	d := net.Dialer{Timeout: 800 * time.Millisecond}
	c, err := d.Dial(network, target)
	if err != nil {
		return ""
	}
	defer c.Close()
	if addr, ok := c.LocalAddr().(*net.UDPAddr); ok && addr.IP != nil {
		return addr.IP.String()
	}
	return ""
}

func readSystemRoutes() (gwV4 string, routes []string) {
	if runtime.GOOS == "linux" || runtime.GOOS == "android" {
		if raw, err := os.ReadFile("/proc/net/route"); err == nil {
			lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
			for i, line := range lines {
				if i == 0 {
					continue
				}
				f := strings.Fields(line)
				if len(f) < 8 {
					continue
				}
				dstHex, err1 := strconv.ParseUint(f[1], 16, 32)
				gwHex, err2 := strconv.ParseUint(f[2], 16, 32)
				maskHex, err3 := strconv.ParseUint(f[7], 16, 32)
				if err1 != nil || err2 != nil || err3 != nil {
					continue
				}
				toIP := func(v uint64) string {
					var b [4]byte
					binary.LittleEndian.PutUint32(b[:], uint32(v))
					return net.IP(b[:]).String()
				}
				dstIP := toIP(dstHex)
				gwIP := toIP(gwHex)
				ones, _ := net.IPMask(func() []byte {
					var b [4]byte
					binary.LittleEndian.PutUint32(b[:], uint32(maskHex))
					return b[:]
				}()).Size()
				if dstHex == 0 && maskHex == 0 && gwHex != 0 && gwV4 == "" {
					gwV4 = fmt.Sprintf("%s (%s)", gwIP, f[0])
				}
				routes = append(routes, fmt.Sprintf("%s/%d via %s dev %s", dstIP, ones, gwIP, f[0]))
				if len(routes) >= 24 {
					break
				}
			}
			return gwV4, routes
		}
	}
	if runtime.GOOS == "darwin" {
		if out, err := exec.Command("netstat", "-rn", "-f", "inet").Output(); err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				f := strings.Fields(line)
				if len(f) >= 4 && (f[0] == "default" || strings.Contains(f[0], ".")) {
					if f[0] == "default" && gwV4 == "" {
						gwV4 = fmt.Sprintf("%s (%s)", f[1], f[3])
					}
					routes = append(routes, fmt.Sprintf("%s -> %s (%s)", f[0], f[1], f[3]))
					if len(routes) >= 24 {
						break
					}
				}
			}
		}
	}
	if runtime.GOOS == "windows" {
		if out, err := exec.Command("route", "print", "-4").Output(); err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				f := strings.Fields(line)
				if len(f) >= 5 && net.ParseIP(f[0]) != nil && net.ParseIP(f[1]) != nil {
					maskIP := net.ParseIP(f[1]).To4()
					ones := 0
					if maskIP != nil {
						ones, _ = net.IPMask(maskIP).Size()
					}
					if f[0] == "0.0.0.0" && f[1] == "0.0.0.0" && gwV4 == "" {
						gwV4 = fmt.Sprintf("%s (%s)", f[2], f[3])
					}
					routes = append(routes, fmt.Sprintf("%s/%d -> %s (if %s)", f[0], ones, f[2], f[3]))
					if len(routes) >= 24 {
						break
					}
				}
			}
		}
	}
	return gwV4, routes
}

func GetDeviceNetworkInfo() DeviceNetworkInfo {
	info := DeviceNetworkInfo{
		OutboundIPv4: probeOutboundIP("udp4", "1.1.1.1:53"),
		OutboundIPv6: probeOutboundIP("udp6", "[2606:4700:4700::1111]:53"),
		UpdatedAt:    time.Now().Format("15:04:05"),
	}
	info.IPv6Ready = info.OutboundIPv6 != ""
	info.DefaultGatewayV4, info.Routes = readSystemRoutes()

	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			item := InterfaceInfo{
				Name:  iface.Name,
				MTU:   iface.MTU,
				Flags: iface.Flags.String(),
			}
			for _, a := range addrs {
				s := a.String()
				ip, _, err := net.ParseCIDR(s)
				if err != nil {
					continue
				}
				if ip.To4() != nil {
					item.IPv4 = append(item.IPv4, s)
				} else if !strings.HasPrefix(strings.ToLower(s), "fe80:") {
					item.IPv6 = append(item.IPv6, s)
				}
			}
			if len(item.IPv4) > 0 || len(item.IPv6) > 0 {
				info.Interfaces = append(info.Interfaces, item)
			}
		}
	}
	return info
}

func GetDeviceNetworkInfoJSON() string {
	b, _ := json.Marshal(GetDeviceNetworkInfo())
	return string(b)
}
