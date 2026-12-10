package core

import (
	"encoding/json"
	"net"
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
	OutboundIPv4 string          `json:"outbound_ipv4"`
	OutboundIPv6 string          `json:"outbound_ipv6"`
	IPv6Ready    bool            `json:"ipv6_ready"`
	Interfaces   []InterfaceInfo `json:"interfaces"`
	UpdatedAt    string          `json:"updated_at"`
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

func GetDeviceNetworkInfo() DeviceNetworkInfo {
	info := DeviceNetworkInfo{
		OutboundIPv4: probeOutboundIP("udp4", "1.1.1.1:53"),
		OutboundIPv6: probeOutboundIP("udp6", "[2606:4700:4700::1111]:53"),
		UpdatedAt:    time.Now().Format("15:04:05"),
	}
	info.IPv6Ready = info.OutboundIPv6 != ""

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
