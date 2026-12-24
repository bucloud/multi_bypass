//go:build windows

package main

import (
	"fmt"
	"net"
	"os/exec"
	"strings"

	"multi-vpn/core"
)

func defaultTUNName() string { return "MultiChannelVPN" }

func isElevated() bool {
	return exec.Command("net", "session").Run() == nil
}

func windowsDefaultRoute() (gw, ifIdx string) {
	out, err := exec.Command("powershell", "-NoProfile", "-Command",
		"$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1; if ($r) { Write-Output ($r.NextHop + ' ' + $r.ifIndex) }").Output()
	if err != nil {
		return "", ""
	}
	fields := strings.Fields(strings.TrimSpace(string(out)))
	if len(fields) >= 2 {
		return fields[0], fields[1]
	}
	return "", ""
}

func windowsIfaceIndex(name string) string {
	out, err := exec.Command("powershell", "-NoProfile", "-Command",
		fmt.Sprintf("(Get-NetIPInterface -InterfaceAlias '%s' -AddressFamily IPv4).ifIndex", name)).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func configureTUNNetwork(iface, clientIPv4, clientIPv6 string, mtu int, bypassIPs, excludedCIDRs []string) (func(), error) {
	ip4 := strings.Split(clientIPv4, "/")[0]
	if out, err := exec.Command("netsh", "interface", "ipv4", "set", "address",
		fmt.Sprintf("name=%s", iface), "static", ip4, "255.255.255.0").CombinedOutput(); err != nil {
		return nil, fmt.Errorf("netsh set address failed: %v (%s)", err, string(out))
	}
	_ = exec.Command("netsh", "interface", "ipv4", "set", "subinterface", iface,
		fmt.Sprintf("mtu=%d", mtu), "store=active").Run()
	_ = exec.Command("netsh", "interface", "ipv4", "set", "dnsservers",
		fmt.Sprintf("name=%s", iface), "static", func() string { if cd := core.GetTuningConfig().CustomDNS; cd != "" { return cd }; return "8.8.8.8" }(), "primary").Run()

	gw, _ := windowsDefaultRoute()
	tunIdx := windowsIfaceIndex(iface)

	var addedBypass []string
	if gw != "" {
		for _, ipStr := range bypassIPs {
			if ip := net.ParseIP(ipStr); ip != nil && ip.To4() != nil {
				if exec.Command("route", "add", ipStr, "mask", "255.255.255.255", gw, "metric", "5").Run() == nil {
					addedBypass = append(addedBypass, ipStr)
				}
			}
		}
		for _, cidr := range excludedCIDRs {
			_, ipNet, err := net.ParseCIDR(strings.TrimSpace(cidr))
			if err == nil && ipNet.IP.To4() != nil {
				mask := net.IP(ipNet.Mask).String()
				_ = exec.Command("route", "add", ipNet.IP.String(), "mask", mask, gw, "metric", "5").Run()
			}
		}
	}

	if tunIdx != "" {
		_ = exec.Command("route", "add", "0.0.0.0", "mask", "128.0.0.0", ip4, "metric", "5", "if", tunIdx).Run()
		_ = exec.Command("route", "add", "128.0.0.0", "mask", "128.0.0.0", ip4, "metric", "5", "if", tunIdx).Run()
	} else {
		_ = exec.Command("route", "add", "0.0.0.0", "mask", "128.0.0.0", ip4, "metric", "5").Run()
		_ = exec.Command("route", "add", "128.0.0.0", "mask", "128.0.0.0", ip4, "metric", "5").Run()
	}

	cleanup := func() {
		_ = exec.Command("route", "delete", "0.0.0.0", "mask", "128.0.0.0").Run()
		_ = exec.Command("route", "delete", "128.0.0.0", "mask", "128.0.0.0").Run()
		for _, ipStr := range addedBypass {
			_ = exec.Command("route", "delete", ipStr).Run()
		}
	}
	return cleanup, nil
}
