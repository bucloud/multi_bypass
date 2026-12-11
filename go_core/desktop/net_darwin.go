//go:build darwin

package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
)

func defaultTUNName() string { return "utun" }

func isElevated() bool { return os.Geteuid() == 0 }

func darwinDefaultGateway() string {
	out, err := exec.Command("route", "-n", "get", "default").Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "gateway:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "gateway:"))
		}
	}
	return ""
}

func configureTUNNetwork(iface, clientIPv4, clientIPv6 string, mtu int, bypassIPs, excludedCIDRs []string) (func(), error) {
	ip4 := strings.Split(clientIPv4, "/")[0]
	if out, err := exec.Command("ifconfig", iface, "inet", ip4, ip4, "netmask", "255.255.255.0", "mtu", fmt.Sprintf("%d", mtu), "up").CombinedOutput(); err != nil {
		return nil, fmt.Errorf("ifconfig failed: %v (%s)", err, string(out))
	}
	if clientIPv6 != "" {
		ip6 := strings.Split(clientIPv6, "/")[0]
		_ = exec.Command("ifconfig", iface, "inet6", ip6, "prefixlen", "64", "up").Run()
	}

	gw := darwinDefaultGateway()
	var addedRoutes [][]string
	addRoute := func(args ...string) {
		if exec.Command("route", append([]string{"-n", "add"}, args...)...).Run() == nil {
			addedRoutes = append(addedRoutes, args)
		}
	}

	if gw != "" {
		for _, ipStr := range bypassIPs {
			if ip := net.ParseIP(ipStr); ip != nil && ip.To4() != nil {
				addRoute("-host", ipStr, gw)
			}
		}
		for _, cidr := range excludedCIDRs {
			cidr = strings.TrimSpace(cidr)
			if cidr != "" && !strings.Contains(cidr, ":") {
				addRoute("-net", cidr, gw)
			}
		}
	}

	addRoute("-net", "0.0.0.0/1", "-interface", iface)
	addRoute("-net", "128.0.0.0/1", "-interface", iface)

	cleanup := func() {
		for i := len(addedRoutes) - 1; i >= 0; i-- {
			_ = exec.Command("route", append([]string{"-n", "delete"}, addedRoutes[i]...)...).Run()
		}
	}
	return cleanup, nil
}
