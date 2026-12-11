//go:build !darwin && !windows

package main

import "fmt"

func defaultTUNName() string { return "tun0" }
func isElevated() bool     { return false }

func configureTUNNetwork(iface, clientIPv4, clientIPv6 string, mtu int, bypassIPs, excludedCIDRs []string) (func(), error) {
	return nil, fmt.Errorf("desktop TUN not supported on this OS")
}
