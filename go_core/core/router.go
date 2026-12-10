package core

import (
	"net"
	"net/netip"
	"strings"
)

type WhitelistConfig struct {
	CIDRs       []string          `json:"cidrs"`
	Domains     []string          `json:"domains"`
	DNSRewrites map[string]string `json:"dns_rewrites"`
	DirectDNS   string            `json:"direct_dns"`
	TunnelDNS   string            `json:"tunnel_dns"`
}

type Router struct {
	prefixes []netip.Prefix
	domains  []string
}

func NewRouter(cfg WhitelistConfig) *Router {
	r := &Router{domains: make([]string, 0, len(cfg.Domains))}
	for _, cidr := range cfg.CIDRs {
		if p, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err == nil {
			r.prefixes = append(r.prefixes, p)
		}
	}
	for _, d := range cfg.Domains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" {
			r.domains = append(r.domains, d)
		}
	}
	return r
}

func (r *Router) ShouldBypassIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		return r.ShouldBypassAddr(netip.AddrFrom4([4]byte(ip4)))
	}
	if addr, ok := netip.AddrFromSlice(ip); ok {
		return r.ShouldBypassAddr(addr)
	}
	return false
}

func (r *Router) ShouldBypassAddr(addr netip.Addr) bool {
	for _, p := range r.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (r *Router) ShouldBypassDomain(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, d := range r.domains {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}
