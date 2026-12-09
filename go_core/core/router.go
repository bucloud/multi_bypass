package core

import (
	"net"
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
	nets    []*net.IPNet
	domains []string
}

func NewRouter(cfg WhitelistConfig) *Router {
	r := &Router{domains: make([]string, 0, len(cfg.Domains))}
	for _, cidr := range cfg.CIDRs {
		if _, ipNet, err := net.ParseCIDR(strings.TrimSpace(cidr)); err == nil {
			r.nets = append(r.nets, ipNet)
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
	for _, n := range r.nets {
		if n.Contains(ip) {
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
