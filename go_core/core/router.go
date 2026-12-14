package core

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type RouteMode string

const (
	RouteBypassWhitelist RouteMode = "bypass_whitelist"
	RouteManualTunnel    RouteMode = "manual_tunnel"
	RouteAuto            RouteMode = "auto_route"
)

type WhitelistConfig struct {
	RouteMode          string            `json:"route_mode"`
	CIDRs              []string          `json:"cidrs"`
	Domains            []string          `json:"domains"`
	TunnelCIDRs        []string          `json:"tunnel_cidrs"`
	TunnelDomains      []string          `json:"tunnel_domains"`
	AutoRTTThresholdMs int               `json:"auto_rtt_threshold_ms"`
	AutoTimeoutCount   int               `json:"auto_timeout_count"`
	AutoPromoteTTLSec  int               `json:"auto_promote_ttl_sec"`
	DNSRewrites        map[string]string `json:"dns_rewrites"`
	DirectDNS          string            `json:"direct_dns"`
	TunnelDNS          string            `json:"tunnel_dns"`
	EnableTunnelIPv6   bool              `json:"enable_tunnel_ipv6"`
}

type autoAddrState struct {
	failCount     int
	lastRTTMs     int64
	promotedUntil time.Time
	reason        string
}

type AutoRouteEntry struct {
	IP            string `json:"ip"`
	Promoted      bool   `json:"promoted"`
	FailCount     int    `json:"fail_count"`
	LastRTTMs     int64  `json:"last_rtt_ms"`
	Reason        string `json:"reason"`
	ExpiresInSec  int64  `json:"expires_in_sec"`
}

type Router struct {
	mode               RouteMode
	prefixes           []netip.Prefix
	domains            []string
	tunnelPrefixes     []netip.Prefix
	tunnelDomains      []string
	autoRTTThresholdMs int64
	autoTimeoutCount   int
	autoPromoteTTL     time.Duration

	autoMu     sync.RWMutex
	autoStates map[netip.Addr]*autoAddrState
}

var activeRouter atomic.Pointer[Router]

func SetActiveRouter(r *Router) {
	activeRouter.Store(r)
}

func GetAutoRouteStatusJSON() string {
	r := activeRouter.Load()
	if r == nil {
		return `{"mode":"bypass_whitelist","entries":[]}`
	}
	entries := r.SnapshotAutoRoutes()
	b, _ := json.Marshal(map[string]any{
		"mode":    string(r.mode),
		"entries": entries,
	})
	return string(b)
}

func ResetAutoRoutes() {
	if r := activeRouter.Load(); r != nil {
		r.ResetAutoRoutes()
	}
}

func parsePrefixes(list []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(list))
	for _, cidr := range list {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}
		if p, err := netip.ParsePrefix(cidr); err == nil {
			out = append(out, p)
			continue
		}
		if addr, err := netip.ParseAddr(cidr); err == nil {
			bits := 32
			if addr.Is6() {
				bits = 128
			}
			out = append(out, netip.PrefixFrom(addr, bits))
		}
	}
	return out
}

func normalizeDomainRule(d string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
}

// matchDomainRule 统一支持精确匹配、后缀匹配 (example.com) 及 *. 前缀通配 (*.example.com)
func matchDomainRule(host, rule string) bool {
	h := normalizeDomainRule(host)
	r := normalizeDomainRule(rule)
	if h == "" || r == "" {
		return false
	}
	if strings.HasPrefix(r, "*.") {
		base := r[2:]
		if base == "" {
			return false
		}
		return h == base || strings.HasSuffix(h, "."+base)
	}
	if strings.HasPrefix(r, ".") {
		base := r[1:]
		if base == "" {
			return false
		}
		return h == base || strings.HasSuffix(h, "."+base)
	}
	return h == r || strings.HasSuffix(h, "."+r)
}

func parseDomains(list []string) []string {
	out := make([]string, 0, len(list))
	for _, d := range list {
		d = normalizeDomainRule(d)
		if d != "" {
			out = append(out, d)
		}
	}
	return out
}

func NewRouter(cfg WhitelistConfig) *Router {
	mode := RouteMode(strings.TrimSpace(cfg.RouteMode))
	switch mode {
	case RouteManualTunnel, RouteAuto:
	default:
		mode = RouteBypassWhitelist
	}
	rttMs := cfg.AutoRTTThresholdMs
	if rttMs < 0 {
		rttMs = 0
	} else if rttMs == 0 && mode == RouteAuto {
		// 0 explicitly disables RTT trigger only when user wants timeout-only, default when unset handled by UI (200)
	}
	timeoutCnt := cfg.AutoTimeoutCount
	if timeoutCnt <= 0 {
		timeoutCnt = 2
	}
	ttlSec := cfg.AutoPromoteTTLSec
	if ttlSec <= 0 {
		ttlSec = 600
	}
	return &Router{
		mode:               mode,
		prefixes:           parsePrefixes(cfg.CIDRs),
		domains:            parseDomains(cfg.Domains),
		tunnelPrefixes:     parsePrefixes(cfg.TunnelCIDRs),
		tunnelDomains:      parseDomains(cfg.TunnelDomains),
		autoRTTThresholdMs: int64(rttMs),
		autoTimeoutCount:   timeoutCnt,
		autoPromoteTTL:     time.Duration(ttlSec) * time.Second,
		autoStates:         make(map[netip.Addr]*autoAddrState),
	}
}

func (r *Router) Mode() RouteMode {
	if r == nil {
		return RouteBypassWhitelist
	}
	return r.mode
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
	for _, d := range r.domains {
		if matchDomainRule(host, d) {
			return true
		}
	}
	return false
}

func (r *Router) ShouldTunnelAddr(addr netip.Addr) bool {
	if r == nil {
		return true
	}
	if r.ShouldBypassAddr(addr) {
		return false
	}
	switch r.mode {
	case RouteManualTunnel:
		for _, p := range r.tunnelPrefixes {
			if p.Contains(addr) {
				return true
			}
		}
		now := time.Now()
		r.autoMu.RLock()
		st := r.autoStates[addr]
		promoted := st != nil && now.Before(st.promotedUntil)
		r.autoMu.RUnlock()
		return promoted
	case RouteAuto:
		for _, p := range r.tunnelPrefixes {
			if p.Contains(addr) {
				return true
			}
		}
		now := time.Now()
		r.autoMu.RLock()
		st := r.autoStates[addr]
		promoted := st != nil && now.Before(st.promotedUntil)
		r.autoMu.RUnlock()
		return promoted
	default:
		return true
	}
}

func (r *Router) ShouldTunnelDomain(host string) bool {
	if r == nil {
		return true
	}
	if r.ShouldBypassDomain(host) {
		return false
	}
	if r.mode == RouteBypassWhitelist {
		return true
	}
	for _, d := range r.tunnelDomains {
		if matchDomainRule(host, d) {
			return true
		}
	}
	return false
}

func (r *Router) PromoteTunnelAddr(addr netip.Addr, ttl time.Duration, reason string) {
	if r == nil || !addr.IsValid() {
		return
	}
	if ttl <= 0 {
		ttl = r.autoPromoteTTL
	}
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	now := time.Now()
	r.autoMu.Lock()
	defer r.autoMu.Unlock()
	st, ok := r.autoStates[addr]
	if !ok {
		st = &autoAddrState{}
		r.autoStates[addr] = st
	}
	st.promotedUntil = now.Add(ttl)
	if reason != "" {
		st.reason = reason
	}
}

func (r *Router) RecordDirectSuccess(addr netip.Addr, rttMs int64) bool {
	if r == nil || !addr.IsValid() {
		return false
	}
	now := time.Now()
	r.autoMu.Lock()
	defer r.autoMu.Unlock()
	st, ok := r.autoStates[addr]
	if !ok {
		st = &autoAddrState{}
		r.autoStates[addr] = st
	}
	st.failCount = 0
	st.lastRTTMs = rttMs
	if r.mode == RouteAuto && r.autoRTTThresholdMs > 0 && rttMs >= r.autoRTTThresholdMs {
		st.promotedUntil = now.Add(r.autoPromoteTTL)
		st.reason = fmt.Sprintf("RTT %dms >= %dms", rttMs, r.autoRTTThresholdMs)
		Logf("[auto-route] %s 直连 RTT=%dms >= %dms，已升级走通道 (%ds)", addr.String(), rttMs, r.autoRTTThresholdMs, int(r.autoPromoteTTL.Seconds()))
		return true
	}
	return false
}

func (r *Router) RecordDirectFailure(addr netip.Addr, errMsg string) bool {
	if r == nil || !addr.IsValid() {
		return false
	}
	now := time.Now()
	r.autoMu.Lock()
	defer r.autoMu.Unlock()
	st, ok := r.autoStates[addr]
	if !ok {
		st = &autoAddrState{}
		r.autoStates[addr] = st
	}
	st.failCount++
	if r.mode == RouteAuto && st.failCount >= r.autoTimeoutCount {
		st.promotedUntil = now.Add(r.autoPromoteTTL)
		st.reason = fmt.Sprintf("超时/失败 %d/%d 次", st.failCount, r.autoTimeoutCount)
		Logf("[auto-route] %s 直连超时/失败 %d/%d 次，已升级走通道 (%s)", addr.String(), st.failCount, r.autoTimeoutCount, errMsg)
		return true
	}
	return false
}

func (r *Router) SnapshotAutoRoutes() []AutoRouteEntry {
	if r == nil {
		return nil
	}
	now := time.Now()
	r.autoMu.RLock()
	defer r.autoMu.RUnlock()
	out := make([]AutoRouteEntry, 0, len(r.autoStates))
	for addr, st := range r.autoStates {
		exp := int64(0)
		promoted := now.Before(st.promotedUntil)
		if promoted {
			exp = int64(st.promotedUntil.Sub(now).Seconds())
		}
		out = append(out, AutoRouteEntry{
			IP:           addr.String(),
			Promoted:     promoted,
			FailCount:    st.failCount,
			LastRTTMs:    st.lastRTTMs,
			Reason:       st.reason,
			ExpiresInSec: exp,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Promoted != out[j].Promoted {
			return out[i].Promoted
		}
		return out[i].IP < out[j].IP
	})
	return out
}

func (r *Router) ResetAutoRoutes() {
	if r == nil {
		return
	}
	r.autoMu.Lock()
	r.autoStates = make(map[netip.Addr]*autoAddrState)
	r.autoMu.Unlock()
	Logf("[auto-route] 已清空自动路由升级缓存")
}
