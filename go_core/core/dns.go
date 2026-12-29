package core

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

type DNSRewriter struct {
	rules     map[string]net.IP
	router    *Router
	directDNS    string
	protect      ProtectFunc
	tunnelAllDNS     bool
	enableTunnelIPv6 bool
	stats     *TrafficStats
}

func NewDNSRewriter(cfg WhitelistConfig, router *Router, protect ProtectFunc, stats *TrafficStats) *DNSRewriter {
	rules := make(map[string]net.IP, len(cfg.DNSRewrites))
	for k, v := range cfg.DNSRewrites {
		if ip := net.ParseIP(strings.TrimSpace(v)).To4(); ip != nil {
			rules[strings.ToLower(strings.TrimSuffix(strings.TrimSpace(k), "."))] = ip
		}
	}
	direct := cfg.DirectDNS
	if direct == "" {
		direct = "223.5.5.5:53"
	}
	return &DNSRewriter{
		rules:     rules,
		router:    router,
		directDNS: direct,
		protect:   protect,
		enableTunnelIPv6: cfg.EnableTunnelIPv6,
		stats:            stats,
	}
}

// HandleUDPPacket 仅拦截命中“DNS改写规则”或“白名单域名”的查询；普通域名直接放行进 WireGuard 隧道去查 1.1.1.1
func (d *DNSRewriter) HandleUDPPacket(ipPkt []byte) ([]byte, bool) {
	if len(ipPkt) < 28 || (ipPkt[0]>>4) != 4 || ipPkt[9] != 17 {
		return nil, false
	}
	ihl := int(ipPkt[0]&0x0f) * 4
	if len(ipPkt) < ihl+8+12 {
		return nil, false
	}
	dstPort := binary.BigEndian.Uint16(ipPkt[ihl+2 : ihl+4])
	if dstPort != 53 {
		return nil, false
	}

	dnsPayload := ipPkt[ihl+8:]
	qname, qend, qtype := parseDNSQuestion(dnsPayload)
	if qname == "" {
		return nil, false
	}

	// 1. 命中本地 DNS 改写规则
	if qtype == 1 {
		if ip, ok := d.matchRewrite(qname); ok {
			dnsResp := buildARecordResponse(dnsPayload, qend, ip)
			if d.stats != nil {
				d.stats.IncDNSRewrite()
			}
			return wrapUDPIPv4Response(ipPkt, ihl, dnsResp), true
		}
	}

	// 2. 命中白名单域名 -> 本地直连 DNS 解析
	if d.router != nil && d.router.ShouldBypassDomain(qname) {
		if d.stats != nil {
			d.stats.IncBypass()
		}
		respPayload, err := d.forwardDNS(dnsPayload, d.directDNS)
		if err == nil && len(respPayload) > 0 {
			return wrapUDPIPv4Response(ipPkt, ihl, respPayload), true
		}
	}

	// 3. 纯代理(H3/H2/WSS) 与 上游代理(Tun2Proxy) 模式无 WG UDP 隧道，统一按 CoreTuningConfig.DNSMode 处理
	// 轻量域名分流：国内(.cn)及直连白名单域名优先走本地 DNS，避免远程 FakeIP 导致国内 CDN 慢速
	if d.tunnelAllDNS {
		cfg := GetTuningConfig()
		if cfg.DNSMode == "remote" && d.isDirectSplitDomain(qname) {
			if respPayload, err := d.forwardDNS(dnsPayload, d.directDNS); err == nil && len(respPayload) > 0 {
				return wrapUDPIPv4Response(ipPkt, ihl, respPayload), true
			}
		}
		if cfg.DNSMode == "remote" && !fakeIPPool.IsBypassDomain(qname) {
			if qtype == 1 {
				if fip := fakeIPPool.Alloc(qname); fip != nil {
					if resp := buildFakeARecordResponse(dnsPayload, qend, fip); len(resp) > 0 {
						return wrapUDPIPv4Response(ipPkt, ihl, resp), true
					}
				}
			} else if qtype == 28 {
				if resp := buildEmptyNoErrorResponse(dnsPayload, qend); len(resp) > 0 {
					return wrapUDPIPv4Response(ipPkt, ihl, resp), true
				}
			}
		} else if cfg.DNSMode == "local" {
			localDNS := strings.TrimSpace(cfg.CustomDNS)
			if localDNS != "" {
				if _, _, err := net.SplitHostPort(localDNS); err != nil {
					localDNS = net.JoinHostPort(strings.Trim(localDNS, "[]"), "53")
				}
				if respPayload, err := d.forwardDNS(dnsPayload, localDNS); err == nil && len(respPayload) > 0 {
					return wrapUDPIPv4Response(ipPkt, ihl, respPayload), true
				}
			}
		}
		respPayload, err := ResolveDNSWireOverHTTPS(context.Background(), dnsPayload, d.protect)
		if err == nil && len(respPayload) > 0 {
			return wrapUDPIPv4Response(ipPkt, ihl, respPayload), true
		}
	}

	return nil, false
}

func (d *DNSRewriter) matchRewrite(qname string) (net.IP, bool) {
	q := normalizeDomainRule(qname)
	if ip, ok := d.rules[q]; ok {
		return ip, true
	}
	for k, ip := range d.rules {
		if matchDomainRule(q, k) {
			return ip, true
		}
	}
	return nil, false
}

func (d *DNSRewriter) forwardDNS(query []byte, upstream string) ([]byte, error) {
	dialer := net.Dialer{Timeout: 800 * time.Millisecond}
	if d.protect != nil {
		dialer.Control = func(network, address string, c syscall.RawConn) error {
			_ = c.Control(func(fd uintptr) { d.protect(int32(fd)) })
			return nil
		}
	}
	conn, err := dialer.Dial("udp", upstream)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(800 * time.Millisecond))
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func parseDNSQuestion(pkt []byte) (string, int, uint16) {
	if len(pkt) < 12 {
		return "", 0, 0
	}
	idx := 12
	var parts []string
	for idx < len(pkt) {
		l := int(pkt[idx])
		idx++
		if l == 0 {
			break
		}
		if idx+l > len(pkt) {
			return "", 0, 0
		}
		parts = append(parts, string(pkt[idx:idx+l]))
		idx += l
	}
	if idx+4 > len(pkt) {
		return "", 0, 0
	}
	qtype := binary.BigEndian.Uint16(pkt[idx : idx+2])
	return strings.Join(parts, "."), idx + 4, qtype
}

func buildARecordResponse(query []byte, qend int, ip net.IP) []byte {
	resp := make([]byte, qend+16)
	copy(resp, query[:qend])
	binary.BigEndian.PutUint16(resp[2:4], 0x8180)
	binary.BigEndian.PutUint16(resp[6:8], 1)
	ans := resp[qend:]
	binary.BigEndian.PutUint16(ans[0:2], 0xC00C)
	binary.BigEndian.PutUint16(ans[2:4], 1)
	binary.BigEndian.PutUint16(ans[4:6], 1)
	binary.BigEndian.PutUint32(ans[6:10], 60)
	binary.BigEndian.PutUint16(ans[10:12], 4)
	copy(ans[12:16], ip.To4())
	return resp
}

func wrapUDPIPv4Response(reqIP []byte, ihl int, dnsResp []byte) []byte {
	totalLen := 20 + 8 + len(dnsResp)
	out := make([]byte, totalLen)
	out[0] = 0x45
	binary.BigEndian.PutUint16(out[2:4], uint16(totalLen))
	out[8] = 64
	out[9] = 17
	copy(out[12:16], reqIP[16:20])
	copy(out[16:20], reqIP[12:16])
	binary.BigEndian.PutUint16(out[10:12], ipv4Checksum(out[:20]))
	copy(out[20:22], reqIP[ihl+2:ihl+4])
	copy(out[22:24], reqIP[ihl:ihl+2])
	binary.BigEndian.PutUint16(out[24:26], uint16(8+len(dnsResp)))
	copy(out[28:], dnsResp)
	return out
}

func ipv4Checksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func buildEmptyDNSResponse(query []byte, qend int) []byte {
	if qend > len(query) || qend < 12 {
		return nil
	}
	resp := make([]byte, qend)
	copy(resp, query[:qend])
	binary.BigEndian.PutUint16(resp[2:4], 0x8180)
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp
}

func wrapUDPIPv6Response(reqIP []byte, dnsResp []byte) []byte {
	if len(reqIP) < 48 {
		return nil
	}
	udpLen := 8 + len(dnsResp)
	out := make([]byte, 40+udpLen)
	out[0] = 0x60
	binary.BigEndian.PutUint16(out[4:6], uint16(udpLen))
	out[6] = 17 // UDP
	out[7] = 64 // Hop Limit
	copy(out[8:24], reqIP[24:40])
	copy(out[24:40], reqIP[8:24])
	copy(out[40:42], reqIP[42:44])
	copy(out[42:44], reqIP[40:42])
	binary.BigEndian.PutUint16(out[44:46], uint16(udpLen))
	copy(out[48:], dnsResp)
	binary.BigEndian.PutUint16(out[46:48], ipv6UDPChecksum(out[8:24], out[24:40], out[40:]))
	return out
}

func ipv6UDPChecksum(src, dst, udpPkt []byte) uint16 {
	var sum uint32
	for i := 0; i < 16; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(src[i : i+2]))
		sum += uint32(binary.BigEndian.Uint16(dst[i : i+2]))
	}
	sum += uint32(len(udpPkt))
	sum += 17
	for i := 0; i+1 < len(udpPkt); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(udpPkt[i : i+2]))
	}
	if len(udpPkt)%2 == 1 {
		sum += uint32(udpPkt[len(udpPkt)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	cs := ^uint16(sum)
	if cs == 0 {
		cs = 0xffff
	}
	return cs
}

func wrapDNSUDPResponse(reqIP []byte, ipVer int, ihl int, dnsResp []byte) []byte {
	if ipVer == 6 {
		return wrapUDPIPv6Response(reqIP, dnsResp)
	}
	return wrapUDPIPv4Response(reqIP, ihl, dnsResp)
}

func (d *DNSRewriter) HandleUDPPacketAsync(ipPkt []byte, onAsyncResp func([]byte)) ([]byte, bool, bool) {
	if len(ipPkt) < 28 {
		return nil, false, false
	}
	ipVer := int(ipPkt[0] >> 4)
	var ihl int
	switch ipVer {
	case 4:
		if ipPkt[9] != 17 {
			return nil, false, false
		}
		ihl = int(ipPkt[0]&0x0f) * 4
	case 6:
		if len(ipPkt) < 48 || ipPkt[6] != 17 {
			return nil, false, false
		}
		ihl = 40
	default:
		return nil, false, false
	}
	if len(ipPkt) < ihl+8+12 {
		return nil, false, false
	}
	dstPort := binary.BigEndian.Uint16(ipPkt[ihl+2 : ihl+4])
	if dstPort != 53 {
		return nil, false, false
	}
	dnsPayload := ipPkt[ihl+8:]
	qname, qend, qtype := parseDNSQuestion(dnsPayload)
	if qname == "" {
		return nil, false, false
	}
	if qtype == 1 {
		if ip, ok := d.matchRewrite(qname); ok {
			dnsResp := buildARecordResponse(dnsPayload, qend, ip)
			if d.stats != nil {
				d.stats.IncDNSRewrite()
			}
			return wrapDNSUDPResponse(ipPkt, ipVer, ihl, dnsResp), false, true
		}
	}
	// 命中 DNS 改写时同时屏蔽 AAAA，防止广告/屏蔽域名通过 IPv6 绕过改写
	if qtype == 28 {
		if _, ok := d.matchRewrite(qname); ok {
			if empty := buildEmptyDNSResponse(dnsPayload, qend); len(empty) > 0 {
				return wrapDNSUDPResponse(ipPkt, ipVer, ihl, empty), false, true
			}
		}
	}
	// 客户端无可用 IPv6 出口时屏蔽 AAAA，避免系统走 IPv6 黑洞或直连卡顿
	isTunnelDomain := d.router == nil || d.router.ShouldTunnelDomain(qname)
	if qtype == 28 {
		if (isTunnelDomain && !d.enableTunnelIPv6) || (!isTunnelDomain && !HasIPv6Connectivity()) {
			if empty := buildEmptyDNSResponse(dnsPayload, qend); len(empty) > 0 {
				return wrapDNSUDPResponse(ipPkt, ipVer, ihl, empty), false, true
			}
		}
	}
	if (d.router != nil && !isTunnelDomain) || d.isDirectSplitDomain(qname) {
		if d.stats != nil {
			d.stats.IncBypass()
		}
		reqCopy := append([]byte(nil), ipPkt...)
		dnsCopy := append([]byte(nil), dnsPayload...)
		go func() {
			defer func() {
				if rec := recover(); rec != nil {
					Logf("[dns] direct async panic recovered: %v", rec)
				}
			}()
			respPayload, err := d.forwardDNS(dnsCopy, d.directDNS)
			if (err != nil || len(respPayload) == 0) && d.tunnelAllDNS {
				respPayload, err = ResolveDNSWireOverHTTPS(context.Background(), dnsCopy, d.protect)
			}
			if err == nil && len(respPayload) > 0 && onAsyncResp != nil {
				onAsyncResp(wrapDNSUDPResponse(reqCopy, ipVer, ihl, respPayload))
			} else if err != nil && GetTuningConfig().LogTunnelFailures {
				Logf("[tunnel-err] [dns-direct] %s 解析失败: %v", qname, err)
			}
		}()
		return nil, true, true
	}
	if d.tunnelAllDNS || ipVer == 6 {
		reqCopy := append([]byte(nil), ipPkt...)
		dnsCopy := append([]byte(nil), dnsPayload...)
		go func() {
			defer func() {
				if rec := recover(); rec != nil {
					Logf("[dns] doh async panic recovered: %v", rec)
				}
			}()
			respPayload, err := ResolveDNSWireOverHTTPS(context.Background(), dnsCopy, d.protect)
			if err == nil && len(respPayload) > 0 {
				d.learnDNSAnswers(respPayload)
				if onAsyncResp != nil {
					onAsyncResp(wrapDNSUDPResponse(reqCopy, ipVer, ihl, respPayload))
				}
			} else if err != nil && GetTuningConfig().LogTunnelFailures {
				Logf("[tunnel-err] [dns-doh] %s 解析失败: %v", qname, err)
			}
		}()
		return nil, true, true
	}
	return nil, false, false
}

func (d *DNSRewriter) LearnTunnelDNSResponse(ipPkt []byte) {
	if d == nil || d.router == nil || d.router.Mode() == RouteBypassWhitelist {
		return
	}
	if len(ipPkt) < 28 || (ipPkt[0]>>4) != 4 || ipPkt[9] != 17 {
		return
	}
	ihl := int(ipPkt[0]&0x0f) * 4
	if len(ipPkt) < ihl+8+12 {
		return
	}
	srcPort := binary.BigEndian.Uint16(ipPkt[ihl : ihl+2])
	if srcPort != 53 {
		return
	}
	d.learnDNSAnswers(ipPkt[ihl+8:])
}

func (d *DNSRewriter) learnDNSAnswers(dnsPayload []byte) {
	if d == nil || d.router == nil || len(dnsPayload) < 12 {
		return
	}
	// Must be DNS response (QR=1)
	if (dnsPayload[2] & 0x80) == 0 {
		return
	}
	qdCount := int(binary.BigEndian.Uint16(dnsPayload[4:6]))
	anCount := int(binary.BigEndian.Uint16(dnsPayload[6:8]))
	if qdCount < 1 || anCount < 1 {
		return
	}
	qname, idx, _ := parseDNSQuestion(dnsPayload)
	if qname == "" || !d.router.ShouldTunnelDomain(qname) {
		return
	}
	for i := 0; i < anCount && idx+12 <= len(dnsPayload); i++ {
		if (dnsPayload[idx] & 0xC0) == 0xC0 {
			idx += 2
		} else {
			for idx < len(dnsPayload) {
				l := int(dnsPayload[idx])
				idx++
				if l == 0 {
					break
				}
				idx += l
			}
		}
		if idx+10 > len(dnsPayload) {
			break
		}
		rtype := binary.BigEndian.Uint16(dnsPayload[idx : idx+2])
		rdlen := int(binary.BigEndian.Uint16(dnsPayload[idx+8 : idx+10]))
		idx += 10
		if idx+rdlen > len(dnsPayload) {
			break
		}
		if rtype == 1 && rdlen == 4 {
			addr := netip.AddrFrom4([4]byte(dnsPayload[idx : idx+4]))
			d.router.PromoteTunnelAddr(addr, 15*time.Minute, "域名匹配: "+qname)
		} else if rtype == 28 && rdlen == 16 {
			addr := netip.AddrFrom16([16]byte(dnsPayload[idx : idx+16]))
			d.router.PromoteTunnelAddr(addr, 15*time.Minute, "域名匹配: "+qname)
		}
		idx += rdlen
	}
}

// isDirectSplitDomain 轻量 DNS 域名分流策略：.cn 域名或命中白名单域名的查询始终优先走本地直连 DNS
func (d *DNSRewriter) isDirectSplitDomain(qname string) bool {
	q := normalizeDomainRule(qname)
	if q == "" {
		return false
	}
	if q == "cn" || strings.HasSuffix(q, ".cn") {
		return true
	}
	if d.router != nil && d.router.ShouldBypassDomain(q) {
		return true
	}
	return false
}
