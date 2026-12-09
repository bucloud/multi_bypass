package core

import (
	"encoding/binary"
	"net"
	"strings"
	"syscall"
	"time"
)

type DNSRewriter struct {
	rules     map[string]net.IP
	router    *Router
	directDNS string
	tunnelDNS string
	protect   ProtectFunc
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
	tunnel := cfg.TunnelDNS
	if tunnel == "" {
		tunnel = "1.1.1.1:53"
	}
	return &DNSRewriter{
		rules:     rules,
		router:    router,
		directDNS: direct,
		tunnelDNS: tunnel,
		protect:   protect,
		stats:     stats,
	}
}

// HandleUDPPacket 处理来自 TUN 的 IPv4+UDP 53 端口报文，返回改写后的完整 IPv4+UDP 响应包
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

	var dnsResp []byte
	// 1. 命中本地 DNS 改写规则（仅对 A 记录生效）
	if qtype == 1 {
		if ip, ok := d.matchRewrite(qname); ok {
			dnsResp = buildARecordResponse(dnsPayload, qend, ip)
			if d.stats != nil {
				d.stats.IncDNSRewrite()
			}
			return wrapUDPIPv4Response(ipPkt, ihl, dnsResp), true
		}
	}

	// 2. 命中白名单域名 -> 使用受保护直连 Socket 查询 DirectDNS，否则走 TunnelDNS
	upstream := d.tunnelDNS
	useDirect := d.router != nil && d.router.ShouldBypassDomain(qname)
	if useDirect {
		upstream = d.directDNS
		if d.stats != nil {
			d.stats.IncBypass()
		}
	}

	respPayload, err := d.forwardDNS(dnsPayload, upstream, useDirect)
	if err != nil || len(respPayload) == 0 {
		return nil, false
	}
	return wrapUDPIPv4Response(ipPkt, ihl, respPayload), true
}

func (d *DNSRewriter) matchRewrite(qname string) (net.IP, bool) {
	q := strings.ToLower(strings.TrimSuffix(qname, "."))
	if ip, ok := d.rules[q]; ok {
		return ip, true
	}
	for k, ip := range d.rules {
		if strings.HasPrefix(k, "*.") && strings.HasSuffix(q, k[1:]) {
			return ip, true
		}
	}
	return nil, false
}

func (d *DNSRewriter) forwardDNS(query []byte, upstream string, protectSock bool) ([]byte, error) {
	dialer := net.Dialer{Timeout: 2 * time.Second}
	if protectSock && d.protect != nil {
		dialer.Control = func(network, address string, c syscall.RawConn) error {
			var fdErr error
			_ = c.Control(func(fd uintptr) {
				d.protect(int32(fd))
			})
			return fdErr
		}
	}
	conn, err := dialer.Dial("udp", upstream)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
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
	binary.BigEndian.PutUint16(resp[2:4], 0x8180) // Standard query response, No error
	binary.BigEndian.PutUint16(resp[6:8], 1)      // ANCOUNT = 1
	// Answer: Name pointer to offset 12 (0xC00C), Type A (1), Class IN (1), TTL 60, RDLENGTH 4, IP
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
	copy(out[12:16], reqIP[16:20]) // src = old dst
	copy(out[16:20], reqIP[12:16]) // dst = old src
	binary.BigEndian.PutUint16(out[10:12], ipv4Checksum(out[:20]))

	// UDP Header: swap ports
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
