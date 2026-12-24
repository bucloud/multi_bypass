package core

import (
	"encoding/binary"
	"net"
	"net/url"
	"strings"
	"sync"
)

const (
	fakeIPBase uint32 = 0xC6120000 // 198.18.0.0/15 (RFC 2544 benchmark range)
	fakeIPMax  uint32 = 0x0001FFFE // 131,070 usable addresses (198.18.0.1 .. 198.19.255.254)
)

type fakeIPStore struct {
	mu         sync.RWMutex
	cursor     uint32
	domainToIP map[string]uint32
	ipToDomain map[uint32]string
	bypass     []string
}

var fakeIPPool = &fakeIPStore{
	cursor:     1,
	domainToIP: make(map[string]uint32, 1024),
	ipToDomain: make(map[uint32]string, 1024),
}

func normalizeFakeDomain(d string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
}

// SetNodeFakeIPBypass 注册当前节点自身域名（h2_fallback / wg_endpoints / kcp_endpoint / upstream_proxy），绝不对其分配 FakeIP
func SetNodeFakeIPBypass(node NodeConfig) {
	var hosts []string
	addHost := func(raw string) {
		s := strings.TrimSpace(raw)
		if s == "" {
			return
		}
		if strings.Contains(s, "://") {
			if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
				s = u.Hostname()
			}
		} else if h, _, err := net.SplitHostPort(s); err == nil && h != "" {
			s = h
		}
		s = normalizeFakeDomain(strings.Trim(s, "[]"))
		if s != "" && net.ParseIP(s) == nil {
			hosts = append(hosts, s)
		}
	}
	addHost(node.H2Fallback)
	addHost(node.KCPEndpoint)
	addHost(node.UpstreamProxy)
	for _, ep := range node.WGEndpoints {
		addHost(ep)
	}
	fakeIPPool.mu.Lock()
	fakeIPPool.bypass = hosts
	fakeIPPool.mu.Unlock()
}

func (f *fakeIPStore) Reset() {
	f.mu.Lock()
	f.cursor = 1
	f.domainToIP = make(map[string]uint32, 1024)
	f.ipToDomain = make(map[uint32]string, 1024)
	f.bypass = nil
	f.mu.Unlock()
}

func (f *fakeIPStore) IsBypassDomain(domain string) bool {
	d := normalizeFakeDomain(domain)
	if d == "" || d == "localhost" || strings.HasSuffix(d, ".local") || strings.HasSuffix(d, ".lan") || strings.HasSuffix(d, ".arpa") {
		return true
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	for _, b := range f.bypass {
		if d == b || strings.HasSuffix(d, "."+b) {
			return true
		}
	}
	return false
}

func (f *fakeIPStore) Alloc(domain string) net.IP {
	d := normalizeFakeDomain(domain)
	if d == "" {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if off, ok := f.domainToIP[d]; ok {
		return uint32ToIPv4(fakeIPBase + off)
	}
	off := f.cursor
	f.cursor++
	if f.cursor > fakeIPMax {
		f.cursor = 1
	}
	if oldDom, exists := f.ipToDomain[off]; exists {
		delete(f.domainToIP, oldDom)
	}
	f.domainToIP[d] = off
	f.ipToDomain[off] = d
	return uint32ToIPv4(fakeIPBase + off)
}

func (f *fakeIPStore) LookupIP(ipStr string) (string, bool) {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return "", false
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return "", false
	}
	v := binary.BigEndian.Uint32(ip4)
	if v < fakeIPBase+1 || v > fakeIPBase+fakeIPMax {
		return "", false
	}
	off := v - fakeIPBase
	f.mu.RLock()
	dom, ok := f.ipToDomain[off]
	f.mu.RUnlock()
	return dom, ok
}

// ResolveFakeIPTarget 若 target 是 198.18.0.0/15 虚拟地址，则还原为原始域名:端口，供上游 SOCKS5/HTTP/H2/H3 远程解析
func ResolveFakeIPTarget(target string) string {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return target
	}
	if dom, ok := fakeIPPool.LookupIP(host); ok && dom != "" {
		return net.JoinHostPort(dom, port)
	}
	return target
}

func uint32ToIPv4(v uint32) net.IP {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return net.IP(b)
}

// buildFakeARecordResponse 返回 TTL=1 秒的 FakeIP A 记录，防止断连/切换模式后残留虚拟 IP
func buildFakeARecordResponse(query []byte, qend int, ip net.IP) []byte {
	ip4 := ip.To4()
	if ip4 == nil || len(query) < qend {
		return nil
	}
	resp := make([]byte, 0, qend+16)
	resp = append(resp, query[:qend]...)
	resp[2] = 0x81 // QR=1, RD=1
	resp[3] = 0x80 // RA=1, RCODE=0 (NOERROR)
	resp[6], resp[7] = 0x00, 0x01
	resp[8], resp[9] = 0x00, 0x00
	resp[10], resp[11] = 0x00, 0x00
	// Name pointer (0xC00C), Type A (1), Class IN (1), TTL = 1s, RDLENGTH = 4
	resp = append(resp,
		0xC0, 0x0C,
		0x00, 0x01,
		0x00, 0x01,
		0x00, 0x00, 0x00, 0x01,
		0x00, 0x04,
	)
	resp = append(resp, ip4...)
	return resp
}

// buildEmptyNoErrorResponse 用于 FakeIP 模式下 AAAA 查询返回空 NODATA，避免浏览器拿真实 IPv6 绕过 FakeIP
func buildEmptyNoErrorResponse(query []byte, qend int) []byte {
	if len(query) < qend {
		return nil
	}
	resp := make([]byte, qend)
	copy(resp, query[:qend])
	resp[2] = 0x81 // QR=1, RD=1
	resp[3] = 0x80 // RA=1, RCODE=0 (NOERROR)
	resp[6], resp[7] = 0x00, 0x00
	resp[8], resp[9] = 0x00, 0x00
	resp[10], resp[11] = 0x00, 0x00
	return resp
}
