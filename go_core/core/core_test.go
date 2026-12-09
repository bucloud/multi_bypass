package core

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRouterWhitelist(t *testing.T) {
	r := NewRouter(WhitelistConfig{
		CIDRs:   []string{"10.0.0.0/8", "192.168.1.0/24"},
		Domains: []string{"example.cn", "local"},
	})
	if !r.ShouldBypassIP(net.ParseIP("10.12.34.56")) {
		t.Fatal("expected 10.12.34.56 to bypass")
	}
	if r.ShouldBypassIP(net.ParseIP("8.8.8.8")) {
		t.Fatal("expected 8.8.8.8 not to bypass")
	}
	if !r.ShouldBypassDomain("sub.example.cn.") {
		t.Fatal("expected sub.example.cn to bypass")
	}
}

func TestTunnelManagerFallbackAndError(t *testing.T) {
	// 1. 模拟可用 HTTP/2 CONNECT 服务端，WireGuard 不可达 -> 应降级为 HTTP/2
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer srv.Close()

	node := NodeConfig{
		ID:          "test-node",
		WGEndpoints: []string{}, // 模拟 WG 不通
		H2Fallback:  srv.URL,
	}
	stats := NewTrafficStats()
	mgr := NewTunnelManager(node, stats, ForceAuto)
	mgr.h2Client = srv.Client()

	mode, err := mgr.ConnectWithFallback(context.Background())
	if err != nil || mode != ModeHTTP2Fallback {
		t.Fatalf("expected HTTP2 fallback, got mode=%v err=%v", mode, err)
	}

	// 2. 两者均不可达 -> 必须报错
	badMgr := NewTunnelManager(NodeConfig{ID: "dead-node"}, stats, ForceAuto)
	if _, err := badMgr.ConnectWithFallback(context.Background()); err == nil {
		t.Fatal("expected error when both WG and HTTP/2 are unreachable")
	}
}

func TestDNSRewriteARecord(t *testing.T) {
	cfg := WhitelistConfig{
		DNSRewrites: map[string]string{"ads.test.com": "0.0.0.0"},
	}
	stats := NewTrafficStats()
	rewriter := NewDNSRewriter(cfg, NewRouter(cfg), nil, stats)

	// 构造查询 ads.test.com 的最小 IPv4+UDP DNS 请求包
	qname := []byte{3, 'a', 'd', 's', 4, 't', 'e', 's', 't', 3, 'c', 'o', 'm', 0}
	dns := make([]byte, 12+len(qname)+4)
	binary.BigEndian.PutUint16(dns[0:2], 0x1234)
	binary.BigEndian.PutUint16(dns[4:6], 1) // QDCOUNT=1
	copy(dns[12:], qname)
	binary.BigEndian.PutUint16(dns[12+len(qname):], 1)   // QTYPE A
	binary.BigEndian.PutUint16(dns[12+len(qname)+2:], 1) // QCLASS IN

	pkt := make([]byte, 20+8+len(dns))
	pkt[0] = 0x45
	pkt[9] = 17
	copy(pkt[12:16], net.ParseIP("10.8.0.2").To4())
	copy(pkt[16:20], net.ParseIP("10.8.0.1").To4())
	binary.BigEndian.PutUint16(pkt[20:22], 54321)
	binary.BigEndian.PutUint16(pkt[22:24], 53)
	copy(pkt[28:], dns)

	resp, handled := rewriter.HandleUDPPacket(pkt)
	if !handled || len(resp) <= len(pkt) {
		t.Fatalf("expected DNS rewrite response, handled=%v", handled)
	}
	// 验证响应末尾 4 字节为 0.0.0.0
	ansIP := net.IP(resp[len(resp)-4:])
	if !ansIP.Equal(net.ParseIP("0.0.0.0")) {
		t.Fatalf("expected rewritten IP 0.0.0.0, got %s", ansIP)
	}
}
