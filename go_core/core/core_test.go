package core

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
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
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer srv.Close()

	node := NodeConfig{ID: "test-node", WGEndpoints: []string{}, H2Fallback: srv.URL}
	stats := NewTrafficStats()
	mgr := NewTunnelManager(node, stats, ForceAuto)
	mgr.h2Client = srv.Client()

	mode, err := mgr.ConnectWithFallback(context.Background())
	if err != nil || mode != ModeHTTP2Fallback {
		t.Fatalf("expected HTTP2 fallback, got mode=%v err=%v", mode, err)
	}

	badMgr := NewTunnelManager(NodeConfig{ID: "dead-node"}, stats, ForceAuto)
	if _, err := badMgr.ConnectWithFallback(context.Background()); err == nil {
		t.Fatal("expected error when both WG and HTTP/2 are unreachable")
	}
}

func TestDNSRewriteARecord(t *testing.T) {
	cfg := WhitelistConfig{DNSRewrites: map[string]string{"ads.test.com": "0.0.0.0"}}
	stats := NewTrafficStats()
	rewriter := NewDNSRewriter(cfg, NewRouter(cfg), nil, stats)

	qname := []byte{3, 'a', 'd', 's', 4, 't', 'e', 's', 't', 3, 'c', 'o', 'm', 0}
	dns := make([]byte, 12+len(qname)+4)
	binary.BigEndian.PutUint16(dns[0:2], 0x1234)
	binary.BigEndian.PutUint16(dns[4:6], 1)
	copy(dns[12:], qname)
	binary.BigEndian.PutUint16(dns[12+len(qname):], 1)
	binary.BigEndian.PutUint16(dns[12+len(qname)+2:], 1)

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
	ansIP := net.IP(resp[len(resp)-4:])
	if !ansIP.Equal(net.ParseIP("0.0.0.0")) {
		t.Fatalf("expected rewritten IP 0.0.0.0, got %s", ansIP)
	}
}

func TestTuningConfigDefaults(t *testing.T) {
	if err := SetTuningConfigJSON(`{"mtu":1420,"wg_keepalive":20,"wss_conns":6,"tx_queue":8192,"ws_buf_kb":256,"dial_timeout_s":8}`); err != nil {
		t.Fatal(err)
	}
	cfg := GetTuningConfig()
	if cfg.MTU != 1420 || cfg.WSSConns != 6 || cfg.WSBufferKB != 256 {
		t.Fatalf("unexpected tuning config: %+v", cfg)
	}
	_ = SetTuningConfigJSON(`{}`)
}

func TestManualAndAutoRouter(t *testing.T) {
	manual := NewRouter(WhitelistConfig{
		RouteMode:   "manual_tunnel",
		TunnelCIDRs: []string{"1.1.1.0/24"},
		CIDRs:       []string{"10.0.0.0/8"},
	})
	if manual.ShouldTunnelAddr(netipAddrMust("8.8.8.8")) {
		t.Fatal("expected 8.8.8.8 to direct-send in manual_tunnel")
	}
	if !manual.ShouldTunnelAddr(netipAddrMust("1.1.1.1")) {
		t.Fatal("expected 1.1.1.1 to tunnel in manual_tunnel")
	}

	autoR := NewRouter(WhitelistConfig{
		RouteMode:          "auto_route",
		AutoRTTThresholdMs: 150,
		AutoTimeoutCount:   2,
		AutoPromoteTTLSec:  60,
	})
	ipA := netipAddrMust("9.9.9.9")
	if autoR.ShouldTunnelAddr(ipA) {
		t.Fatal("expected default direct-send in auto_route")
	}
	if autoR.RecordDirectSuccess(ipA, 50) {
		t.Fatal("50ms should not promote")
	}
	if !autoR.RecordDirectSuccess(ipA, 220) {
		t.Fatal("220ms >= 150ms should promote")
	}
	if !autoR.ShouldTunnelAddr(ipA) {
		t.Fatal("expected promoted IP to tunnel")
	}

	ipB := netipAddrMust("4.2.2.1")
	if autoR.RecordDirectFailure(ipB, "timeout 1") {
		t.Fatal("1st timeout should not promote when threshold=2")
	}
	if !autoR.RecordDirectFailure(ipB, "timeout 2") {
		t.Fatal("2nd timeout should promote")
	}
	if !autoR.ShouldTunnelAddr(ipB) {
		t.Fatal("expected timeout-promoted IP to tunnel")
	}
}

func netipAddrMust(s string) netip.Addr { a, _ := netip.ParseAddr(s); return a }

func TestManualDomainPromotionAndDNSLearn(t *testing.T) {
	cfg := WhitelistConfig{
		RouteMode:     "manual_tunnel",
		TunnelDomains: []string{"github.com"},
	}
	r := NewRouter(cfg)
	d := NewDNSRewriter(cfg, r, nil, nil)
	if r.ShouldTunnelAddr(netipAddrMust("20.205.243.166")) {
		t.Fatal("expected unlearned IP to stay direct before DNS")
	}
	// Build a minimal DNS A response for github.com -> 20.205.243.166
	qname := []byte{6, 'g', 'i', 't', 'h', 'u', 'b', 3, 'c', 'o', 'm', 0}
	dns := make([]byte, 12+len(qname)+4+16)
	binary.BigEndian.PutUint16(dns[0:2], 0x5678)
	binary.BigEndian.PutUint16(dns[2:4], 0x8180)
	binary.BigEndian.PutUint16(dns[4:6], 1)
	binary.BigEndian.PutUint16(dns[6:8], 1)
	copy(dns[12:], qname)
	qend := 12 + len(qname) + 4
	binary.BigEndian.PutUint16(dns[12+len(qname):], 1)
	binary.BigEndian.PutUint16(dns[12+len(qname)+2:], 1)
	ans := dns[qend:]
	binary.BigEndian.PutUint16(ans[0:2], 0xC00C)
	binary.BigEndian.PutUint16(ans[2:4], 1)
	binary.BigEndian.PutUint16(ans[4:6], 1)
	binary.BigEndian.PutUint32(ans[6:10], 60)
	binary.BigEndian.PutUint16(ans[10:12], 4)
	copy(ans[12:16], net.ParseIP("20.205.243.166").To4())

	pkt := make([]byte, 20+8+len(dns))
	pkt[0] = 0x45
	pkt[9] = 17
	binary.BigEndian.PutUint16(pkt[20:22], 53)
	binary.BigEndian.PutUint16(pkt[22:24], 54321)
	copy(pkt[28:], dns)

	d.LearnTunnelDNSResponse(pkt)
	if !r.ShouldTunnelAddr(netipAddrMust("20.205.243.166")) {
		t.Fatal("expected learned IP for github.com to tunnel in manual_tunnel")
	}
}

func TestUnifiedDomainWildcardAndSuffix(t *testing.T) {
	cfg := WhitelistConfig{
		RouteMode:     "manual_tunnel",
		Domains:       []string{"*.cn", "qq.com"},
		TunnelDomains: []string{"*.github.com", "openai.com"},
		DNSRewrites:   map[string]string{"*.ads.example": "0.0.0.0"},
	}
	r := NewRouter(cfg)
	if !r.ShouldBypassDomain("www.gov.cn") || !r.ShouldBypassDomain("cn") || !r.ShouldBypassDomain("sub.qq.com") {
		t.Fatal("expected unified wildcard/suffix bypass to match")
	}
	if !r.ShouldTunnelDomain("api.github.com") || !r.ShouldTunnelDomain("github.com") || !r.ShouldTunnelDomain("chat.openai.com") {
		t.Fatal("expected unified wildcard/suffix tunnel domain to match")
	}
	d := NewDNSRewriter(cfg, r, nil, nil)
	if ip, ok := d.matchRewrite("tracker.ads.example"); !ok || !ip.Equal(net.ParseIP("0.0.0.0")) {
		t.Fatalf("expected *.ads.example rewrite to match, ok=%v ip=%v", ok, ip)
	}
	if ip, ok := d.matchRewrite("ads.example"); !ok || !ip.Equal(net.ParseIP("0.0.0.0")) {
		t.Fatalf("expected bare ads.example rewrite to match *.ads.example, ok=%v ip=%v", ok, ip)
	}
}

func TestRankNodesWithPenalty(t *testing.T) {
	ResetNodePenalties()
	defer ResetNodePenalties()

	ApplyNodePenalty("n1", 50)
	if got := GetNodePenalty("n1"); got != 50 {
		t.Fatalf("expected penalty 50, got %d", got)
	}
	ranked := RankNodesJSON(`[{"id":"n1","priority":100,"weight":100},{"id":"n2","priority":100,"weight":100}]`)
	if len(ranked) < 10 || ranked[0] != '[' {
		t.Fatalf("unexpected ranked json: %s", ranked)
	}
	// n2 (score 1100) must rank ahead of n1 (score 1050)
	idx1 := indexOfSub(ranked, `"n1"`)
	idx2 := indexOfSub(ranked, `"n2"`)
	if idx2 < 0 || idx1 < 0 || idx2 > idx1 {
		t.Fatalf("expected n2 before n1 after penalty, got: %s", ranked)
	}
}

func indexOfSub(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestLoggerRolling5MB(t *testing.T) {
	ClearLogs()
	defer ClearLogs()
	_ = SetTuningConfigJSON(`{"max_log_mb":1}`)
	defer func() { _ = SetTuningConfigJSON(`{}`) }()

	chunk := make([]byte, 4096)
	for i := range chunk {
		chunk[i] = 'a'
	}
	s := string(chunk)
	for i := 0; i < 320; i++ {
		Logf("msg-%d-%s", i, s)
	}
	dumped := DumpLogs()
	if len(dumped) > 1024*1024+8192 {
		t.Fatalf("expected rolling cap around 1MB, got %d bytes", len(dumped))
	}
	if len(dumped) == 0 {
		t.Fatal("expected non-empty rolled logs")
	}
}

func TestResolveAndDedupeWGEndpoints(t *testing.T) {
	cacheDNS("wg-test.local", []string{"1.2.3.4", "5.6.7.8"})
	eps := ResolveAndDedupeWGEndpoints(context.Background(), []string{
		"1.2.3.4:51820",
		"wg-test.local:51820",
		"[2001:db8:0:0::1]:51820",
		" 1.2.3.4:51820 ",
	})
	if len(eps) != 3 {
		t.Fatalf("expected 3 deduped endpoints, got %v", eps)
	}
	if eps[0] != "1.2.3.4:51820" || eps[1] != "5.6.7.8:51820" || eps[2] != "[2001:db8::1]:51820" {
		t.Fatalf("unexpected endpoints: %v", eps)
	}
}

func TestApplyQualityRecommendations(t *testing.T) {
	rep := NetworkQualityReport{Sent: 6, Received: 4, LossPct: 33.3, AvgRTTMs: 320, JitterMs: 65}
	applyQualityRecommendations(&rep)
	if rep.Grade != "SEVERE" {
		t.Fatalf("expected SEVERE grade, got %s", rep.Grade)
	}
	if !rep.Recommended.WeakNetBoost || rep.Recommended.MTU != 1280 || rep.Recommended.WSSConns < 8 {
		t.Fatalf("unexpected recommendation: %+v", rep.Recommended)
	}
}

func TestPureProtoScoreWeakNetBoost(t *testing.T) {
	_ = SetTuningConfigJSON(`{"weak_net_boost":true}`)
	defer func() { _ = SetTuningConfigJSON(`{}`) }()
	h3Score := pureProtoScore(PureProtoH3, 440)
	h2Score := pureProtoScore(PureProtoH2, 230)
	if h3Score >= h2Score {
		t.Fatalf("expected H3 (%d) to beat H2 (%d) under weak_net_boost", h3Score, h2Score)
	}
}

func TestLocalProxyLifecycle(t *testing.T) {
	if err := StartLocalProxy(18923, false); err != nil {
		t.Fatalf("StartLocalProxy failed: %v", err)
	}
	defer StopLocalProxy()
	st := GetLocalProxyStatusJSON()
	if !strings.Contains(st, `"running":true`) || !strings.Contains(st, `"port":18923`) {
		t.Fatalf("unexpected local proxy status: %s", st)
	}
	StopLocalProxy()
	st2 := GetLocalProxyStatusJSON()
	if !strings.Contains(st2, `"running":false`) {
		t.Fatalf("expected stopped local proxy, got: %s", st2)
	}
}

func TestLocalProxyAdvancedFeatures(t *testing.T) {
	cfg := LocalProxyConfig{
		Port:       18924,
		AllowLAN:   false,
		Username:   "u1",
		Password:   "p1",
		RouteMode:  "direct",
		Rules: []LocalProxyRule{
			{Pattern: "*.ads.test", Action: "BLOCK", Enabled: true},
			{Pattern: "direct.test", Action: "DIRECT", Enabled: true},
			{Pattern: "alias.test:80", Action: "REDIRECT", RedirectTo: "127.0.0.1:8080", Enabled: true},
		},
	}
	if err := StartLocalProxyWithConfig(cfg); err != nil {
		t.Fatalf("StartLocalProxyWithConfig failed: %v", err)
	}
	defer StopLocalProxy()

	st := GetLocalProxyStatusJSON()
	if !strings.Contains(st, `"auth_enabled":true`) || !strings.Contains(st, `"rules_count":3`) || !strings.Contains(st, `/proxy.pac`) {
		t.Fatalf("unexpected status: %s", st)
	}

	ifaces := GetLocalProxyInterfacesJSON()
	if !strings.Contains(ifaces, `"0.0.0.0"`) || !strings.Contains(ifaces, `"127.0.0.1"`) {
		t.Fatalf("unexpected interfaces: %s", ifaces)
	}

	// Hot-reload rules
	if err := UpdateLocalProxyRulesJSON(`[{"pattern":"blocked.example","action":"BLOCK","enabled":true}]`); err != nil {
		t.Fatalf("UpdateLocalProxyRulesJSON failed: %v", err)
	}
	st2 := GetLocalProxyStatusJSON()
	if !strings.Contains(st2, `"rules_count":1`) {
		t.Fatalf("expected 1 rule after hot reload, got: %s", st2)
	}

	if hist := GetLocalProxyHistoryJSON(); !strings.HasPrefix(hist, "[") {
		t.Fatalf("unexpected history JSON: %s", hist)
	}
	if conns := GetLocalProxyConnsJSON(); !strings.HasPrefix(conns, "[") {
		t.Fatalf("unexpected conns JSON: %s", conns)
	}
}

func TestNormalizeKCPEndpoint(t *testing.T) {
	cases := map[string]string{
		"https://s.private-link.cc.cd:10811":     "s.private-link.cc.cd:10811",
		"http://s.private-link.cc.cd:10811/path": "s.private-link.cc.cd:10811",
		"kcp://s.private-link.cc.cd":             "s.private-link.cc.cd:10811",
		"s.private-link.cc.cd:10811":             "s.private-link.cc.cd:10811",
		"s.private-link.cc.cd":                   "s.private-link.cc.cd:10811",
		"[2001:db8::1]:10811":                    "[2001:db8::1]:10811",
		"2001:db8::1":                            "[2001:db8::1]:10811",
		"":                                       "",
	}
	for in, want := range cases {
		if got := normalizeKCPEndpoint(in); got != want {
			t.Fatalf("normalizeKCPEndpoint(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseUpstreamProxyURL(t *testing.T) {
	up, err := parseUpstreamProxyURL("192.168.1.23:10809")
	if err != nil || up.scheme != "socks5" || up.addr != "192.168.1.23:10809" {
		t.Fatalf("unexpected bare upstream: %+v err=%v", up, err)
	}
	up2, err := parseUpstreamProxyURL("http://u:p@10.0.0.2:8080")
	if err != nil || up2.scheme != "http" || up2.username != "u" || up2.password != "p" || up2.addr != "10.0.0.2:8080" {
		t.Fatalf("unexpected http upstream: %+v err=%v", up2, err)
	}
}

func TestTuningDNSDefaults(t *testing.T) {
	def := DefaultTuningConfig()
	if def.DNSMode != "local" {
		t.Fatalf("expected default DNSMode=local, got %q", def.DNSMode)
	}
}

func TestFakeIPPoolAllocLookupReset(t *testing.T) {
	fakeIPPool.Reset()
	defer fakeIPPool.Reset()

	ip1 := fakeIPPool.Alloc("example.com.")
	ip2 := fakeIPPool.Alloc("EXAMPLE.COM")
	if ip1 == nil || ip2 == nil || !ip1.Equal(ip2) {
		t.Fatalf("expected stable FakeIP allocation, got %v vs %v", ip1, ip2)
	}
	if got := ResolveFakeIPTarget(ip1.String() + ":443"); got != "example.com:443" {
		t.Fatalf("expected example.com:443, got %q", got)
	}
	SetNodeFakeIPBypass(NodeConfig{
		H2Fallback:    "https://vps.example.org:10810",
		UpstreamProxy: "socks5://proxy.local:10809",
	})
	if !fakeIPPool.IsBypassDomain("vps.example.org") || !fakeIPPool.IsBypassDomain("sub.local") {
		t.Fatal("expected node domain and .local to bypass FakeIP")
	}
	fakeIPPool.Reset()
	if _, ok := fakeIPPool.LookupIP(ip1.String()); ok {
		t.Fatal("expected FakeIP mapping cleared after Reset")
	}
}

func TestSOCKS5UDPHeaderEncodeDecode(t *testing.T) {
	targets := []string{
		"8.8.8.8:53",
		"example.com:443",
		"[2001:4860:4860::8888]:53",
	}
	payload := []byte("hello-udp")
	for _, tgt := range targets {
		hdr, err := encodeSOCKS5UDPTargetHeader(tgt)
		if err != nil {
			t.Fatalf("encodeSOCKS5UDPTargetHeader(%q) err=%v", tgt, err)
		}
		pkt := append(append([]byte(nil), hdr...), payload...)
		gotTarget, gotPayload, err := decodeSOCKS5UDPDatagram(pkt)
		if err != nil {
			t.Fatalf("decodeSOCKS5UDPDatagram(%q) err=%v", tgt, err)
		}
		if gotTarget != tgt || string(gotPayload) != string(payload) {
			t.Fatalf("round-trip mismatch for %q: got target=%q payload=%q", tgt, gotTarget, string(gotPayload))
		}
	}
}

func TestParseRuleSetText(t *testing.T) {
	raw := `
# comment line
1.1.1.0/24
192.168.1.1 // inline comment
IP-CIDR,10.0.0.0/8,no-resolve
DOMAIN-SUFFIX,openai.com
github.com
`
	cidrs, doms := ParseRuleSetText(raw)
	if len(cidrs) != 3 {
		t.Fatalf("expected 3 cidrs, got %v", cidrs)
	}
	if len(doms) != 2 || doms[0] != "openai.com" || doms[1] != "github.com" {
		t.Fatalf("unexpected domains: %v", doms)
	}
}

func TestSelectBestNode(t *testing.T) {
	nodes := []NodeConfig{
		{ID: "a", Priority: 100, Penalty: 0},
		{ID: "b", Priority: 100, Penalty: 0},
		{ID: "c", Priority: 50, Penalty: 0},
	}
	health := map[string]NodeHealthSnapshot{
		"a": {NodeID: "a", Alive: true, RTTMs: 25},
		"b": {NodeID: "b", Alive: true, RTTMs: 120},
		"c": {NodeID: "c", Alive: false, RTTMs: -1},
	}
	best := SelectBestNode(nodes, health)
	if best == nil || best.ID != "a" {
		t.Fatalf("expected node a (alive, low RTT), got %+v", best)
	}
}

func TestIsDirectSplitDomain(t *testing.T) {
	d := &DNSRewriter{}
	if !d.isDirectSplitDomain("www.baidu.cn") {
		t.Fatal("expected .cn domain to use direct DNS")
	}
	if d.isDirectSplitDomain("www.google.com") {
		t.Fatal("expected google.com not to match direct split")
	}
}

func TestLANDiscoveryBeaconParse(t *testing.T) {
	raw := []byte(`{"magic":"multivpn-beacon-v1","host":"phone","ip":"","port":10809,"route_mode":"auto","auth_required":true,"ts_unix":1700000000}`)
	b, ok := parseLANDiscoveryBeacon(raw, "192.168.1.23")
	if !ok {
		t.Fatal("expected valid beacon")
	}
	if b.IP != "192.168.1.23" || b.Port != 10809 || !b.AuthRequired || b.RouteMode != "auto" {
		t.Fatalf("unexpected beacon: %+v", b)
	}
	if _, ok := parseLANDiscoveryBeacon([]byte(`{"magic":"other","port":10809}`), "192.168.1.23"); ok {
		t.Fatal("expected invalid magic rejected")
	}
}
