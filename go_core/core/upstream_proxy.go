package core

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// PureProtoUpstream 表示通过上游 SOCKS5/HTTP 代理进行 TUN 全局转发（Tun2Socks / Tun2Http）
const PureProtoUpstream PureProto = "upstream"

type parsedUpstream struct {
	scheme   string // socks5 | http | https
	addr     string // host:port
	username string
	password string
}

func parseUpstreamProxyURL(raw string) (*parsedUpstream, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("upstream_proxy 为空")
	}
	if !strings.Contains(s, "://") {
		s = "socks5://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("上游代理地址无效: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "socks5", "socks5h", "socks":
		scheme = "socks5"
	case "http", "https":
	default:
		return nil, fmt.Errorf("不支持的上游代理协议: %s（支持 socks5/http/https）", u.Scheme)
	}
	host := u.Hostname()
	port := u.Port()
	if host == "" {
		return nil, errors.New("上游代理缺少主机地址")
	}
	if port == "" {
		switch scheme {
		case "socks5":
			port = "10809"
		case "https":
			port = "443"
		default:
			port = "8080"
		}
	}
	user := ""
	pass := ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	return &parsedUpstream{
		scheme:   scheme,
		addr:     net.JoinHostPort(host, port),
		username: user,
		password: pass,
	}, nil
}

// resolveTargetForUpstream 根据 CoreTuningConfig.DNSMode (local|remote) 与 CustomDNS 决定目标地址是在本地解析还是交给远程上游解析
func resolveTargetForUpstream(ctx context.Context, target string) string {
	cfg := GetTuningConfig()
	if cfg.DNSMode == "remote" {
		return target
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil || host == "" || net.ParseIP(host) != nil {
		return target
	}
	if ips, rErr := resolveHostWithCustomDNS(ctx, host, cfg.CustomDNS); rErr == nil && len(ips) > 0 {
		return net.JoinHostPort(ips[0], port)
	}
	return target
}

func resolveHostWithCustomDNS(ctx context.Context, host, customDNS string) ([]string, error) {
	dns := strings.TrimSpace(customDNS)
	rCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if dns == "" {
		return net.DefaultResolver.LookupHost(rCtx, host)
	}
	dnsAddr := dns
	if _, _, err := net.SplitHostPort(dnsAddr); err != nil {
		dnsAddr = net.JoinHostPort(strings.Trim(dnsAddr, "[]"), "53")
	}
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(dCtx context.Context, network, address string) (net.Conn, error) {
			return protectedDialer(2*time.Second, nil).DialContext(dCtx, "udp", dnsAddr)
		},
	}
	return r.LookupHost(rCtx, host)
}

func dialUpstreamProxy(ctx context.Context, rawUpstream, target string) (net.Conn, error) {
	up, err := parseUpstreamProxyURL(rawUpstream)
	if err != nil {
		return nil, err
	}
	timeout := time.Duration(GetTuningConfig().DialTimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	conn, err := protectedDialer(timeout, nil).DialContext(ctx, "tcp", up.addr)
	if err != nil {
		return nil, fmt.Errorf("连接上游代理 %s 失败: %w", up.addr, err)
	}
	if up.scheme == "https" {
		h, _, _ := net.SplitHostPort(up.addr)
		tConn := tls.Client(conn, &tls.Config{ServerName: h, MinVersion: tls.VersionTLS12})
		if err := tConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("上游 HTTPS 代理 TLS 握手失败: %w", err)
		}
		conn = tConn
	}

	resolved := resolveTargetForUpstream(ctx, target)
	if up.scheme == "socks5" {
		if err := handshakeSOCKS5Client(conn, up.username, up.password, resolved); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return conn, nil
	}
	if err := handshakeHTTPConnectClient(conn, up.username, up.password, resolved); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func handshakeSOCKS5Client(conn net.Conn, user, pass, target string) error {
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	if user != "" {
		if _, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
			return err
		}
	} else {
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			return err
		}
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil || resp[0] != 0x05 {
		return fmt.Errorf("SOCKS5 协商失败: %v", err)
	}
	if resp[1] == 0x02 {
		if len(user) > 255 || len(pass) > 255 {
			return errors.New("SOCKS5 用户名或密码过长")
		}
		auth := make([]byte, 0, 3+len(user)+len(pass))
		auth = append(auth, 0x01, byte(len(user)))
		auth = append(auth, user...)
		auth = append(auth, byte(len(pass)))
		auth = append(auth, pass...)
		if _, err := conn.Write(auth); err != nil {
			return err
		}
		ar := make([]byte, 2)
		if _, err := io.ReadFull(conn, ar); err != nil || ar[1] != 0x00 {
			return errors.New("SOCKS5 鉴权失败")
		}
	} else if resp[1] != 0x00 {
		return fmt.Errorf("SOCKS5 不支持的认证方式: %d", resp[1])
	}

	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return fmt.Errorf("目标端口无效: %s", target)
	}

	req := make([]byte, 0, 64)
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return errors.New("目标域名过长")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	req = append(req, pb[:]...)

	if _, err := conn.Write(req); err != nil {
		return err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return err
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		return fmt.Errorf("SOCKS5 CONNECT 被拒绝: code=%d target=%s", hdr[1], target)
	}
	switch hdr[3] {
	case 0x01:
		_, err = io.CopyN(io.Discard, conn, 4+2)
	case 0x03:
		lb := make([]byte, 1)
		if _, err = io.ReadFull(conn, lb); err == nil {
			_, err = io.CopyN(io.Discard, conn, int64(lb[0])+2)
		}
	case 0x04:
		_, err = io.CopyN(io.Discard, conn, 16+2)
	}
	return err
}

func handshakeHTTPConnectClient(conn net.Conn, user, pass, target string) error {
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	var sb strings.Builder
	fmt.Fprintf(&sb, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if user != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		fmt.Fprintf(&sb, "Proxy-Authorization: Basic %s\r\n", cred)
	}
	sb.WriteString("\r\n")
	if _, err := io.WriteString(conn, sb.String()); err != nil {
		return err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return err
	}
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP CONNECT 返回 %s", resp.Status)
	}
	return nil
}

// ProbeUpstreamProxy 探测上游 SOCKS5/HTTP 代理可达性并返回往返延迟（毫秒）
func ProbeUpstreamProxy(ctx context.Context, rawUpstream string) (int64, error) {
	up, err := parseUpstreamProxyURL(rawUpstream)
	if err != nil {
		return -1, err
	}
	t0 := time.Now()
	timeout := time.Duration(GetTuningConfig().DialTimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	conn, err := protectedDialer(timeout, nil).DialContext(ctx, "tcp", up.addr)
	if err != nil {
		return -1, fmt.Errorf("上游代理 %s 不可达: %w", up.addr, err)
	}
	_ = conn.Close()
	return time.Since(t0).Milliseconds(), nil
}

func (p *PureProxyTunnel) bridgeViaUpstream(local net.Conn, target string) {
	ctx, cancel := context.WithTimeout(p.ctx, 10*time.Second)
	remote, err := dialUpstreamProxy(ctx, p.upstreamURL, target)
	cancel()
	if err != nil {
		if GetTuningConfig().LogTunnelFailures {
			Logf("[tunnel-err] [upstream] %s -> %s 失败: %v", p.upstreamURL, target, err)
		}
		return
	}
	defer remote.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(remote, local)
		if tc, ok := remote.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(local, remote)
	}()
	wg.Wait()
}

// StartUpstreamProxyTunnel 启动内置 Tun2Socks / Tun2Http 隧道，复用 gVisor TCP 栈将全系统流量转发至上游 SOCKS5/HTTP 代理
func StartUpstreamProxyTunnel(rawUpstream string, onRx func([]byte)) (*PureProxyTunnel, error) {
	up, err := parseUpstreamProxyURL(rawUpstream)
	if err != nil {
		return nil, err
	}
	cfg := GetTuningConfig()
	mtu := cfg.MTU
	if mtu < 1200 {
		mtu = 1280
	}

	ctx, cancel := context.WithCancel(context.Background())
	ep := channel.New(1024, uint32(mtu), "")
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	if tcpipErr := s.CreateNIC(1, ep); tcpipErr != nil {
		cancel()
		return nil, fmt.Errorf("创建虚拟网卡失败: %v", tcpipErr)
	}
	_ = s.SetPromiscuousMode(1, true)
	_ = s.SetSpoofing(1, true)
	sackOpt := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sackOpt)
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: 1},
		{Destination: header.IPv6EmptySubnet, NIC: 1},
	})

	pt := &PureProxyTunnel{
		proto:       PureProtoUpstream,
		upstreamURL: rawUpstream,
		hostPort:    up.addr,
		ep:          ep,
		stack:       s,
		ctx:         ctx,
		cancel:      cancel,
	}
	pt.lastRxUnix.Store(time.Now().Unix())

	fwd := tcp.NewForwarder(s, 0, 1024, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		var wq waiter.Queue
		epConn, err := r.CreateEndpoint(&wq)
		if err != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)
		clientConn := gonet.NewTCPConn(&wq, epConn)
		target := net.JoinHostPort(id.LocalAddress.String(), strconv.Itoa(int(id.LocalPort)))
		go pt.bridgeTCPConn(clientConn, target)
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, fwd.HandlePacket)

	udpFwd := udp.NewForwarder(s, func(r *udp.ForwarderRequest) {
		defer func() {
			if rec := recover(); rec != nil {
				Logf("[upstream] udpFwd panic recovered: %v", rec)
			}
		}()
		id := r.ID()
		var wq waiter.Queue
		udpEP, fErr := r.CreateEndpoint(&wq)
		if fErr != nil {
			return
		}
		clientConn := gonet.NewUDPConn(s, &wq, udpEP)
		if clientConn == nil {
			return
		}
		target := net.JoinHostPort(id.LocalAddress.String(), strconv.Itoa(int(id.LocalPort)))
		go pt.bridgeUDPUpstream(clientConn, target)
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	go func() {
		for {
			pkt := ep.ReadContext(ctx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			b := view.AsSlice()
			if len(b) > 0 && onRx != nil {
				out := make([]byte, len(b))
				copy(out, b)
				pt.lastRxUnix.Store(time.Now().Unix())
				onRx(out)
			}
			view.Release()
			pkt.DecRef()
		}
	}()

	Logf("[upstream] 已启动 Tun2Proxy (%s) -> %s (dns_mode=%s, custom_dns=%q)", up.scheme, up.addr, cfg.DNSMode, cfg.CustomDNS)
	return pt, nil
}

// encodeSOCKS5UDPTargetHeader 按 RFC 1928 编码 SOCKS5 UDP 数据报头: RSV(2) + FRAG(1) + ATYP(1) + DST.ADDR + DST.PORT(2)
func encodeSOCKS5UDPTargetHeader(target string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("UDP 目标端口无效: %s", target)
	}
	hdr := make([]byte, 0, 32)
	hdr = append(hdr, 0x00, 0x00, 0x00) // RSV=0, FRAG=0
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			hdr = append(hdr, 0x01)
			hdr = append(hdr, ip4...)
		} else {
			hdr = append(hdr, 0x04)
			hdr = append(hdr, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, errors.New("UDP 目标域名过长")
		}
		hdr = append(hdr, 0x03, byte(len(host)))
		hdr = append(hdr, host...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	hdr = append(hdr, pb[:]...)
	return hdr, nil
}

// decodeSOCKS5UDPDatagram 解析 RFC 1928 SOCKS5 UDP 响应包，返回源地址与载荷
func decodeSOCKS5UDPDatagram(pkt []byte) (string, []byte, error) {
	if len(pkt) < 10 {
		return "", nil, errors.New("SOCKS5 UDP 包过短")
	}
	if pkt[2] != 0x00 {
		return "", nil, fmt.Errorf("不支持 SOCKS5 UDP 分片: frag=%d", pkt[2])
	}
	atyp := pkt[3]
	off := 4
	var host string
	switch atyp {
	case 0x01:
		if len(pkt) < off+4+2 {
			return "", nil, errors.New("IPv4 UDP 包不完整")
		}
		host = net.IP(pkt[off : off+4]).String()
		off += 4
	case 0x03:
		if len(pkt) < off+1 {
			return "", nil, errors.New("域名 UDP 包缺少长度")
		}
		dlen := int(pkt[off])
		off++
		if len(pkt) < off+dlen+2 {
			return "", nil, errors.New("域名 UDP 包不完整")
		}
		host = string(pkt[off : off+dlen])
		off += dlen
	case 0x04:
		if len(pkt) < off+16+2 {
			return "", nil, errors.New("IPv6 UDP 包不完整")
		}
		host = net.IP(pkt[off : off+16]).String()
		off += 16
	default:
		return "", nil, fmt.Errorf("不支持的 ATYP: %d", atyp)
	}
	port := binary.BigEndian.Uint16(pkt[off : off+2])
	off += 2
	return net.JoinHostPort(host, strconv.Itoa(int(port))), pkt[off:], nil
}

// dialSOCKS5UDPAssociate 建立 SOCKS5 UDP ASSOCIATE 会话，返回 TCP 控制连接与绑定的 UDP 中继地址
func dialSOCKS5UDPAssociate(ctx context.Context, rawUpstream string) (net.Conn, *net.UDPAddr, error) {
	up, err := parseUpstreamProxyURL(rawUpstream)
	if err != nil {
		return nil, nil, err
	}
	if up.scheme != "socks5" {
		return nil, nil, fmt.Errorf("上游协议 %s 不支持 UDP ASSOCIATE（仅 socks5 支持 UDP 转发）", up.scheme)
	}
	timeout := time.Duration(GetTuningConfig().DialTimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	ctrlConn, err := protectedDialer(timeout, nil).DialContext(ctx, "tcp", up.addr)
	if err != nil {
		return nil, nil, err
	}
	_ = ctrlConn.SetDeadline(time.Now().Add(8 * time.Second))
	if up.username != "" {
		if _, err := ctrlConn.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
			_ = ctrlConn.Close()
			return nil, nil, err
		}
	} else {
		if _, err := ctrlConn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			_ = ctrlConn.Close()
			return nil, nil, err
		}
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(ctrlConn, resp); err != nil || resp[0] != 0x05 {
		_ = ctrlConn.Close()
		return nil, nil, fmt.Errorf("SOCKS5 UDP 协商失败: %v", err)
	}
	if resp[1] == 0x02 {
		auth := make([]byte, 0, 3+len(up.username)+len(up.password))
		auth = append(auth, 0x01, byte(len(up.username)))
		auth = append(auth, up.username...)
		auth = append(auth, byte(len(up.password)))
		auth = append(auth, up.password...)
		if _, err := ctrlConn.Write(auth); err != nil {
			_ = ctrlConn.Close()
			return nil, nil, err
		}
		ar := make([]byte, 2)
		if _, err := io.ReadFull(ctrlConn, ar); err != nil || ar[1] != 0x00 {
			_ = ctrlConn.Close()
			return nil, nil, errors.New("SOCKS5 UDP 鉴权失败")
		}
	} else if resp[1] != 0x00 {
		_ = ctrlConn.Close()
		return nil, nil, fmt.Errorf("SOCKS5 UDP 不支持的认证方式: %d", resp[1])
	}

	// CMD=0x03 (UDP ASSOCIATE), ATYP=0x01, 0.0.0.0:0
	req := []byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	if _, err := ctrlConn.Write(req); err != nil {
		_ = ctrlConn.Close()
		return nil, nil, err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(ctrlConn, hdr); err != nil {
		_ = ctrlConn.Close()
		return nil, nil, err
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		_ = ctrlConn.Close()
		return nil, nil, fmt.Errorf("SOCKS5 UDP ASSOCIATE 被拒绝: code=%d", hdr[1])
	}
	var bndHost string
	switch hdr[3] {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(ctrlConn, b); err != nil {
			_ = ctrlConn.Close()
			return nil, nil, err
		}
		bndHost = net.IP(b).String()
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(ctrlConn, lb); err != nil {
			_ = ctrlConn.Close()
			return nil, nil, err
		}
		db := make([]byte, lb[0])
		if _, err := io.ReadFull(ctrlConn, db); err != nil {
			_ = ctrlConn.Close()
			return nil, nil, err
		}
		bndHost = string(db)
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(ctrlConn, b); err != nil {
			_ = ctrlConn.Close()
			return nil, nil, err
		}
		bndHost = net.IP(b).String()
	default:
		_ = ctrlConn.Close()
		return nil, nil, fmt.Errorf("SOCKS5 UDP 未知 BND.ATYP: %d", hdr[3])
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(ctrlConn, pb); err != nil {
		_ = ctrlConn.Close()
		return nil, nil, err
	}
	bndPort := int(binary.BigEndian.Uint16(pb))
	_ = ctrlConn.SetDeadline(time.Time{})

	// 许多服务端返回 0.0.0.0 或 ::，此时回退为代理服务器自身 Host
	if ip := net.ParseIP(bndHost); ip != nil && ip.IsUnspecified() {
		if h, _, hErr := net.SplitHostPort(up.addr); hErr == nil && h != "" {
			bndHost = h
		}
	}
	relayAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(bndHost, strconv.Itoa(bndPort)))
	if err != nil {
		_ = ctrlConn.Close()
		return nil, nil, err
	}
	return ctrlConn, relayAddr, nil
}

func (p *PureProxyTunnel) bridgeUDPUpstream(local net.Conn, target string) {
	defer local.Close()
	resolvedTarget := ResolveFakeIPTarget(target)

	ctx, cancel := context.WithTimeout(p.ctx, 10*time.Second)
	ctrlConn, relayAddr, err := dialSOCKS5UDPAssociate(ctx, p.upstreamURL)
	cancel()
	if err != nil {
		if GetTuningConfig().LogTunnelFailures {
			Logf("[tunnel-err] [upstream-udp] %s -> %s 失败: %v", p.upstreamURL, resolvedTarget, err)
		}
		return
	}
	defer ctrlConn.Close()

	udpConn, err := protectedDialer(6*time.Second, nil).DialContext(p.ctx, "udp", relayAddr.String())
	if err != nil {
		if GetTuningConfig().LogTunnelFailures {
			Logf("[tunnel-err] [upstream-udp] 连接中继 %s 失败: %v", relayAddr, err)
		}
		return
	}
	defer udpConn.Close()

	hdr, err := encodeSOCKS5UDPTargetHeader(resolvedTarget)
	if err != nil {
		return
	}

	const idleTimeout = 45 * time.Second
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, 2048)
		for {
			_ = local.SetReadDeadline(time.Now().Add(idleTimeout))
			n, rErr := local.Read(buf)
			if rErr != nil || n <= 0 {
				return
			}
			pkt := make([]byte, len(hdr)+n)
			copy(pkt, hdr)
			copy(pkt[len(hdr):], buf[:n])
			if _, wErr := udpConn.Write(pkt); wErr != nil {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, 4096)
		for {
			_ = udpConn.SetReadDeadline(time.Now().Add(idleTimeout))
			n, rErr := udpConn.Read(buf)
			if rErr != nil || n <= 0 {
				return
			}
			_, payload, dErr := decodeSOCKS5UDPDatagram(buf[:n])
			if dErr != nil || len(payload) == 0 {
				continue
			}
			if _, wErr := local.Write(payload); wErr != nil {
				return
			}
		}
	}()
	wg.Wait()
}
