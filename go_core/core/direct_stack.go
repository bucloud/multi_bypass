package core

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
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

// DirectStack 用于在「手动路由」与「自动路由」模式下，将默认直连流量通过受保护的物理网卡送出，并统计直连 RTT 与超时次数
type DirectStack struct {
	ctx     context.Context
	cancel  context.CancelFunc
	ep      *channel.Endpoint
	stack   *stack.Stack
	router  *Router
	mgr     *TunnelManager
	stats   *TrafficStats
	protect ProtectFunc
	once    sync.Once
	closed  atomic.Bool
}

func StartDirectStack(parent context.Context, router *Router, mgr *TunnelManager, stats *TrafficStats, protect ProtectFunc, onRx func([]byte)) (*DirectStack, error) {
	cfg := GetTuningConfig()
	mtu := cfg.MTU
	if mtu < 1200 {
		mtu = 1380
	}
	ctx, cancel := context.WithCancel(parent)
	ep := channel.New(1024, uint32(mtu), "")
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	if tcpipErr := s.CreateNIC(1, ep); tcpipErr != nil {
		cancel()
		return nil, io.ErrUnexpectedEOF
	}
	_ = s.SetPromiscuousMode(1, true)
	_ = s.SetSpoofing(1, true)
	sackOpt := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sackOpt)
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: 1},
		{Destination: header.IPv6EmptySubnet, NIC: 1},
	})

	ds := &DirectStack{
		ctx:     ctx,
		cancel:  cancel,
		ep:      ep,
		stack:   s,
		router:  router,
		mgr:     mgr,
		stats:   stats,
		protect: protect,
	}

	tcpFwd := tcp.NewForwarder(s, 0, 2048, func(r *tcp.ForwarderRequest) {
		defer func() {
			if rec := recover(); rec != nil {
				Logf("[direct] tcpFwd panic recovered: %v", rec)
			}
		}()
		id := r.ID()
		var wq waiter.Queue
		tcpEP, fErr := r.CreateEndpoint(&wq)
		if fErr != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)
		dstIPStr := id.LocalAddress.String()
		target := net.JoinHostPort(dstIPStr, strconv.Itoa(int(id.LocalPort)))
		clientConn := gonet.NewTCPConn(&wq, tcpEP)
		if clientConn == nil {
			return
		}
		go ds.handleDirectTCP(clientConn, dstIPStr, target)
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	udpFwd := udp.NewForwarder(s, func(r *udp.ForwarderRequest) {
		defer func() {
			if rec := recover(); rec != nil {
				Logf("[direct] udpFwd panic recovered: %v", rec)
			}
		}()
		id := r.ID()
		var wq waiter.Queue
		udpEP, fErr := r.CreateEndpoint(&wq)
		if fErr != nil {
			return
		}
		dstIPStr := id.LocalAddress.String()
		target := net.JoinHostPort(dstIPStr, strconv.Itoa(int(id.LocalPort)))
		clientConn := gonet.NewUDPConn(s, &wq, udpEP)
		if clientConn == nil {
			return
		}
		go ds.handleDirectUDP(clientConn, dstIPStr, target)
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				Logf("[direct] ReadContext panic recovered: %v", rec)
			}
		}()
		for {
			pkt := ep.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			if v != nil {
				raw := v.AsSlice()
				if len(raw) > 0 && onRx != nil {
					cp := make([]byte, len(raw))
					copy(cp, raw)
					onRx(cp)
				}
				v.Release()
			}
			pkt.DecRef()
		}
	}()

	Logf("[route] 直连协议栈已就绪 (mode=%s)", router.Mode())
	return ds, nil
}

func (d *DirectStack) PushPacket(pkt []byte) {
	if d == nil || d.closed.Load() || len(pkt) < 20 {
		return
	}
	defer func() {
		if rec := recover(); rec != nil {
			Logf("[direct] PushPacket panic recovered: %v", rec)
		}
	}()
	var netProto tcpip.NetworkProtocolNumber
	switch pkt[0] >> 4 {
	case 4:
		netProto = header.IPv4ProtocolNumber
	case 6:
		netProto = header.IPv6ProtocolNumber
	default:
		return
	}
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(cp),
	})
	defer pb.DecRef()
	d.ep.InjectInbound(netProto, pb)
}

func (d *DirectStack) handleDirectTCP(local net.Conn, dstIPStr, target string) {
	defer func() {
		if rec := recover(); rec != nil {
			Logf("[direct] handleDirectTCP panic (%s): %v", target, rec)
		}
		_ = local.Close()
	}()
	dstAddr, _ := netip.ParseAddr(dstIPStr)
	if dstAddr.Is6() && !HasIPv6Connectivity() {
		return
	}
	timeout := time.Duration(GetTuningConfig().DialTimeoutSec) * time.Second
	if timeout <= 0 || timeout > 4*time.Second {
		timeout = 3 * time.Second
	}
	t0 := time.Now()
	remote, err := protectedDialer(timeout, d.protect).DialContext(d.ctx, "tcp", target)
	if err != nil {
		promoted := d.router.RecordDirectFailure(dstAddr, err.Error())
		if promoted && d.mgr != nil && d.mgr.node.H2Fallback != "" {
			// 刚刚触发自动升级：直接通过节点 WSS 隧道救活本次连接
			u := d.mgr.node.H2Fallback
			if pt, pErr := newOneShotWSSBridge(d.ctx, u, d.mgr.node.AuthToken, d.mgr.node.H2Insecure, target); pErr == nil {
				pipeConns(local, pt)
				return
			} else if GetTuningConfig().LogTunnelFailures {
				Logf("[tunnel-err] [direct-tcp->wss] %s 救活失败: %v", target, pErr)
			}
		} else if GetTuningConfig().LogTunnelFailures {
			Logf("[tunnel-err] [direct-tcp] %s 失败: %v", target, err)
		}
		return
	}
	rttMs := time.Since(t0).Milliseconds()
	d.router.RecordDirectSuccess(dstAddr, rttMs)
	if d.stats != nil {
		d.stats.IncBypass()
	}
	pipeConns(local, remote)
}

func (d *DirectStack) handleDirectUDP(local net.Conn, dstIPStr, target string) {
	defer func() {
		if rec := recover(); rec != nil {
			Logf("[direct] handleDirectUDP panic (%s): %v", target, rec)
		}
		_ = local.Close()
	}()
	dstAddr, _ := netip.ParseAddr(dstIPStr)
	if dstAddr.Is6() && !HasIPv6Connectivity() {
		return
	}
	remote, err := protectedDialer(3*time.Second, d.protect).DialContext(d.ctx, "udp", target)
	if err != nil {
		if GetTuningConfig().LogTunnelFailures {
			Logf("[tunnel-err] [direct-udp] %s 失败: %v", target, err)
		}
		d.router.RecordDirectFailure(dstAddr, err.Error())
		return
	}
	defer remote.Close()
	if d.stats != nil {
		d.stats.IncBypass()
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer remote.Close()
		buf := make([]byte, 2048)
		for {
			_ = local.SetReadDeadline(time.Now().Add(30 * time.Second))
			n, rErr := local.Read(buf)
			if n > 0 {
				if _, wErr := remote.Write(buf[:n]); wErr != nil {
					return
				}
			}
			if rErr != nil {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		defer local.Close()
		buf := make([]byte, 2048)
		for {
			_ = remote.SetReadDeadline(time.Now().Add(30 * time.Second))
			n, rErr := remote.Read(buf)
			if n > 0 {
				if _, wErr := local.Write(buf[:n]); wErr != nil {
					return
				}
			}
			if rErr != nil {
				return
			}
		}
	}()
	wg.Wait()
}

func pipeConns(a, b net.Conn) {
	defer a.Close()
	defer b.Close()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer b.Close()
		_, _ = io.Copy(b, a)
	}()
	go func() {
		defer wg.Done()
		defer a.Close()
		_, _ = io.Copy(a, b)
	}()
	wg.Wait()
}

func newOneShotWSSBridge(ctx context.Context, fallbackURL, authToken string, insecureTLS bool, target string) (net.Conn, error) {
	c1, c2 := net.Pipe()
	pt, err := StartPureProxyOneShotWSS(ctx, fallbackURL, authToken, insecureTLS, target, c2)
	if err != nil {
		_ = c1.Close()
		_ = c2.Close()
		return nil, err
	}
	_ = pt
	return c1, nil
}

func (d *DirectStack) Close() {
	if d == nil {
		return
	}
	d.once.Do(func() {
		d.closed.Store(true)
		d.cancel()
		if d.ep != nil {
			d.ep.Close()
		}
		if d.stack != nil {
			d.stack.Close()
		}
	})
}
