package core

import (
	"context"
	"net"
	"os"
)

type ProtectFunc func(fd int32) bool
type WriteTUNFunc func(pkt []byte)

type Engine struct {
	ctx      context.Context
	tunFd    int
	tunFile  *os.File
	mgr      *TunnelManager
	router   *Router
	dns      *DNSRewriter
	stats    *TrafficStats
	protect  ProtectFunc
	writeTUN WriteTUNFunc
	inChan   chan []byte
}

func NewEngine(ctx context.Context, tunFd int, mgr *TunnelManager, wl WhitelistConfig, stats *TrafficStats, protect ProtectFunc, writeTUN WriteTUNFunc) *Engine {
	var f *os.File
	if tunFd >= 0 {
		f = os.NewFile(uintptr(tunFd), "tun")
	}
	r := NewRouter(wl)
	return &Engine{
		ctx:      ctx,
		tunFd:    tunFd,
		tunFile:  f,
		mgr:      mgr,
		router:   r,
		dns:      NewDNSRewriter(wl, r, protect, stats),
		stats:    stats,
		protect:  protect,
		writeTUN: writeTUN,
		inChan:   make(chan []byte, 256),
	}
}

func (e *Engine) InjectPacket(pkt []byte) {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case e.inChan <- cp:
	default:
	}
}

func (e *Engine) Run() {
	if e.tunFile != nil {
		buf := make([]byte, 2048)
		for {
			select {
			case <-e.ctx.Done():
				return
			default:
				n, err := e.tunFile.Read(buf)
				if err != nil || n == 0 {
					return
				}
				e.handlePacket(buf[:n])
			}
		}
	} else {
		for {
			select {
			case <-e.ctx.Done():
				return
			case pkt := <-e.inChan:
				e.handlePacket(pkt)
			}
		}
	}
}

func (e *Engine) handlePacket(pkt []byte) {
	if len(pkt) < 20 || (pkt[0]>>4) != 4 {
		return
	}

	// 1. 拦截并处理 DNS 改写与白名单域名分流（处理完直接 return，不再往下转发）
	if respPkt, handled := e.dns.HandleUDPPacket(pkt); handled {
		e.writeBackToTUN(respPkt)
		if e.stats != nil {
			e.stats.AddRx(uint64(len(respPkt)))
		}
		return
	}

	// 2. IP/CIDR 白名单分流检查（命中直接 return 放行）
	dstIP := net.IPv4(pkt[16], pkt[17], pkt[18], pkt[19])
	if e.router.ShouldBypassIP(dstIP) {
		if e.stats != nil {
			e.stats.IncBypass()
		}
		return
	}

	// 3. 其余需要代理的流量：记录上行统计并交由 WireGuard 多通道 / 兜底转发
	if e.stats != nil {
		e.stats.AddTx(uint64(len(pkt)), e.mgr.ActiveMode())
	}
	e.mgr.ForwardPacket(pkt)
}

func (e *Engine) writeBackToTUN(pkt []byte) {
	if e.tunFile != nil {
		_, _ = e.tunFile.Write(pkt)
	} else if e.writeTUN != nil {
		e.writeTUN(pkt)
	}
}

func (e *Engine) Close() {
	if e.tunFile != nil {
		_ = e.tunFile.Close()
	}
}
