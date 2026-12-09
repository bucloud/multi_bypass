package core

import (
	"context"
	"net"
	"os"
	"sync"
)

type ProtectFunc func(fd int32) bool
type WriteTUNFunc func(pkt []byte)

type Engine struct {
	ctx       context.Context
	closeOnce sync.Once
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

func NewEngine(ctx context.Context, tunFd int, mgr *TunnelManager, wl WhitelistConfig, stats *TrafficStats, protect ProtectFunc, writeTUN WriteTUNFunc) (*Engine, error) {
	var f *os.File
	if tunFd >= 0 {
		f = os.NewFile(uintptr(tunFd), "tun")
	}
	r := NewRouter(wl)
	e := &Engine{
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
	if err := mgr.StartRealTunnel(func(rxPkt []byte) {
		e.writeBackToTUN(rxPkt)
		if e.stats != nil {
			e.stats.AddRx(uint64(len(rxPkt)))
		}
	}); err != nil {
		e.Close()
		return nil, err
	}
	return e, nil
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

	if respPkt, handled := e.dns.HandleUDPPacket(pkt); handled {
		e.writeBackToTUN(respPkt)
		if e.stats != nil {
			e.stats.AddRx(uint64(len(respPkt)))
		}
		return
	}

	dstIP := net.IPv4(pkt[16], pkt[17], pkt[18], pkt[19])
	if e.router.ShouldBypassIP(dstIP) {
		if e.stats != nil {
			e.stats.IncBypass()
		}
		return
	}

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
	e.closeOnce.Do(func() {
		if e.mgr != nil {
			e.mgr.Close()
		}
		if e.tunFile != nil {
			_ = e.tunFile.Close()
		}
	})
}
