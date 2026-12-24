package core

import (
	"context"
	"encoding/binary"
	"net/netip"
	"os"
	"sync"
	"time"
)

type ProtectFunc func(fd int32) bool
type WriteTUNFunc func(pkt []byte)
type StateFunc func(state string, detail string)

type Engine struct {
	ctx       context.Context
	closeOnce sync.Once
	tunFd     int
	tunFile   *os.File
	mgr       *TunnelManager
	router    *Router
	direct    *DirectStack
	dns       *DNSRewriter
	stats     *TrafficStats
	protect   ProtectFunc
	writeTUN  WriteTUNFunc
	onState   StateFunc
	inChan    chan []byte
}

func NewEngine(ctx context.Context, tunFd int, mgr *TunnelManager, wl WhitelistConfig, stats *TrafficStats, protect ProtectFunc, writeTUN WriteTUNFunc, onState StateFunc) (*Engine, error) {
	var f *os.File
	if tunFd >= 0 {
		f = os.NewFile(uintptr(tunFd), "tun")
	}
	r := NewRouter(wl)
	SetActiveRouter(r)
	SetActiveProtect(protect)
	SetActiveTunnelManager(mgr)
	dnsRewriter := NewDNSRewriter(wl, r, protect, stats)
	if mgr != nil && mgr.ActiveMode() == ModePureProxy {
		dnsRewriter.tunnelAllDNS = true
	}
	e := &Engine{
		ctx:      ctx,
		tunFd:    tunFd,
		tunFile:  f,
		mgr:      mgr,
		router:   r,
		dns:      dnsRewriter,
		stats:    stats,
		protect:  protect,
		writeTUN: writeTUN,
		onState:  onState,
		inChan:   make(chan []byte, 1024),
	}
	if err := mgr.StartRealTunnel(e.onTunnelRx); err != nil {
		e.Close()
		return nil, err
	}
	ds, dErr := StartDirectStack(ctx, r, mgr, stats, protect, e.onTunnelRx)
	if dErr != nil {
		Logf("[route] DirectStack 启动失败，降级仅用主通道: %v", dErr)
	} else {
		e.direct = ds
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

func (e *Engine) onTunnelRx(rxPkt []byte) {
	if e.dns != nil {
		e.dns.LearnTunnelDNSResponse(rxPkt)
	}
	e.writeBackToTUN(rxPkt)
	if e.stats != nil {
		e.stats.AddRx(uint64(len(rxPkt)))
	}
}

func (e *Engine) monitorLoop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-ticker.C:
			if e.mgr != nil && e.mgr.NeedsReconnect() {
				if e.onState != nil {
					e.onState("CONNECTING", "检测到网络异常，正在自动重连...")
				}
				mode, err := e.mgr.Reconnect(e.ctx, e.onTunnelRx)
				if err != nil {
					Logf("[monitor] 自动重连失败: %v", err)
					if e.onState != nil {
						e.onState("ERROR", "自动重连失败: "+err.Error())
					}
					continue
				}
				detail := e.mgr.NodeName() + " (" + e.mgr.NodeID() + ") -> " + e.mgr.ActiveEndpoint()
				if e.onState != nil {
					switch mode {
					case ModeWireGuard:
						e.onState("CONNECTED_WG", detail)
					case ModePureProxy:
						e.onState("CONNECTED_PURE", detail)
					default:
						e.onState("CONNECTED_H2", detail)
					}
				}
			}
		}
	}
}

func (e *Engine) Run() {
	go e.monitorLoop()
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
	if len(pkt) < 20 {
		return
	}
	ipVer := pkt[0] >> 4
	var dstAddr netip.Addr
	switch ipVer {
	case 4:
		if respPkt, asyncPending, handled := e.dns.HandleUDPPacketAsync(pkt, e.onTunnelRx); handled {
			if !asyncPending && len(respPkt) > 0 {
				e.onTunnelRx(respPkt)
			}
			return
		}
		dstAddr = netip.AddrFrom4([4]byte(pkt[16:20]))
	case 6:
		if len(pkt) < 40 {
			return
		}
		if respPkt, asyncPending, handled := e.dns.HandleUDPPacketAsync(pkt, e.onTunnelRx); handled {
			if !asyncPending && len(respPkt) > 0 {
				e.onTunnelRx(respPkt)
			}
			return
		}
		dstAddr = netip.AddrFrom16([16]byte(pkt[24:40]))
	default:
		return
	}

	forceTunnelDNS := false
	if ipVer == 4 && pkt[9] == 17 {
		ihl := int(pkt[0]&0x0f) * 4
		if len(pkt) >= ihl+8 && binary.BigEndian.Uint16(pkt[ihl+2:ihl+4]) == 53 {
			forceTunnelDNS = true
		}
	}
	if e.router.Mode() == RouteBypassWhitelist {
		if e.router.ShouldBypassAddr(dstAddr) {
			if e.direct != nil {
				e.direct.PushPacket(pkt)
			} else if e.stats != nil {
				e.stats.IncBypass()
			}
			return
		}
	} else if !forceTunnelDNS {
		if !e.router.ShouldTunnelAddr(dstAddr) {
			if e.direct != nil {
				e.direct.PushPacket(pkt)
			} else if e.stats != nil {
				e.stats.IncBypass()
			}
			return
		}
	}

	if e.stats != nil {
		e.stats.AddTx(uint64(len(pkt)), ChannelMode(e.mgr.fastMode.Load()))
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
		if e.direct != nil {
			e.direct.Close()
		}
		if e.mgr != nil {
			e.mgr.Close()
		}
		if e.tunFile != nil {
			_ = e.tunFile.Close()
		}
	})
}
