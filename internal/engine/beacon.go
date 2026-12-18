package engine

import (
	"net"
	"net/netip"
	"time"

	"netbridge/internal/discovery"
	"netbridge/internal/identity"
	rv "netbridge/internal/rendezvous"
)

func (e *Engine) beaconData() *discovery.Beacon {
	e.mu.Lock()
	defer e.mu.Unlock()
	ns := e.active
	if ns == nil {
		return nil
	}
	b := &discovery.Beacon{Magic: "nb2", FP: ns.fp.Hex(), Pub: identity.EncodeKey(e.pub), Port: int(ns.transport.LocalPort()), Seq: uint64(time.Now().UnixNano())}
	if ns.cfg.Server == "" {
		b.Overlay = true
		b.Name = e.cfg.NodeName
		b.Subnets = prefixesToStrings(ns.mySubnets)
	}
	b.Sign(ns.cfg.Token)
	return b
}

func (e *Engine) onBeacon(from *net.UDPAddr, b *discovery.Beacon) {
	e.mu.Lock()
	defer e.mu.Unlock()
	ns := e.active
	if ns == nil || b.FP == ns.fp.Hex() || !b.Verify(ns.cfg.Token) {
		return
	}
	p := ns.peers[b.FP]
	if p != nil && b.Seq <= p.beaconSeq {
		return
	}
	if ns.cfg.Server != "" {
		if p == nil || identity.EncodeKey(p.pub) != b.Pub {
			return
		}
	} else {
		pub := decodePub(b.Pub)
		if len(pub) != 32 {
			return
		}
		a := rv.Pool.Addr().As4()
		a[3] = 1 + pub[0]%254
		vip := netip.AddrFrom4(a)
		if vip == ns.vip {
			ns.ctrlErr = "局域网虚拟地址冲突，请使用协调服务器"
			return
		}
		p = e.updateMember(ns, rv.Member{Overlay: b.Overlay, FP: b.FP, Pub: b.Pub, Name: b.Name, VirtualIP: vip.String(), Subnets: b.Subnets})
		if p == nil {
			return
		}
	}
	p.lanSeen = time.Now()
	p.beaconSeq = b.Seq
	previous := p.lanAddr
	p.lanAddr = &net.UDPAddr{IP: from.IP, Port: b.Port}
	if ns.cfg.Server == "" && p.configured && previous != nil && previous.AddrPort() != p.lanAddr.AddrPort() {
		e.setPath(ns, p, p.lanAddr)
	}
	if ns.cfg.Server == "" {
		e.applyPeerRoutes(ns)
	}
}
