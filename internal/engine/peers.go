package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"netbridge/internal/identity"
	rv "netbridge/internal/rendezvous"
	"netbridge/internal/transport"
)

func (e *Engine) updateMember(ns *netState, m rv.Member) *peerState {
	pub := decodePub(m.Pub)
	if len(pub) != 32 || identity.Fingerprint(pub) != m.FP || !rv.ValidVIP(m.VirtualIP) || rv.Validate(m.Subnets) != nil {
		return nil
	}
	vip := netip.MustParseAddr(m.VirtualIP)
	if vip == ns.vip {
		return nil
	}
	for fp, other := range ns.peers {
		if fp != m.FP && other.vip == vip {
			if ns.cfg.Server == "" {
				ns.ctrlErr = "局域网成员虚拟地址冲突，已忽略重复地址。请使用协调服务器"
			}
			return nil
		}
	}
	p := ns.peers[m.FP]
	if p == nil {
		p = &peerState{fp: m.FP, pub: pub}
		ns.peers[m.FP] = p
	} else if !slices.Equal(pub, p.pub) {
		return nil
	}
	if vip != p.vip {
		if p.vip.IsValid() {
			ns.forgetForwarded(p.vip)
		}
		p.configured = false
	}
	p.vip, p.name, p.subnets, p.overlay = vip, m.Name, parsePrefixes(m.Subnets), m.Overlay
	return p
}

// VIP 被重新分配前清空旧会话和已排队的回复。
func (ns *netState) forgetForwarded(ip netip.Addr) {
	f := ns.forwarding
	if f == nil || f.Forget == nil {
		return
	}
	ns.wrapper.SetSubnets(nil)
	f.Forget(ip)
	ns.wrapper.SetForwarder(ns.mySubnets, f.Packet)
}

func (e *Engine) removePeer(ns *netState, fp string) {
	p := ns.peers[fp]
	delete(ns.peers, fp)
	if err := ns.dev.IpcSet("public_key=" + hex.EncodeToString(p.pub) + "\nremove=true\n"); err != nil {
		e.log.Error("删除对端失败", "err", err)
	}
	ns.forgetForwarded(p.vip)
	ns.transport.Forget(p.fpTransport())
}

func (p *peerState) candidate() *net.UDPAddr {
	if p.lanAddr != nil && time.Since(p.lanSeen) < 15*time.Second {
		return p.lanAddr
	}
	return p.srvAddr
}

func (e *Engine) configure(ns *netState, p *peerState, allowed []netip.Prefix) error {
	if ns.dev == nil || p.configured && prefixesEqual(p.allowed, allowed) {
		return nil
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "public_key=%x\nreplace_allowed_ips=true\nallowed_ip=%s/32\n", p.pub, p.vip)
	if rv.Independent(ns.cfg.Token) {
		// 节点可在同一服务器切换网络。即使两端设备密钥相同，隧道握手也必须匹配当前网络。
		psk := sha256.Sum256([]byte("netbridge/wireguard/v1/" + ns.cfg.Token))
		fmt.Fprintf(&sb, "preshared_key=%x\n", psk)
	}
	for _, s := range allowed {
		fmt.Fprintf(&sb, "allowed_ip=%s\n", s)
	}
	if !p.configured {
		fmt.Fprintf(&sb, "endpoint=relay:%s\npersistent_keepalive_interval=10\n", p.fp)
	}
	if err := ns.dev.IpcSet(sb.String()); err != nil {
		return err
	}
	p.allowed = allowed
	p.configured = true
	if ns.cfg.Server == "" && p.lanAddr != nil {
		e.setPath(ns, p, p.lanAddr)
	}
	return nil
}

func (e *Engine) setPath(ns *netState, p *peerState, addr *net.UDPAddr) {
	ns.transport.SetPeerTarget(p.fpTransport(), addr != nil, addr)
	if err := ns.dev.IpcSet(fmt.Sprintf("public_key=%x\nendpoint=relay:%s\n", p.pub, p.fp)); err != nil {
		e.log.Warn("路径切换失败", "err", err)
		return
	}
	if addr != nil {
		p.path = transport.PathDirect
	} else {
		p.path = transport.PathRelay
	}
}

func (e *Engine) pathLoop(ns *netState) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ns.stopCh:
			return
		case <-t.C:
		}
		e.mu.Lock()
		if e.active != ns {
			e.mu.Unlock()
			return
		}
		stats := parseIpcGet(ns.dev.IpcGet())
		removed := false
		for fp, p := range ns.peers {
			if st := stats[hex.EncodeToString(p.pub)]; st != nil {
				p.tx, p.rx, p.handshake = st.tx, st.rx, st.handshake
				p.online = !p.handshake.IsZero() && time.Since(p.handshake) < 180*time.Second
			}
			cand := p.candidate()
			if ns.cfg.Server == "" {
				if cand == nil {
					e.removePeer(ns, fp)
					removed = true
				}
				continue
			}
			if cand != nil && time.Since(p.lastTry) > 3*time.Second {
				ns.transport.Check(p.fpTransport(), cand, ns.cfg.Token)
				p.lastTry = time.Now()
			}
			direct := ns.transport.Reachable(p.fpTransport(), cand)
			if direct && p.path != transport.PathDirect {
				e.setPath(ns, p, cand)
			}
			if !direct && p.path == transport.PathDirect {
				e.setPath(ns, p, nil)
			}
		}
		if removed {
			e.applyPeerRoutes(ns)
		}
		e.mu.Unlock()
	}
}
