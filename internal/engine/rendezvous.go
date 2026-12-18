package engine

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"netbridge/internal/identity"
	rv "netbridge/internal/rendezvous"
)

func (e *Engine) dial(ns *netState) error {
	if err := validateServer(ns.cfg.Server); err != nil {
		return err
	}
	msg := rv.Message{Overlay: true, FP: e.MyFP().Hex(), Name: e.cfg.NodeName, Pub: identity.EncodeKey(e.pub), VirtualIP: ns.cfg.VirtualIP}
	c, u, err := rv.Dial(ns.cfg.Server, ns.cfg.Pin, ns.cfg.Token, msg)
	if err != nil {
		return connectionProblem(ns.cfg.Server, err)
	}
	if err = ns.transport.SetServer(c.RemoteAddr().String()); err != nil {
		c.Close()
		return err
	}
	ns.serverIP = c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
	ns.vip = netip.MustParseAddr(u.VIP)
	ns.ticket, ns.control = u.Ticket, c
	return nil
}

// exchange 仅由启动流程或单个控制循环调用。UDP 端口证明也在 TLS 内回传。
func (ns *netState) exchange(subnets []string, probe bool) (rv.Update, error) {
	var proof []byte
	var empty rv.Update
	if probe {
		for i := 0; i < 3 && proof == nil; i++ {
			if err := ns.transport.SendProbe(ns.ticket); err != nil {
				return empty, udpProblem(ns.cfg.Server, err)
			}
			select {
			case <-ns.stopCh:
				return empty, net.ErrClosed
			case proof = <-ns.transport.Proof():
			case <-time.After(900 * time.Millisecond):
			}
		}
		if proof == nil {
			return empty, udpProblem(ns.cfg.Server, fmt.Errorf("UDP 端点验证超时"))
		}
	}
	u, err := ns.control.Sync(subnets, proof)
	if err != nil {
		var stage *rv.ConnectionError
		if errors.As(err, &stage) {
			err = connectionProblem(ns.cfg.Server, err)
		} else {
			err = &problem{"sync", "已通过口令验证，但与服务器的连接中断了。请检查本机网络和服务端运行状态。", err}
		}
	} else if !u.Ready {
		err = udpProblem(ns.cfg.Server, fmt.Errorf("UDP 端点未通过验证"))
	}
	return u, err
}

func (e *Engine) rendezvousLoop(ns *netState) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	lastProbe := time.Now()
	for {
		e.mu.Lock()
		if e.active != ns {
			e.mu.Unlock()
			return
		}
		subnets := prefixesToStrings(ns.mySubnets)
		e.mu.Unlock()
		probe := time.Since(lastProbe) >= 6*time.Second
		u, err := ns.exchange(subnets, probe)
		e.mu.Lock()
		if e.active != ns {
			e.mu.Unlock()
			return
		}
		if err != nil {
			e.failed = Describe(err)
			e.log.Warn("连接中断，将自动重试", "code", e.failed.Code, "err", err)
			e.shutdown()
			e.mu.Unlock()
			return
		}
		if probe {
			lastProbe = time.Now()
		}
		ns.lastCtrlRx = time.Now()
		seen := map[string]bool{}
		for _, m := range u.Members {
			if m.FP == ns.fp.Hex() {
				continue
			}
			addr, err := netip.ParseAddrPort(m.Addr)
			if err != nil || !addr.Addr().Is4() || addr.Port() == 0 {
				continue
			}
			p := e.updateMember(ns, m)
			if p != nil {
				seen[m.FP] = true
				p.srvAddr = net.UDPAddrFromAddrPort(addr)
			}
		}
		for fp := range ns.peers {
			if !seen[fp] {
				e.removePeer(ns, fp)
			}
		}
		e.applyPeerRoutes(ns)
		e.mu.Unlock()
		select {
		case <-ns.stopCh:
			return
		case <-ns.wake:
		case <-t.C:
		}
	}
}
