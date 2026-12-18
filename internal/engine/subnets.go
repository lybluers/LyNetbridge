package engine

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"netbridge/internal/config"
	rv "netbridge/internal/rendezvous"
	"netbridge/internal/tunplat"
)

// 直连前缀参与冲突检测，只有合适的私有以太网 / WLAN 前缀默认共享。
func discover() (local []netip.Prefix, lans []tunplat.LAN) {
	ifaces, _ := net.Interfaces()
	for _, i := range ifaces {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 || i.Name == tunNameWin || i.Name == tunNameUnix {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil || !p.Addr().Is4() || p.Bits() == 0 {
				continue
			}
			addr := p.Addr()
			p = p.Masked()
			if !slices.Contains(local, p) {
				local = append(local, p)
			}
			if !rv.ValidLAN(p) || i.Flags&net.FlagBroadcast == 0 || i.Flags&net.FlagPointToPoint != 0 || len(i.HardwareAddr) != 6 {
				continue
			}
			// 自建 Hyper-V 交换机可显式选择，永不自动发布虚拟网段。
			manual := virtual(i)
			if manual && !manualSwitch(i.Name) {
				continue
			}
			lans = append(lans, tunplat.LAN{Prefix: p, Address: addr, MTU: i.MTU, Index: i.Index, Name: i.Name, ManualOnly: manual})
		}
	}
	slices.SortFunc(lans, func(a, b tunplat.LAN) int { return strings.Compare(a.Prefix.String(), b.Prefix.String()) })
	return
}
func manualSwitch(name string) bool {
	n := strings.ToLower(name)
	return strings.HasPrefix(n, "vethernet (") && !strings.Contains(n, "default switch") && !strings.Contains(n, "wsl") && !strings.Contains(n, "docker")
}

func virtual(i net.Interface) bool {
	n := strings.ToLower(i.Name + " " + description(i.Index))
	for _, part := range []string{"vethernet", "virtual", "docker", "wsl", "loopback", "vmware", "vpn", "zerotier", "tailscale", "wireguard", "wintun", "hyper-v", "vbox", "hamachi", "虚拟"} {
		if strings.Contains(n, part) {
			return true
		}
	}
	for _, prefix := range []string{"tun", "tap", "veth", "virbr", "br-", "wg", "zt", "vmnet", "cni", "flannel", "utun", "podman", "br0"} {
		if strings.HasPrefix(n, prefix) {
			return true
		}
	}
	return false
}

// SubnetChoices 将自动共享与需要显式勾选的网段分开返回。
func (e *Engine) SubnetChoices() (automatic, manual []string) {
	_, lans := discover()
	automatic, manual = []string{}, []string{}
	for _, l := range lans {
		list := &automatic
		if l.ManualOnly {
			list = &manual
		}
		if !slices.Contains(*list, l.Prefix.String()) {
			*list = append(*list, l.Prefix.String())
		}
	}
	return
}

func (e *Engine) LocalSubnets() []string {
	automatic, _ := e.SubnetChoices()
	return automatic
}

func selectedLAN(nc config.NetworkConfig, l tunplat.LAN) bool {
	if nc.AutoShare {
		return !l.ManualOnly
	}
	return slices.Contains(nc.SharedSubnets, l.Prefix.String())
}

func (e *Engine) refreshSharing(ns *netState, nc config.NetworkConfig, force bool) {
	var lans []tunplat.LAN
	if !e.fake {
		local, all := discover()
		// 同时保护企业网和其他 VPN 已有的静态路由。读取失败时暂缓接收远端网段。
		routes, err := tunplat.OtherRoutes(ns.osTun)
		ns.scanErr = nil
		if err != nil {
			ns.scanErr = &problem{"routes", "暂时无法访问对端网段。请检查本机是否有读取网络路由的权限。", err}
		}
		ns.local = append(local, routes...)
		for _, l := range all {
			if selectedLAN(nc, l) {
				lans = append(lans, l)
			}
		}
	}
	if f := ns.forwarding; f != nil && f.Err != nil {
		if err := f.Err(); err != nil {
			e.log.Warn("局域网转发已中断，重新建立", "err", err)
			force = true
		}
	}
	if !force && slices.Equal(ns.lans, lans) && (ns.shareErr == nil || time.Now().Before(ns.retryShare)) {
		return
	}
	ns.retryShare = time.Now().Add(time.Minute)
	ns.lans = lans
	ns.wrapper.SetSubnets(nil)
	ns.mySubnets = nil
	ns.shareErr = nil
	if ns.forwarding != nil {
		if err := ns.forwarding.Close(); err != nil {
			ns.shareErr = &problem{"sharing", "本机未能关闭原有转发设置。请重启客户端后重试。", err}
			return
		}
		ns.forwarding = nil
	}
	if len(lans) == 0 {
		if !e.fake && !nc.AutoShare && len(nc.SharedSubnets) > 0 {
			ns.shareErr = fmt.Errorf("本机尚未共享局域网。请连接所选网段，或勾选当前可用的网段。")
		}
		return
	}
	var subnets []netip.Prefix
	for _, l := range lans {
		if !slices.Contains(subnets, l.Prefix) {
			subnets = append(subnets, l.Prefix)
		}
	}
	if err := rv.Validate(prefixesToStrings(subnets)); err != nil {
		ns.shareErr = err
		return
	}
	f, err := tunplat.Forward(ns.osTun, lans, rv.Pool, MTU, ns.wrapper.Reply)
	if err != nil {
		ns.shareErr = sharingProblem(err)
		e.log.Warn("本机局域网未共享", "err", err)
		return
	}
	ns.forwarding = f
	ns.mySubnets = subnets
	ns.wrapper.SetForwarder(subnets, f.Packet)
}
