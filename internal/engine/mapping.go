package engine

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	rv "netbridge/internal/rendezvous"
	"netbridge/internal/tunwrap"
)

// 映射只在访问端生效。优先使用 172.30.x.x，空间不足再尝试其他私网地址。
var aliasPools = []netip.Prefix{
	netip.MustParsePrefix("172.30.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

type addressRange struct{ first, last uint32 }

func interval(p netip.Prefix) addressRange {
	a := p.Masked().Addr().As4()
	first := binary.BigEndian.Uint32(a[:])
	return addressRange{first, first | (^uint32(0) >> p.Bits())}
}

// 已占用区间按起点排序并合并，整个 /8 被 VPN 占用时可一次跳过。
type occupied []addressRange

func (o *occupied) add(p netip.Prefix) {
	if !p.IsValid() || !p.Addr().Is4() {
		return
	}
	o.addRange(interval(p))
}

func (o *occupied) addRange(r addressRange) {
	i, _ := slices.BinarySearchFunc(*o, r.first, func(a addressRange, v uint32) int {
		if a.last < v {
			return -1
		}
		return 1
	})
	j := i
	for j < len(*o) && (*o)[j].first <= r.last {
		r.first = min(r.first, (*o)[j].first)
		r.last = max(r.last, (*o)[j].last)
		j++
	}
	*o = slices.Replace(*o, i, j, r)
}

func (o occupied) overlaps(p netip.Prefix) bool {
	r := interval(p)
	for _, b := range o {
		if b.first > r.last {
			break
		}
		if b.last >= r.first {
			return true
		}
	}
	return false
}

func (o occupied) allocate(key string, bits int) netip.Prefix {
	seed := sha256.Sum256([]byte(key))
	size := uint32(1) << (32 - bits)
	for _, pool := range aliasPools {
		if pool.Bits() > bits {
			continue
		}
		span := interval(pool)
		start := span.first + (binary.BigEndian.Uint32(seed[:4])%((span.last-span.first+1)/size))*size
		for _, s := range []addressRange{{start, span.last}, {span.first, start - 1}} {
			pos := s.first
			for _, b := range o {
				if pos > s.last || pos+size-1 < b.first {
					break
				}
				if pos <= b.last {
					pos = (b.last | (size - 1)) + 1
				}
			}
			if pos >= s.first && pos <= s.last {
				var ip [4]byte
				binary.BigEndian.PutUint32(ip[:], pos)
				return netip.PrefixFrom(netip.AddrFrom4(ip), bits)
			}
		}
	}
	return netip.Prefix{}
}

type aliasRequest struct {
	peer  *peerState
	index int
	key   string
	real  netip.Prefix
}

// 本机路由和传输地址优先。已经分配的访问地址也不能被其他成员的
// 新公告接管，否则对收藏地址的访问可能被送到另一台设备。
func planAccess(ns *netState, peers []*peerState) (map[string]string, []string) {
	var local occupied
	local.add(rv.Pool)
	for _, s := range ns.local {
		local.add(s)
	}
	for _, s := range ns.mySubnets {
		local.add(s)
	}
	local.add(netip.PrefixFrom(ns.serverIP, 32))
	for _, p := range peers {
		if p.srvAddr != nil {
			local.add(netip.PrefixFrom(p.srvAddr.AddrPort().Addr().Unmap(), 32))
		}
		if p.lanAddr != nil {
			local.add(netip.PrefixFrom(p.lanAddr.AddrPort().Addr().Unmap(), 32))
		}
		p.access = make([]netip.Prefix, len(p.subnets))
	}
	if ns.scanErr != nil {
		return ns.cfg.Aliases, nil
	}
	var reserved occupied
	for _, saved := range ns.cfg.Aliases {
		if old, err := netip.ParsePrefix(saved); err == nil && rv.ValidLAN(old) && old == old.Masked() {
			reserved.add(old)
		}
	}
	used := slices.Clone(local)
	var requests []aliasRequest
	var issues []string
	for _, p := range peers {
		for i, s := range p.subnets {
			conflict := local.overlaps(s) || reserved.overlaps(s)
			for _, other := range peers {
				if conflict {
					break
				}
				if other == p {
					continue
				}
				for _, sub := range other.subnets {
					if s.Overlaps(sub) {
						conflict = true
						break
					}
				}
			}
			switch {
			case !conflict:
				p.access[i] = s
				used.add(s)
			case !p.overlay:
				issues = append(issues, fmt.Sprintf("%s 的网段 %s 冲突，请升级对端和协调服务器以启用自动映射", p.name, s))
			default:
				requests = append(requests, aliasRequest{p, i, p.fp + "/" + s.String(), s})
			}
		}
	}
	if len(requests) == 0 {
		return ns.cfg.Aliases, issues
	}
	slices.SortFunc(requests, func(a, b aliasRequest) int {
		if a.real.Bits() != b.real.Bits() {
			return a.real.Bits() - b.real.Bits()
		}
		return strings.Compare(a.key, b.key)
	})
	aliases := maps.Clone(ns.cfg.Aliases)
	if aliases == nil {
		aliases = make(map[string]string)
	}
	for _, r := range requests {
		old, err := netip.ParsePrefix(aliases[r.key])
		if err == nil && rv.ValidLAN(old) && old == old.Masked() && old.Bits() == r.real.Bits() && !used.overlaps(old) {
			r.peer.access[r.index] = old
			used.add(old)
		}
	}
	// 新分配要避开所有真实网段与离线成员的保留地址。
	for _, p := range peers {
		for _, s := range p.subnets {
			used.add(s)
		}
	}
	for _, old := range reserved {
		used.addRange(old)
	}
	for _, r := range requests {
		if r.peer.access[r.index].IsValid() {
			continue
		}
		a := used.allocate(r.key, r.real.Bits())
		if !a.IsValid() {
			issues = append(issues, fmt.Sprintf("%s 的网段 %s 冲突，找不到等大的空闲私有网段，已保留原路由", r.peer.name, r.real))
			continue
		}
		used.add(a)
		aliases[r.key] = a.String()
		r.peer.access[r.index] = a
	}
	// 最大 254 个成员、每台 32 个前缀。仅在历史缓存超出上限时淘汰离线记录。
	if len(aliases) > 8192 {
		active := make(map[string]string)
		for _, r := range requests {
			if a := r.peer.access[r.index]; a.IsValid() {
				active[r.key] = a.String()
			}
		}
		aliases = active
	}
	return aliases, issues
}

func (e *Engine) saveAliases(ns *netState, aliases map[string]string) error {
	if maps.Equal(ns.cfg.Aliases, aliases) {
		return nil
	}
	next := e.copyConfig()
	nc := next.Network(ns.name)
	if nc == nil {
		return fmt.Errorf("网络配置不存在")
	}
	nc.Aliases = aliases
	if err := e.commit(next); err != nil {
		return err
	}
	ns.cfg.Aliases = aliases
	return nil
}

func (e *Engine) applyPeerRoutes(ns *netState) {
	peers := make([]*peerState, 0, len(ns.peers))
	for _, p := range ns.peers {
		peers = append(peers, p)
	}
	slices.SortFunc(peers, func(a, b *peerState) int { return strings.Compare(a.fp, b.fp) })
	aliases, issues := planAccess(ns, peers)
	var details []string
	report := func(message string, err error) {
		issues = append(issues, message)
		d := Describe(err)
		if d.Detail == "" {
			d.Detail = d.Error
		}
		details = append(details, d.Detail)
	}
	if err := e.saveAliases(ns, aliases); err != nil {
		report("无法保存访问网段。请检查本机配置目录的写入权限，下次连接时地址可能变化。", err)
	}
	var want []netip.Prefix
	var table []tunwrap.Peer
	for _, p := range peers {
		var allowed []netip.Prefix
		if !p.overlay {
			for _, s := range p.access {
				if s.IsValid() {
					allowed = append(allowed, s)
				}
			}
		}
		if err := e.configure(ns, p, allowed); err != nil {
			report(fmt.Sprintf("无法连接对端电脑 %s。请检查该电脑是否在线，再重新连接。", p.name), err)
			clear(p.access)
			continue
		}
		entry := tunwrap.Peer{VIP: p.vip}
		for i, s := range p.access {
			if !s.IsValid() {
				continue
			}
			want = append(want, s)
			if p.overlay {
				entry.Routes = append(entry.Routes, tunwrap.Route{Real: p.subnets[i], Access: s})
			}
		}
		if p.overlay {
			table = append(table, entry)
		}
	}
	kept := make([]netip.Prefix, 0, len(want))
	for _, s := range ns.appliedRoutes {
		if containsPrefix(want, s) {
			kept = append(kept, s)
			continue
		}
		if !e.fake {
			if err := e.plat.ClearRoutes(ns.osTun, []netip.Prefix{s}); err != nil {
				report(fmt.Sprintf("本机未能移除 %s 的旧路由。请检查网络管理权限。", s), err)
				kept = append(kept, s)
			}
		}
	}
	for _, s := range prefixDifference(want, kept) {
		if !e.fake {
			if err := e.plat.ApplyRoutes(ns.osTun, []netip.Prefix{s}); err != nil {
				report(fmt.Sprintf("本机无法添加到 %s 的路由。请检查是否有其他网络占用该网段。", s), err)
				continue
			}
		}
		kept = append(kept, s)
	}
	ns.appliedRoutes = kept
	if ns.wrapper != nil {
		for i := range table {
			table[i].Routes = slices.DeleteFunc(table[i].Routes, func(r tunwrap.Route) bool { return !containsPrefix(kept, r.Access) })
			slices.SortFunc(table[i].Routes, func(a, b tunwrap.Route) int { return b.Real.Bits() - a.Real.Bits() })
		}
		ns.wrapper.SetPeers(table)
	}
	ns.routeErr = strings.Join(issues, "\n")
	ns.routeDetail = strings.Join(details, "\n")
}
