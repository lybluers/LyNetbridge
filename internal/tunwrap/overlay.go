package tunwrap

import (
	"encoding/binary"
	"net/netip"
	"slices"

	"golang.zx2c4.com/wireguard/device"
	"netbridge/internal/rendezvous"
)

// Route 是本机访问某个对端局域网的地址对。不冲突时两个前缀相同。
type Route struct{ Real, Access netip.Prefix }
type Peer struct {
	VIP    netip.Addr
	Routes []Route
}

type peerTable struct {
	members      map[netip.Addr][]Route
	destinations []destination
}
type destination struct {
	Route
	peer netip.Addr
}

// SetPeers 只包括协商过封装的节点。访问地址只在本机有意义。
// 路由表一次替换，与本机共享开关独立。没有主动共享也可以访问其他节点。
func (w *Wrapper) SetPeers(peers []Peer) {
	t := &peerTable{members: make(map[netip.Addr][]Route, len(peers))}
	for _, p := range peers {
		if !hostIn(rendezvous.Pool, p.VIP) || p.VIP == w.vip {
			continue
		}
		t.members[p.VIP] = slices.Clone(p.Routes)
		for _, r := range p.Routes {
			t.destinations = append(t.destinations, destination{r, p.VIP})
		}
	}
	w.peers.Store(t)
}

func addr4(b []byte) netip.Addr { return netip.AddrFrom4([4]byte(b)) }

// 仅在 WireGuard 内部使用的 IPv4 包头，携带节点的虚拟地址。
// WireGuard 依照外层目的 /32 选对端、依照外层源 /32 验证公钥，
// 所以多个不同公钥可共享同一真实网段，无需把冲突的路由写入 AllowedIPs。
const (
	overlayProto  = 253
	overlayHeader = 24
	overlayMagic  = 0x4e424d01 // NBM + version 1
)

func encapsulate(p []byte, src, dst netip.Addr) []byte {
	n := overlayHeader + len(p)
	if n > cap(p) || n > device.MaxContentSize || int(binary.BigEndian.Uint16(p[2:])) != len(p) {
		return nil
	}
	b := p[:n]
	copy(b[overlayHeader:], p)
	clear(b[:overlayHeader])
	b[0], b[8], b[9] = 0x45, 64, overlayProto
	binary.BigEndian.PutUint16(b[2:], uint16(n))
	copy(b[12:], src.AsSlice())
	copy(b[16:], dst.AsSlice())
	binary.BigEndian.PutUint32(b[20:], overlayMagic)
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for sum > 65535 {
		sum = sum&65535 + sum>>16
	}
	binary.BigEndian.PutUint16(b[10:], ^uint16(sum))
	return b
}

// outbound 处理主机发起的请求，以及 Linux 转发或 Windows NAT 返回的应答。
// 虚拟 IP 互访和未协商封装的旧客户端仍使用普通 WireGuard IPv4 包。
func (w *Wrapper) outbound(p []byte) []byte {
	t := w.peers.Load()
	if t == nil || !validIPv4(p) {
		return p
	}
	src, dst := addr4(p[12:]), addr4(p[16:])
	if src == w.vip {
		if rendezvous.Pool.Contains(dst) {
			return p
		}
		for _, d := range t.destinations {
			if !d.Access.Contains(dst) {
				continue
			}
			if !hostIn(d.Access, dst) {
				return nil
			}
			if d.Access != d.Real && !rewritePrefix(p, false, d.Access, d.Real) {
				return nil
			}
			return encapsulate(p, w.vip, d.peer)
		}
	} else if _, modern := t.members[dst]; modern {
		if !w.current.Load().shared(src) {
			return nil
		}
		return encapsulate(p, w.vip, dst)
	}
	return p
}

func (w *Wrapper) inbound(p []byte) []byte {
	t := w.peers.Load()
	if t == nil {
		return p
	}
	if !validIPv4(p) {
		return nil
	}
	src, dst := addr4(p[12:]), addr4(p[16:])
	routes, modern := t.members[src]
	if p[9] != overlayProto {
		if modern && dst != w.vip {
			return nil
		}
		return p
	}
	if !modern || dst != w.vip || p[0] != 0x45 || len(p) < overlayHeader+20 ||
		int(binary.BigEndian.Uint16(p[2:])) != len(p) || binary.BigEndian.Uint16(p[6:]) != 0 ||
		binary.BigEndian.Uint32(p[20:]) != overlayMagic {
		return nil
	}
	q := p[overlayHeader:]
	if !validIPv4(q) || int(binary.BigEndian.Uint16(q[2:])) != len(q) {
		return nil
	}
	a, b := addr4(q[12:]), addr4(q[16:])
	if a == src && w.current.Load().shared(b) {
		return q
	}
	if b != w.vip || rendezvous.Pool.Contains(a) {
		return nil
	}
	// 仅允许本节点实际安装过、且属于这个公钥的网段作为回包来源。
	for _, r := range routes {
		if !hostIn(r.Real, a) {
			continue
		}
		if r.Real != r.Access && !rewritePrefix(q, true, r.Real, r.Access) {
			return nil
		}
		return q
	}
	return nil
}

// WireGuard 保留缓冲区所有权，包含封装头的报文必须写回原位置。
func (w *Wrapper) Read(bufs [][]byte, sizes []int, off int) (int, error) {
	n, err := w.readPlain(bufs, sizes, off)
	for i := 0; i < n; i++ {
		if off < 0 || sizes[i] < 0 || off > len(bufs[i]) || sizes[i] > len(bufs[i])-off {
			sizes[i] = 0
			continue
		}
		sizes[i] = len(w.outbound(bufs[i][off : off+sizes[i]]))
	}
	return n, err
}
