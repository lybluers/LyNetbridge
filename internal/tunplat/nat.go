package tunplat

import (
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"time"
)

// 每个共享实例持有自己的转换表。正反查都包含协议、目标设备和服务端口。
// 无端口协议只允许同一时间一个客户端使用同一设备的同一协议。
type flow struct {
	client, device netip.Addr
	port, service  uint16
	proto          byte
}

type mapping struct {
	original, translated flow
	until                time.Time
	closing              bool
}

type portRange struct{ first, count uint16 }

func (r portRange) last() uint16 { return r.first + r.count - 1 }

type lanNAT struct {
	forward, reverse map[flow]*mapping
	tcp, udp         portRange
	next             uint32
	sweep            time.Time
}

const maxFlows = 8192

func newNAT(tcp, udp portRange) *lanNAT {
	var seed [4]byte
	rand.Read(seed[:])
	return &lanNAT{forward: make(map[flow]*mapping), reverse: make(map[flow]*mapping), tcp: tcp, udp: udp, next: binary.BigEndian.Uint32(seed[:])}
}

func (n *lanNAT) remove(m *mapping) {
	delete(n.forward, m.original)
	delete(n.reverse, m.translated)
}

// 保留已撤销会话的反向端口一小段时间，防止延迟回包命中新成员。
func (n *lanNAT) forget(ip netip.Addr, now time.Time) {
	for f, m := range n.forward {
		if f.client != ip {
			continue
		}
		delete(n.forward, f)
		m.original.client = netip.Addr{}
		m.until = now.Add(30 * time.Second)
	}
}

func (n *lanNAT) lookup(table map[flow]*mapping, f flow, now time.Time) *mapping {
	if !now.Before(n.sweep) {
		for _, m := range n.reverse {
			if !now.Before(m.until) {
				n.remove(m)
			}
		}
		n.sweep = now.Add(5 * time.Second)
	}
	m := table[f]
	if m != nil && !now.Before(m.until) {
		n.remove(m)
		return nil
	}
	if m != nil && !m.original.client.IsValid() {
		return nil
	}
	return m
}

func (n *lanNAT) allocate(f flow, local netip.Addr) *mapping {
	if len(n.reverse) >= maxFlows {
		return nil
	}
	r := portRange{0, 1}
	switch f.proto {
	case 6:
		r = n.tcp
	case 17:
		r = n.udp
	case 1:
		r = portRange{16384, 49152}
	}
	k := f
	k.client = local
	for i := 0; i < int(r.count); i++ {
		k.port = r.first + uint16(n.next%uint32(r.count))
		n.next++
		if n.reverse[k] != nil {
			continue
		}
		m := &mapping{original: f, translated: k}
		n.forward[f] = m
		n.reverse[k] = m
		return m
	}
	return nil
}

func (m *mapping) touch(payload []byte, now time.Time) {
	ttl := 2 * time.Minute
	switch m.original.proto {
	case 1:
		ttl = 30 * time.Second
	case 6:
		flags := payload[13]
		if flags&5 != 0 {
			m.closing = true // FIN / RST，保留短时间供重传和最后的 ACK。
		}
		if !m.closing && flags&0x10 != 0 {
			ttl = 2*time.Hour + 4*time.Minute
		}
	}
	m.until = now.Add(ttl)
}

var be = binary.BigEndian

func srcIP(p []byte) netip.Addr { return netip.AddrFrom4([4]byte(p[12:16])) }
func dstIP(p []byte) netip.Addr { return netip.AddrFrom4([4]byte(p[16:20])) }

// ICMP Echo 把标识符当作端口，同时校验序列号。ICMP 差错另按所引用的报文反查。
func packetFlow(p []byte, inbound bool) (flow, bool) {
	h, flags := fragHeader(p)
	if h == nil || flags&(fragMF|fragOffset) != 0 || p[8] <= 1 {
		return flow{}, false
	}
	f := flow{client: srcIP(p), device: dstIP(p), proto: p[9]}
	if inbound {
		f.client, f.device = f.device, f.client
	}
	b := p[len(h):]
	switch f.proto {
	case 1:
		if len(b) < 8 || b[1] != 0 || (inbound && b[0] != 0) || (!inbound && b[0] != 8) {
			return flow{}, false
		}
		f.port, f.service = be.Uint16(b[4:]), be.Uint16(b[6:])
	case 6, 17:
		if f.proto == 6 {
			if len(b) < 20 || b[12]>>4 < 5 || int(b[12]>>4)*4 > len(b) {
				return flow{}, false
			}
		} else if len(b) < 8 || int(be.Uint16(b[4:])) != len(b) {
			return flow{}, false
		}
		f.port, f.service = be.Uint16(b), be.Uint16(b[2:])
		if inbound {
			f.port, f.service = f.service, f.port
		}
	default:
		if len(b) == 0 {
			return flow{}, false
		}
	}
	return f, true
}

func (n *lanNAT) out(p []byte, local netip.Addr, now time.Time) bool {
	f, ok := packetFlow(p, false)
	if !ok || !local.Is4() || f.device == local {
		return false
	}
	m := n.lookup(n.forward, f, now)
	if m == nil {
		m = n.allocate(f, local)
	}
	if m == nil || m.translated.client != local {
		return false
	}
	b := p[int(p[0]&15)*4:]
	m.touch(b, now)
	p[8]--
	copy(p[12:16], local.AsSlice())
	switch f.proto {
	case 6, 17:
		be.PutUint16(b, m.translated.port)
	case 1:
		be.PutUint16(b[4:], m.translated.port)
	}
	setChecksums(p)
	return true
}

// 未命中时不修改原始报文。调用者只将命中会话的回复送入隧道。
func (n *lanNAT) in(p []byte, now time.Time) bool {
	h, flags := fragHeader(p)
	if h == nil || flags&(fragMF|fragOffset) != 0 || p[8] <= 1 {
		return false
	}
	b := p[len(h):]
	if p[9] == 1 && len(b) >= 8 && (b[0] == 3 || b[0] == 11 || b[0] == 12) {
		return n.icmpError(p, b[8:], now)
	}
	f, ok := packetFlow(p, true)
	if !ok {
		return false
	}
	m := n.lookup(n.reverse, f, now)
	if m == nil {
		return false
	}
	m.touch(b, now)
	p[8]--
	copy(p[16:20], m.original.client.AsSlice())
	switch f.proto {
	case 6, 17:
		be.PutUint16(b[2:], m.original.port)
	case 1:
		be.PutUint16(b[4:], m.original.port)
	}
	setChecksums(p)
	return true
}

// ICMP 差错可能只携带原 IPv4 头和 8 字节数据。不能假设有完整 TCP 头或数据区。
func (n *lanNAT) icmpError(p, q []byte, now time.Time) bool {
	if len(q) < 28 || q[0]>>4 != 4 || be.Uint16(q[6:])&fragOffset != 0 || srcIP(q) != dstIP(p) {
		return false
	}
	h := int(q[0]&15) * 4
	if h < 20 || len(q) < h+8 || int(be.Uint16(q[2:])) < h+8 || !fragOptions(q[20:h], false) {
		return false
	}
	b := q[h:]
	f := flow{client: srcIP(q), device: dstIP(q), proto: q[9]}
	var off, check int
	switch f.proto {
	case 6:
		check = 16
	case 17:
		check = 6
	case 1:
		if b[0] != 8 || b[1] != 0 {
			return false
		}
		off, check = 4, 2
	default:
		return false
	}
	f.port, f.service = be.Uint16(b[off:]), be.Uint16(b[off+2:])
	m := n.lookup(n.reverse, f, now)
	if m == nil {
		return false
	}
	client := m.original.client.AsSlice()
	if len(b) >= check+2 && !(f.proto == 17 && be.Uint16(b[check:]) == 0) {
		// RFC 1624，用旧值与新值增量调整内层校验和。
		sum := uint32(^be.Uint16(b[check:])) + uint32(^f.port) + uint32(m.original.port)
		if f.proto != 1 {
			for i := 0; i < 4; i += 2 {
				sum += uint32(^be.Uint16(q[12+i:])) + uint32(be.Uint16(client[i:]))
			}
		}
		c := internetChecksum(nil, sum)
		if c == 0 && f.proto == 17 {
			c = 0xffff
		}
		be.PutUint16(b[check:], c)
	}
	be.PutUint16(b[off:], m.original.port)
	copy(q[12:], client)
	q[10], q[11] = 0, 0
	be.PutUint16(q[10:], internetChecksum(q[:h], 0))
	copy(p[16:], client)
	p[8]--
	setChecksums(p)
	return true
}

func internetChecksum(p []byte, sum uint32) uint16 {
	for len(p) >= 2 {
		sum += uint32(be.Uint16(p))
		p = p[2:]
	}
	if len(p) != 0 {
		sum += uint32(p[0]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

// 报文已由 packetFlow 校验。WinDivert 收到的校验和可能留给网卡卸载，
// 在交还 WireGuard 前统一重算，避免把未完成的校验和发送给对端。
func setChecksums(p []byte) {
	h := int(p[0]&15) * 4
	p[10], p[11] = 0, 0
	be.PutUint16(p[10:], internetChecksum(p[:h], 0))
	b := p[h:]
	var off int
	var sum uint32
	switch p[9] {
	case 1:
		off = 2
	case 6, 17:
		off = 16
		if p[9] == 17 {
			off = 6
		}
		sum = uint32(len(b)) + uint32(p[9]) + uint32(^internetChecksum(p[12:20], 0))
	default:
		return
	}
	b[off], b[off+1] = 0, 0
	c := internetChecksum(b, sum)
	if c == 0 && p[9] == 17 {
		c = 0xffff
	}
	be.PutUint16(b[off:], c)
}

// 对过大且要求不分片的报文，向原发送端返回 ICMP Destination Unreachable
// (fragmentation needed)。必须在 NAT 改写前引用原报文，保留端口与 IPv4 选项。
func mtuFeedback(p []byte, mtu int, gateway netip.Addr) []byte {
	if len(p) <= mtu || mtu < 68 || !gateway.Is4() {
		return nil
	}
	h, flags := fragHeader(p)
	if h == nil || flags&fragDF == 0 || len(p) < len(h)+8 || (p[9] == 1 && p[len(h)] != 8) {
		return nil
	}
	q := make([]byte, 28+len(h)+8)
	q[0], q[8], q[9] = 0x45, 64, 1
	be.PutUint16(q[2:], uint16(len(q)))
	copy(q[12:], gateway.AsSlice())
	copy(q[16:], p[12:16])
	q[20], q[21] = 3, 4
	be.PutUint16(q[26:], uint16(mtu))
	copy(q[28:], p)
	setChecksums(q)
	return q
}
