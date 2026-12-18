package tunwrap

import (
	"encoding/binary"
	"net/netip"
)

// rewritePrefix 在真实地址和等长映射前缀之间转换。先完整检查，失败不改动原包。
// ICMP 差错引用的原包方向相反，且往往只有 IP 头和 8 字节传输层数据。
func rewritePrefix(packet []byte, source bool, from, to netip.Prefix) bool {
	if !from.IsValid() || !to.IsValid() || !from.Addr().Is4() || !to.Addr().Is4() || from.Bits() != to.Bits() {
		return false
	}
	outer, ok := planRewrite(packet, source, from, to, false)
	if !ok {
		return false
	}
	if packet[9] == 1 && binary.BigEndian.Uint16(packet[6:])&0x1fff == 0 {
		icmp := packet[int(packet[0]&15)*4:]
		switch icmp[0] {
		case 3, 4, 5, 11, 12:
			quoted, ok := planRewrite(icmp[8:], !source, from, to, true)
			if !ok {
				return false
			}
			adjustRewriteSum(icmp[2:], quoted.apply(), false)
		}
	}
	outer.apply()
	return true
}

type prefixRewrite struct {
	packet []byte
	addr   int
	next   uint32
	check  int // 本片中的 TCP/UDP 校验和偏移，0 表示不在本片中。
}

func planRewrite(p []byte, source bool, from, to netip.Prefix, quoted bool) (prefixRewrite, bool) {
	var r prefixRewrite
	if !validIPv4(p) {
		return r, false
	}
	be := binary.BigEndian
	h := int(p[0]&15) * 4
	total := int(be.Uint16(p[2:]))
	if (!quoted && total != len(p)) || (quoted && min(total, len(p)) < h+8) {
		return r, false
	}
	r.addr = 16
	if source {
		r.addr = 12
	}
	if !from.Contains(netip.AddrFrom4([4]byte(p[r.addr:]))) {
		return r, false
	}
	r.next = be.Uint32(to.Masked().Addr().AsSlice()) | (be.Uint32(p[r.addr:]) & (^uint32(0) >> from.Bits()))
	r.packet = p[:min(len(p), total)]
	flags := be.Uint16(p[6:])
	start := int(flags&0x1fff) * 8
	more := flags&0x2000 != 0
	size := total - h
	if flags&0x8000 != 0 || (flags&0x4000 != 0 && (more || start != 0)) ||
		(more && size%8 != 0) || size == 0 || start+size > 65535-20 {
		return r, false
	}
	data := r.packet[h:]
	var check int
	switch p[9] {
	case 1:
		return r, start != 0 || len(data) >= 8
	case 6:
		if !more && start+size < 20 {
			return r, false
		}
		if start <= 12 && start+len(data) > 12 {
			n := int(data[12-start]>>4) * 4
			if n < 20 || (!more && n > start+size) {
				return r, false
			}
		}
		check = 16
	case 17:
		if start == 0 {
			if len(data) < 8 {
				return r, false
			}
			n := int(be.Uint16(data[4:]))
			if (!more && n != size) || (more && n <= size) {
				return r, false
			}
		}
		check = 6
	default:
		return r, true
	}
	// TCP 头可能跨片，按传输层偏移找到唯一包含该字段的片。
	if start <= check && start+len(data) >= check+2 {
		r.check = h + check - start
	}
	return r, true
}

// RFC 1624。返回校验字段本身的变化量，供上层 ICMP 校验和使用。
func adjustRewriteSum(field []byte, delta uint32, udp bool) uint32 {
	old := binary.BigEndian.Uint16(field)
	if udp && old == 0 {
		return 0
	}
	sum := uint32(^old) + delta
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	next := ^uint16(sum)
	if udp && next == 0 {
		next = 0xffff
	}
	binary.BigEndian.PutUint16(field, next)
	return uint32(^old) + uint32(next)
}

func (r prefixRewrite) apply() uint32 {
	p := r.packet
	a := p[r.addr:]
	delta := uint32(^binary.BigEndian.Uint16(a)) + uint32(^binary.BigEndian.Uint16(a[2:])) + r.next>>16 + r.next&0xffff
	binary.BigEndian.PutUint32(a, r.next)
	change := delta + adjustRewriteSum(p[10:], delta, false)
	if r.check != 0 {
		change += adjustRewriteSum(p[r.check:], delta, p[9] == 17)
	}
	return change
}
