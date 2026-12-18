package tunplat

import (
	"encoding/binary"
	"slices"
	"time"
)

const (
	fragDF        = 0x4000
	fragMF        = 0x2000
	fragOffset    = 0x1fff
	maxFragGroups = 64
	fragLifetime  = 30 * time.Second
)

// fragOptions 校验选项。后续分片用 NOP 替换无复制标志的选项，保留原有对齐。
func fragOptions(opts []byte, pad bool) bool {
	for len(opts) != 0 {
		switch opts[0] {
		case 0:
			return true
		case 1:
			opts = opts[1:]
			continue
		case 131, 137: // 禁止松散/严格源路由。
			return false
		}
		if len(opts) < 2 || opts[1] < 2 || int(opts[1]) > len(opts) {
			return false
		}
		n := int(opts[1])
		if pad && opts[0]&0x80 == 0 {
			for i := range n {
				opts[i] = 1
			}
		}
		opts = opts[n:]
	}
	return true
}

func fragHeader(p []byte) (header []byte, flags uint16) {
	if len(p) < 20 || p[0]>>4 != 4 || int(binary.BigEndian.Uint16(p[2:])) != len(p) {
		return nil, 0
	}
	h := int(p[0]&15) * 4
	if h < 20 || h > len(p) || !fragOptions(p[20:h], false) {
		return nil, 0
	}
	f := binary.BigEndian.Uint16(p[6:])
	size := len(p) - h
	if f&0x8000 != 0 || (f&(fragMF|fragOffset) != 0 && (size == 0 || f&fragDF != 0)) ||
		(f&fragMF != 0 && size%8 != 0) || int(f&fragOffset)*8+size > 65535-20 {
		return nil, 0
	}
	return p[:h], f
}

func fragChecksum(header []byte) uint16 {
	var sum uint32
	for len(header) > 0 {
		sum += uint32(binary.BigEndian.Uint16(header))
		header = header[2:]
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func setFragHeader(p []byte, flags uint16) {
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	binary.BigEndian.PutUint16(p[6:], flags)
	p[10], p[11] = 0, 0
	binary.BigEndian.PutUint16(p[10:], fragChecksum(p[:int(p[0]&15)*4]))
}

// fragmentIPv4 按出口 MTU 切分，允许对已有分片再次切分。未超 MTU 时直接交付原包。
func fragmentIPv4(p []byte, mtu int, emit func([]byte)) bool {
	header, flags := fragHeader(p)
	if header == nil || emit == nil {
		return false
	}
	if len(p) <= mtu {
		emit(p)
		return true
	}
	h := len(header)
	if flags&fragDF != 0 || mtu < h+8 {
		return false
	}
	limit := mtu - h
	payload := p[h:]
	for pos := 0; pos < len(payload); {
		end := len(payload)
		f := flags + uint16(pos/8)
		if end-pos > limit {
			end = pos + (limit &^ 7)
			f |= fragMF
		}
		out := make([]byte, h+end-pos)
		copy(out, header)
		if f&fragOffset != 0 {
			fragOptions(out[20:h], true)
		}
		copy(out[h:], payload[pos:end])
		setFragHeader(out, f)
		emit(out)
		pos = end
	}
	return true
}

type fragKey struct {
	addrs [8]byte // IPv4 源地址和目的地址
	id    uint16
	proto byte
}

type fragGroup struct {
	expires         time.Time
	header, payload []byte
	seen            [1024]byte // 每位代表 8 个字节，尾片允许不足 8 字节。
	received, final int
	invalid         bool
}

// reassembler 由每个转发方向独占。按需分配，每组最多 65515 字节有效载荷。
type reassembler struct {
	groups map[fragKey]*fragGroup
}

func (r *reassembler) add(p []byte, now time.Time) []byte {
	header, flags := fragHeader(p)
	if header == nil {
		return nil
	}
	if flags&(fragMF|fragOffset) == 0 {
		return p
	}
	if fragChecksum(header) != 0 {
		return nil
	}
	key := fragKey{[8]byte(p[12:20]), binary.BigEndian.Uint16(p[4:]), p[9]}
	g := r.groups[key]
	if g == nil || !now.Before(g.expires) {
		if r.groups == nil {
			r.groups = make(map[fragKey]*fragGroup)
		}
		for k, old := range r.groups {
			if !now.Before(old.expires) {
				delete(r.groups, k)
			}
		}
		if len(r.groups) >= maxFragGroups {
			return nil
		}
		g = &fragGroup{expires: now.Add(fragLifetime)}
		r.groups[key] = g
	}
	if g.invalid {
		return nil
	}

	start := int(flags&fragOffset) * 8
	data := p[len(header):]
	end := start + len(data)
	if start == 0 {
		g.header = slices.Clone(header)
	}
	last := flags&fragMF == 0
	if (last && (g.final != 0 || end <= len(g.payload))) ||
		(!last && g.final != 0 && end >= g.final) ||
		len(g.header)+max(end, len(g.payload)) > 65535 {
		g.invalidate()
		return nil
	}
	for i := start / 8; i*8 < end; i++ {
		bit := byte(1 << (i % 8))
		if g.seen[i/8]&bit != 0 {
			g.invalidate()
			return nil
		}
		g.seen[i/8] |= bit
	}
	if last {
		g.final = end
	}
	if end > len(g.payload) {
		g.payload = slices.Grow(g.payload, end-len(g.payload))[:end]
	}
	copy(g.payload[start:end], data)
	g.received += len(data)
	if g.received != g.final || g.header == nil {
		return nil
	}
	delete(r.groups, key)
	out := append(g.header, g.payload...)
	setFragHeader(out, 0)
	return out
}

// 冲突后整组丢弃，保留原到期时间，避免后续同 ID 分片重新拼接。
func (g *fragGroup) invalidate() {
	g.header, g.payload = nil, nil
	g.invalid = true
}
