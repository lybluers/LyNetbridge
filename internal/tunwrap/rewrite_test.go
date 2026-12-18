package tunwrap

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

var (
	realPrefix = netip.MustParsePrefix("192.168.16.0/20")
	viewPrefix = netip.MustParsePrefix("10.20.32.0/20")
)

func rewriteTestSum(p []byte) uint16 {
	var sum uint32
	for i, b := range p {
		sum += uint32(b) << (8 - 8*(i%2))
	}
	for sum > 65535 {
		sum = sum&65535 + sum>>16
	}
	return ^uint16(sum)
}

func rewriteTestIP(b []byte) {
	b[10], b[11] = 0, 0
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	binary.BigEndian.PutUint16(b[10:], rewriteTestSum(b[:int(b[0]&15)*4]))
}

// 重新计算整个报文的校验和，用于独立核对增量更新。
func rewriteTestPacket(proto byte, reverse, alias bool, quote []byte) []byte {
	p := make([]byte, 24+37)
	p[0], p[8], p[9], p[20] = 0x46, 62, proto, 1
	host, peer := []byte{192, 168, 27, 19}, []byte{100, 96, 42, 1}
	if alias {
		host = []byte{10, 20, 43, 19}
	}
	if reverse {
		host, peer = peer, host
	}
	copy(p[12:], host)
	copy(p[16:], peer)
	for i := 24; i < len(p); i++ {
		p[i] = byte(i)
	}
	b := p[24:]
	switch proto {
	case 6, 17:
		check := 16
		if proto == 17 {
			check = 6
			binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
		} else {
			b[12] = 0x50
		}
		b[check], b[check+1] = 0, 0
		pseudo := append(bytes.Clone(p[12:20]), 0, proto, 0, byte(len(b)))
		c := rewriteTestSum(append(pseudo, b...))
		if proto == 17 && c == 0 {
			c = 0xffff
		}
		binary.BigEndian.PutUint16(b[check:], c)
	case 1:
		b[0], b[1], b[2], b[3] = 8, 0, 0, 0
		if quote != nil {
			p = append(p[:32], quote...)
			b = p[24:]
			b[0], b[1] = 3, 4
		}
		binary.BigEndian.PutUint16(b[2:], rewriteTestSum(b))
	}
	rewriteTestIP(p)
	return p
}

func TestRewritePrefixBothWays(t *testing.T) {
	for _, proto := range []byte{1, 6, 17, 47, 50} {
		for _, source := range []bool{true, false} {
			p := rewriteTestPacket(proto, !source, false, nil)
			original := bytes.Clone(p)
			want := rewriteTestPacket(proto, !source, true, nil)
			if !rewritePrefix(p, source, realPrefix, viewPrefix) || !bytes.Equal(p, want) {
				t.Fatalf("proto %d source %t: got %x want %x", proto, source, p, want)
			}
			if !rewritePrefix(p, source, viewPrefix, realPrefix) || !bytes.Equal(p, original) {
				t.Fatalf("proto %d failed to restore original address", proto)
			}
		}
	}
}

func TestRewriteUDPZero(t *testing.T) {
	p := rewriteTestPacket(17, false, false, nil)
	p[30], p[31] = 0, 0
	if !rewritePrefix(p, true, realPrefix, viewPrefix) || p[30] != 0 || p[31] != 0 {
		t.Fatal("disabled UDP checksum changed")
	}
	p = rewriteTestPacket(17, false, false, nil)
	q := rewriteTestPacket(17, false, true, nil)
	old := uint32(binary.BigEndian.Uint16(p[30:])) + uint32(^binary.BigEndian.Uint16(q[30:]))
	binary.BigEndian.PutUint16(p[30:], uint16(old>>16+old&0xffff))
	if !rewritePrefix(p, true, realPrefix, viewPrefix) || binary.BigEndian.Uint16(p[30:]) != 0xffff {
		t.Fatal("computed zero must be encoded as 0xffff for UDP")
	}
}

func TestRewriteQuotedError(t *testing.T) {
	for _, proto := range []byte{1, 6, 17, 47} {
		for _, source := range []bool{true, false} {
			q := rewriteTestPacket(proto, source, false, nil)
			wantQ := rewriteTestPacket(proto, source, true, nil)
			for _, length := range []int{32, len(q)} {
				p := rewriteTestPacket(1, !source, false, q[:length])
				want := rewriteTestPacket(1, !source, true, wantQ[:length])
				if !rewritePrefix(p, source, realPrefix, viewPrefix) || !bytes.Equal(p, want) {
					t.Fatalf("proto %d source %t length %d: got %x want %x", proto, source, length, p, want)
				}
			}
		}
	}
}

func TestRewriteFragments(t *testing.T) {
	split := func(p []byte, offset int) []byte {
		out := append(bytes.Clone(p[:24]), p[24+offset:min(32+offset, len(p))]...)
		out[7] = byte(offset / 8)
		if offset+8 < len(p)-24 {
			out[6] = 0x20
		}
		rewriteTestIP(out)
		return out
	}
	for _, proto := range []byte{1, 6, 17, 47} {
		p := rewriteTestPacket(proto, false, false, nil)
		want := rewriteTestPacket(proto, false, true, nil)
		for i := 0; i < len(p)-24; i += 8 {
			frag := split(p, i)
			if !rewritePrefix(frag, true, realPrefix, viewPrefix) || !bytes.Equal(frag, split(want, i)) {
				t.Fatalf("proto %d fragment offset %d", proto, i)
			}
		}
	}
}

func TestRewriteFragmentedError(t *testing.T) {
	// 差错包由网关发出，因此引用的目标与外层源 IP 不同，但同属共享前缀。
	makeError := func(alias bool) []byte {
		q := rewriteTestPacket(6, true, alias, nil)
		p := rewriteTestPacket(1, false, alias, q)
		p[15] = 1
		rewriteTestIP(p)
		return p
	}
	p, want := makeError(false), makeError(true)
	for i := 0; i < 2; i++ {
		part := func(b []byte) []byte {
			if i == 0 {
				b = bytes.Clone(b[:24+56])
				b[6] = 0x20
			} else {
				b = append(bytes.Clone(b[:24]), b[24+56:]...)
				b[7] = 7
			}
			rewriteTestIP(b)
			return b
		}
		got := part(p)
		if !rewritePrefix(got, true, realPrefix, viewPrefix) || !bytes.Equal(got, part(want)) {
			t.Fatalf("error fragment %d changed incorrectly", i)
		}
	}
}

func TestRewriteInvalid(t *testing.T) {
	p := rewriteTestPacket(6, false, false, nil)
	bad := func(change func([]byte)) []byte {
		b := bytes.Clone(p)
		change(b)
		return b
	}
	short := func(proto byte, length int) []byte {
		b := rewriteTestPacket(proto, false, false, nil)[:24+length]
		rewriteTestIP(b)
		return b
	}
	for _, b := range [][]byte{nil, p[:19], p[:32],
		short(6, 19), short(17, 7), short(17, 9), short(1, 7),
		bad(func(b []byte) { b[0] = 0x44 }),
		bad(func(b []byte) { b[0] = 0x66 }),
		bad(func(b []byte) { b[6] = 0x20 }),
		bad(func(b []byte) { b[20] = 131 }),
		bad(func(b []byte) { b[36] = 0x20 }),
		rewriteTestPacket(1, false, false, p[:15]),
		rewriteTestPacket(1, false, false, p), // 引用地址方向错误。
		rewriteTestPacket(1, false, false, rewriteTestPacket(17, true, false, nil)[:30]),
	} {
		before := bytes.Clone(b)
		if rewritePrefix(b, true, realPrefix, viewPrefix) || !bytes.Equal(b, before) {
			t.Fatalf("bad packet accepted or modified: %x", b)
		}
	}
	before := bytes.Clone(p)
	if rewritePrefix(p, false, realPrefix, viewPrefix) ||
		rewritePrefix(p, true, realPrefix, netip.MustParsePrefix("10.0.0.0/8")) ||
		rewritePrefix(p, true, realPrefix, netip.MustParsePrefix("::/20")) ||
		rewritePrefix(p, true, netip.Prefix{}, netip.Prefix{}) || !bytes.Equal(p, before) {
		t.Fatal("invalid prefixes or mismatched address")
	}
}
