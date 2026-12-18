package tunplat

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

var testHost = netip.MustParseAddr("192.168.5.1")

func sample(proto byte, peer byte) []byte {
	p := make([]byte, 49)
	p[0], p[8], p[9] = 0x45, 64, proto
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	copy(p[12:], []byte{100, 96, 42, peer, 192, 168, 5, 22})
	copy(p[20:], []byte{0x77, 0x88, 0x00, 0x50})
	switch proto {
	case 1:
		copy(p[20:], []byte{8, 0, 0, 0, 19, 18, 0, 3})
	case 6:
		p[32], p[33] = 0x50, 0x02
	case 17:
		p[25] = 29
	}
	setChecksums(p)
	return p
}

func response(p []byte) []byte {
	q := bytes.Clone(p)
	copy(q[12:], p[16:20])
	copy(q[16:], p[12:16])
	if p[9] == 1 {
		q[20] = 0
	} else if p[9] == 6 || p[9] == 17 {
		copy(q[20:], p[22:24])
		copy(q[22:], p[20:22])
	}
	setChecksums(q)
	return q
}

func TestTranslate(t *testing.T) {
	for _, proto := range []byte{1, 6, 17, 47} {
		n := newNAT(portRange{52000, 2}, portRange{56000, 2})
		now := time.Now()
		var pending [][]byte
		for _, peer := range []byte{10, 11} {
			p := sample(proto, peer)
			if proto == 47 && peer == 11 {
				if n.out(p, testHost, now) {
					t.Fatal("ambiguous portless session")
				}
				break
			}
			if !n.out(p, testHost, now) || !bytes.Equal(p[12:16], testHost.AsSlice()) || p[8] != 63 {
				t.Fatal("translate", proto)
			}
			pending = append(pending, response(p))
		}
		for i, q := range pending {
			bad := bytes.Clone(q)
			bad[15]++
			if n.in(bad, now) {
				t.Fatal("wrong device", proto)
			}
			if proto == 1 {
				bad = bytes.Clone(q)
				bad[27]++
				if n.in(bad, now) {
					t.Fatal("unrelated ping")
				}
			}
			wanted := response(sample(proto, byte(i+10)))
			wanted[8] = 62
			setChecksums(wanted)
			if !n.in(q, now) || !bytes.Equal(q, wanted) {
				t.Fatalf("reverse %d %x vs %x", proto, q, wanted)
			}
		}
	}
}

func TestNATExpiry(t *testing.T) {
	n := newNAT(portRange{52000, 1}, portRange{56000, 1})
	now := time.Now()
	p := sample(17, 10)
	if !n.out(p, testHost, now) || n.out(sample(17, 11), testHost, now) {
		t.Fatal("not respecting reservation")
	}
	if n.in(response(p), now.Add(time.Hour)) || !n.out(sample(17, 11), testHost, now.Add(time.Hour)) {
		t.Fatal("expiry failed")
	}
	for _, offset := range []int{0, 3, 8, 25} {
		p = sample(17, 10)
		p[offset] = 0
		if n.out(p, testHost, now) {
			t.Fatal("invalid datagram", offset)
		}
	}
}

func TestNATQuotedError(t *testing.T) {
	n := newNAT(portRange{52000, 1}, portRange{56000, 1})
	now := time.Now()
	for _, proto := range []byte{1, 6, 17} {
		p := sample(proto, 10)
		if !n.out(p, testHost, now) {
			t.Fatal("failed to send")
		}
		q := make([]byte, 56)
		copy(q, response(p)[:20])
		q[3] = 56
		q[9] = 1
		q[20] = 3
		q[21] = 3
		copy(q[28:], p[:28])
		setChecksums(q)
		bad := bytes.Clone(q)
		bad[47]++
		if n.in(bad, now) {
			t.Fatal("wrong quoted device")
		}
		orig := sample(proto, 10)
		orig[8]--
		setChecksums(orig)
		if !n.in(q, now) || !bytes.Equal(q[16:20], orig[12:16]) || !bytes.Equal(q[28:], orig[:28]) {
			t.Fatalf("failed restoring ICMP %d %x", proto, q)
		}
	}
}

func TestVIPReuse(t *testing.T) {
	n := newNAT(portRange{51000, 2}, portRange{52000, 2})
	now := time.Now()
	old := sample(17, 10)
	vip := srcIP(old)
	if !n.out(old, testHost, now) {
		t.Fatal("first client")
	}
	n.forget(vip, now)
	cur := sample(17, 10)
	if !n.out(cur, testHost, now) || n.in(response(old), now) || !n.in(response(cur), now) {
		t.Fatal("delayed reply crossed membership change")
	}
	if !n.in(response(cur), now.Add(time.Minute)) || len(n.reverse) != 1 {
		t.Fatal("stale port not reclaimed")
	}
}

func TestPathMTUFeedback(t *testing.T) {
	p := append(sample(17, 10), make([]byte, 1400)...)
	be.PutUint16(p[2:], uint16(len(p)))
	be.PutUint16(p[24:], uint16(len(p)-20))
	if mtuFeedback(p, 1380, testHost) != nil {
		t.Fatal("fragmentable packet")
	}
	p[6] = 0x40
	setChecksums(p)
	q := mtuFeedback(p, 1380, testHost)
	if len(q) != 56 || be.Uint16(q[26:]) != 1380 || srcIP(q) != testHost || dstIP(q) != srcIP(p) || !bytes.Equal(q[28:], p[:28]) || internetChecksum(q[20:], 0) != 0 || internetChecksum(q[:20], 0) != 0 {
		t.Fatal("bad MTU feedback")
	}
	if mtuFeedback(p, 1500, testHost) != nil {
		t.Fatal("not oversized")
	}
	p[9] = 1
	p[20] = 3
	if mtuFeedback(p, 1380, testHost) != nil {
		t.Fatal("ICMP loop")
	}
}
