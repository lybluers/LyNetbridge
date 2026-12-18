package tunwrap

import (
	"golang.zx2c4.com/wireguard/tun"
	"net/netip"
	"testing"
)

type sink struct {
	tun.Device
	seen []byte
}

func (s *sink) Write(bufs [][]byte, off int) (int, error) {
	for _, b := range bufs {
		s.seen = append(s.seen, b[off+9])
	}
	return len(bufs), nil
}
func TestForwardOnlySharedIPv4(t *testing.T) {
	out := &sink{}
	w := New(out, netip.MustParseAddr("100.96.42.1"))
	w.SetSubnets([]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")})
	for _, ip := range []string{"100.96.42.1", "192.168.1.8", "192.168.1.255", "10.1.2.3", "8.8.8.8"} {
		for _, proto := range []byte{1, 6, 17, 47} {
			p := make([]byte, 24)
			p[4] = 0x45
			p[13] = proto
			copy(p[16:], []byte{100, 96, 42, 2})
			copy(p[20:], netip.MustParseAddr(ip).AsSlice())
			if _, err := w.Write([][]byte{p}, 4); err != nil {
				t.Fatal(err)
			}
		}
	}
	if string(out.seen) != "\x01\x06\x11\x2f\x01\x06\x11\x2f" {
		t.Fatal(out.seen)
	}
}

func TestIPv4OptionsAndSourceRestrictions(t *testing.T) {
	w := New(nil, netip.MustParseAddr("100.96.42.1"))
	w.SetSubnets([]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")})
	p := make([]byte, 28)
	p[0] = 0x47
	copy(p[12:], []byte{100, 96, 42, 2, 192, 168, 1, 5})
	p[20] = 1
	if !w.allow(p) {
		t.Error("NOP IPv4 option should be forwarded")
	}
	for _, opt := range []byte{131, 137} {
		p[20] = opt
		p[21] = 7
		if w.allow(p) {
			t.Error("source routing option accepted")
		}
	}
	p[0] = 0x45
	copy(p[12:], []byte{192, 168, 5, 8})
	if w.allow(p) {
		t.Error("forwarded LAN source to another LAN")
	}
}

func TestNestedBroadcast(t *testing.T) {
	p := policy{subnets: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("192.168.4.0/24")}}
	if p.shared(netip.MustParseAddr("192.168.4.255")) || p.shared(netip.MustParseAddr("192.168.4.0")) || !p.shared(netip.MustParseAddr("192.168.4.1")) {
		t.Fatal("nested broadcast policy")
	}
}
