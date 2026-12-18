package tunwrap

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestIdenticalLANs(t *testing.T) {
	a, b, c := netip.MustParseAddr("100.96.42.1"), netip.MustParseAddr("100.96.42.2"), netip.MustParseAddr("100.96.42.3")
	shared := netip.MustParsePrefix("192.168.1.0/24")
	left, right := netip.MustParsePrefix("172.30.1.0/24"), netip.MustParsePrefix("172.30.2.0/24")
	wa := New(nil, a)
	wb := New(nil, b)
	wa.SetPeers([]Peer{{b, []Route{{shared, left}}}, {c, []Route{{shared, right}}}})
	wb.SetPeers([]Peer{{a, nil}})
	wb.SetSubnets([]netip.Prefix{shared})
	const host = "192.168.1.100"
	for _, target := range []struct {
		view string
		vip  netip.Addr
	}{{"172.30.1.100", b}, {"172.30.2.100", c}} {
		p := ipPacket(a.String(), target.view, 1)
		p[20] = 8
		wire := wa.outbound(append(make([]byte, 0, 1500), p...))
		if len(wire) <= len(p) || addr4(wire[16:]) != target.vip {
			t.Fatal("wrong destination", wire)
		}
		q := wb.inbound(bytes.Clone(wire))
		if target.vip == b && (len(q) != len(p) || addr4(q[16:]).String() != host || addr4(q[12:]) != a) {
			t.Fatal("failed translation", q)
		}
		if target.vip == c && q != nil {
			t.Fatal("not for us")
		}
		device := New(nil, target.vip)
		device.SetPeers([]Peer{{a, nil}})
		device.SetSubnets([]netip.Prefix{shared})
		resp := ipPacket(host, a.String(), 1)
		response := device.outbound(append(make([]byte, 0, 1500), resp...))
		if len(response) <= len(resp) || addr4(response[12:]) != target.vip {
			t.Fatal("missing source identity")
		}
		got := wa.inbound(bytes.Clone(response))
		if len(got) != len(resp) || addr4(got[12:]).String() != target.view || addr4(got[16:]) != a {
			t.Fatal("incorrect return source", got)
		}
		wa.SetSubnets(nil)
		device.SetSubnets(nil)
		if device.inbound(wire) != nil {
			t.Fatal("forwarded after unshare")
		}
	}
}
func TestRejectSpoofedEnvelope(t *testing.T) {
	a, b := netip.MustParseAddr("100.96.42.1"), netip.MustParseAddr("100.96.42.2")
	shared := netip.MustParsePrefix("192.168.1.0/24")
	x, y := New(nil, a), New(nil, b)
	x.SetPeers([]Peer{{b, []Route{{shared, shared}}}})
	y.SetPeers([]Peer{{a, nil}})
	y.SetSubnets([]netip.Prefix{shared})
	p := ipPacket(a.String(), "192.168.1.7", 1)
	p[20] = 8
	wire := x.outbound(append(make([]byte, 0, 1500), p...))
	if len(wire) <= len(p) {
		t.Fatal("missing envelope")
	}
	for _, idx := range []int{15, 19, 20, 23, len(wire) - len(p) + 15, len(wire) - len(p) + 17} {
		bad := bytes.Clone(wire)
		bad[idx] ^= 1
		if y.inbound(bad) != nil {
			t.Fatal("accepted altered identity, LAN or marker", idx)
		}
	}
	for i := 20; i < len(wire); i++ {
		bad := bytes.Clone(wire[:i])
		binary.BigEndian.PutUint16(bad[2:], uint16(i))
		if y.inbound(bad) != nil {
			t.Fatal("short envelope", i)
		}
	}
	if y.inbound(p) != nil {
		t.Fatal("unencapsulated LAN on mapped peer")
	}
	if y.inbound(wire) == nil {
		t.Fatal("valid frame rejected")
	}
}
