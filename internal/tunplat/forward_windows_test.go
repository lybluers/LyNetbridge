package tunplat

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestScopedReplies(t *testing.T) {
	lan := LAN{Prefix: netip.MustParsePrefix("192.168.81.0/24"), Address: netip.MustParseAddr("192.168.81.9"), Index: 20}
	filter := replyFilter([]LAN{lan}, portRange{41000, 32}, portRange{53000, 128})
	for _, want := range []string{"inbound", "!loopback", "ifIdx == 20", "ip.DstAddr == 192.168.81.9", "ip.SrcAddr >= 192.168.81.0", "ip.SrcAddr <= 192.168.81.255", "tcp.DstPort >= 41000", "tcp.DstPort <= 41031", "udp.DstPort >= 53000", "udp.DstPort <= 53127"} {
		if !strings.Contains(filter, want) {
			t.Fatalf("missing %q in %q", want, filter)
		}
	}
}

func TestForgetPartialDatagram(t *testing.T) {
	n := newNAT(portRange{51000, 2}, portRange{52000, 2})
	w := windowsForwarder{nat: n}
	now := time.Now()
	for _, i := range []byte{10, 11} {
		p := testFragPacket(4000)
		p[15] = i
		var first []byte
		fragmentIPv4(p, 1380, func(b []byte) {
			if first == nil {
				first = b
			}
		})
		w.fragments.add(first, now)
	}
	if len(w.fragments.groups) != 2 {
		t.Fatal("missing fragments")
	}
	w.forget(netip.MustParseAddr("100.96.0.10"))
	if len(w.fragments.groups) != 1 {
		t.Fatal("old fragments persisted or unrelated packets lost")
	}
}
