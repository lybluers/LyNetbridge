package transport

import (
	"net"
	"testing"
	"time"
)

func TestProbeNeedsAuthenticatedResponse(t *testing.T) {
	a, b := New([]byte("aaaaaaaa")), New([]byte("bbbbbbbb"))
	_, _, err := a.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	_, port, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}
	b.Check(a.myFP, &net.UDPAddr{IP: dst.IP, Port: int(a.LocalPort())}, "other")
	a.Check(b.myFP, dst, "one")
	time.Sleep(80 * time.Millisecond)
	if a.Reachable(b.myFP, dst) {
		t.Fatal("unauthenticated endpoint")
	}
	b.Check(a.myFP, &net.UDPAddr{IP: dst.IP, Port: int(a.LocalPort())}, "one")
	a.Check(b.myFP, dst, "one")
	for end := time.Now().Add(time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if a.Reachable(b.myFP, dst) {
			return
		}
	}
	t.Fatal("valid endpoint not found")
}

func TestRelayRequiresConfiguredPeer(t *testing.T) {
	a, b := New([]byte("aaaaaaaa")), New([]byte("bbbbbbbb"))
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8756}
	a.serverAddr = addr
	pkt := make([]byte, relayHeaderLen+32)
	copy(pkt, magic[:])
	pkt[3] = msgRelay
	copy(pkt[4:], a.myFP[:])
	copy(pkt[12:], b.myFP[:])
	a.dispatch(pkt, addr)
	if len(a.eps) != 0 || len(a.pending) != 0 {
		t.Fatal("created endpoint for unknown relay sender")
	}
	_, err := a.ParseEndpoint("relay:" + b.myFP.Hex())
	if err != nil {
		t.Fatal(err)
	}
	a.dispatch(pkt, addr)
	if len(a.pending) != 1 {
		t.Fatal("did not deliver known relay sender")
	}
	a.Forget(b.myFP)
	a.dispatch(pkt, addr)
	if len(a.eps) != 0 || len(a.pending) != 1 {
		t.Fatal("recreated endpoint for removed peer")
	}
}
