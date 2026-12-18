package server

import (
	"bytes"
	"errors"
	"net"
	"netbridge/internal/identity"
	"netbridge/internal/rendezvous"
	"netbridge/internal/transport"
	"strings"
	"testing"
	"time"
)

func TestJoinAndRelay(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, "right", newTestLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Listen(0); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	addr := s.UDPAddr().String()
	pin := s.Pin()
	if len(pin) != 64 {
		t.Fatal(pin)
	}
	again, err := Open(dir, "", newTestLogger())
	if err != nil || again.Pin() != pin {
		t.Fatal("server identity lost", err)
	}
	var unknown *rendezvous.TrustError
	if _, _, err := rendezvous.Dial(addr, "", "", rendezvous.Message{}); !errors.As(err, &unknown) || unknown.Pin != pin {
		t.Fatal("should ask for trust", err)
	}
	if _, _, err := rendezvous.Dial(addr, strings.Repeat("0", 64), "", rendezvous.Message{}); err == nil || !strings.Contains(err.Error(), "指纹变更") {
		t.Fatal("pin mismatch", err)
	}
	token := rendezvous.DeriveToken(pin, "right")
	join := func(name string) (*net.UDPConn, rendezvous.Message, *rendezvous.Client) {
		priv, _ := identity.GeneratePrivateKey()
		pub, _ := identity.PublicKeyFromPrivateKey(priv)
		m := rendezvous.Message{Name: name, FP: identity.Fingerprint(pub), Pub: identity.EncodeKey(pub)}
		if _, _, err := rendezvous.Dial(addr, pin, rendezvous.DeriveToken(pin, "bad"), m); err == nil || !strings.Contains(err.Error(), "口令错误") {
			t.Fatal("bad password was not rejected", err)
		}
		c, u, err := rendezvous.Dial(addr, pin, token, m)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		udp, err := net.DialUDP("udp4", nil, s.UDPAddr())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { udp.Close() })
		if _, err = udp.Write(transport.Probe(u.Ticket)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 80)
		udp.SetReadDeadline(time.Now().Add(time.Second))
		n, err := udp.Read(buf)
		if err != nil || n != 36 {
			t.Fatal(n, err)
		}
		if _, err = c.Sync(nil, buf[4:n]); err != nil {
			t.Fatal(err)
		}
		return udp, m, c
	}
	a, ma, c := join("A")
	b, mb, _ := join("B")
	u, err := c.Sync(nil, nil)
	if err != nil || len(u.Members) != 2 || u.Members[0].VirtualIP == u.Members[1].VirtualIP {
		t.Fatal(u, err)
	}
	src, _ := transport.FPFromHex(ma.FP)
	dst, _ := transport.FPFromHex(mb.FP)
	pkt := append([]byte{'N', 'B', 2, 2}, dst[:]...)
	pkt = append(pkt, src[:]...)
	pkt = append(pkt, bytes.Repeat([]byte{1}, 64)...)
	rogue, err := net.DialUDP("udp4", nil, s.UDPAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer rogue.Close()
	buf := make([]byte, 256)
	rogue.Write(pkt)
	b.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if _, err = b.Read(buf); err == nil {
		t.Fatal("unregistered relay source accepted")
	}
	a.Write(pkt)
	b.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := b.Read(buf); err != nil || !bytes.Equal(buf[:n], pkt) {
		t.Fatal("relay failed", err)
	}
}
