package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"netbridge/internal/identity"
	"netbridge/internal/rendezvous"
	"netbridge/internal/transport"
)

func TestJoinAndRelay(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, "right", newTestLogger())
	if err != nil {
		t.Fatal(err)
	}
	s.AllowCreate()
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
	node := func(name string) rendezvous.Message {
		priv, _ := identity.GeneratePrivateKey()
		pub, _ := identity.PublicKeyFromPrivateKey(priv)
		return rendezvous.Message{Name: name, FP: identity.Fingerprint(pub), Pub: identity.EncodeKey(pub)}
	}
	ma, mb := node("A"), node("B")
	if _, _, err := rendezvous.Dial(addr, pin, rendezvous.DeriveToken(pin, "bad"), ma); err == nil || !strings.Contains(err.Error(), "口令错误") {
		t.Fatal("bad password was not rejected", err)
	}
	join := func(token string, m rendezvous.Message) (*net.UDPConn, *rendezvous.Client) {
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
		// 在第一份证明到达前重发一次探测，旧挑战必须仍然可用。
		if _, err = udp.Write(transport.Probe(u.Ticket)); err != nil {
			t.Fatal(err)
		}
		retry := make([]byte, 80)
		if n2, err := udp.Read(retry); err != nil || !bytes.Equal(retry[:n2], buf[:n]) {
			t.Fatal("retransmitted probe invalidated the first challenge", err)
		}
		if v, err := c.Sync(nil, buf[4:n]); err != nil || !v.Ready {
			t.Fatal("first proof not accepted", err)
		}
		return udp, c
	}
	a, c := join(token, ma)
	b, _ := join(token, mb)
	if _, err := c.Invite(); err == nil {
		t.Fatal("legacy network unexpectedly issued an invite")
	}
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

	// 同一套设备身份可出现在另一个网络，不能挤掉旧连接或接收旧网络流量。
	created, err := rendezvous.Network(addr, pin, rendezvous.NetworkRequest{Action: rendezvous.CreateNetwork})
	if err != nil {
		t.Fatal(err)
	}
	forged := created.Token[:68] + strings.Repeat("0", 64)
	if _, _, err := rendezvous.Dial(addr, pin, forged, ma); err == nil {
		t.Fatal("accepted a forged network token")
	}
	otherA, owner := join(created.Token, ma)
	prefix := []string{"192.168.99.0/24"}
	if u, err := owner.Sync(prefix, nil); err != nil || len(u.Members) != 1 {
		t.Fatal("other members visible", err)
	}
	otherA.Write(pkt)
	b.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := b.Read(buf); err == nil {
		t.Fatal("cross-network relay")
	}
	if u, err := c.Sync(nil, nil); err != nil || len(u.Members) != 2 || len(u.Members[0].Subnets)+len(u.Members[1].Subnets) != 0 {
		t.Fatal("cross-network subnet or session replacement", err)
	}
	one, err := owner.Invite()
	if err != nil {
		t.Fatal(err)
	}
	two, err := owner.Invite()
	if err != nil || !owner.InvitePending() {
		t.Fatal("no pending invite", err)
	}
	dump, _ := json.Marshal(s.Stats())
	if bytes.Contains(dump, []byte(two.Code)) || bytes.Contains(dump, []byte(created.Token)) {
		t.Fatal("stats leaked credentials")
	}
	redeem := func(code string) (rendezvous.NetworkReply, error) {
		return rendezvous.Network(addr, pin, rendezvous.NetworkRequest{Action: rendezvous.RedeemInvite, Code: code})
	}
	if _, err := redeem(one.Code); err == nil {
		t.Fatal("replaced invite accepted")
	}
	result := make(chan bool, 2)
	for range 2 {
		go func() {
			r, err := redeem(two.Code)
			result <- err == nil && r.Token == created.Token
		}()
	}
	if <-result == <-result {
		t.Fatal("expected exactly one successful redemption")
	}
	if u, err := owner.Sync(prefix, nil); err != nil || owner.InvitePending() || len(u.Members) != 1 || len(u.Members[0].Subnets) != 1 {
		t.Fatal("invitation did not preserve subnets or clear pending flag", err)
	}
	otherB, _ := join(created.Token, mb)
	otherA.Write(pkt)
	otherB.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := otherB.Read(buf); err != nil || !bytes.Equal(buf[:n], pkt) {
		t.Fatal("independent relay failed", err)
	}
	a.Write(pkt)
	b.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := b.Read(buf); err != nil || !bytes.Equal(buf[:n], pkt) {
		t.Fatal("legacy relay lost", err)
	}
}

func TestInvitationExpiryAndRestart(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, "original", newTestLogger())
	if err != nil {
		t.Fatal(err)
	}
	s.AllowCreate()
	now := time.Now()
	created, _ := s.network(nil, &rendezvous.NetworkRequest{Action: rendezvous.CreateNetwork}, now)
	id, ok := s.networkID(created.Token)
	if !ok {
		t.Fatal("invalid credential")
	}
	m := &member{key: memberKey{id, "device"}, last: now}
	m.endpoint = netip.MustParseAddrPort("127.0.0.1:2345")
	s.members[m.key] = m
	issue := &rendezvous.NetworkRequest{Action: rendezvous.InviteDevice}
	if _, msg := s.network(nil, issue, now); msg == "" {
		t.Fatal("invitation without authenticated session")
	}
	r, msg := s.network(m, issue, now)
	if msg != "" {
		t.Fatal(msg)
	}
	use := &rendezvous.NetworkRequest{Action: rendezvous.RedeemInvite, Code: r.Code}
	if _, msg = s.network(nil, use, now.Add(rendezvous.InviteTTL)); msg != rendezvous.InvalidInvite {
		t.Fatal("expired code accepted")
	}
	r, _ = s.network(m, issue, now)
	use.Code = r.Code
	s, err = Open(dir, "", newTestLogger())
	if err != nil {
		t.Fatal(err)
	}
	s.AllowCreate()
	if _, ok = s.networkID(created.Token); !ok {
		t.Fatal("lost permanent network after restart")
	}
	if _, msg = s.network(nil, use, now); msg != rendezvous.InvalidInvite {
		t.Fatal("pending invitation survived restart")
	}
}
