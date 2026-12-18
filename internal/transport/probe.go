package transport

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"net"
	"net/netip"
	"time"
)

// 先交换带随机数的签名探测包，确认双向可达后切换路径，避免探测期间中断中继。
type check struct {
	addr  netip.AddrPort
	nonce [16]byte
	token string
	seen  time.Time
}

func signed(token string, p []byte) []byte {
	mac := hmac.New(sha256.New, []byte("netbridge/path/"+token))
	mac.Write(p)
	return mac.Sum(p)
}
func (t *Transport) Check(fp FP, addr *net.UDPAddr, token string) {
	c := t.currentSocket()
	if c == nil || addr == nil || token == "" {
		return
	}
	t.mu.Lock()
	ch := t.checks[fp]
	if ch.addr != addr.AddrPort() || ch.token != token {
		ch = check{addr: addr.AddrPort(), token: token}
	}
	rand.Read(ch.nonce[:])
	t.checks[fp] = ch
	t.mu.Unlock()
	p := append([]byte{'N', 'B', 2, 3}, fp[:]...)
	p = append(p, t.myFP[:]...)
	c.WriteToUDP(signed(token, append(p, ch.nonce[:]...)), addr)
}
func (t *Transport) Reachable(fp FP, addr *net.UDPAddr) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	ch := t.checks[fp]
	return addr != nil && ch.addr == addr.AddrPort() && time.Since(ch.seen) < 9*time.Second
}
func (t *Transport) Forget(fp FP) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.checks, fp)
	delete(t.eps, "p:"+fp.Hex())
}
func (t *Transport) punch(p []byte, src *net.UDPAddr) {
	if len(p) != 68 || FP(p[4:12]) != t.myFP {
		return
	}
	fp := FP(p[12:20])
	t.mu.Lock()
	ch, ok := t.checks[fp]
	if !ok || !hmac.Equal(p[36:], signed(ch.token, p[:36:36])[36:]) {
		t.mu.Unlock()
		return
	}
	if p[3] == 4 {
		a := src.AddrPort()
		if a.Addr().Unmap() == ch.addr.Addr().Unmap() && a.Port() == ch.addr.Port() && ch.nonce == [16]byte(p[20:36]) {
			ch.seen = time.Now()
			t.checks[fp] = ch
		}
		t.mu.Unlock()
		return
	}
	t.mu.Unlock()
	if c := t.currentSocket(); c != nil {
		q := append([]byte{'N', 'B', 2, 4}, fp[:]...)
		q = append(q, t.myFP[:]...)
		c.WriteToUDP(signed(ch.token, append(q, p[20:36]...)), src)
	}
}
