package server

import (
	"crypto/tls"
	"net"
	"testing"
	"time"
)

func TestTLSAndRejectLegacyUDP(t *testing.T) {
	s, err := Open(t.TempDir(), "pass", newTestLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Listen(0); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	addr := s.UDPAddr()
	c, err := tls.Dial("tcp4", addr.String(), &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, NextProtos: []string{"netbridge/2"}})
	if err != nil {
		t.Error(err)
	} else {
		c.Close()
	}
	udp, err := net.DialUDP("udp4", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	b := []byte(`{"t":"join","net":"x","fp":"aaaaaaaaaaaaaaaa","seq":1,"token":"legacy"}`)
	udp.Write(append([]byte{'N', 'B', 1, 1, 0, byte(len(b))}, b...))
	udp.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := udp.Read(make([]byte, 2048)); err == nil {
		t.Error("legacy UDP JOIN still accepted")
	}
}

func TestDualPort(t *testing.T) {
	// Windows 可能将仅限 TCP 的保留端口分给 UDP。自动模式需要两个协议都可绑定。
	for i := 0; i < 5; i++ {
		s, err := Open(t.TempDir(), "pass", newTestLogger())
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Listen(0); err != nil {
			t.Fatal(err)
		}
		port := s.UDPAddr().Port
		if port == 0 || s.tcp.Addr().(*net.TCPAddr).Port != port {
			t.Fatal("TCP/UDP port mismatch")
		}
		second, err := Open(t.TempDir(), "pass", newTestLogger())
		if err != nil {
			t.Fatal(err)
		}
		if err = second.Listen(port); err == nil {
			second.Close()
			t.Fatal("occupied explicit port silently changed")
		}
		s.Close()
	}
}
