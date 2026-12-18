package engine

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"

	"netbridge/internal/config"
	rv "netbridge/internal/rendezvous"
)

func TestConnectionProblems(t *testing.T) {
	const endpoint = "192.0.2.1:8756"
	// Reproduce dial tcp4 ...: i/o timeout without contacting a real host.
	timeout := &net.OpError{Op: "dial", Net: "tcp4", Addr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 8756}, Err: os.ErrDeadlineExceeded}
	for _, tc := range []struct {
		stage string
		cause error
		code  string
		want  []string
	}{
		{rv.StageTCP, timeout, "tcp_timeout", []string{"超时", "192.0.2.1", "TCP 8756", "口令", "防火墙"}},
		{rv.StageTCP, syscall.ECONNREFUSED, "tcp_refused", []string{"拒绝", "TCP 8756", "启动"}},
		{rv.StageTCP, syscall.ENETUNREACH, "unreachable", []string{"网络", "本机"}},
		{rv.StageTCP, &net.DNSError{IsTimeout: true, Name: "example.invalid", Err: "timeout"}, "dns", []string{"域名", "DNS"}},
		{rv.StageTLS, os.ErrDeadlineExceeded, "tls_timeout", []string{"超时", "加密"}},
		{rv.StageTLS, errors.New("tls: first record does not look like a TLS handshake"), "tls", []string{"加密", "端口"}},
		{rv.StageProtocol, errors.New("protocol"), "protocol", []string{"版本"}},
		{rv.StagePinChanged, errors.New("pin changed"), "pin_changed", []string{"指纹", "核对"}},
		{rv.StageCertificateTime, errors.New("expired"), "certificate_time", []string{"时间"}},
		{rv.StageRegister, os.ErrDeadlineExceeded, "register", []string{"服务器", "加入"}},
		{rv.StageRejected, errors.New("网络口令错误，请检查后重试"), "password", []string{"口令错误", "大小写"}},
	} {
		t.Run(tc.code, func(t *testing.T) {
			raw := &rv.ConnectionError{Stage: tc.stage, Err: tc.cause}
			err := connectionProblem(endpoint, fmt.Errorf("wrapper: %w", raw))
			got := Describe(err)
			if got.Code != tc.code || !errors.Is(err, tc.cause) {
				t.Fatal("lost stage or cause", got)
			}
			for _, word := range tc.want {
				if !strings.Contains(got.Error, word) {
					t.Fatal("missing", word, got)
				}
			}
			for _, word := range []string{"wrapper:", "dial tcp", "i/o timeout", "first record", "wsarecv"} {
				if strings.Contains(got.Error, word) {
					t.Fatal("raw error in main message", got)
				}
			}
			if tc.code == "tcp_timeout" && (!strings.Contains(got.Detail, "i/o timeout") || strings.Contains(got.Error, "版本")) {
				t.Fatal("wrong timeout diagnostics", got)
			}
		})
	}
}

func TestBadAddressesNeverReachDial(t *testing.T) {
	e := newTestEngine(t, "bad address", nil)
	for _, addr := range []string{"http://127.0.0.1:8756", "127.0.0.1:abc", ":8756", "127.0.0.1:65536", "bad address", "127.0.0.1:0", "[::1]:8756", "a@b:8756"} {
		got := Describe(e.Join("main", JoinRequest{Server: addr, Password: "test"}))
		if got.Code != "address" || !strings.Contains(got.Error, "地址") || got.Detail != "" || len(e.Snapshot().Networks) != 0 {
			t.Fatal(addr, got)
		}
	}
}

func TestUDPAndReconnectProblem(t *testing.T) {
	d := Describe(udpProblem("example.invalid:9933", os.ErrDeadlineExceeded))
	if d.Code != "udp" || !strings.Contains(d.Error, "UDP 9933") || !strings.Contains(d.Error, "口令已通过") {
		t.Fatal(d)
	}
	e := newTestEngine(t, "retry", nil)
	e.cfg.Networks = []config.NetworkConfig{{Version: 2, Name: "old", Server: "127.0.0.1:bad", Enabled: true}}
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	n := e.Snapshot().Networks[0]
	if n.Code != "address" || n.Running || strings.Contains(n.Error, "dial tcp") {
		t.Fatal(n)
	}
}

func TestConnectedSharingProblem(t *testing.T) {
	e := newTestEngine(t, "connected", nil)
	e.cfg.Networks = []config.NetworkConfig{{Version: 2, Name: "main", Enabled: true}}
	cause := errors.New("system driver error")
	e.active = &netState{name: "main", shareErr: sharingProblem(cause)}
	n := e.Snapshot().Networks[0]
	if !n.Running || n.Code != "sharing" || !strings.Contains(n.Error, "本机局域网") || strings.Contains(n.Error, "driver") || n.Detail != cause.Error() {
		t.Fatal(n)
	}
	e.active.shareErr = nil
	n = e.Snapshot().Networks[0]
	if n.Error != "" || n.Code != "" || n.Detail != "" {
		t.Fatal("stale sharing error", n)
	}
}
