package rendezvous

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDialTimeoutStage(t *testing.T) {
	for op, want := range map[string]string{"dial": "tcp", "read": "tls", "write": "tls"} {
		opErr := &net.OpError{Op: op, Net: "tcp4", Err: os.ErrDeadlineExceeded}
		err := dialError(opErr)
		var stage *ConnectionError
		var cause *net.OpError
		if !errors.As(err, &stage) || stage.Stage != want || !errors.As(err, &cause) || cause != opErr || !cause.Timeout() {
			t.Fatalf("%s timeout lost stage or cause: %v", op, err)
		}
	}
}

func TestDialStages(t *testing.T) {
	const secret = "never-return-this-token"
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, stage string
		proto       string
		reply       *Update
	}{
		{"trust", "", ALPN, nil},
		{"changed", "pin_changed", ALPN, nil},
		{"expired", "certificate_time", ALPN, nil},
		{"no ALPN", "protocol", "", nil},
		{"wrong ALPN", "protocol", "netbridge/1", nil},
		{"not TLS", "tls", "", nil},
		{"EOF after join", "register", ALPN, nil},
		{"invalid session", "register", ALPN, &Update{}},
		{"wrong password", "rejected", ALPN, &Update{Error: "网络口令错误，请检查后重试"}},
		{"create on v2.0", "rejected", ALPN, &Update{Error: "网络口令错误，请检查后重试"}},
		{"redeem changed pin", "pin_changed", ALPN, nil},
		{"untrusted reply", "rejected", ALPN, &Update{Error: "请核对并确认服务器证书指纹 " + secret}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(time.Hour)}
			if tc.name == "expired" {
				cert.NotAfter = now.Add(-time.Hour)
			}
			der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
			if err != nil {
				t.Fatal(err)
			}
			cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
			if tc.proto != "" {
				cfg.NextProtos = []string{tc.proto}
			}
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			t.Cleanup(func() {
				ln.Close()
				<-done
			})
			go func() {
				defer close(done)
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				if tc.name == "not TLS" {
					c.Write([]byte("HTTP/1.0 400 Bad Request\r\n\r\n"))
					return
				}
				conn := tls.Server(c, cfg)
				defer conn.Close()
				var req Request
				if Read(conn, &req, 16384) == nil {
					if tc.stage != "register" && tc.stage != "rejected" {
						t.Error("sent credentials before verifying server")
					}
					if tc.reply != nil {
						Write(conn, tc.reply)
					}
				}
			}()
			pin := Pin(der)
			switch tc.name {
			case "trust":
				pin = ""
			case "changed", "redeem changed pin":
				pin = strings.Repeat("0", 64)
			}
			var u Update
			switch tc.name {
			case "create on v2.0":
				_, err = Network(ln.Addr().String(), pin, NetworkRequest{Action: CreateNetwork})
				if err == nil || err.Error() != UpgradeServer {
					t.Fatalf("expected upgrade prompt for old server, got %v", err)
				}
			case "redeem changed pin":
				_, err = Network(ln.Addr().String(), pin, NetworkRequest{Action: RedeemInvite, Code: secret})
			default:
				_, u, err = Dial(ln.Addr().String(), pin, secret, Message{})
			}
			var trust *TrustError
			if errors.As(err, &trust) {
				if tc.name != "trust" || trust.Pin != Pin(der) {
					t.Fatal("unexpected trust request")
				}
				return
			}
			var stage *ConnectionError
			if !errors.As(err, &stage) || stage.Stage != tc.stage {
				t.Fatalf("want %s, got %v", tc.stage, err)
			}
			if strings.Contains(err.Error(), secret) || strings.Contains(u.Error, secret) {
				t.Fatal("received credential in returned error")
			}
			if tc.name == "wrong password" && !strings.Contains(err.Error(), "口令错误") {
				t.Fatal("missing password error")
			}
		})
	}
}
