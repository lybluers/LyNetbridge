package engine

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"netbridge/internal/config"
	"netbridge/internal/server"
)

func newTestEngine(t *testing.T, name string, logger *slog.Logger) *Engine {
	t.Helper()
	store, err := config.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(Options{Store: store, Log: logger, Fake: true})
	if err != nil {
		t.Fatal(err)
	}
	e.cfg.NodeName = name
	return e
}

func TestE2E(t *testing.T) {
	logger := slog.Default()
	srv, err := server.Open(t.TempDir(), "test-password", logger)
	if err != nil {
		t.Fatal(err)
	}
	if err = srv.Listen(0); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	addr := srv.UDPAddr().String()
	a, b := newTestEngine(t, "nodeA", logger), newTestEngine(t, "nodeB", logger)
	for _, e := range []*Engine{a, b} {
		if err = e.Start(); err != nil {
			t.Fatal(err)
		}
		defer e.Stop()
		if err = e.Connect("test", addr, "wrong", srv.Pin(), nil, ""); err == nil || !strings.Contains(err.Error(), "口令错误") {
			t.Fatal(err)
		}
		saved, _ := e.store.Load()
		if len(saved.Networks) != 0 {
			t.Fatal("bad credentials persisted")
		}
		if err = e.Connect("test", addr, "test-password", srv.Pin(), nil, ""); err != nil {
			t.Fatal(err)
		}
	}
	wait := func(fn func() bool) {
		t.Helper()
		for end := time.Now().Add(12 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if fn() {
				return
			}
		}
		t.Fatalf("timeout A=%+v B=%+v", a.Snapshot(), b.Snapshot())
	}
	wait(func() bool {
		for _, e := range []*Engine{a, b} {
			n := e.Snapshot().Networks[0]
			if len(n.Peers) != 1 || !n.Peers[0].Online {
				return false
			}
		}
		return true
	})
	for _, pair := range [][2]*Engine{{a, b}, {b, a}} {
		from, to := pair[0], pair[1]
		dst := netip.AddrPortFrom(netip.MustParseAddr(to.Snapshot().Networks[0].VirtualIP), 19099)
		l, err := to.FakeOSNet("test").ListenTCP(dst)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			c, err := l.Accept()
			if err == nil {
				defer c.Close()
				io.Copy(c, c)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		c, err := from.FakeOSNet("test").DialContextTCP(ctx, dst)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(4 * time.Second))
		_, err = c.Write([]byte("hello"))
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 5)
		if _, err = io.ReadFull(c, buf); err != nil || string(buf) != "hello" {
			t.Fatal(err)
		}
		c.Close()
		l.Close()
	}
	if err = a.SetNetworkEnabled("test", false); err != nil {
		t.Fatal(err)
	}
	wait(func() bool { return len(b.Snapshot().Networks[0].Peers) == 0 })
	if err = a.SetNetworkEnabled("test", true); err != nil {
		t.Fatal(err)
	}
	wait(func() bool { return len(b.Snapshot().Networks[0].Peers) == 1 })
}
