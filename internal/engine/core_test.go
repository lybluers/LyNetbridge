package engine

import (
	"log/slog"
	"net/netip"
	"netbridge/internal/config"
	"netbridge/internal/server"
	"netbridge/internal/transport"
	"netbridge/internal/tunplat"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestSingleNetworkAndPrefixPolicy(t *testing.T) {
	e := newTestEngine(t, "one", slog.Default())
	if err := e.JoinNetwork("first", "", "password"); err != nil {
		t.Fatal(err)
	}
	if err := e.JoinNetwork("second", "", "password"); err == nil {
		t.Error("accepted second network")
	}
	for _, bad := range []string{"::/0", "10.0.0.0/7", "0.0.0.0/0", "100.64.1.0/24", "8.8.8.0/24", "127.1.0.0/16", "192.168.1.2/32"} {
		if err := e.SetSharedSubnets("first", []string{bad}); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if e.Snapshot().Platform == "" {
		t.Error("missing platform")
	}
	if transport.NormalizeServerAddr("  EXAMPLE.Com ") != "example.com:8756" {
		t.Error("server not normalized")
	}
}

func TestLegacyConfigRequiresMigration(t *testing.T) {
	e := newTestEngine(t, "legacy", slog.Default())
	old := config.NetworkConfig{Name: "old", Server: "127.0.0.1:8756", Enabled: true, Token: "v1", SharedSubnets: []string{"192.168.1.0/24"}}
	e.cfg.Networks = []config.NetworkConfig{old}
	if err := e.store.Save(e.cfg); err != nil {
		t.Fatal(err)
	}
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	if n := e.Snapshot().Networks[0]; n.Running || !strings.Contains(n.Error, "口令") {
		t.Fatalf("old config silently activated: %+v", n)
	}
}

func TestLocalAndDuplicateConflict(t *testing.T) {
	e := newTestEngine(t, "local", slog.Default())
	a := netip.MustParsePrefix("10.0.0.0/8")
	b := netip.MustParsePrefix("10.10.0.0/16")
	c := netip.MustParsePrefix("192.168.2.0/24")
	ns := &netState{peers: map[string]*peerState{"A": {subnets: []netip.Prefix{a, c}}, "B": {subnets: []netip.Prefix{c}}}, mySubnets: []netip.Prefix{b}}
	e.applyPeerRoutes(ns)
	if len(ns.appliedRoutes) != 0 {
		t.Fatal("installed conflicting routes")
	}
	delete(ns.peers, "B")
	e.applyPeerRoutes(ns)
	if len(ns.appliedRoutes) != 1 || ns.appliedRoutes[0] != c {
		t.Fatal("did not restore unique route", ns.appliedRoutes)
	}
}

func TestMigrationAndFailedSave(t *testing.T) {
	srv, err := server.Open(t.TempDir(), "pass", slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	if err = srv.Listen(0); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	e := newTestEngine(t, "existing", slog.Default())
	addr := srv.UDPAddr().String()
	old := config.NetworkConfig{Name: "old", Server: addr, Enabled: false, Token: "v1", SharedSubnets: []string{"192.168.15.0/24"}}
	e.cfg.Networks = []config.NetworkConfig{{Name: "another", Enabled: true, Server: "127.0.0.1:1"}, old}
	if err = e.store.Save(e.cfg); err != nil {
		t.Fatal(err)
	}
	if err = e.Start(); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	previous, err := e.store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err = e.Connect("main", addr, "wrong", srv.Pin(), nil, ""); err == nil || !strings.Contains(err.Error(), "口令错误") {
		t.Fatal("expected password rejection", err)
	}
	saved, err := e.store.Load()
	if err != nil || !reflect.DeepEqual(saved, previous) {
		t.Fatal("failed migration changed settings", err)
	}
	tmp := filepath.Join(e.store.Dir(), "config.json.tmp")
	if err = os.Mkdir(tmp, 0700); err != nil {
		t.Fatal(err)
	}
	if err = e.Connect("main", addr, "pass", srv.Pin(), nil, ""); err == nil || e.active != nil || !reflect.DeepEqual(e.cfg, previous) {
		t.Fatal("failed save changed settings")
	}
	if err = os.Remove(tmp); err != nil {
		t.Fatal(err)
	}
	if err = e.Connect("main", addr, "pass", srv.Pin(), nil, ""); err != nil {
		t.Fatal(err)
	}
	saved, err = e.store.Load()
	if err != nil || len(saved.Networks) != 1 || saved.PrivateKey != previous.PrivateKey || saved.NodeName != "existing" || !reflect.DeepEqual(saved.Archived, previous.Networks) || !reflect.DeepEqual(saved.Networks[0].SharedSubnets, old.SharedSubnets) {
		t.Fatal("lost identity or sharing settings", err)
	}
	if n := e.Snapshot().Networks[0]; n.Legacy || !n.Running || !n.Enabled || n.AutoShare {
		t.Fatal("explicit join must enable the chosen network and keep its sharing scope", n)
	}
}

func TestHyperVNeedsExplicitSelection(t *testing.T) {
	for _, name := range []string{"vEthernet (Default Switch)", "vEthernet (WSL)", "vEthernet (DockerNAT)", "VPN"} {
		if manualSwitch(name) {
			t.Fatalf("unexpected manual adapter %q", name)
		}
	}
	l := tunplat.LAN{Prefix: netip.MustParsePrefix("192.168.15.0/24"), ManualOnly: true}
	nc := config.NetworkConfig{AutoShare: true, SharedSubnets: []string{l.Prefix.String()}}
	if !manualSwitch("vEthernet (Office)") || selectedLAN(nc, l) {
		t.Fatal("manual switch must not be auto shared")
	}
	nc.AutoShare = false
	if !selectedLAN(nc, l) {
		t.Fatal("manual selection ignored")
	}
	nc.SharedSubnets = nil
	if selectedLAN(nc, l) {
		t.Fatal("empty selection shared")
	}
	l.ManualOnly = false
	nc.AutoShare = true
	if !selectedLAN(nc, l) {
		t.Fatal("physical LAN not shared")
	}
}

func TestJoinSharingAndArchive(t *testing.T) {
	yes, no := true, false
	for _, tc := range []struct {
		name     string
		auto     *bool
		subnets  []string
		wantAuto bool
		want     []string
	}{
		{"saved selection", nil, nil, false, []string{"192.168.15.0/24"}},
		{"explicit automatic", &yes, nil, true, nil},
		{"explicit none", nil, []string{}, false, nil},
		{"automatic disabled", &no, nil, false, nil},
		{"different selection", nil, []string{"10.3.4.0/24"}, false, []string{"10.3.4.0/24"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEngine(t, "existing", slog.Default())
			old := config.NetworkConfig{Version: 1, Name: "old", Server: "example.invalid", SharedSubnets: []string{"192.168.15.0/24"}, Enabled: true}
			e.cfg.Networks = []config.NetworkConfig{old}
			e.cfg.Archived = []config.NetworkConfig{{Name: "earlier"}}
			if err := e.Join("main", JoinRequest{Password: "join", AutoShare: tc.auto, Subnets: tc.subnets}); err != nil {
				t.Fatal(err)
			}
			got, err := e.store.Load()
			if err != nil || len(got.Networks) != 1 || len(got.Archived) != 2 || got.Archived[0].Name != "earlier" || !reflect.DeepEqual(got.Archived[1], old) {
				t.Fatal("lost previous network", err)
			}
			n := got.Networks[0]
			if n.AutoShare != tc.wantAuto || !reflect.DeepEqual(n.SharedSubnets, tc.want) || !n.Enabled || n.Server != "" || n.Pin != "" {
				t.Fatal("unexpected sharing", n.AutoShare, n.SharedSubnets)
			}
		})
	}
}

func TestJoinCannotOverwriteAnotherNetwork(t *testing.T) {
	e := newTestEngine(t, "existing", slog.Default())
	for _, version := range []int{2, 3} {
		e.cfg.Networks = []config.NetworkConfig{{Name: "old", Version: 1}, {Name: "current", Version: version}}
		if err := e.store.Save(e.cfg); err != nil {
			t.Fatal(err)
		}
		for _, req := range []JoinRequest{{Password: "x"}, {Password: "x", Migrate: "old"}, {Password: "x", Replace: true}} {
			if err := e.Join("main", req); err == nil {
				t.Fatal("unexpected replacement", version)
			}
		}
		got, err := e.store.Load()
		if err != nil || !reflect.DeepEqual(got, e.cfg) || len(got.Networks) != 2 || len(got.Archived) != 0 {
			t.Fatal("modified unexpected configuration", err)
		}
	}
}
