package engine

import (
	"errors"
	"log/slog"
	"net/netip"
	"testing"

	"netbridge/internal/config"
	"netbridge/internal/identity"
	rv "netbridge/internal/rendezvous"
)

func TestOverlappingSites(t *testing.T) {
	e := newTestEngine(t, "office", slog.Default())
	real := netip.MustParsePrefix("192.168.1.0/24")
	p := &peerState{fp: "one", vip: netip.MustParseAddr("100.96.42.2"), subnets: []netip.Prefix{real}, overlay: true}
	q := &peerState{fp: "two", vip: netip.MustParseAddr("100.96.42.3"), subnets: []netip.Prefix{real}, overlay: true}
	ns := &netState{name: "main", peers: map[string]*peerState{p.fp: p, q.fp: q}, local: []netip.Prefix{real, netip.MustParsePrefix("10.0.0.0/8")}}
	e.cfg.Networks = []config.NetworkConfig{{Name: "main", Version: 2}}
	ns.cfg = e.cfg.Networks[0]
	e.applyPeerRoutes(ns)
	if len(ns.appliedRoutes) != 2 || len(p.access) != 1 || len(q.access) != 1 || p.access[0] == q.access[0] || p.access[0].Bits() != 24 || p.access[0].Overlaps(real) || q.access[0].Overlaps(real) {
		t.Fatalf("unsafe routes %+v %s", ns.appliedRoutes, ns.routeErr)
	}
	a, b := p.access[0], q.access[0]
	saved, err := e.store.Load()
	if err != nil || len(saved.Networks) != 1 || len(saved.Networks[0].Aliases) != 2 {
		t.Fatal("aliases not persisted", err)
	}
	ns.cfg = saved.Networks[0]
	ns.local = append(ns.local, netip.PrefixFrom(a.Addr().Next(), 32))
	e.applyPeerRoutes(ns)
	if p.access[0] == a || p.access[0] == b || q.access[0] != b {
		t.Fatal("static route failed to displace only affected alias", p.access, q.access)
	}
	delete(ns.peers, q.fp)
	ns.local = nil
	e.applyPeerRoutes(ns)
	if len(ns.appliedRoutes) != 1 || p.access[0] != real {
		t.Fatal("direct access did not recover")
	}
	ns.local = []netip.Prefix{real}
	ns.scanErr = errors.New("scan failed")
	e.applyPeerRoutes(ns)
	if len(ns.appliedRoutes) != 0 || p.access[0].IsValid() {
		t.Fatal("unsafe on scan failure")
	}
	ns.scanErr = nil
	ns.local = append(ns.local, netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"))
	e.applyPeerRoutes(ns)
	if len(ns.appliedRoutes) != 0 || ns.routeErr == "" {
		t.Fatal("should not replace occupied routes")
	}
}

func TestKeepAssignedAlias(t *testing.T) {
	real := netip.MustParsePrefix("192.168.1.0/24")
	p := &peerState{fp: "one", subnets: []netip.Prefix{real}, overlay: true}
	ns := &netState{local: []netip.Prefix{real}}
	ns.cfg.Aliases, _ = planAccess(ns, []*peerState{p})
	prior := p.access[0]
	if !prior.IsValid() {
		t.Fatal("missing first mapping")
	}
	q := &peerState{fp: "two", subnets: []netip.Prefix{prior}, overlay: true}
	ns.cfg.Aliases, _ = planAccess(ns, []*peerState{q, p})
	if p.access[0] != prior || !q.access[0].IsValid() || q.access[0].Overlaps(prior) {
		t.Fatal("new peer took an assigned address", prior, p.access, q.access)
	}
	other := q.access[0]
	ns.cfg.Aliases, _ = planAccess(ns, []*peerState{q})
	if q.access[0] != other {
		t.Fatal("offline peer's address changed ownership", q.access)
	}
	ns.cfg.Aliases, _ = planAccess(ns, []*peerState{p, q})
	if p.access[0] != prior || q.access[0] != other {
		t.Fatal("rejoining changed address ownership", p.access, q.access)
	}
}

func TestMemberVIPAndNestedPrefixes(t *testing.T) {
	e := newTestEngine(t, "site", slog.Default())
	ns := &netState{peers: map[string]*peerState{}, vip: netip.MustParseAddr("100.96.42.1")}
	member := func(id byte) *peerState {
		pub := make([]byte, 32)
		pub[0], pub[1] = 1, id
		return e.updateMember(ns, rv.Member{FP: identity.Fingerprint(pub), Pub: identity.EncodeKey(pub), VirtualIP: "100.96.42.2", Overlay: true, Subnets: []string{"192.168.1.0/24", "192.168.0.0/16", "192.168.2.0/24"}})
	}
	a := member(1)
	if a == nil || len(a.subnets) != 1 || a.subnets[0].String() != "192.168.0.0/16" {
		t.Error("one real host can have two return addresses", a)
	}
	if member(2) != nil || len(ns.peers) != 1 || ns.ctrlErr == "" {
		t.Error("accepted duplicate VIP")
	}
	if member(1) != a {
		t.Error("rejected first member on refresh")
	}
}
