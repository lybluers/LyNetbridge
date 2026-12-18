package discovery

import (
	"testing"
	"time"
)

func TestTamperedOrExpiredBeacon(t *testing.T) {
	b := Beacon{Magic: "nb2", Port: 12345, Seq: uint64(time.Now().UnixNano())}
	b.Sign("password")
	if !b.Verify("password") {
		t.Fatal("valid beacon rejected")
	}
	b.Subnets = []string{"192.168.0.0/24"}
	if b.Verify("password") {
		t.Fatal("tampered routes accepted")
	}
	b.Seq = uint64(time.Now().Add(-time.Minute).UnixNano())
	b.Sign("password")
	if b.Verify("password") {
		t.Fatal("expired message accepted")
	}
}
