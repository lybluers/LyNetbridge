package tunwrap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

type testDevice struct {
	sink
	in   chan []byte
	stop chan struct{}
}

func (d *testDevice) BatchSize() int { return 1 }
func (d *testDevice) Read(bufs [][]byte, sizes []int, off int) (int, error) {
	select {
	case <-d.stop:
		return 0, os.ErrClosed
	case b := <-d.in:
		if b == nil {
			return 0, os.ErrInvalid
		}
		sizes[0] = copy(bufs[0][off:], b)
		return 1, nil
	}
}
func (d *testDevice) Close() error { close(d.stop); return nil }

func withReplies(t *testing.T) (*Wrapper, *testDevice) {
	t.Helper()
	d := &testDevice{in: make(chan []byte, 1), stop: make(chan struct{})}
	w := NewWithReplies(d, netip.MustParseAddr("100.96.42.1"))
	t.Cleanup(func() { w.Close() })
	return w, d
}

func ipPacket(src, dst string, proto byte) []byte {
	b := make([]byte, 28)
	b[0], b[8], b[9] = 0x45, 64, proto
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	copy(b[12:], netip.MustParseAddr(src).AsSlice())
	copy(b[16:], netip.MustParseAddr(dst).AsSlice())
	return b
}

type result struct {
	data []byte
	err  error
}

func readOne(w tun.Device) <-chan result {
	ch := make(chan result, 1)
	go func() {
		const offset = 16
		b := make([]byte, 1500)
		sizes := make([]int, 1)
		n, err := w.Read([][]byte{b}, sizes, offset)
		if err == nil && (n != 1 || !bytes.Equal(b[:offset], make([]byte, offset))) {
			err = errors.New("bad count or overwritten prefix")
		}
		ch <- result{data: b[offset : offset+sizes[0]], err: err}
	}()
	return ch
}

func expect(t *testing.T, ch <-chan result, want []byte, wantErr error) {
	t.Helper()
	select {
	case got := <-ch:
		if !errors.Is(got.err, wantErr) || !bytes.Equal(got.data, want) {
			t.Fatalf("read %x %v, want %x %v", got.data, got.err, want, wantErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("read did not wake up")
	}
}

func TestRouteBatchWithoutOverwritingInput(t *testing.T) {
	w, d := withReplies(t)
	routes := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	var forwarded []byte
	w.SetForwarder(routes, func(b []byte) { forwarded = bytes.Clone(b) })
	routes[0] = netip.MustParsePrefix("192.168.2.0/24")
	lan := ipPacket("100.96.42.2", "192.168.1.8", 17)
	bad := ipPacket("100.96.42.2", "192.168.2.8", 1)
	self := ipPacket("192.168.2.8", "100.96.42.1", 6)
	var bufs [][]byte
	for _, p := range [][]byte{lan, bad, self} {
		bufs = append(bufs, append(make([]byte, 16), p...))
	}
	if n, err := w.Write(bufs, 16); err != nil || n != len(bufs) {
		t.Fatal(n, err)
	}
	if !bytes.Equal(d.seen, []byte{6}) || !bytes.Equal(forwarded, lan) {
		t.Fatal(d.seen, forwarded)
	}
	for i, p := range [][]byte{lan, bad, self} {
		if !bytes.Equal(bufs[i][16:], p) {
			t.Fatalf("changed caller buffer %d", i)
		}
	}
	w.SetSubnets([]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")})
	if _, err := w.Write(bufs, 16); err != nil || !bytes.Equal(d.seen, []byte{6, 17, 6}) {
		t.Fatal(err, d.seen)
	}
}

func TestMergeHostAndForwarder(t *testing.T) {
	w, d := withReplies(t)
	host := ipPacket("100.96.42.1", "100.96.42.2", 6)
	lan := ipPacket("192.168.1.8", "100.96.42.2", 17)
	if w.Reply(lan) {
		t.Fatal("forwarding disabled")
	}
	pending := readOne(w)
	w.SetForwarder([]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, func([]byte) {})
	reply := bytes.Clone(lan)
	if !w.Reply(reply) {
		t.Fatal("rejected reply")
	}
	clear(reply)
	expect(t, pending, lan, nil)
	d.in <- host
	expect(t, readOne(w), host, nil)
	// Changing the forwarding policy drops replies even when the subnet is reused.
	if !w.Reply(lan) {
		t.Fatal("rejected reply")
	}
	w.SetSubnets(nil)
	w.SetForwarder([]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, func([]byte) {})
	next := bytes.Clone(lan)
	next[9] = 1
	if !w.Reply(next) {
		t.Fatal("did not resume")
	}
	expect(t, readOne(w), next, nil)
	d.in <- nil
	expect(t, readOne(w), nil, os.ErrInvalid)
}

func TestRejectInvalidReply(t *testing.T) {
	w, _ := withReplies(t)
	w.SetForwarder([]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, func([]byte) {})
	for _, src := range []string{"0.0.0.0", "192.168.1.0", "192.168.1.255", "192.168.2.1", "100.96.42.3"} {
		if w.Reply(ipPacket(src, "100.96.42.2", 6)) {
			t.Error("accepted source", src)
		}
	}
	for _, dst := range []string{"192.168.1.2", "100.96.42.0", "100.96.42.1", "100.96.42.255", "100.96.43.2"} {
		if w.Reply(ipPacket("192.168.1.2", dst, 6)) {
			t.Error("accepted destination", dst)
		}
	}
	b := ipPacket("192.168.1.2", "100.96.42.2", 6)
	if w.Reply(b[:19]) || w.Reply(b[:25]) {
		t.Fatal("truncated IPv4 header or packet")
	}
	b[0] = 0x65
	if w.Reply(b) {
		t.Fatal("IPv6")
	}
	b[0], b[20], b[21] = 0x47, 131, 7
	if w.Reply(b) {
		t.Fatal("source routing")
	}
}

func TestBoundedQueueAndShutdown(t *testing.T) {
	w, _ := withReplies(t)
	b := ipPacket("192.168.1.8", "100.96.42.2", 1)
	w.SetForwarder([]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, func([]byte) {})
	full := make(chan bool, 1)
	go func() {
		for i := 0; i < 4096; i++ {
			if !w.Reply(b) {
				full <- i > 0
				return
			}
		}
		full <- false
	}()
	select {
	case ok := <-full:
		if !ok {
			t.Fatal("invalid queue size")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("queue full blocked producer")
	}
	w.SetSubnets(nil)
	waiting := readOne(w)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	expect(t, waiting, nil, os.ErrClosed)
	if w.Reply(b) {
		t.Fatal("reply after close")
	}
	expect(t, readOne(w), nil, os.ErrClosed)
}

func TestCloseWithPendingHostReads(t *testing.T) {
	w, d := withReplies(t)
	// 保证至少一包仍留在队列，且后台协程没有使用 WireGuard 的缓冲区。
	for range 3 {
		select {
		case d.in <- ipPacket("100.96.42.1", "100.96.42.2", 6):
		case <-time.After(time.Second):
			t.Fatal("blocked TUN producer")
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for range 10 {
		expect(t, readOne(w), nil, os.ErrClosed)
	}
	if _, err := w.Write([][]byte{ipPacket("100.96.42.2", "100.96.42.1", 17)}, 0); !errors.Is(err, os.ErrClosed) {
		t.Fatal("write after close", err)
	}
}

func TestNativeTUNDoesNotUseReplyMux(t *testing.T) {
	d := &testDevice{in: make(chan []byte, 1), stop: make(chan struct{})}
	w := New(d, netip.MustParseAddr("100.96.42.1"))
	defer w.Close()
	host := ipPacket("100.96.42.1", "100.96.42.2", 6)
	d.in <- host
	expect(t, readOne(w), host, nil)
	w.SetSubnets([]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")})
	if w.Reply(ipPacket("192.168.1.3", "100.96.42.2", 6)) {
		t.Fatal("unexpected software reply")
	}
}

func TestConcurrentSharingChange(t *testing.T) {
	w, _ := withReplies(t)
	request := ipPacket("100.96.42.2", "192.168.1.8", 17)
	reply := ipPacket("192.168.1.8", "100.96.42.2", 17)
	enter, leave := make(chan struct{}), make(chan struct{})
	gotReply := make(chan bool, 1)
	w.SetForwarder([]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, func([]byte) {
		close(enter)
		<-leave
		gotReply <- w.Reply(reply)
	})
	go w.Write([][]byte{request}, 0)
	<-enter
	changed := make(chan struct{})
	go func() { w.SetSubnets(nil); close(changed) }()
	close(leave)
	select {
	case <-changed:
	case <-time.After(2 * time.Second):
		t.Fatal("forwarder failed to stop")
	}
	if !<-gotReply || w.Reply(reply) {
		t.Fatal("state transition out of order")
	}
}
