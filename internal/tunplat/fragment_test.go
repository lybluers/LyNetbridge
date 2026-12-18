package tunplat

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/checksum"
)

func testFragPacket(size int) []byte {
	b := make([]byte, size)
	b[0], b[8], b[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(b[2:], uint16(size))
	binary.BigEndian.PutUint16(b[4:], 1234)
	copy(b[12:20], []byte{100, 96, 0, 2, 192, 168, 8, 1})
	for i := 20; i < len(b); i++ {
		b[i] = byte(i % 251)
	}
	testFragChecksum(b)
	return b
}

func testFragChecksum(b []byte) {
	b[10], b[11] = 0, 0
	binary.BigEndian.PutUint16(b[10:], ^checksum.Checksum(b[:int(b[0]&15)*4], 0))
}

func testSplit(t *testing.T, b []byte, mtu int) [][]byte {
	t.Helper()
	var pieces [][]byte
	before := bytes.Clone(b)
	if !fragmentIPv4(b, mtu, func(p []byte) {
		pieces = append(pieces, p)
	}) || len(pieces) == 0 || !bytes.Equal(b, before) {
		t.Fatal("fragmentation failed or changed input")
	}
	pos := binary.BigEndian.Uint16(b[6:]) & 0x1fff
	for i, p := range pieces {
		h := int(p[0]&15) * 4
		more := i+1 < len(pieces) || b[6]&0x20 != 0
		if len(p) > mtu || int(binary.BigEndian.Uint16(p[2:])) != len(p) ||
			checksum.Checksum(p[:h], 0) != 0xffff || binary.BigEndian.Uint16(p[6:])&0x1fff != pos ||
			(p[6]&0x20 != 0) != more || (more && (len(p)-h)%8 != 0) {
			t.Fatalf("invalid fragment %d of %d at offset %d", i, len(pieces), pos)
		}
		pos += uint16((len(p) - h) / 8)
	}
	return pieces
}

func TestFragmentIPv4RoundTrip(t *testing.T) {
	for _, tc := range []struct{ size, mtu int }{{65535, 1420}, {65535, 28}, {1501, 1500}, {1500, 1500}, {21, 68}} {
		p := testFragPacket(tc.size)
		pieces := testSplit(t, p, tc.mtu)
		var r reassembler
		now := time.Now()
		for i := len(pieces) - 1; i >= 0; i-- {
			got := r.add(pieces[i], now)
			if i == 0 && !bytes.Equal(got, p) || i != 0 && got != nil {
				t.Fatalf("%+v: incorrect output at fragment %d", tc, i)
			}
			if i != 0 {
				clear(pieces[i]) // TUN buffers can be reused immediately.
			}
		}
	}
	if got := len(testSplit(t, testFragPacket(2981), 1501)); got != 2 {
		t.Fatalf("unnecessary fragmentation at odd MTU: %d packets", got)
	}
}

func TestFragmentIPv4RefragmentOptions(t *testing.T) {
	p := testFragPacket(4097)
	p[0] = 0x47
	copy(p[20:28], []byte{0x44, 4, 5, 0, 0x94, 4, 0, 0})
	testFragChecksum(p)
	var pieces [][]byte
	for _, large := range testSplit(t, p, 1500) {
		pieces = append(pieces, testSplit(t, large, 527)...)
	}
	var r reassembler
	var got []byte
	for i, piece := range pieces {
		options := piece[20 : int(piece[0]&15)*4]
		if !bytes.Contains(options, p[24:28]) || bytes.Contains(options, p[20:24]) != (i == 0) {
			t.Fatalf("wrong options on fragment %d: %x", i, options)
		}
		got = r.add(piece, time.Now())
	}
	if !bytes.Equal(got, p) {
		t.Fatal("re-fragmentation lost data")
	}
}

func TestFragmentIPv4RejectMalformed(t *testing.T) {
	var r reassembler
	p := testFragPacket(100)
	p[6] = 0x40
	testFragChecksum(p)
	if &testSplit(t, p, len(p))[0][0] != &p[0] || &r.add(p, time.Now())[0] != &p[0] {
		t.Fatal("unexpected copy of unfragmented packet")
	}
	emit := func([]byte) { t.Fatal("unexpected fragment") }
	if fragmentIPv4(p, 68, emit) || fragmentIPv4(testFragPacket(100), 27, emit) {
		t.Fatal("DF or impossible MTU")
	}
	for _, change := range []func([]byte){
		func(b []byte) { b[0] = 0x65 },
		func(b []byte) { b[0] = 0x44 },
		func(b []byte) { b[0], b[20], b[21] = 0x46, 0x94, 6 },
		func(b []byte) { b[0], b[20], b[21] = 0x46, 131, 3 },
		func(b []byte) { b[3]-- },
		func(b []byte) { b[6] = 0x80 },
		func(b []byte) { b[6] = 0x60 },
		func(b []byte) { b[6] = 0x20 }, // Non-final fragment with odd length.
		func(b []byte) { b[6], b[7] = 0x1f, 0xff },
	} {
		b := testFragPacket(101)
		change(b)
		if fragmentIPv4(b, 68, emit) || r.add(b, time.Now()) != nil {
			t.Fatalf("accepted invalid IPv4 header: %x", b[:24])
		}
	}
	if fragmentIPv4(p[:19], 68, emit) || r.add(p[:19], time.Now()) != nil {
		t.Fatal("short packet")
	}
}

func TestReassemblerRejectsConflictsAndExpires(t *testing.T) {
	b := testFragPacket(131)
	parts := testSplit(t, b, 68) // 48, 48, 15 bytes
	now := time.Now()
	for _, bad := range []struct {
		name               string
		first, other, rest []byte
	}{
		{"duplicate", parts[0], parts[0], parts[1]},
		{"overlap", parts[0], testSplit(t, b, 60)[1], parts[1]},
		{"conflicting ends", parts[2], testSplit(t, testFragPacket(99), 68)[1], parts[0]},
	} {
		t.Run(bad.name, func(t *testing.T) {
			var r reassembler
			for _, part := range [][]byte{bad.first, bad.other, bad.rest, parts[1], parts[2]} {
				if r.add(part, now) != nil {
					t.Fatal("partially reused conflicting datagram")
				}
			}
			var got []byte
			for _, part := range parts {
				got = r.add(part, now.Add(time.Minute))
			}
			if !bytes.Equal(got, b) {
				t.Fatal("stale group did not expire")
			}
		})
	}
	for _, corrupt := range []bool{true, false} {
		var r reassembler
		first := bytes.Clone(parts[0])
		then := now.Add(time.Minute)
		if corrupt {
			then = now
			first[10]++
		}
		r.add(first, now)
		if r.add(parts[1], then) != nil || r.add(parts[2], then) != nil {
			t.Fatal("expired or corrupt fragment reused")
		}
	}
}

func TestReassemblerLengthWithOptions(t *testing.T) {
	// 最后一片单独看未越界，但与包含选项的首片合并会超过 65535。
	parts := testSplit(t, testFragPacket(65535), 65524)
	first := testFragPacket(65532)
	first[0], first[6] = 0x47, 0x20
	clear(first[20:28])
	testFragChecksum(first)
	parts[0] = first
	for range 2 {
		var r reassembler
		for _, part := range parts {
			if r.add(part, time.Now()) != nil {
				t.Fatal("oversized reassembly")
			}
		}
		parts[0], parts[1] = parts[1], parts[0]
	}
}

func TestReassemblerIsolationAndLimit(t *testing.T) {
	var r reassembler
	now := time.Now()
	b := testFragPacket(99)
	parts := testSplit(t, b, 68)
	for i := 0; i <= maxFragGroups; i++ {
		first := bytes.Clone(parts[0])
		binary.BigEndian.PutUint16(first[12:14], uint16(i))
		testFragChecksum(first)
		r.add(first, now)
	}
	if len(r.groups) > maxFragGroups || r.add(parts[1], now) != nil {
		t.Fatal("unbounded queues or mixed sources")
	}
	r.add(parts[0], now.Add(time.Minute))
	if got := r.add(parts[1], now.Add(time.Minute)); !bytes.Equal(got, b) {
		t.Fatal("expired groups still consume capacity")
	}
}
