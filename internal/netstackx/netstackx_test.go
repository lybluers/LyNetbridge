package netstackx

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// TestLocalTCP 验证模拟网卡将发往虚拟地址的 TCP SYN 交给本机协议栈。
func TestLocalTCP(t *testing.T) {
	vip := netip.MustParseAddr("10.116.26.2")
	n, err := NewNamed([]netip.Addr{vip}, 1420, "test-local")
	if err != nil {
		t.Fatal(err)
	}

	got := make(chan stack.TransportEndpointID, 1)
	defer n.Stack().Close()
	defer n.TUN().Close()
	fwd := tcp.NewForwarder(n.stk, 0, 10, func(req *tcp.ForwarderRequest) {
		id := req.ID()
		req.Complete(true) // 立即拒绝，测试只关心截获本身
		select {
		case got <- id:
		default:
		}
	})
	n.stk.SetTransportProtocolHandler(tcp.ProtocolNumber, fwd.HandlePacket)

	pkt := buildSYN(netip.MustParseAddr("10.116.26.3"), vip, 12345, 8080)
	if _, err := n.TUN().Write([][]byte{pkt}, 0); err != nil {
		t.Fatalf("注入 SYN: %v", err)
	}

	select {
	case id := <-got:
		if id.LocalAddress.String() != vip.String() || id.LocalPort != 8080 {
			t.Fatal(id)
		}
	case <-time.After(3 * time.Second):
		st := n.stk.Stats()
		t.Fatalf("Forwarder 未截获 SYN: ipValid=%d ipInvalidDst=%d ipMalformed=%d l4Malformed=%d",
			st.IP.ValidPacketsReceived.Value(),
			st.IP.InvalidDestinationAddressesReceived.Value(),
			st.IP.MalformedPacketsReceived.Value(),
			st.NICs.MalformedL4RcvdPackets.Value())
	}
}

// buildSYN 构造最小合法 SYN 报文。
func buildSYN(src, dst netip.Addr, srcPort, dstPort uint16) []byte {
	ipLen := header.IPv4MinimumSize
	tcpLen := header.TCPMinimumSize
	pkt := make([]byte, ipLen+tcpLen)

	tcpHdr := header.TCP(pkt[ipLen:])
	tcpHdr.Encode(&header.TCPFields{
		SrcPort:    srcPort,
		DstPort:    dstPort,
		SeqNum:     1000,
		AckNum:     0,
		DataOffset: header.TCPMinimumSize,
		Flags:      header.TCPFlagSyn,
		WindowSize: 65535,
	})
	gvSrc := tcpip.AddrFromSlice(src.AsSlice())
	gvDst := tcpip.AddrFromSlice(dst.AsSlice())
	pseudo := header.PseudoHeaderChecksum(tcp.ProtocolNumber, gvSrc, gvDst, uint16(tcpLen))
	tcpHdr.SetChecksum(^tcpHdr.CalculateChecksum(pseudo))

	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[0] = 0x45 // 版本 4 + IHL 5
	pkt[8] = 64
	pkt[9] = 6
	copy(pkt[12:16], src.AsSlice())
	copy(pkt[16:20], dst.AsSlice())
	ip := header.IPv4(pkt)
	ip.SetChecksum(^ip.CalculateChecksum())
	return pkt
}
