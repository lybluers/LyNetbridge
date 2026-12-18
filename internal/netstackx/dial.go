package netstackx

import (
	"context"
	"net/netip"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
)

// 本文件提供 net.Conn 风格的拨号/监听 API（测试与 ICMP 探测等场景使用，
// 相当于"栈内的应用程序"）。

func (n *Net) fullAddr(ap netip.AddrPort) (tcpip.FullAddress, tcpip.NetworkProtocolNumber) {
	proto := ipv4.ProtocolNumber
	if ap.Addr().Is6() {
		proto = ipv6.ProtocolNumber
	}
	return tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFromSlice(ap.Addr().AsSlice()),
		Port: ap.Port(),
	}, proto
}

// DialContextTCP 通过栈内拨号建立 TCP 连接。
func (n *Net) DialContextTCP(ctx context.Context, addr netip.AddrPort) (*gonet.TCPConn, error) {
	fa, proto := n.fullAddr(addr)
	return gonet.DialContextTCP(ctx, n.stk, fa, proto)
}

// ListenTCP 在栈内监听 TCP。
func (n *Net) ListenTCP(addr netip.AddrPort) (*gonet.TCPListener, error) {
	fa, proto := n.fullAddr(addr)
	return gonet.ListenTCP(n.stk, fa, proto)
}

// DialUDP 在栈内建立 UDP "连接"。
func (n *Net) DialUDP(laddr, raddr netip.AddrPort) (*gonet.UDPConn, error) {
	proto := ipv4.ProtocolNumber
	var lfa *tcpip.FullAddress
	if laddr.IsValid() && laddr.Port() != 0 {
		fa, p := n.fullAddr(laddr)
		lfa = &fa
		proto = p
	}
	var rfa *tcpip.FullAddress
	if raddr.IsValid() {
		fa, p := n.fullAddr(raddr)
		rfa = &fa
		proto = p
	}
	return gonet.DialUDP(n.stk, lfa, rfa, proto)
}
