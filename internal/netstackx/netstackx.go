// Package netstackx 仅为 -fake 和测试提供内存虚拟网卡。真实转发使用系统 TUN。
package netstackx

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"golang.zx2c4.com/wireguard/tun"
)

const nicID = 1

// debugNetstack 由 NETBRIDGE_DEBUG 环境变量开启（临时调试用）。
var debugNetstack = os.Getenv("NETBRIDGE_DEBUG") != ""

// Net 是用户态网络栈封装。
type Net struct {
	dev *chanDev
	stk *stack.Stack
}

// New 创建栈并注册本机地址（一般为节点虚拟 IP）。name 用于调试标识。
func New(localAddrs []netip.Addr, mtu int) (*Net, error) {
	return newNamed(localAddrs, mtu, "ns")
}

// NewNamed 创建带调试标识的栈。
func NewNamed(localAddrs []netip.Addr, mtu int, name string) (*Net, error) {
	return newNamed(localAddrs, mtu, name)
}

func newNamed(localAddrs []netip.Addr, mtu int, name string) (*Net, error) {
	opts := stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol, ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
		HandleLocal:        true,
	}
	dev := &chanDev{
		name:    name,
		ep:      channel.New(1024, uint32(mtu), ""),
		events:  make(chan tun.Event, 8),
		inbound: make(chan *buffer.View, 1024),
		mtu:     mtu,
	}
	stk := stack.New(opts)
	if err := stk.CreateNIC(nicID, dev.ep); err != nil {
		return nil, fmt.Errorf("netstack CreateNIC: %v", err)
	}
	hasV4, hasV6 := false, false
	for _, ip := range localAddrs {
		proto := ipv4.ProtocolNumber
		if ip.Is6() {
			proto = ipv6.ProtocolNumber
		}
		pa := tcpip.ProtocolAddress{
			Protocol:          proto,
			AddressWithPrefix: tcpip.AddrFromSlice(ip.AsSlice()).WithPrefix(),
		}
		if err := stk.AddProtocolAddress(nicID, pa, stack.AddressProperties{}); err != nil {
			return nil, fmt.Errorf("netstack AddProtocolAddress(%v): %v", ip, err)
		}
		if ip.Is4() {
			hasV4 = true
		} else {
			hasV6 = true
		}
	}
	if hasV4 {
		stk.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: nicID})
	}
	if hasV6 {
		stk.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: nicID})
	}
	dev.notifyHandle = dev.ep.AddNotify(dev)

	return &Net{dev: dev, stk: stk}, nil
}

// TUN 返回供 WireGuard / 上层使用的 tun.Device。
func (n *Net) TUN() tun.Device { return n.dev }

// Stack 返回底层 gVisor 栈（供创建 gonet 连接等高级用途）。
func (n *Net) Stack() *stack.Stack { return n.stk }

// chanDev 是 channel.Endpoint 版 tun.Device（参考 wireguard-go tun/netstack 实现）。
type chanDev struct {
	name         string
	ep           *channel.Endpoint
	notifyHandle *channel.NotificationHandle
	events       chan tun.Event
	inbound      chan *buffer.View
	mtu          int
	closeOnce    sync.Once
	queueMu      sync.Mutex
	closed       bool
}

func (d *chanDev) File() *os.File { return nil }

func (d *chanDev) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	view, ok := <-d.inbound
	if !ok {
		return 0, errors.New("netstackx device closed")
	}
	defer view.Release()
	n, err := view.Read(bufs[0][offset:])
	if err != nil {
		return 0, err
	}
	if debugNetstack {
		end := offset + n
		if end > offset+16 {
			end = offset + 16
		}
		fmt.Printf("[ns-read:%s] n=%d first=%x\n", d.name, n, bufs[0][offset:end])
	}
	sizes[0] = n
	return 1, nil
}

func (d *chanDev) Write(bufs [][]byte, offset int) (int, error) {
	for _, buf := range bufs {
		pkt := buf[offset:]
		if len(pkt) == 0 {
			continue
		}
		if debugNetstack {
			fmt.Printf("[ns-write:%s] inject len=%d src=%x dst=%x\n", d.name, len(pkt), pkt[12:16], pkt[16:20])
		}
		var proto tcpip.NetworkProtocolNumber
		switch pkt[0] >> 4 {
		case 4:
			proto = header.IPv4ProtocolNumber
		case 6:
			proto = header.IPv6ProtocolNumber
		default:
			return 0, errors.New("仅支持 IPv4/IPv6 包")
		}
		pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(pkt)})
		d.ep.InjectInbound(proto, pkb)
		pkb.DecRef()
	}
	return len(bufs), nil
}

// WriteNotify 是 channel.Endpoint 的回调：栈发出包时被调用。
func (d *chanDev) WriteNotify() {
	pkt := d.ep.Read()
	if pkt == nil {
		return
	}
	view := pkt.ToView()
	pkt.DecRef()
	d.queueMu.Lock()
	defer d.queueMu.Unlock()
	if d.closed {
		view.Release()
		return
	}
	select {
	case d.inbound <- view:
	default:
		view.Release() // 队列满则丢弃，避免阻塞栈
	}
}

func (d *chanDev) MTU() (int, error)        { return d.mtu, nil }
func (d *chanDev) Name() (string, error)    { return "netstackx", nil }
func (d *chanDev) Events() <-chan tun.Event { return d.events }
func (d *chanDev) BatchSize() int           { return 1 }

func (d *chanDev) Close() error {
	d.closeOnce.Do(func() {
		d.ep.RemoveNotify(d.notifyHandle)
		d.ep.Close()
		d.queueMu.Lock()
		d.closed = true
		close(d.inbound)
		for view := range d.inbound {
			view.Release()
		}
		d.queueMu.Unlock()
		close(d.events)
	})
	return nil
}

var _ tun.Device = (*chanDev)(nil)
