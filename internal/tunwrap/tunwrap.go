// Package tunwrap 在解密后限制共享范围，并在 Windows 上将局域网回复交回 WireGuard。
package tunwrap

import (
	"encoding/binary"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/tun"
	"netbridge/internal/rendezvous"
)

type policy struct {
	subnets  []netip.Prefix
	forward  func([]byte)
	replies  chan []byte
	replaced chan struct{}
}

type Wrapper struct {
	tun.Device
	vip     netip.Addr
	current atomic.Pointer[policy]
	peers   atomic.Pointer[peerTable]
	// 切换转发器时等待正在执行的回调，避免清理仍在使用的资源。
	forwardMu sync.RWMutex
	mux       *replyMux
}

func New(dev tun.Device, vip netip.Addr) *Wrapper {
	w := &Wrapper{Device: dev, vip: vip}
	w.current.Store(&policy{})
	return w
}

func (w *Wrapper) SetSubnets(subnets []netip.Prefix) { w.SetForwarder(subnets, nil) }

// SetForwarder 原子替换网段和转发器。forward 在 Write 内同步处理一个 IPv4 包，
// 可以改写包，不能在返回后继续持有其内存。nil 表示由系统转发。
func (w *Wrapper) SetForwarder(subnets []netip.Prefix, forward func([]byte)) {
	next := &policy{subnets: slices.Clone(subnets), forward: forward}
	if w.mux != nil {
		next.replaced = make(chan struct{})
		if forward != nil {
			next.replies = make(chan []byte, replyQueueSize)
		}
	}
	w.forwardMu.Lock()
	defer w.forwardMu.Unlock()
	if old := w.current.Swap(next); old.replaced != nil {
		// 唤醒使用旧策略的 Read。旧回复队列不复用，避免串到新连接。
		close(old.replaced)
	}
}

func validIPv4(p []byte) bool {
	if len(p) < 20 || p[0]>>4 != 4 {
		return false
	}
	end := int(p[0]&15) * 4
	if end < 20 || end > len(p) {
		return false
	}
	// 不允许源路由选项改变已验证的目的地址。
	for i := 20; i < end; {
		switch p[i] {
		case 0:
			i = end
		case 1:
			i++
		case 131, 137:
			return false
		default:
			if i+1 >= end || p[i+1] < 2 || i+int(p[i+1]) > end {
				return false
			}
			i += int(p[i+1])
		}
	}
	return true
}

// 不允许把网段地址或定向广播地址当作主机。
func hostIn(sub netip.Prefix, ip netip.Addr) bool {
	if !sub.Contains(ip) || sub.Addr() == ip {
		return false
	}
	mask := ^uint32(0) >> sub.Bits()
	addr := ip.As4()
	return binary.BigEndian.Uint32(addr[:])&mask != mask
}

func (p *policy) shared(ip netip.Addr) bool {
	found := false
	for _, sub := range p.subnets {
		if sub.Contains(ip) {
			if !hostIn(sub, ip) {
				return false
			}
			found = true
		}
	}
	return found
}

func (w *Wrapper) allow(packet []byte) bool {
	if !validIPv4(packet) {
		return false
	}
	dst := netip.AddrFrom4([4]byte(packet[16:20]))
	// WireGuard 已验证来源与对端 AllowedIPs 的绑定。LAN 回包只能送本机。
	if dst == w.vip {
		return true
	}
	src := netip.AddrFrom4([4]byte(packet[12:16]))
	return src != w.vip && hostIn(rendezvous.Pool, src) && w.current.Load().shared(dst)
}

// toHost 返回 true 时由底层 TUN 处理。回调和清理互斥，系统写入不持有锁，
// 这样关闭 Linux TUN 时不依赖仍在阻塞的内核写入。
func (w *Wrapper) toHost(packet []byte) bool {
	w.forwardMu.RLock()
	defer w.forwardMu.RUnlock()
	if !w.allow(packet) {
		return false
	}
	p := w.current.Load()
	if p.forward == nil || netip.AddrFrom4([4]byte(packet[16:20])) == w.vip {
		return true
	}
	p.forward(packet)
	return false
}

func (w *Wrapper) Write(bufs [][]byte, off int) (int, error) {
	if off < 0 {
		return 0, os.ErrInvalid
	}
	if w.mux != nil && w.mux.closed() {
		return 0, os.ErrClosed
	}
	// 批次通过筛选前可直接使用原切片。跳过包后限制容量，禁止 append
	// 覆盖 WireGuard 持有的缓冲区索引。
	out := bufs
	filtered := false
	for i, buf := range bufs {
		var payload []byte
		if len(buf) >= off {
			payload = w.inbound(buf[off:])
		}
		pass := payload != nil && w.toHost(payload)
		if pass && len(payload) != len(buf)-off {
			copy(buf[off:], payload)
			buf = buf[:off+len(payload)]
			if !filtered {
				out = bufs[:i:i]
				filtered = true
			}
		}
		if !pass && !filtered {
			out = bufs[:i:i]
			filtered = true
		} else if pass && filtered {
			out = append(out, buf)
		}
	}
	if len(out) > 0 {
		if _, err := w.Device.Write(out, off); err != nil {
			return 0, err
		}
	}
	return len(bufs), nil
}
