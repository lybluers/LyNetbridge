package tunwrap

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/netip"
	"os"
	"sync"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"netbridge/internal/rendezvous"
)

const replyQueueSize = 256

type readResult struct {
	packet []byte
	err    error
}

type replyMux struct {
	host      chan readResult
	stop      chan struct{}
	stopped   chan struct{}
	closeOnce sync.Once
	closeErr  error
}

func (m *replyMux) closed() bool {
	select {
	case <-m.stop:
		return true
	default:
		return false
	}
}

// NewWithReplies 用于单包读取的 Wintun。系统 TUN 即使长期没有流量，
// WireGuard 也能立即读取转发器返回的局域网数据包。
func NewWithReplies(dev tun.Device, vip netip.Addr) *Wrapper {
	w := New(dev, vip)
	w.mux = &replyMux{host: make(chan readResult, 1), stop: make(chan struct{}), stopped: make(chan struct{})}
	w.SetSubnets(nil)
	go w.mux.readHost(dev)
	return w
}

// readHost 是唯一从系统网卡读取的协程，关闭时由底层设备解除阻塞。
func (m *replyMux) readHost(dev tun.Device) {
	defer close(m.stopped)
	defer close(m.host)
	// 多读一个字节，识别超出 WireGuard 缓冲区上限的包，避免静默截断。
	buf := make([]byte, device.MaxContentSize+1)
	bufs, sizes := [][]byte{buf}, []int{0}
	for !m.closed() {
		n, err := dev.Read(bufs, sizes, 0)
		r := readResult{err: err}
		if n > 0 && sizes[0] > 0 && sizes[0] <= device.MaxContentSize {
			r.packet = bytes.Clone(buf[:sizes[0]])
		} else if err == nil {
			continue
		}
		select {
		case <-m.stop:
			return
		case m.host <- r:
		}
		if err != nil {
			return
		}
	}
}

// Reply 复制已完成反向地址转换的回复，队列满时丢包而不阻塞网络线程。
func (w *Wrapper) Reply(packet []byte) bool {
	p := w.current.Load()
	if p.replies == nil || len(packet) > device.MaxContentSize || !validIPv4(packet) ||
		int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) {
		return false
	}
	src := netip.AddrFrom4([4]byte(packet[12:16]))
	dst := netip.AddrFrom4([4]byte(packet[16:20]))
	if !p.shared(src) || dst == w.vip || !hostIn(rendezvous.Pool, dst) {
		return false
	}
	if w.mux.closed() || w.current.Load() != p {
		return false
	}
	select {
	case p.replies <- bytes.Clone(packet):
		return true
	default:
		return false
	}
}

func (w *Wrapper) readPlain(bufs [][]byte, sizes []int, off int) (int, error) {
	m := w.mux
	if m == nil {
		return w.Device.Read(bufs, sizes, off)
	}
	if len(bufs) == 0 || len(sizes) == 0 || off < 0 || off > len(bufs[0]) {
		return 0, os.ErrInvalid
	}
	for !m.closed() {
		p := w.current.Load()
		var r readResult
		select {
		case <-m.stop:
			return 0, os.ErrClosed
		case <-p.replaced:
			continue
		case data := <-p.replies:
			if w.current.Load() != p {
				continue
			}
			r.packet = data
		case host, ok := <-m.host:
			if !ok {
				return 0, os.ErrClosed
			}
			r = host
		}
		if len(r.packet) == 0 {
			return 0, r.err
		}
		if len(r.packet) > len(bufs[0])-off {
			return 0, io.ErrShortBuffer
		}
		sizes[0] = copy(bufs[0][off:], r.packet)
		return 1, r.err
	}
	return 0, os.ErrClosed
}

func (w *Wrapper) Close() error {
	m := w.mux
	if m == nil {
		return w.Device.Close()
	}
	m.closeOnce.Do(func() {
		close(m.stop)
		w.SetSubnets(nil)
		m.closeErr = w.Device.Close()
		<-m.stopped
	})
	return m.closeErr
}
