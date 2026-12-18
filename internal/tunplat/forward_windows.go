package tunplat

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// NETWORK 层按网卡、本机地址、对端网段三者限定回复来源。TCP/UDP
// 只接收本进程保留的端口，ICMP 等无专用端口的协议只读取副本。
func replyScope(lans []LAN) string {
	var matches []string
	for _, l := range lans {
		base := l.Prefix.Masked().Addr().As4()
		last := base
		be.PutUint32(last[:], be.Uint32(base[:])|(^uint32(0)>>l.Prefix.Bits()))
		matches = append(matches, fmt.Sprintf("(ifIdx == %d and ip.DstAddr == %s and ip.SrcAddr >= %s and ip.SrcAddr <= %s)", l.Index, l.Address, l.Prefix.Masked().Addr(), netip.AddrFrom4(last)))
	}
	return "inbound and ip and !loopback and (" + strings.Join(matches, " or ") + ")"
}

func replyFilter(lans []LAN, tcp, udp portRange) string {
	return fmt.Sprintf("%s and ((tcp.DstPort >= %d and tcp.DstPort <= %d) or (udp.DstPort >= %d and udp.DstPort <= %d))",
		replyScope(lans), tcp.first, tcp.last(), udp.first, udp.last())
}

type windowsForwarder struct {
	lans          []LAN
	pool          netip.Prefix
	mtu           int
	reply         func([]byte) bool
	ports, copies *divertHandle
	mu            sync.Mutex
	fragments     reassembler
	nat           *lanNAT
	err           error
	wg            sync.WaitGroup
	stopping      atomic.Bool
}

func (w *windowsForwarder) forget(ip netip.Addr) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.nat.forget(ip, time.Now())
	for k := range w.fragments.groups {
		if netip.AddrFrom4([4]byte(k.addrs[:4])) == ip {
			delete(w.fragments.groups, k)
		}
	}
}

func (w *windowsForwarder) failure() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.err
}

// 每次发送前核对实际出口和源地址，降低网卡变化或 VPN 路由切换带来的误转风险。
func (w *windowsForwarder) egress(dst netip.Addr) *LAN {
	var idx uint32
	if windows.GetBestInterfaceEx(&windows.SockaddrInet4{Addr: dst.As4()}, &idx) != nil {
		return nil
	}
	var chosen *LAN
	for i := range w.lans {
		l := &w.lans[i]
		if dst == l.Address {
			return nil
		}
		if uint32(l.Index) == idx && l.Prefix.Contains(dst) && (chosen == nil || chosen.Prefix.Bits() < l.Prefix.Bits()) {
			chosen = l
		}
	}
	if chosen == nil {
		return nil
	}
	id, err := winipcfg.LUIDFromIndex(idx)
	if err != nil {
		return nil
	}
	row, err := id.IPAddress(chosen.Address)
	if err != nil || int(row.OnLinkPrefixLength) != chosen.Prefix.Bits() {
		return nil
	}
	return chosen
}

func (w *windowsForwarder) packet(p []byte) {
	if len(p) < 20 || !w.pool.Contains(srcIP(p)) {
		return
	}
	l := w.egress(dstIP(p))
	if l == nil {
		return
	}
	if feedback := mtuFeedback(p, l.MTU, l.Address); feedback != nil {
		w.reply(feedback)
		return
	}
	now := time.Now()
	w.mu.Lock()
	p = w.fragments.add(p, now)
	ok := p != nil && w.err == nil && w.nat.out(p, l.Address, now)
	w.mu.Unlock()
	if !ok {
		return
	}
	fragmentIPv4(p, l.MTU, func(b []byte) { w.send(b, uint32(l.Index)) })
}

func (w *windowsForwarder) send(p []byte, index uint32) {
	// OUTBOUND，IP/TCP/UDP 校验和已计算。Windows 按目标路由选择出口。
	addr := divertAddress{IfIdx: index, Flags: 1<<17 | 1<<21 | 1<<22 | 1<<23}
	if err := w.ports.send(p, &addr); err != nil {
		slog.Debug("局域网发送失败", "err", err)
	}
}

func (w *windowsForwarder) receive(h *divertHandle) {
	defer w.wg.Done()
	buf := make([]byte, 65535)
	for !w.stopping.Load() {
		var addr divertAddress
		n, err := h.recv(buf, &addr)
		if err != nil {
			w.mu.Lock()
			if w.err == nil {
				w.err = err
			}
			w.mu.Unlock()
			return
		}
		// NETWORK 层默认接收重组后的报文。只有本实例有映射的回复可进入 WireGuard。
		p := buf[:n]
		if n < 20 {
			continue
		}
		feedback := mtuFeedback(p, w.mtu, dstIP(p))
		w.mu.Lock()
		matched := w.nat.in(p, time.Now())
		if matched && feedback == nil {
			// 与成员撤销同步，确保旧回复不会写入新成员的队列。
			fragmentIPv4(p, w.mtu, func(b []byte) { w.reply(b) })
		}
		w.mu.Unlock()
		if matched {
			if feedback != nil {
				w.send(feedback, addr.IfIdx)
			}
		} else if h == w.ports {
			// 保留端口中没有对应映射的包按原样交还系统。copies 的原包由系统继续处理。
			if err := h.send(p, &addr); err != nil {
				slog.Debug("交还未匹配的回包失败", "err", err)
			}
		}
	}
}

// Forward 不创建 WinNAT、不更改任何网卡的转发开关。所有资源随共享关闭释放。
func Forward(_ tun.Device, lans []LAN, pool netip.Prefix, mtu int, reply func([]byte) bool) (*Forwarding, error) {
	if len(lans) == 0 || reply == nil {
		return nil, errors.New("无可用局域网或回包通道")
	}
	var tcp, udp portRange
	var freeTCP, freeUDP func()
	var err error
	tcp.first, tcp.count, freeTCP, err = reservePorts(6)
	if err != nil {
		return nil, err
	}
	udp.first, udp.count, freeUDP, err = reservePorts(17)
	if err != nil {
		freeTCP()
		return nil, err
	}
	w := &windowsForwarder{lans: lans, pool: pool, mtu: mtu, reply: reply, nat: newNAT(tcp, udp)}
	w.ports, err = openDivert(replyFilter(lans, tcp, udp), 0)
	if err == nil {
		const sniffRecvOnly = 1 | 4
		filter := replyScope(lans) + " and ((icmp and (icmp.Type == 0 or icmp.Type == 3 or icmp.Type == 11 or icmp.Type == 12)) or (ip.Protocol != 1 and ip.Protocol != 6 and ip.Protocol != 17))"
		w.copies, err = openDivert(filter, sniffRecvOnly)
		if err != nil {
			w.ports.close()
		}
	}
	if err != nil {
		freeUDP()
		freeTCP()
		return nil, fmt.Errorf("无法启动 WinDivert，请确认以管理员身份运行并完整解压 windivert 目录。%w", err)
	}
	w.wg.Add(2)
	go w.receive(w.ports)
	go w.receive(w.copies)
	var once sync.Once
	cleanup := func() (result error) {
		once.Do(func() {
			w.stopping.Store(true)
			err := errors.Join(w.ports.shutdown(), w.copies.shutdown())
			// 同时处理 shutdown 与进入 Recv 交错的情况。
			if err != nil {
				done := make(chan struct{})
				go func() { w.wg.Wait(); close(done) }()
				ticker := time.NewTicker(50 * time.Millisecond)
				defer ticker.Stop()
			wait:
				for {
					select {
					case <-done:
						break wait
					case <-ticker.C:
						windows.CancelIoEx(w.ports.handle, nil)
						windows.CancelIoEx(w.copies.handle, nil)
					}
				}
			} else {
				w.wg.Wait()
			}
			err = errors.Join(err, w.ports.close(), w.copies.close())
			freeUDP()
			freeTCP()
			result = err
		})
		return result
	}
	slog.Info("已开启 Windows 局域网共享，使用进程内地址转换", "interfaces", len(lans))
	return &Forwarding{Packet: w.packet, Forget: w.forget, Close: cleanup, Err: w.failure}, nil
}
