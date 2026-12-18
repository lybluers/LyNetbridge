// Package transport 实现 WireGuard 的自定义 conn.Bind：
//
//	单 UDP socket 同时承载三类流量：
//	  1. 对端直连的 WireGuard 密文（无封装）——同局域网发现或打洞成功后使用；
//	  2. 经协调服务器中继的 WireGuard 密文（RELAY 封装）——打洞失败时的兜底；
//	  3. 与协调服务器之间的UDP 端点验证。
//
// 路径切换利用 WireGuard 原生的 endpoint 漫游机制：收到来自新地址的有效密文
// 时 WireGuard 会自动把后续流量发往该地址，因此直连/中继之间可以无缝切换，
// 上层只需维护"每个对端的当前首选目标"。
package transport

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
)

// 魔数与消息类型（仅用于服务器通道）。
var magic = [3]byte{'N', 'B', 0x02}

const (
	msgProbe = 0x01 // 端点挑战
	msgRelay = 0x02 // 中继的 WireGuard 密文
	msgPunch = 0x03 // 对端签名探测包
)

// relayHeaderLen: magic(3) + type(1) + dstFP(8) + srcFP(8)
const relayHeaderLen = 3 + 1 + 8 + 8

// Path 表示 endpoint 当前使用的传输路径类型。
type Path int

const (
	PathRelay  Path = iota // 经服务器中继
	PathDirect             // UDP 直连（局域网或打洞成功）
)

func (p Path) String() string {
	if p == PathDirect {
		return "direct"
	}
	return "relay"
}

// FP 是节点指纹：公钥前 8 字节，作为节点在传输层的短 ID。
type FP [8]byte

// FPFromPubKey 从 WireGuard 公钥计算指纹。
func FPFromPubKey(pub []byte) FP {
	var fp FP
	copy(fp[:], pub)
	return fp
}

func (fp FP) Hex() string { return fmt.Sprintf("%x", fp) }

// FPFromHex 从 16 字符 hex 解析指纹。
func FPFromHex(s string) (FP, error) {
	var fp FP
	if len(s) != 16 {
		return fp, fmt.Errorf("指纹长度错误: %q", s)
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return fp, fmt.Errorf("指纹 hex 解码失败: %w", err)
	}
	copy(fp[:], b)
	return fp, nil
}

// debugDispatch 由 NETBRIDGE_DEBUG 环境变量开启（临时调试用）。
var debugDispatch = os.Getenv("NETBRIDGE_DEBUG") != ""

// socketGen 是一次 Open 产生的 socket 世代。WireGuard 会在生命周期内
// 多次 Close/Open（例如 IpcSet listen_port 与 Up 各触发一次 BindUpdate），
// 每次世代必须独立，避免上一代关闭信号污染下一代。
type socketGen struct {
	mu      sync.Mutex
	conn    *net.UDPConn
	closeCh chan struct{}
	closed  bool
}

func (g *socketGen) close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil
	}
	g.closed = true
	close(g.closeCh)
	if g.conn != nil {
		return g.conn.Close()
	}
	return nil
}

// Transport 是 WireGuard 的 Bind 实现，同时封装与协调服务器的通道。
type Transport struct {
	myFP FP

	mu         sync.RWMutex
	gen        *socketGen
	serverAddr *net.UDPAddr
	eps        map[string]*Endpoint // "p:<fp-hex>" | "d:<ip:port>"
	proof      chan []byte
	pending    []pendingPkt
	checks     map[FP]check

	notify chan struct{}
}

// New 创建 Transport。pubKey 用于计算本节点指纹。
func New(pubKey []byte) *Transport {
	return &Transport{
		myFP: FPFromPubKey(pubKey), proof: make(chan []byte, 4),
		eps: map[string]*Endpoint{}, checks: map[FP]check{},
		notify: make(chan struct{}, 1024),
	}
}

// currentSocket 返回当前世代的活动 socket（未启动或已关闭返回 nil）。
func (t *Transport) currentSocket() *net.UDPConn {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.gen == nil {
		return nil
	}
	t.gen.mu.Lock()
	defer t.gen.mu.Unlock()
	if t.gen.closed {
		return nil
	}
	return t.gen.conn
}

// MyFP 返回本节点指纹。
func (t *Transport) MyFP() FP { return t.myFP }

// LocalPort 返回实际绑定的 UDP 端口（未启动时为 0）。
func (t *Transport) LocalPort() uint16 {
	c := t.currentSocket()
	if c == nil {
		return 0
	}
	return uint16(c.LocalAddr().(*net.UDPAddr).Port)
}

// DefaultServerPort 是协调服务器的默认 UDP 端口。
const DefaultServerPort = "8756"

// NormalizeServerAddr 规范化服务器地址：去除首尾空格；非空且未带端口时
// 自动追加默认端口（"1.2.3.4" → "1.2.3.4:8756"）。空串原样返回（局域网模式）。
func NormalizeServerAddr(addr string) string {
	addr = strings.ToLower(strings.TrimSpace(addr))
	if addr == "" || strings.Contains(addr, ":") {
		return addr
	}
	return addr + ":" + DefaultServerPort
}

// SetServer 设置协调服务器地址（host:port，端口可省略——自动补默认值）。
func (t *Transport) SetServer(hostPort string) error {
	hostPort = NormalizeServerAddr(hostPort)
	addr, err := net.ResolveUDPAddr("udp4", hostPort)
	if err != nil {
		return fmt.Errorf("解析服务器地址失败: %w", err)
	}
	t.mu.Lock()
	t.serverAddr = addr
	t.mu.Unlock()
	return nil
}

func Probe(ticket []byte) []byte          { return append([]byte{'N', 'B', 2, 1}, ticket...) }
func (t *Transport) Proof() <-chan []byte { return t.proof }
func (t *Transport) SendProbe(ticket []byte) error {
	c := t.currentSocket()
	t.mu.RLock()
	srv := t.serverAddr
	t.mu.RUnlock()
	if c == nil || srv == nil || len(ticket) != 32 {
		return errors.New("UDP 端点不可用")
	}
	_, err := c.WriteToUDP(Probe(ticket), srv)
	return err
}

// --- conn.Bind 实现 ---

// Open 实现 conn.Bind。
func (t *Transport) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	t.mu.Lock()
	if t.gen != nil {
		g := t.gen
		t.mu.Unlock()
		g.close() // 关闭上一代（wireguard-go 重新绑定时通常已先 Close）
		t.mu.Lock()
	}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: int(port)})
	if err != nil {
		t.mu.Unlock()
		return nil, 0, fmt.Errorf("监听 UDP 端口失败: %w", err)
	}
	g := &socketGen{conn: c, closeCh: make(chan struct{})}
	t.gen = g
	t.mu.Unlock()
	go t.receiveLoop(g)
	return []conn.ReceiveFunc{t.receive}, uint16(c.LocalAddr().(*net.UDPAddr).Port), nil
}

// Close 实现 conn.Bind。
func (t *Transport) Close() error {
	t.mu.Lock()
	g := t.gen
	t.gen = nil
	t.mu.Unlock()
	if g == nil {
		return nil
	}
	return g.close()
}

// SetMark 实现 conn.Bind（no-op）。
func (t *Transport) SetMark(uint32) error { return nil }

// BatchSize 实现 conn.Bind。
func (t *Transport) BatchSize() int { return 1 }

// ParseEndpoint 实现 conn.Bind。
// 支持两种形式："relay:<fp-hex>"（该节点的规范 endpoint，路径可动态切换）
// 与 "direct:<ip>:<port>"（固定直连地址）。
func (t *Transport) ParseEndpoint(s string) (conn.Endpoint, error) {
	var fpHex string
	if _, err := fmt.Sscanf(s, "relay:%16s", &fpHex); err == nil && len(fpHex) == 16 {
		if _, err := FPFromHex(fpHex); err == nil {
			return t.canonicalEndpoint(fpHex), nil
		}
	}
	if host, portStr, err := net.SplitHostPort(s); err == nil {
		if ip := net.ParseIP(host); ip != nil {
			var port int
			if _, err := fmt.Sscanf(portStr, "%d", &port); err == nil && port > 0 && port < 65536 {
				return t.directEndpoint(&net.UDPAddr{IP: ip, Port: port}), nil
			}
		}
	}
	return nil, fmt.Errorf("无法解析 endpoint: %q", s)
}

// Send 实现 conn.Bind。
func (t *Transport) Send(bufs [][]byte, ep conn.Endpoint) error {
	e, ok := ep.(*Endpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	path, addr := e.snapshot()
	c := t.currentSocket()
	t.mu.RLock()
	srv := t.serverAddr
	t.mu.RUnlock()
	if c == nil {
		return errors.New("bind 已关闭")
	}
	if path == PathDirect {
		if addr == nil {
			return errors.New("直连地址未设置")
		}
		for _, buf := range bufs {
			if _, err := c.WriteToUDP(buf, addr); err != nil {
				return err
			}
		}
		return nil
	}
	// 中继路径
	if srv == nil {
		return errors.New("无中继服务器")
	}
	for _, buf := range bufs {
		out := make([]byte, relayHeaderLen+len(buf))
		copy(out, magic[:])
		out[3] = msgRelay
		copy(out[4:12], e.relayDest[:])
		copy(out[12:20], t.myFP[:])
		copy(out[relayHeaderLen:], buf)
		if _, err := c.WriteToUDP(out, srv); err != nil {
			return err
		}
	}
	return nil
}

// receiveLoop 阻塞读取 UDP socket 并分发（随世代退出）。
func (t *Transport) receiveLoop(g *socketGen) {
	buf := make([]byte, 65535)
	for {
		g.mu.Lock()
		c, closed := g.conn, g.closed
		g.mu.Unlock()
		if closed {
			return
		}
		n, src, err := c.ReadFromUDP(buf)
		if err != nil {
			g.mu.Lock()
			done := g.closed
			g.mu.Unlock()
			if done {
				return
			}
			continue
		}
		t.dispatch(buf[:n], src)
	}
}

// dispatch 区分服务器通道消息与对端直连密文。
func (t *Transport) dispatch(pkt []byte, src *net.UDPAddr) {
	if debugDispatch {
		fmt.Printf("[dispatch] from=%s len=%d magic=%v\n", src, len(pkt), len(pkt) > 4 && pkt[0] == magic[0] && pkt[1] == magic[1] && pkt[2] == magic[2])
	}
	if len(pkt) > 4 && pkt[0] == magic[0] && pkt[1] == magic[1] && pkt[2] == magic[2] {
		if pkt[3] == msgPunch || pkt[3] == 4 {
			t.punch(pkt, src)
			return
		}
		t.mu.RLock()
		srv := t.serverAddr
		t.mu.RUnlock()
		if srv == nil || !src.IP.Equal(srv.IP) || src.Port != srv.Port {
			return // 带魔数但并非来自服务器：忽略
		}
		switch pkt[3] {
		case msgProbe:
			if len(pkt) == 36 {
				select {
				case t.proof <- append([]byte(nil), pkt[4:]...):
				default:
				}
			}
		case msgRelay:
			if len(pkt) >= relayHeaderLen+32 {
				var dstFP FP
				copy(dstFP[:], pkt[4:12])
				if dstFP == t.myFP {
					var srcFP FP
					copy(srcFP[:], pkt[12:20])
					// 只有已配置的成员才能通过中继递交数据，避免为陌生来源分配端点。
					t.mu.RLock()
					ep := t.eps["p:"+srcFP.Hex()]
					t.mu.RUnlock()
					if ep != nil {
						t.deliver(pkt[relayHeaderLen:], ep, PathRelay)
					}
				}
			}
		}
		return
	}
	// 对端直连密文（无封装）——WireGuard 的漫游机制会自动跟随该地址
	if len(pkt) >= 32 {
		t.deliver(pkt, t.directEndpoint(src), PathDirect)
	}
}

type pendingPkt struct {
	data []byte
	ep   *Endpoint
}

// deliver 缓存一条密文，供 receive() 交给 WireGuard。
func (t *Transport) deliver(pkt []byte, ep *Endpoint, path Path) {
	if debugDispatch {
		fmt.Printf("[deliver] ep=%s path=%s len=%d msgType=%d\n", ep.key, path, len(pkt), binary.LittleEndian.Uint32(pkt[:4]))
	}
	t.mu.Lock()
	if len(t.pending) >= cap(t.notify) {
		t.mu.Unlock()
		return
	}
	t.pending = append(t.pending, pendingPkt{data: append([]byte(nil), pkt...), ep: ep})
	t.mu.Unlock()

	select {
	case t.notify <- struct{}{}:
	default:
	}
}

// receive 是交给 WireGuard 的 ReceiveFunc（绑定当前世代）。
func (t *Transport) receive(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	t.mu.RLock()
	g := t.gen
	t.mu.RUnlock()
	if g == nil {
		return 0, net.ErrClosed
	}
	select {
	case <-g.closeCh:
		return 0, net.ErrClosed
	case <-t.notify:
	}
	t.mu.Lock()
	if len(t.pending) == 0 {
		t.mu.Unlock()
		return 0, nil
	}
	p := t.pending[0]
	t.pending = t.pending[1:]
	t.mu.Unlock()

	if len(p.data) > len(packets[0]) {
		return 0, nil
	}
	copy(packets[0], p.data)
	sizes[0] = len(p.data)
	eps[0] = p.ep
	if debugDispatch {
		fmt.Printf("[receive] delivered to WG ep=%s len=%d\n", p.ep.key, len(p.data))
	}
	return 1, nil
}

// --- Endpoint 管理 ---

// canonicalEndpoint 返回某节点（fp hex）的规范 endpoint：初始为中继路径，
// 上层可通过 SetPeerTarget 切换为直连。
func (t *Transport) canonicalEndpoint(fpHex string) *Endpoint {
	key := "p:" + fpHex
	t.mu.Lock()
	defer t.mu.Unlock()
	if ep, ok := t.eps[key]; ok {
		return ep
	}
	fp, _ := FPFromHex(fpHex)
	ep := &Endpoint{key: key, relayDest: fp, path: PathRelay}
	t.eps[key] = ep
	return ep
}

// directEndpoint 返回（或复用）指向固定 UDP 地址的 endpoint（漫游产生）。
// 缓存设上限：超限整体重建（对端地址有限，正常不会触顶；防极端场景泄漏）。
func (t *Transport) directEndpoint(addr *net.UDPAddr) *Endpoint {
	key := "d:" + addr.String()
	t.mu.Lock()
	defer t.mu.Unlock()
	if ep, ok := t.eps[key]; ok {
		return ep
	}
	if len(t.eps) > 4096 {
		// 保留规范 endpoint（p: 前缀），丢弃历史漫游地址
		for k := range t.eps {
			if len(k) > 2 && k[0] == 'd' && k[1] == ':' {
				delete(t.eps, k)
			}
		}
	}
	ep := &Endpoint{key: key, udp: addr, path: PathDirect}
	t.eps[key] = ep
	return ep
}

// SetPeerTarget 切换某节点规范 endpoint 的路径。
// direct 为 true 时使用 addr 直连，否则回到服务器中继。
func (t *Transport) SetPeerTarget(fp FP, direct bool, addr *net.UDPAddr) {
	t.mu.Lock()
	ep, ok := t.eps["p:"+fp.Hex()]
	t.mu.Unlock()
	if !ok {
		return
	}
	ep.setTarget(direct, addr)
}

// Endpoint 实现 conn.Endpoint，目标可动态变更。
type Endpoint struct {
	key       string
	relayDest FP // 中继目标

	mu   sync.Mutex
	udp  *net.UDPAddr // 直连目标
	path Path
}

// setTarget 在内部锁保护下切换路径。
func (e *Endpoint) setTarget(direct bool, addr *net.UDPAddr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if direct && addr != nil {
		e.path = PathDirect
		e.udp = addr
	} else {
		e.path = PathRelay
	}
}

// snapshot 返回当前路径与地址的快照。
func (e *Endpoint) snapshot() (Path, *net.UDPAddr) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.path, e.udp
}

func (e *Endpoint) ClearSrc()           {}
func (e *Endpoint) SrcToString() string { return "" }

func (e *Endpoint) DstToString() string {
	path, udp := e.snapshot()
	if path == PathDirect && udp != nil {
		return udp.String()
	}
	return "relay:" + e.relayDest.Hex()
}

func (e *Endpoint) DstToBytes() []byte {
	path, udp := e.snapshot()
	if path == PathDirect && udp != nil {
		if ip, ok := netip.AddrFromSlice(udp.IP); ok {
			ap := netip.AddrPortFrom(ip, uint16(udp.Port))
			return []byte(ap.String())
		}
	}
	return []byte("relay:" + e.relayDest.Hex())
}

func (e *Endpoint) DstIP() netip.Addr {
	_, udp := e.snapshot()
	if udp != nil {
		a, ok := netip.AddrFromSlice(udp.IP)
		if ok {
			return a.Unmap()
		}
	}
	return netip.Addr{}
}

func (e *Endpoint) SrcIP() netip.Addr { return netip.Addr{} }

// 编译期确认接口实现。
var (
	_ conn.Bind     = (*Transport)(nil)
	_ conn.Endpoint = (*Endpoint)(nil)
)
