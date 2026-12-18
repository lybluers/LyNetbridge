// Package server 按网络隔离 TLS 协调及 WireGuard UDP 中继。
package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"netbridge/internal/identity"
	rv "netbridge/internal/rendezvous"
)

type member struct {
	rv.Member
	key               memberKey
	conn              net.Conn
	ticket, challenge [32]byte
	inviteHash        [32]byte
	pending           netip.AddrPort
	expires           time.Time
	endpoint          netip.AddrPort
	last              time.Time
}
type memberKey struct{ network, fp string }
type relaySource struct {
	addr netip.AddrPort
	fp   string
}
type Server struct {
	log         *slog.Logger
	cert        tls.Certificate
	verifier    []byte
	mu          sync.Mutex
	members     map[memberKey]*member
	sources     map[relaySource]*member
	allowCreate bool
	invites     map[[32]byte]invitation
	tickets     map[[32]byte]*member
	conns       map[net.Conn]bool
	udp         *net.UDPConn
	tcp         net.Listener
	closed      bool
	wg          sync.WaitGroup
}

func (s *Server) valid(token string) bool {
	return len(token) == 64 && hmac.Equal(s.verifier, verifier(token))
}

// 系统分配的临时端口只保证对一种协议可用。两者都绑定成功后再发布地址。
// 端口 0 时交替从 TCP、UDP 申请，避开 Windows 中不同的端口保留区间。
func listenPair(port int) (*net.TCPListener, *net.UDPConn, error) {
	var last error
	attempts := 1
	if port == 0 {
		attempts = 16
	}
	for i := 0; i < attempts; i++ {
		tcpPort := port
		var l *net.TCPListener
		var c *net.UDPConn
		if i%2 == 1 {
			c, last = net.ListenUDP("udp4", &net.UDPAddr{})
			if last != nil {
				continue
			}
			tcpPort = c.LocalAddr().(*net.UDPAddr).Port
		}
		l, last = net.ListenTCP("tcp4", &net.TCPAddr{Port: tcpPort})
		if last != nil {
			if c != nil {
				c.Close()
			}
			continue
		}
		if c == nil {
			udpPort := l.Addr().(*net.TCPAddr).Port
			c, last = net.ListenUDP("udp4", &net.UDPAddr{Port: udpPort})
			if last != nil {
				l.Close()
				continue
			}
		}
		return l, c, nil
	}
	return nil, nil, last
}

func (s *Server) Listen(port int) error {
	tcp, c, err := listenPair(port)
	if err != nil {
		return err
	}
	l := tls.NewListener(tcp, &tls.Config{Certificates: []tls.Certificate{s.cert}, MinVersion: tls.VersionTLS13, NextProtos: []string{rv.ALPN}})
	s.udp, s.tcp = c, l
	s.log.Info("协调服务器已启动", "TCP/UDP", l.Addr(), "SHA256", s.Pin())
	s.wg.Add(2)
	go s.accept()
	go s.datagrams()
	return nil
}
func (s *Server) UDPAddr() *net.UDPAddr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: s.udp.LocalAddr().(*net.UDPAddr).Port}
}
func (s *Server) Close() {
	s.mu.Lock()
	s.closed = true
	if s.tcp != nil {
		s.tcp.Close()
		s.udp.Close()
	}
	for c := range s.conns {
		c.SetDeadline(time.Now())
		c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}
func (s *Server) accept() {
	defer s.wg.Done()
	for {
		c, err := s.tcp.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closed || len(s.conns) >= 300 {
			s.mu.Unlock()
			c.Close()
			continue
		}
		s.conns[c] = true
		s.wg.Add(1)
		s.mu.Unlock()
		go s.session(c.(*tls.Conn))
	}
}

func (s *Server) session(c *tls.Conn) {
	var m *member
	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		delete(s.conns, c)
		if m != nil && s.members[m.key] == m {
			s.remove(m)
		}
		s.mu.Unlock()
		c.Close()
	}()
	c.SetDeadline(time.Now().Add(8 * time.Second))
	if c.Handshake() != nil || c.ConnectionState().NegotiatedProtocol != rv.ALPN {
		return
	}
	for {
		var req rv.Request
		if rv.Read(c, &req, 16384) != nil {
			return
		}
		var u rv.Update
		s.mu.Lock()
		if req.Network != nil {
			if req.Join != nil || req.Proof != nil || req.Subnets != nil {
				u.Error = "会话已失效"
			} else {
				u.Network, u.Error = s.network(m, req.Network, time.Now())
			}
		} else if m == nil {
			m, u.Error = s.register(c, req.Join)
			if m != nil {
				u.Ticket = m.ticket[:]
			}
		} else if s.members[m.key] != m || req.Join != nil {
			u.Error = "会话已失效"
		} else if err := rv.Validate(req.Subnets); err != nil {
			u.Error = err.Error()
		} else {
			if len(req.Proof) == 32 && m.pending.IsValid() && time.Now().Before(m.expires) && hmac.Equal(req.Proof, m.challenge[:]) {
				src := relaySource{m.pending, m.FP}
				if other := s.sources[src]; other != nil && other != m && other.ready() {
					u.Error = "会话已失效"
				} else {
					s.forgetSource(m)
					s.sources[src] = m
					m.endpoint = m.pending
					m.Addr = m.pending.String()
					m.pending = netip.AddrPort{}
					m.last = time.Now()
				}
			}
			m.Subnets = req.Subnets
		}
		if m != nil && u.Error == "" {
			if invite, ok := s.invites[m.inviteHash]; ok {
				u.InvitePending = invite.by == m.key && time.Now().Before(invite.expires)
			}
			u.VIP = m.VirtualIP
			u.Ready = m.ready()
			if u.Ready && req.Network == nil {
				u.Members = s.snapshot(m)
			}
		}
		s.mu.Unlock()
		c.SetWriteDeadline(time.Now().Add(4 * time.Second))
		if rv.Write(c, u) != nil || m == nil || (u.Error != "" && u.Error != rv.InviteLimit && u.Error != rv.InviteUnavailable) {
			return
		}
		c.SetReadDeadline(time.Now().Add(20 * time.Second))
	}
}

func (m *member) ready() bool { return m.endpoint.IsValid() && time.Since(m.last) < 25*time.Second }
func (s *Server) forgetSource(m *member) {
	src := relaySource{m.endpoint, m.FP}
	if s.sources[src] == m {
		delete(s.sources, src)
	}
}
func (s *Server) remove(m *member) {
	s.forgetSource(m)
	delete(s.members, m.key)
	delete(s.tickets, m.ticket)
}
func (s *Server) snapshot(viewer *member) []rv.Member {
	list := []rv.Member{}
	for _, peer := range s.members {
		if (viewer == nil || peer.key.network == viewer.key.network) && peer.ready() {
			list = append(list, peer.Member)
		}
	}
	return list
}
func (s *Server) register(c net.Conn, j *rv.Message) (*member, string) {
	if j == nil {
		return nil, "网络口令错误，请检查后重试"
	}
	key := memberKey{fp: j.FP}
	if rv.Independent(j.Token) {
		if !s.allowCreate {
			return nil, rv.CreateDisabled
		}
		var ok bool
		if key.network, ok = s.networkID(j.Token); !ok {
			return nil, rv.InvalidNetwork
		}
	} else if !s.valid(j.Token) {
		return nil, "网络口令错误，请检查后重试"
	}
	pub, err := identity.DecodeKey(j.Pub)
	if err != nil || identity.Fingerprint(pub) != j.FP || len(j.Name) > 128 {
		return nil, "节点信息无效"
	}
	if old := s.members[key]; old != nil {
		if old.Pub != j.Pub {
			return nil, "公钥指纹冲突"
		}
		old.conn.SetDeadline(time.Now())
		s.remove(old)
		j.VirtualIP = old.VirtualIP
	}
	used := map[string]bool{}
	for _, other := range s.members {
		if other.key.network == key.network {
			used[other.VirtualIP] = true
		}
	}
	vip := j.VirtualIP
	if !rv.ValidVIP(vip) || used[vip] {
		vip = ""
		for i := 0; i < 254; i++ {
			a := rv.Pool.Addr().As4()
			a[3] = byte(1 + (int(pub[0])+i)%254)
			v := netip.AddrFrom4(a).String()
			if !used[v] {
				vip = v
				break
			}
		}
	}
	if vip == "" {
		return nil, "虚拟网段地址已用完"
	}
	m := &member{Member: rv.Member{Overlay: j.Overlay, FP: j.FP, Pub: j.Pub, Name: j.Name, VirtualIP: vip, Online: true}, conn: c}
	rand.Read(m.ticket[:])
	m.key = key
	s.members[key] = m
	s.tickets[m.ticket] = m
	return m, ""
}

// TLS 下发票据，UDP 向实际源地址发随机挑战，只有在同一 TLS 会话内回传才激活端点。
func (s *Server) datagrams() {
	defer s.wg.Done()
	buf := make([]byte, 2048)
	for {
		n, from, err := s.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		if n < 4 || string(buf[:3]) != "NB\x02" {
			continue
		}
		var dst netip.AddrPort
		var data []byte
		s.mu.Lock()
		switch {
		case buf[3] == 1 && n == 36:
			if m := s.tickets[[32]byte(buf[4:36])]; m != nil {
				// 重试包可能先于第一份 TLS 证明抵达。同一端点的未完成验证复用挑战，
				// 不延长有效期，已验证或来源变化后仍须使用新挑战。
				if m.pending != from || !time.Now().Before(m.expires) {
					m.pending = from
					rand.Read(m.challenge[:])
					m.expires = time.Now().Add(8 * time.Second)
				}
				dst = from
				data = append([]byte{'N', 'B', 2, 1}, m.challenge[:]...)
			}
		case buf[3] == 2 && n > 20:
			// 从已完成 UDP 验证的源端点确定网络，数据包不能指定网络。
			a := s.sources[relaySource{from, hex.EncodeToString(buf[12:20])}]
			if a != nil && a.ready() {
				b := s.members[memberKey{a.key.network, hex.EncodeToString(buf[4:12])}]
				if b != nil && a != b && b.ready() {
					dst = b.endpoint
					data = buf[:n]
				}
			}
		}
		s.mu.Unlock()
		if dst.IsValid() {
			s.udp.WriteToUDPAddrPort(data, dst)
		}
	}
}
func (s *Server) Stats() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return map[string]any{"members": s.snapshot(nil), "protocol": rv.ALPN, "allowCreate": s.allowCreate}
}
