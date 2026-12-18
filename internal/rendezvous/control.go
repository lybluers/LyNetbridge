// v2 只在已固定服务器身份的 TLS 通道内交换控制消息。
package rendezvous

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"
)

const ALPN = "netbridge/2"

func Pin(der []byte) string { return fmt.Sprintf("%x", sha256.Sum256(der)) }

type TrustError struct{ Pin string }

func (e *TrustError) Error() string { return "请核对并确认服务器证书指纹 " + e.Pin }

type Request struct {
	Join    *Message `json:"join,omitempty"`
	Subnets []string `json:"subnets,omitempty"`
	Proof   []byte   `json:"proof,omitempty"`
}

type Update struct {
	Error   string   `json:"error,omitempty"`
	VIP     string   `json:"vip,omitempty"`
	Ticket  []byte   `json:"ticket,omitempty"`
	Members []Member `json:"members,omitempty"`
	Ready   bool     `json:"ready"`
}

func Read(r io.Reader, v any, limit uint32) error {
	var n uint32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return err
	}
	if n == 0 || n > limit {
		return fmt.Errorf("控制帧长度异常")
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(r, data); err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

func Write(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err = binary.Write(w, binary.BigEndian, uint32(len(data))); err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

type Client struct{ *tls.Conn }

func Dial(server, pin, token string, m Message) (*Client, Update, error) {
	var u Update
	// 自签名证书使用显式 SHA-256 固定，首次探测在发送凭据之前中止。
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{ALPN}, InsecureSkipVerify: true,
		VerifyConnection: func(s tls.ConnectionState) error {
			if s.NegotiatedProtocol != ALPN || len(s.PeerCertificates) == 0 {
				return &ConnectionError{StageProtocol, errors.New("控制协议不兼容，请升级服务端和客户端至 v2")}
			}
			cert := s.PeerCertificates[0]
			got := Pin(cert.Raw)
			if pin == "" {
				return &TrustError{got}
			}
			if pin != got {
				return &ConnectionError{StagePinChanged, fmt.Errorf("服务器证书指纹变更，已拒绝连接。原指纹 %s，新指纹 %s", pin, got)}
			}
			now := time.Now()
			if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
				return &ConnectionError{StageCertificateTime, errors.New("证书已过期或尚未生效，请检查系统时间")}
			}
			return nil
		}}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp4", server, cfg)
	if err != nil {
		return nil, u, dialError(err)
	}
	c := &Client{conn}
	m.Token = token
	u, err = c.exchange(Request{Join: &m})
	if err == nil && (!ValidVIP(u.VIP) || len(u.Ticket) != 32) {
		err = errors.New("服务器返回无效的地址或会话")
	}
	if err != nil {
		c.Close()
		var typed *ConnectionError
		if !errors.As(err, &typed) {
			err = &ConnectionError{StageRegister, err}
		}
		return nil, Update{}, err
	}
	return c, u, nil
}

func (c *Client) Sync(subnets []string, proof []byte) (Update, error) {
	return c.exchange(Request{Subnets: subnets, Proof: proof})
}
func (c *Client) exchange(req Request) (u Update, err error) {
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if err = Write(c, req); err == nil {
		err = Read(c, &u, 1<<20)
	}
	if err == nil && u.Error != "" {
		return Update{}, rejection(u.Error)
	}
	return
}

var Pool = netip.MustParsePrefix("100.96.42.0/24")

func ValidVIP(s string) bool {
	ip, err := netip.ParseAddr(s)
	return err == nil && Pool.Contains(ip) && ip.As4()[3] > 0 && ip.As4()[3] < 255
}

var private = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")}

func ValidLAN(p netip.Prefix) bool {
	for _, r := range private {
		if p.Bits() >= r.Bits() && p.Bits() <= 30 && r.Contains(p.Addr()) {
			return true
		}
	}
	return false
}
func Validate(list []string) error {
	if len(list) > 32 {
		return fmt.Errorf("最多共享 32 个网段")
	}
	seen := map[netip.Prefix]bool{}
	for _, s := range list {
		p, err := netip.ParsePrefix(s)
		if err != nil || !ValidLAN(p) || p != p.Masked() || seen[p] {
			return fmt.Errorf("无效或重复的私有 IPv4 网段 %q", s)
		}
		seen[p] = true
	}
	return nil
}
