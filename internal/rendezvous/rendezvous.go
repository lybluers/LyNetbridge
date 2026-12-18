// Package rendezvous 定义 TLS 控制消息和局域网发现认证。
package rendezvous

import (
	"fmt"

	"golang.org/x/crypto/argon2"
)

// Member 描述网络中的一个成员节点。
type Member struct {
	Overlay   bool     `json:"overlay,omitempty"`
	FP        string   `json:"fp"`                // 节点指纹（16 hex）
	Pub       string   `json:"pub,omitempty"`     // 完整公钥（base64）
	Name      string   `json:"name"`              // 节点显示名
	VirtualIP string   `json:"vip,omitempty"`     // 分配的虚拟 IP
	Subnets   []string `json:"subnets,omitempty"` // 该节点共享的子网 CIDR
	Addr      string   `json:"addr,omitempty"`    // 服务器观察到的 UDP 端点（ip:port）
	Online    bool     `json:"online"`            // 服务器视角是否在线
}

// Message 是客户端→服务器的控制消息。
type Message struct {
	Overlay   bool   `json:"overlay,omitempty"`
	FP        string `json:"fp"`
	Name      string `json:"name,omitempty"`
	Pub       string `json:"pub,omitempty"`   // 完整公钥（base64）
	Token     string `json:"token,omitempty"` // 仅在 TLS 认证阶段发送
	VirtualIP string `json:"vip,omitempty"`   // 请求保持的虚拟 IP
}

// DeriveToken 以证书指纹为盐，使不同服务器的凭据彼此独立。
func DeriveToken(network, password string) string {
	return fmt.Sprintf("%x", argon2.IDKey([]byte(password), []byte("netbridge/v2/"+network), 2, 32768, 2, 32))
}
