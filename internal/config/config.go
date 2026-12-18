// Package config 定义并持久化节点配置文件。
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"netbridge/internal/identity"
)

// NetworkConfig 描述节点加入的一个虚拟网络。
type NetworkConfig struct {
	Version   int               `json:"version,omitempty"`
	Pin       string            `json:"pin,omitempty"`
	AutoShare bool              `json:"autoShare,omitempty"`
	Aliases   map[string]string `json:"aliases,omitempty"` // 对端指纹和真实前缀 → 本机上次使用的访问前缀

	Name          string   `json:"name"`                    // 网络名（唯一标识）
	Server        string   `json:"server,omitempty"`        // 协调服务器 host:port；空 = 仅局域网发现模式
	Token         string   `json:"token,omitempty"`         // 由口令推导的本地凭据（hex），用于向服务器证明身份
	VirtualIP     string   `json:"virtualIp,omitempty"`     // 本节点在该网络中的虚拟 IP
	Enabled       bool     `json:"enabled"`                 // 是否启用该网络
	SharedSubnets []string `json:"sharedSubnets,omitempty"` // 本节点向对端共享的子网 CIDR 列表
}

// UIConfig 是本地界面相关配置。
type UIConfig struct {
	HTTPAddr      string `json:"httpAddr,omitempty"`      // 本地 UI 监听地址，默认 127.0.0.1:47210
	NoWindow      bool   `json:"noWindow,omitempty"`      // 启动时不弹出窗口（仅服务模式）
	NoElevate     bool   `json:"noElevate,omitempty"`     // 不尝试自动提权（调试用）
	LaunchBrowser bool   `json:"launchBrowser,omitempty"` // 用系统浏览器代替内置窗口
}

// Config 是节点完整配置。
type Config struct {
	PrivateKey string          `json:"privateKey"` // base64
	NodeName   string          `json:"nodeName"`
	ListenPort int             `json:"listenPort,omitempty"` // 0 = 随机端口
	LogLevel   string          `json:"logLevel,omitempty"`   // debug|info|warn|error
	FakeTUN    bool            `json:"-"`                    // 测试模式：使用内存 TUN（仅命令行开关可设）
	Archived   []NetworkConfig `json:"archived,omitempty"`
	Networks   []NetworkConfig `json:"networks,omitempty"`
	UI         UIConfig        `json:"ui,omitempty"`
}

// PublicKey 返回配置对应的公钥。
func (c *Config) PublicKey() ([]byte, error) {
	priv, err := identity.DecodeKey(c.PrivateKey)
	if err != nil {
		return nil, err
	}
	return identity.PublicKeyFromPrivateKey(priv)
}

// Network 返回指定名称的网络配置。
func (c *Config) Network(name string) *NetworkConfig {
	for i := range c.Networks {
		if c.Networks[i].Name == name {
			return &c.Networks[i]
		}
	}
	return nil
}

// Store 负责配置文件的读写。
type Store struct {
	dir string
}

// NewStore 创建绑定到指定目录的存储；dir 为空时使用默认目录。
func NewStore(dir string) (*Store, error) {
	if dir == "" {
		var err error
		dir, err = identity.DefaultConfigDir()
		if err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("创建配置目录失败: %w", err)
	}
	return &Store{dir: dir}, nil
}

// Dir 返回配置目录。
func (s *Store) Dir() string { return s.dir }

func (s *Store) path() string { return filepath.Join(s.dir, "config.json") }

// Load 读取配置；首次使用（文件不存在）时生成新身份并返回默认配置。
func (s *Store) Load() (*Config, error) {
	data, err := os.ReadFile(s.path())
	if errors.Is(err, os.ErrNotExist) {
		cfg, err := s.newDefault()
		if err != nil {
			return nil, err
		}
		if err := s.Save(cfg); err != nil {
			return nil, err
		}
		return cfg, nil
	}
	if err != nil {
		return nil, fmt.Errorf("读取配置失败: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("解析配置失败: %w", err)
	}
	return &cfg, nil
}

func (s *Store) newDefault() (*Config, error) {
	priv, err := identity.GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "node"
	}
	return &Config{
		PrivateKey: identity.EncodeKey(priv),
		NodeName:   hostname,
		LogLevel:   "info",
	}, nil
}

// Save 将配置写回磁盘。
func (s *Store) Save(cfg *Config) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("写入配置失败: %w", err)
	}
	return os.Rename(tmp, s.path())
}
