// Package tunplat 抽象平台相关操作：创建真实 TUN、配置虚拟 IP、增删系统路由、
// 判断管理员权限。无特权/测试模式下 engine 不使用本包（改用 netstack 模拟）。
package tunplat

import (
	"net/netip"

	"golang.zx2c4.com/wireguard/tun"
)

type LAN struct {
	Prefix     netip.Prefix
	Address    netip.Addr
	MTU        int
	ManualOnly bool
	Index      int
	Name       string
}

// Forwarding 由 engine 独占。停用策略、等所有 Packet 返回后再 Close。
// Linux 使用系统转发（Packet 为 nil），Windows 在进程内做源地址转换。
type Forwarding struct {
	Packet func([]byte)
	Forget func(netip.Addr)
	Close  func() error
	Err    func() error
}

// Platform 封装平台差异。
type Platform interface {
	// CreateTUN 创建 OS 可见的 TUN 设备（名称、MTU）。
	CreateTUN(name string, mtu int) (tun.Device, error)
	// ConfigureAddress 为 TUN 配置虚拟 IP（含 /24 前缀）。
	ConfigureAddress(dev tun.Device, vip netip.Prefix) error
	// ApplyRoutes 将远端子网路由指向 TUN 设备（幂等）。
	ApplyRoutes(dev tun.Device, subnets []netip.Prefix) error
	// ClearRoutes 移除之前 ApplyRoutes 添加的路由。
	ClearRoutes(dev tun.Device, subnets []netip.Prefix) error
	// IsAdmin 报告当前是否具备管理员权限。
	IsAdmin() bool
	// Kind 返回平台描述（用于日志/UI）。
	Kind() string
}

// Default 返回当前平台实现。
func Default() Platform { return defaultPlatform() }
