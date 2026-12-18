//go:build windows

// Windows 平台实现：WinTun + winipcfg。
package tunplat

import (
	"fmt"
	"log/slog"
	"net/netip"
	"sync"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

type windowsPlatform struct {
	log *slog.Logger

	mu     sync.Mutex
	routes map[netip.Prefix]bool // 已添加的远端路由
}

func defaultPlatform() Platform {
	return &windowsPlatform{log: slog.Default(), routes: map[netip.Prefix]bool{}}
}

func (p *windowsPlatform) Kind() string { return "windows(wintun)" }

// IsAdmin 判断当前进程是否以管理员运行。
func (p *windowsPlatform) IsAdmin() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// CreateTUN 创建名为 name 的 WinTun 适配器（需要 wintun.dll 与管理员权限）。
func (p *windowsPlatform) CreateTUN(name string, mtu int) (tun.Device, error) {
	dev, err := tun.CreateTUN(name, mtu)
	if err != nil {
		return nil, fmt.Errorf("创建 WinTun 适配器失败（需管理员权限与 wintun.dll）: %w", err)
	}
	p.log.Info("已创建 WinTun 适配器", "name", name, "mtu", mtu)
	return dev, nil
}

// ConfigureAddress 设置虚拟 IP 并确保适配器 up。
func (p *windowsPlatform) ConfigureAddress(dev tun.Device, vip netip.Prefix) error {
	nt, ok := dev.(*tun.NativeTun)
	if !ok {
		return fmt.Errorf("不是 NativeTun 设备")
	}
	luid := winipcfg.LUID(nt.LUID())
	mtu, err := dev.MTU()
	if err != nil {
		return err
	}
	row, err := luid.IPInterface(windows.AF_INET)
	if err != nil {
		return err
	}
	row.NLMTU = uint32(mtu)
	row.DadTransmits = 0
	if err = row.Set(); err != nil {
		return fmt.Errorf("设置虚拟网卡 MTU 失败: %w", err)
	}
	if err := luid.SetIPAddressesForFamily(winipcfg.AddressFamily(netipPrefixFamily(vip)), []netip.Prefix{vip}); err != nil {
		return fmt.Errorf("设置虚拟 IP %s 失败: %w", vip, err)
	}
	return nil
}

// ApplyRoutes 添加远端子网路由（下一跳为 0.0.0.0，走本地接口）。
func (p *windowsPlatform) ApplyRoutes(dev tun.Device, subnets []netip.Prefix) error {
	nt, ok := dev.(*tun.NativeTun)
	if !ok {
		return fmt.Errorf("不是 NativeTun 设备")
	}
	luid := winipcfg.LUID(nt.LUID())
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range subnets {
		if p.routes[s] {
			continue
		}
		if err := luid.AddRoute(s, netip.IPv4Unspecified(), 0); err != nil {
			return fmt.Errorf("添加路由 %s 失败: %w", s, err)
		}
		p.routes[s] = true
	}
	return nil
}

// ClearRoutes 移除已添加的远端子网路由。
func (p *windowsPlatform) ClearRoutes(dev tun.Device, subnets []netip.Prefix) error {
	nt, ok := dev.(*tun.NativeTun)
	if !ok {
		return fmt.Errorf("不是 NativeTun 设备")
	}
	luid := winipcfg.LUID(nt.LUID())
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range subnets {
		if !p.routes[s] {
			continue
		}
		if err := luid.DeleteRoute(s, netip.IPv4Unspecified()); err != nil {
			return fmt.Errorf("删除路由 %s 失败: %w", s, err)
		}
		delete(p.routes, s)
	}
	return nil
}

func netipPrefixFamily(p netip.Prefix) uint16 {
	if p.Addr().Is4() {
		return windows.AF_INET
	}
	return windows.AF_INET6
}

// OtherRoutes 只排除自己的 Wintun，保留其他 VPN 和静态路由。
func OtherRoutes(dev tun.Device) ([]netip.Prefix, error) {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, row := range rows {
		if dev != nil && row.InterfaceLUID == winipcfg.LUID(dev.(*tun.NativeTun).LUID()) {
			continue
		}
		if gw := row.NextHop.Addr().Unmap(); gw.Is4() && !gw.IsUnspecified() {
			out = append(out, netip.PrefixFrom(gw, 32))
		}
		if p := row.DestinationPrefix.Prefix(); p.Bits() > 1 {
			out = append(out, p.Masked())
		}
	}
	return out, nil
}
