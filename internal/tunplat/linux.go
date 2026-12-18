//go:build linux

// Linux 平台实现：/dev/net/tun + netlink。
package tunplat

import (
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"sync"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/tun"
)

type linuxPlatform struct {
	log *slog.Logger

	mu     sync.Mutex
	routes map[netip.Prefix]bool
}

func defaultPlatform() Platform {
	return &linuxPlatform{log: slog.Default(), routes: map[netip.Prefix]bool{}}
}

func (p *linuxPlatform) Kind() string { return "linux(tun)" }

// IsAdmin 判断是否 root。
func (p *linuxPlatform) IsAdmin() bool { return os.Geteuid() == 0 }

// CreateTUN 创建 TUN 设备。
func (p *linuxPlatform) CreateTUN(name string, mtu int) (tun.Device, error) {
	dev, err := tun.CreateTUN(name, mtu)
	if err != nil {
		return nil, fmt.Errorf("创建 TUN 失败（需 root 或 CAP_NET_ADMIN）: %w", err)
	}
	p.log.Info("已创建 TUN 设备", "name", name, "mtu", mtu)
	return dev, nil
}

// ConfigureAddress 设置虚拟 IP 并启用链路。
func (p *linuxPlatform) ConfigureAddress(dev tun.Device, vip netip.Prefix) error {
	name, err := dev.Name()
	if err != nil {
		return err
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Errorf("查找链路 %s 失败: %w", name, err)
	}
	addr, err := netlink.ParseAddr(vip.String())
	if err != nil {
		return fmt.Errorf("解析地址 %s 失败: %w", vip, err)
	}
	if err := netlink.AddrAdd(link, addr); err != nil {
		return fmt.Errorf("添加地址失败: %w", err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("启用链路失败: %w", err)
	}
	return nil
}

// ApplyRoutes 添加远端子网路由（scope link，经 TUN 设备）。
func (p *linuxPlatform) ApplyRoutes(dev tun.Device, subnets []netip.Prefix) error {
	name, err := dev.Name()
	if err != nil {
		return err
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range subnets {
		if p.routes[s] {
			continue
		}
		dst, err := netlink.ParseIPNet(s.String())
		if err != nil {
			return err
		}
		route := &netlink.Route{
			LinkIndex: link.Attrs().Index,
			Dst:       dst,
			Scope:     netlink.SCOPE_LINK,
		}
		if err := netlink.RouteAdd(route); err != nil {
			return fmt.Errorf("添加路由 %s 失败: %w", s, err)
		}
		p.routes[s] = true
	}
	return nil
}

// ClearRoutes 移除已添加的远端子网路由。
func (p *linuxPlatform) ClearRoutes(dev tun.Device, subnets []netip.Prefix) error {
	name, err := dev.Name()
	if err != nil {
		return err
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range subnets {
		if !p.routes[s] {
			continue
		}
		dst, err := netlink.ParseIPNet(s.String())
		if err != nil {
			return err
		}
		route := &netlink.Route{
			LinkIndex: link.Attrs().Index,
			Dst:       dst,
			Scope:     netlink.SCOPE_LINK,
		}
		if err := netlink.RouteDel(route); err != nil {
			return fmt.Errorf("删除路由 %s 失败: %w", s, err)
		}
		delete(p.routes, s)
	}
	return nil
}

// OtherRoutes 返回主路由表中不属于本次隧道的 IPv4 路由。
func OtherRoutes(dev tun.Device) ([]netip.Prefix, error) {
	index := -1
	if dev != nil {
		name, err := dev.Name()
		if err != nil {
			return nil, err
		}
		link, err := netlink.LinkByName(name)
		if err != nil {
			return nil, err
		}
		index = link.Attrs().Index
	}
	rows, err := netlink.RouteList(nil, netlink.FAMILY_V4)
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, row := range rows {
		if row.LinkIndex == index {
			continue
		}
		if gw, ok := netip.AddrFromSlice(row.Gw); ok && !gw.IsUnspecified() {
			out = append(out, netip.PrefixFrom(gw.Unmap(), 32))
		}
		if row.Dst == nil {
			continue
		}
		p, err := netip.ParsePrefix(row.Dst.String())
		if err != nil {
			return nil, err
		}
		if p.Bits() > 1 {
			out = append(out, p.Masked())
		}
	}
	return out, nil
}
