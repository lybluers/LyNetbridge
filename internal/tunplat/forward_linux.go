package tunplat

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// Forward 按入接口开启转发，不修改全局 ip_forward。每条规则都有本次实例的唯一标识。
func Forward(dev tun.Device, lans []LAN, pool netip.Prefix, _ int, _ func([]byte) bool) (*Forwarding, error) {
	cleanup, err := forwardLinux(dev, lans, pool)
	if err != nil {
		return nil, err
	}
	return &Forwarding{Close: cleanup}, nil
}

func forwardLinux(dev tun.Device, lans []LAN, pool netip.Prefix) (func() error, error) {
	name, err := dev.Name()
	if err != nil {
		return nil, err
	}
	tool, err := exec.LookPath("iptables")
	if err != nil {
		return nil, fmt.Errorf("请安装 iptables: %w", err)
	}
	tag := "netbridge-" + rand.Text()
	var undo []func() error
	cleanup := func() error {
		var errs []error
		for i := len(undo) - 1; i >= 0; i-- {
			if undo[i] != nil {
				if err := undo[i](); err != nil {
					errs = append(errs, err)
				} else {
					undo[i] = nil
				}
			}
		}
		return errors.Join(errs...)
	}
	rollback := func(err error) (func() error, error) { return nil, errors.Join(err, cleanup()) }
	rule := func(table, chain, matches, target string) error {
		spec := strings.Fields(matches)
		spec = append(spec, "-m", "comment", "--comment", tag, "-j", target)
		apply := func(op string) error {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			args := append([]string{"-w", "3", "-t", table, op, chain}, spec...)
			out, err := exec.CommandContext(ctx, tool, args...).CombinedOutput()
			if err != nil {
				return fmt.Errorf("iptables %s %s: %w %s", op, chain, err, out)
			}
			return nil
		}
		if err := apply("-I"); err != nil {
			return err
		}
		undo = append(undo, func() error { return apply("-D") })
		return nil
	}
	ifaces := map[string]bool{name: true}
	for _, lan := range lans {
		if strings.ContainsAny(lan.Name, " \t\r\n+/") {
			return rollback(fmt.Errorf("网卡名称无效 %q", lan.Name))
		}
		subnet := lan.Prefix.String()
		ifaces[lan.Name] = true
		in := "-i " + name + " -o " + lan.Name + " -s " + pool.String() + " -d " + subnet
		back := "-i " + lan.Name + " -o " + name + " -s " + subnet + " -d " + pool.String() + " -m conntrack --ctstate ESTABLISHED,RELATED"
		if err := rule("nat", "POSTROUTING", "-o "+lan.Name+" -s "+pool.String()+" -d "+subnet, "MASQUERADE"); err != nil {
			return rollback(err)
		}
		if err := rule("filter", "FORWARD", in, "ACCEPT"); err != nil {
			return rollback(err)
		}
		if err := rule("filter", "FORWARD", back, "ACCEPT"); err != nil {
			return rollback(err)
		}
	}
	for iface := range ifaces {
		path := "/proc/sys/net/ipv4/conf/" + iface + "/forwarding"
		old, err := os.ReadFile(path)
		if err != nil {
			return rollback(err)
		}
		if strings.TrimSpace(string(old)) == "1" {
			continue
		}
		link, err := net.InterfaceByName(iface)
		if err != nil {
			return rollback(err)
		}
		if iface != name {
			// 禁止因临时启用 LAN 接口转发而开放其他转发路径。
			if err := rule("filter", "FORWARD", "-i "+iface+" ! -o "+name, "DROP"); err != nil {
				return rollback(err)
			}
			if err := rule("filter", "FORWARD", "-i "+iface+" -o "+name+" -m conntrack ! --ctstate ESTABLISHED,RELATED", "DROP"); err != nil {
				return rollback(err)
			}
		}
		if err := os.WriteFile(path, []byte("1"), 0); err != nil {
			return rollback(err)
		}
		undo = append(undo, func() error {
			now, err := net.InterfaceByName(iface)
			if err != nil || now.Index != link.Index {
				return nil
			}
			return os.WriteFile(path, old, 0)
		})
	}
	return cleanup, nil
}
