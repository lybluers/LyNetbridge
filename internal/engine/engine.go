// Package engine 管理单个虚拟网络、控制连接及系统转发资源。
package engine

import (
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"netbridge/internal/config"
	"netbridge/internal/discovery"
	"netbridge/internal/identity"
	"netbridge/internal/netstackx"
	rv "netbridge/internal/rendezvous"
	"netbridge/internal/transport"
	"netbridge/internal/tunplat"
	"netbridge/internal/tunwrap"
)

const (
	MTU         = 1380
	tunNameWin  = "NetBridge"
	tunNameUnix = "netbridge0"
)

type Options struct {
	Store *config.Store
	Log   *slog.Logger
	Fake  bool
}

type Engine struct {
	store     *config.Store
	cfg       *config.Config
	log       *slog.Logger
	fake      bool
	plat      tunplat.Platform
	mu        sync.Mutex
	active    *netState
	failed    Diagnostic
	engineUp  time.Time
	beacon    *discovery.Beaconer
	pub, priv []byte
	started   bool
	stop      chan struct{}
}

type netState struct {
	name                            string
	cfg                             config.NetworkConfig
	fp                              transport.FP
	transport                       *transport.Transport
	dev                             *device.Device
	wrapper                         *tunwrap.Wrapper
	osTun                           tun.Device
	osNet                           *netstackx.Net
	vip                             netip.Addr
	stopCh                          chan struct{}
	wake                            chan struct{}
	peers                           map[string]*peerState
	control                         *rv.Client
	serverIP                        netip.Addr
	ticket                          []byte
	lastCtrlRx, startedAt           time.Time
	appliedRoutes, mySubnets, local []netip.Prefix
	lans                            []tunplat.LAN
	forwarding                      *tunplat.Forwarding
	retryShare                      time.Time
	ctrlErr                         string
	scanErr, shareErr               error
	routeErr, routeDetail           string
}

type peerState struct {
	fp, name                 string
	pub                      []byte
	vip                      netip.Addr
	subnets, allowed, access []netip.Prefix
	overlay                  bool
	configured               bool
	srvAddr, lanAddr         *net.UDPAddr
	lanSeen                  time.Time
	beaconSeq                uint64
	path                     transport.Path
	lastTry                  time.Time
	handshake                time.Time
	tx, rx                   uint64
	online                   bool
}

func New(opts Options) (*Engine, error) {
	if opts.Log == nil {
		opts.Log = slog.Default()
	}
	cfg, err := opts.Store.Load()
	if err != nil {
		return nil, err
	}
	priv, err := identity.DecodeKey(cfg.PrivateKey)
	if err != nil {
		return nil, err
	}
	pub, err := identity.PublicKeyFromPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return &Engine{store: opts.Store, cfg: cfg, log: opts.Log, fake: opts.Fake, plat: tunplat.Default(), pub: pub, priv: priv}, nil
}
func (e *Engine) MyFP() transport.FP { return transport.FPFromPubKey(e.pub) }

func (e *Engine) Start() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.started {
		return fmt.Errorf("引擎已启动")
	}
	e.started = true
	e.engineUp = time.Now()
	e.stop = make(chan struct{})
	if !e.fake {
		e.beacon = discovery.New(e.beaconData, e.onBeacon)
		if err := e.beacon.Start(); err != nil {
			e.log.Warn("局域网发现不可用", "err", err)
		}
	}
	e.restore()
	go e.maintenance(e.stop)
	return nil
}

func (e *Engine) restore() {
	if e.active != nil || len(e.cfg.Networks) != 1 {
		return
	}
	nc := e.cfg.Networks[0]
	if nc.Version != 2 || !nc.Enabled {
		return
	}
	if err := e.activate(nc, nil); err != nil {
		e.failed = Describe(err)
		e.log.Warn("启动网络失败", "err", err)
	}
}

func (e *Engine) maintenance(stop chan struct{}) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			e.mu.Lock()
			if !e.started || e.stop != stop {
				e.mu.Unlock()
				return
			}
			e.restore()
			if ns := e.active; ns != nil {
				e.refreshSharing(ns, ns.cfg, false)
				e.applyPeerRoutes(ns)
			}
			e.mu.Unlock()
		}
	}
}

func (e *Engine) Stop() {
	e.mu.Lock()
	if !e.started {
		e.mu.Unlock()
		return
	}
	e.started = false
	close(e.stop)
	b := e.beacon
	e.beacon = nil
	e.shutdown()
	e.mu.Unlock()
	if b != nil {
		b.Stop()
	}
}

func (e *Engine) shutdown() {
	if ns := e.active; ns != nil {
		e.active = nil
		close(ns.stopCh)
		if ns.control != nil {
			ns.control.Close()
		}
		if ns.wrapper != nil {
			ns.wrapper.SetSubnets(nil)
		}
		if ns.forwarding != nil {
			if err := ns.forwarding.Close(); err != nil {
				e.log.Error("清理转发失败", "err", err)
			}
		}
		if !e.fake && len(ns.appliedRoutes) > 0 {
			if err := e.plat.ClearRoutes(ns.osTun, ns.appliedRoutes); err != nil {
				e.log.Error("清理路由失败", "err", err)
			}
		}
		if ns.dev != nil {
			ns.dev.Close()
		} else if ns.osTun != nil {
			ns.osTun.Close()
		}
		if ns.osNet != nil {
			ns.osNet.Stack().Close()
		}
		if ns.transport != nil {
			ns.transport.Close()
		}
	}
}

// activate 在持锁状态下完成认证、TUN 和首次 UDP 验证。最后一步才提交新配置。
func (e *Engine) activate(nc config.NetworkConfig, next *config.Config) (err error) {
	ns := &netState{name: nc.Name, cfg: nc, fp: e.MyFP(), startedAt: time.Now(), peers: map[string]*peerState{}, stopCh: make(chan struct{}), wake: make(chan struct{}, 1)}
	// 先用新连接完成指纹和口令验证。探测指纹或认证失败时，旧隧道照常运行。
	ns.transport = transport.New(e.pub)
	if nc.Server != "" {
		if err = e.dial(ns); err != nil {
			return err
		}
	} else {
		if nc.Token == "" {
			return fmt.Errorf("缺少局域网口令")
		}
		a := rv.Pool.Addr().As4()
		a[3] = 1 + e.pub[0]%254
		ns.vip = netip.AddrFrom4(a)
	}
	// 两个网络不能同时占用同一块 TUN。旧配置在新网络提交前仍可用于恢复。
	replacing := e.active != nil
	if replacing {
		e.shutdown()
	}
	e.active = ns
	defer func() {
		if err == nil {
			return
		}
		e.shutdown()
		if replacing {
			e.restore()
			if e.active == nil {
				err = fmt.Errorf("%w。已保留原网络配置，正在尝试重新连接原网络", err)
			}
		}
	}()
	ns.cfg.VirtualIP = ns.vip.String()
	if e.fake {
		ns.osNet, err = netstackx.NewNamed([]netip.Addr{ns.vip}, MTU, nc.Name+"-os")
		if err != nil {
			return err
		}
		ns.osTun = ns.osNet.TUN()
	} else {
		local, _ := discover()
		routes, scanErr := tunplat.OtherRoutes(nil)
		if scanErr != nil {
			return &problem{"routes", "本机无法读取网络路由。请检查网络管理权限后重试。", scanErr}
		}
		if rv.Pool.Contains(ns.serverIP) {
			return fmt.Errorf("服务器地址与虚拟网段 %s 冲突。请使用服务器在该网段以外的地址。", rv.Pool)
		}
		for _, p := range append(local, routes...) {
			if p.Overlaps(rv.Pool) {
				return fmt.Errorf("本机网络 %s 与 NetBridge 虚拟网段 %s 重叠。请检查其他 VPN 或已有路由，再尝试连接。", p, rv.Pool)
			}
		}
		name := tunNameUnix
		if runtime.GOOS == "windows" {
			name = tunNameWin
		}
		if _, lookupErr := net.InterfaceByName(name); lookupErr == nil {
			return fmt.Errorf("同名网卡 %s 已存在，请确认其他客户端已退出", name)
		}
		// 同一进程重连会创建新的设备，路由的所有权不能跨设备沿用。
		e.plat = tunplat.Default()
		ns.osTun, err = e.plat.CreateTUN(name, MTU)
		if err != nil {
			return adapterProblem(err)
		}
		if err = e.plat.ConfigureAddress(ns.osTun, netip.PrefixFrom(ns.vip, rv.Pool.Bits())); err != nil {
			return adapterProblem(err)
		}
	}
	if runtime.GOOS == "windows" && !e.fake {
		ns.wrapper = tunwrap.NewWithReplies(ns.osTun, ns.vip)
	} else {
		ns.wrapper = tunwrap.New(ns.osTun, ns.vip)
	}
	ns.dev = device.NewDevice(ns.wrapper, ns.transport, device.NewLogger(device.LogLevelError, "NetBridge: "))
	ipc := fmt.Sprintf("private_key=%s\nlisten_port=%d\n", hex.EncodeToString(e.priv), e.cfg.ListenPort)
	if err = ns.dev.IpcSet(ipc); err != nil {
		return &problem{"tunnel", "本机无法配置加密隧道。请检查客户端配置和监听端口。", err}
	}
	if err = ns.dev.Up(); err != nil {
		return &problem{"tunnel", "本机无法启动加密隧道。请检查是否有其他客户端占用本机端口。", err}
	}
	if ns.control != nil {
		if _, err = ns.exchange(nil, true); err != nil {
			return err
		}
		ns.lastCtrlRx = time.Now()
	}
	e.refreshSharing(ns, ns.cfg, true)
	if next == nil && nc.VirtualIP != ns.cfg.VirtualIP {
		next = e.copyConfig()
	}
	if next != nil {
		next.Networks = []config.NetworkConfig{ns.cfg}
		if err = e.commit(next); err != nil {
			return err
		}
	}
	e.failed = Diagnostic{}
	if ns.control != nil {
		go e.rendezvousLoop(ns)
	}
	go e.pathLoop(ns)
	e.log.Info("网络已启动", "vip", ns.vip, "server", nc.Server)
	return nil
}

func parsePrefixes(list []string) []netip.Prefix {
	out := []netip.Prefix{}
	for _, s := range list {
		if p, err := netip.ParsePrefix(s); err == nil && rv.ValidLAN(p) {
			out = append(out, p.Masked())
		}
	}
	// 同一成员同时发布大网段和其中的子网时，每个真实 IP 只能有一个回包地址。
	unique := make([]netip.Prefix, 0, len(out))
	for _, p := range out {
		covered := false
		for _, q := range out {
			if q.Bits() < p.Bits() && q.Contains(p.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			unique = append(unique, p)
		}
	}
	return unique
}
