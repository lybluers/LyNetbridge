package engine

import (
	"fmt"
	"slices"
	"strings"

	"netbridge/internal/config"
	"netbridge/internal/netstackx"
	rv "netbridge/internal/rendezvous"
	"netbridge/internal/transport"
)

func (e *Engine) copyConfig() *config.Config {
	next := *e.cfg
	next.Networks = slices.Clone(e.cfg.Networks)
	next.Archived = slices.Clone(e.cfg.Archived)
	return &next
}
func (e *Engine) commit(next *config.Config) error {
	if err := e.store.Save(next); err != nil {
		return &problem{"save", "本机写入配置失败，原配置已保留。请检查配置目录的写入权限和磁盘空间。", err}
	}
	e.cfg = next
	return nil
}

func (e *Engine) JoinNetwork(name, server, password string) error {
	return e.Connect(name, server, password, "", nil, "")
}

// JoinRequest 兼容旧面板传入的 migrate，新面板按服务器地址自动匹配历史设置。
type JoinRequest struct {
	Create    bool     `json:"create"`
	Invite    string   `json:"invite"`
	Server    string   `json:"server"`
	Password  string   `json:"password"`
	Pin       string   `json:"pin"`
	Subnets   []string `json:"subnets"`
	AutoShare *bool    `json:"autoShare"`
	Migrate   string   `json:"migrate"`
	Replace   bool     `json:"replace"`
}

func (e *Engine) Connect(name, server, password, pin string, subnets []string, migrate string) error {
	return e.Join(name, JoinRequest{Server: server, Password: password, Pin: pin, Subnets: subnets, Migrate: migrate})
}

// 多条旧记录优先匹配本次填写的服务器，同地址时优先使用曾启用的记录。
func previousNetwork(networks []config.NetworkConfig, server string) *config.NetworkConfig {
	var match, fallback *config.NetworkConfig
	for i := range networks {
		n := &networks[i]
		if fallback == nil || !fallback.Enabled && n.Enabled {
			fallback = n
		}
		if transport.NormalizeServerAddr(n.Server) == server {
			if n.Enabled {
				return n
			}
			if match == nil {
				match = n
			}
		}
	}
	if match != nil {
		return match
	}
	return fallback
}

// 仅在没有指定共享方式时沿用旧选择。显式空列表表示不共享。
func (req JoinRequest) sharing(previous *config.NetworkConfig) (bool, []string, error) {
	if req.AutoShare != nil && *req.AutoShare {
		if len(req.Subnets) != 0 {
			return false, nil, fmt.Errorf("请在自动共享和指定网段中选择一种")
		}
		return true, nil, nil
	}
	if req.Subnets != nil || req.AutoShare != nil {
		return false, slices.Clone(req.Subnets), rv.Validate(req.Subnets)
	}
	if previous != nil && (len(previous.SharedSubnets) > 0 || req.Replace && !previous.AutoShare) {
		return false, slices.Clone(previous.SharedSubnets), rv.Validate(previous.SharedSubnets)
	}
	return true, nil, nil
}

// Join 的确认指纹、口令校验和建立隧道步骤都成功后，才保存当前网络并归档旧配置。
func (e *Engine) Join(name string, req JoinRequest) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if req.Create && (strings.TrimSpace(req.Server) == "" || req.Password != "" || req.Invite != "") {
		return fmt.Errorf("创建独立网络只需填写服务器地址，请勿同时输入口令")
	}
	code := rv.InviteCode(req.Invite)
	if req.Invite != "" && (strings.TrimSpace(req.Server) == "" || req.Password != "" || code == "") {
		return &problem{"invite", "请填写服务器地址，并粘贴完整的 NB- 开头的邀请码。", nil}
	}
	if name == "" || (!req.Create && code == "" && strings.TrimSpace(req.Password) == "") {
		return fmt.Errorf("请输入邀请码或网络口令")
	}
	if req.Replace {
		if len(e.cfg.Networks) != 1 || e.cfg.Networks[0].Version != 2 || req.Migrate != "" {
			return fmt.Errorf("当前网络已变化，请刷新后重试")
		}
	} else {
		for _, n := range e.cfg.Networks {
			switch n.Version {
			case 0, 1:
			case 2:
				return fmt.Errorf("一台客户端只能加入一个网络，请点击「切换网络」")
			default:
				return fmt.Errorf("无法识别本机网络配置版本，已保留原配置")
			}
		}
	}
	server := transport.NormalizeServerAddr(req.Server)
	previous := previousNetwork(e.cfg.Networks, server)
	if req.Migrate != "" {
		previous = e.cfg.Network(req.Migrate)
		if previous == nil {
			return fmt.Errorf("本机网络配置已变化，请刷新后重试")
		}
	}
	auto, subnets, err := req.sharing(previous)
	if err != nil {
		return err
	}
	next := e.copyConfig()
	if !req.Replace {
		next.Archived = append(next.Archived, next.Networks...)
	}
	nc := config.NetworkConfig{
		Version: 2, Name: name, Server: server, Pin: req.Pin, Enabled: true,
		AutoShare: auto, SharedSubnets: subnets,
	}
	if server == "" {
		nc.Pin = ""
		nc.Token = rv.DeriveToken("lan", req.Password)
	} else if req.Create || code != "" {
		if err := validateServer(server); err != nil {
			return err
		}
		action := rv.RedeemInvite
		if req.Create {
			action = rv.CreateNetwork
		}
		reply, err := rv.Network(server, nc.Pin, rv.NetworkRequest{Action: action, Code: code})
		if err != nil {
			return connectionProblem(server, err)
		}
		nc.Token = reply.Token
	} else if nc.Pin != "" {
		nc.Token = rv.DeriveToken(nc.Pin, req.Password)
	}
	// 重新认证同一网络时保留地址。不同服务器不继承原口令凭据、虚拟 IP 或网段映射。
	if req.Replace && nc.Server == previous.Server && nc.Pin == previous.Pin && nc.Token == previous.Token {
		nc.VirtualIP, nc.Aliases = previous.VirtualIP, previous.Aliases
	}
	err = e.connectAndSave(nc, next)
	if err != nil && server != "" && code != "" {
		d := Describe(err)
		return &problem{d.Code, d.Error + "\n本次邀请码已使用。排除问题后，请对方重新生成邀请码。", err}
	}
	return err
}

func (e *Engine) connectAndSave(nc config.NetworkConfig, next *config.Config) error {
	if e.started {
		return e.activate(nc, next)
	}
	if nc.Server != "" {
		ns := &netState{cfg: nc, transport: transport.New(e.pub)}
		if err := e.dial(ns); err != nil {
			return err
		}
		ns.control.Close()
		nc.VirtualIP = ns.vip.String()
	}
	next.Networks = []config.NetworkConfig{nc}
	return e.commit(next)
}

type Invitation struct {
	Code      string `json:"code"`
	Server    string `json:"server"`
	ExpiresIn int    `json:"expiresIn"`
}

func (e *Engine) Invite(name string) (Invitation, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	ns := e.active
	if ns == nil || ns.name != name || serverStateOf(ns) != SrvStateConnected || !rv.Independent(ns.cfg.Token) {
		return Invitation{}, fmt.Errorf("请先连接到独立网络，再邀请其他设备")
	}
	r, err := ns.control.Invite()
	if err != nil {
		return Invitation{}, connectionProblem(ns.cfg.Server, err)
	}
	return Invitation{Code: r.Code, Server: ns.cfg.Server, ExpiresIn: r.ExpiresIn}, nil
}

func (e *Engine) LeaveNetwork(name string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	next := e.copyConfig()
	if next.Network(name) == nil {
		return fmt.Errorf("未找到网络")
	}
	next.Networks = slices.DeleteFunc(next.Networks, func(n config.NetworkConfig) bool { return n.Name == name })
	if err := e.commit(next); err != nil {
		return err
	}
	e.shutdown()
	e.failed = Diagnostic{}
	return nil
}

func (e *Engine) SetNetworkEnabled(name string, enabled bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	next := e.copyConfig()
	nc := next.Network(name)
	if nc == nil || nc.Version != 2 || len(next.Networks) != 1 {
		return fmt.Errorf("请先输入口令连接网络")
	}
	nc.Enabled = enabled
	if enabled && e.active == nil && e.started {
		err := e.activate(*nc, next)
		if err != nil {
			e.failed = Describe(err)
		}
		return err
	}
	if err := e.commit(next); err != nil {
		return err
	}
	if !enabled {
		e.shutdown()
		e.failed = Diagnostic{}
	}
	return nil
}

func (e *Engine) SetSharedSubnets(name string, subnets []string) error {
	return e.SetSharing(name, subnets, false)
}
func (e *Engine) SetSharing(name string, subnets []string, auto bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	next := e.copyConfig()
	nc := next.Network(name)
	if nc == nil || nc.Version != 2 {
		return fmt.Errorf("请先连接网络")
	}
	if auto {
		subnets = nil
	}
	if err := rv.Validate(subnets); err != nil {
		return err
	}
	nc.AutoShare = auto
	nc.SharedSubnets = slices.Clone(subnets)
	if err := e.commit(next); err != nil {
		return err
	}
	if ns := e.active; ns != nil {
		ns.cfg = *nc
		e.refreshSharing(ns, *nc, true)
		e.applyPeerRoutes(ns)
		select {
		case ns.wake <- struct{}{}:
		default:
		}
		return ns.shareErr
	}
	return nil
}

func (e *Engine) FakeOSNet(name string) *netstackx.Net {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.active != nil && e.active.name == name {
		return e.active.osNet
	}
	return nil
}
