package engine

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	rv "netbridge/internal/rendezvous"
	"netbridge/internal/transport"
)

// 服务器注册状态的判定窗口：超过该时长未收到成员更新视为失联。
const serverContactWindow = 30 * time.Second

// ServerState 可能的取值。
const (
	SrvStateLAN         = "lan"         // 未配置服务器（仅局域网发现）
	SrvStateConnecting  = "connecting"  // 已配置，等待服务器首次回应
	SrvStateConnected   = "connected"   // 已注册并持续收到成员更新
	SrvStateUnreachable = "unreachable" // 超时未收到服务器回应
)

// serverStateOf 判定某网络与协调服务器的连接状态（调用方持有 e.mu）。
func serverStateOf(ns *netState) string {
	if ns.cfg.Server == "" {
		return SrvStateLAN
	}
	if ns.lastCtrlRx.IsZero() {
		if time.Since(ns.startedAt) < serverContactWindow {
			return SrvStateConnecting
		}
		return SrvStateUnreachable
	}
	if time.Since(ns.lastCtrlRx) <= serverContactWindow {
		return SrvStateConnected
	}
	return SrvStateUnreachable
}

// PeerStatus 是对端的对外状态视图。
type PeerStatus struct {
	FP              string   `json:"fp"`
	Name            string   `json:"name"`
	VirtualIP       string   `json:"virtualIp"`
	Path            string   `json:"path"` // direct | relay | -
	Endpoint        string   `json:"endpoint,omitempty"`
	Online          bool     `json:"online"`
	HandshakeAgeSec int      `json:"handshakeAgeSec"` // -1 = 从未握手
	Tx              uint64   `json:"txBytes"`
	Rx              uint64   `json:"rxBytes"`
	Subnets         []string `json:"subnets"`
	AccessSubnets   []string `json:"accessSubnets"`
}

// NetworkStatus 是单个网络的对外状态视图。
// 按配置文件顺序输出所有已配置网络；Running=false 时 Error 携带启动失败原因
// （Enabled=false 则为已停用，Error 为空）。
type NetworkStatus struct {
	Independent   bool     `json:"independent,omitempty"`
	InvitePending bool     `json:"invitePending"`
	Enabled       bool     `json:"enabled"`
	Legacy        bool     `json:"legacy"`
	AutoShare     bool     `json:"autoShare"`
	Selected      []string `json:"selected"`
	Routes        []string `json:"routes"`
	Name          string   `json:"name"`
	Server        string   `json:"server"`
	ServerState   string   `json:"serverState"` // lan|connecting|connected|unreachable；未运行时为空
	VirtualIP     string   `json:"virtualIp"`
	Running       bool     `json:"running"`
	Diagnostic
	MySubnets []string     `json:"mySubnets"`
	Peers     []PeerStatus `json:"peers"`
}

// Status 是引擎整体状态快照。
type Status struct {
	NodeName  string          `json:"nodeName"`
	F         string          `json:"fingerprint"`
	Platform  string          `json:"platform"`
	Fake      bool            `json:"fake"`
	Networks  []NetworkStatus `json:"networks"`
	StartedAt time.Time       `json:"startedAt"`
}

// Snapshot 生成当前状态快照（含未运行/失败的网络，顺序与配置一致）。
func (e *Engine) Snapshot() Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := Status{
		Platform:  e.plat.Kind(),
		NodeName:  e.cfg.NodeName,
		F:         e.MyFP().Hex(),
		Fake:      e.fake,
		Networks:  []NetworkStatus{},
		StartedAt: e.engineUp,
	}
	for i := range e.cfg.Networks {
		nc := &e.cfg.Networks[i]
		nsSt := NetworkStatus{
			Independent: nc.Server != "" && rv.Independent(nc.Token),
			Name:        nc.Name, Enabled: nc.Enabled, Legacy: nc.Version != 2, AutoShare: nc.AutoShare, Selected: slices.Clone(nc.SharedSubnets),
			Server:    nc.Server,
			VirtualIP: nc.VirtualIP,
			MySubnets: []string{}, Routes: []string{}, Peers: []PeerStatus{},
		}
		ns := e.active
		if ns == nil || ns.name != nc.Name {
			nsSt.Diagnostic = e.failed
			if nc.Version != 2 {
				nsSt.Error = "请重新输入一次网络口令并连接"
			}
			st.Networks = append(st.Networks, nsSt)
			continue
		}
		nsSt.MySubnets = prefixesToStrings(ns.mySubnets)
		if ns.forwarding != nil && ns.forwarding.Packet != nil && len(ns.mySubnets) > 0 {
			st.Platform += " · 局域网共享已开启（进程内 NAT）"
		}
		nsSt.Routes = prefixesToStrings(ns.appliedRoutes)
		for _, d := range []Diagnostic{
			{Error: ns.ctrlErr, Code: "discovery"}, Describe(ns.scanErr), Describe(ns.shareErr),
			{Error: ns.routeErr, Code: "routes", Detail: ns.routeDetail},
		} {
			if d.Error == "" {
				continue
			}
			if nsSt.Code == "" {
				nsSt.Code = d.Code
			}
			nsSt.Error = strings.TrimSpace(nsSt.Error + "\n" + d.Error)
			nsSt.Detail = strings.TrimSpace(nsSt.Detail + "\n" + d.Detail)
		}
		nsSt.Running = true
		if ns.control != nil {
			nsSt.InvitePending = ns.control.InvitePending()
		}
		nsSt.VirtualIP = ns.vip.String()
		nsSt.ServerState = serverStateOf(ns)
		now := time.Now()
		for _, p := range ns.peers {
			ps := PeerStatus{
				FP:              p.fp,
				Name:            p.name,
				VirtualIP:       p.vip.String(),
				Online:          p.online,
				HandshakeAgeSec: -1,
				Tx:              p.tx,
				Rx:              p.rx,
				Subnets:         prefixesToStrings(p.subnets),
			}
			ps.AccessSubnets = make([]string, len(p.subnets))
			for i, a := range p.access {
				if a.IsValid() && containsPrefix(ns.appliedRoutes, a) {
					ps.AccessSubnets[i] = a.String()
				}
			}
			if !p.handshake.IsZero() {
				ps.HandshakeAgeSec = int(now.Sub(p.handshake).Seconds())
			}
			path := "-"
			if p.path == transport.PathDirect {
				path = "direct"
			} else if p.path == transport.PathRelay {
				path = "relay"
			}
			ps.Path = path
			if ep := p.candidate(); ep != nil {
				ps.Endpoint = ep.String()
			}
			nsSt.Peers = append(nsSt.Peers, ps)
		}
		st.Networks = append(st.Networks, nsSt)
	}
	return st
}

func prefixesToStrings(list []netip.Prefix) []string {
	out := make([]string, 0, len(list))
	for _, p := range list {
		out = append(out, p.String())
	}
	return out
}
