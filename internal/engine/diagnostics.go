package engine

import (
	"errors"
	"fmt"
	"net"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	rv "netbridge/internal/rendezvous"
)

// Diagnostic 在加入、手动重试和后台重连时使用同一种格式。
// Error 可直接展示给用户，Detail 只在主动展开时显示。
type Diagnostic struct {
	Error  string `json:"error,omitempty"`
	Code   string `json:"code,omitempty"`
	Detail string `json:"detail,omitempty"`
}

type problem struct {
	code, message string
	cause         error
}

func (p *problem) Error() string { return p.message }
func (p *problem) Unwrap() error { return p.cause }

func Describe(err error) Diagnostic {
	if err == nil {
		return Diagnostic{}
	}
	d := Diagnostic{Error: err.Error()}
	var p *problem
	if errors.As(err, &p) {
		d.Code = p.code
		if p.cause != nil && p.code != "password" && p.cause.Error() != p.message {
			d.Detail = p.cause.Error()
		}
	}
	return d
}

// Go 的 net 包在 Windows 上返回 Winsock 错误码，在 Linux 上返回 errno。
// 不依赖操作系统的中英文错误字符串。
func socketError(err error, errno syscall.Errno, winsock syscall.Errno) bool {
	return errors.Is(err, errno) || runtime.GOOS == "windows" && errors.Is(err, winsock)
}

func timedOut(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout() || socketError(err, syscall.ETIMEDOUT, 10060)
}

func validateServer(server string) error {
	host, port, err := net.SplitHostPort(server)
	if err != nil || host == "" || strings.ContainsAny(host, " /?#@:\\\t\n\r") {
		return &problem{"address", "服务器地址格式有误。请填写 IPv4 地址或域名，例如 192.168.1.20。无需填写 http:// 或路径。", nil}
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return &problem{"address", "服务器地址中的端口有误。请填写 1 到 65535 之间的数字，例如 192.168.1.20:8756。", nil}
	}
	return nil
}

func connectionProblem(server string, err error) error {
	var c *rv.ConnectionError
	if !errors.As(err, &c) {
		// 首次核对指纹走独立的确认流程。
		return err
	}
	host, port, _ := net.SplitHostPort(server)
	target := fmt.Sprintf("%s 的 TCP %s 端口", host, port)
	issue := func(code, message string) error { return &problem{code, message, err} }
	switch c.Stage {
	case rv.StageTCP:
		var dns *net.DNSError
		switch {
		case errors.As(err, &dns):
			return issue("dns", "无法查到服务器域名 "+host+" 对应的地址。\n请核对域名，检查本机的网络和 DNS 设置，或改用服务器的 IPv4 地址。")
		case timedOut(err):
			return issue("tcp_timeout", "连接超时，"+target+"没有响应。尚未验证口令。\n请先核对地址和端口，再确认 NetBridge 服务端已启动，服务器防火墙和云安全组已放行 TCP "+port+"。")
		case socketError(err, syscall.ECONNREFUSED, 10061):
			return issue("tcp_refused", target+"拒绝了连接。\n请确认 NetBridge 服务端已启动，并检查服务器实际使用的端口。")
		case socketError(err, syscall.ENETUNREACH, 10051), socketError(err, syscall.EHOSTUNREACH, 10065), socketError(err, syscall.ENETDOWN, 10050):
			return issue("unreachable", "本机网络无法到达服务器 "+host+"。\n请检查本机是否联网，并确认当前网络可以访问这个地址。")
		case socketError(err, syscall.EACCES, 10013):
			return issue("access_denied", "本机系统阻止了对 "+target+" 的连接。\n请检查本机的防火墙和网络访问权限。")
		default:
			return issue("tcp", "无法连接 "+target+"。\n请核对服务器地址和端口，并确认服务端正在运行。")
		}
	case rv.StageTLS:
		if timedOut(err) {
			return issue("tls_timeout", "已连到 "+target+"，但建立加密连接超时。\n请确认这个端口运行的是 NetBridge 服务端，再重试。")
		}
		return issue("tls", "已连到 "+target+"，但无法建立加密连接。\n请核对服务端口，确认它运行的是 NetBridge 服务端，并检查双方版本。")
	case rv.StageProtocol:
		return issue("protocol", "客户端和服务器使用的连接协议不匹配。\n请核对端口，并确认客户端和服务端都已更新到兼容的版本。")
	case rv.StagePinChanged:
		return issue("pin_changed", "服务器指纹已变化，已停止连接。\n请先向管理员核对服务器地址和新指纹。未确认身份前，请勿继续连接。")
	case rv.StageCertificateTime:
		return issue("certificate_time", "服务器证书已过期或尚未生效。\n请核对本机和服务器的日期与时间，再请管理员检查服务器证书。")
	case rv.StageRejected:
		switch c.Err.Error() {
		case rv.CreateDisabled:
			return issue("create_disabled", "这台服务器未开启独立建网。请管理员启用后再试，或使用原网络口令加入。")
		case rv.InvalidInvite:
			return issue("invite", "邀请码无效、已使用或已过期。请核对服务器地址，并请对方重新生成邀请码。")
		case rv.InvalidNetwork:
			return issue("network", "本机保存的独立网络凭据无效。请联系同一网络的设备重新邀请你。")
		case rv.InviteUnavailable:
			return issue("invite_unavailable", "服务器还未确认本机在线。请检查连接，稍后重新生成邀请码。")
		case rv.InviteLimit:
			return issue("invite_limit", "服务器上待使用的邀请码过多，请稍后重试。")
		case rv.UpgradeServer:
			return issue("upgrade", "这台服务器不支持独立建网和邀请码，请将服务端升级到 v2.1 或更新版本。")
		case "网络口令错误，请检查后重试":
			return issue("password", "网络口令错误。请重新输入服务端设置的口令，注意大小写和空格。")
		case "虚拟网段地址已用完":
			return issue("full", "服务器没有可分配的虚拟 IP。请管理员检查在线设备数量。")
		case "公钥指纹冲突", "节点信息无效":
			return issue("identity", "服务器无法识别本机身份。请检查设备名称，确认两台电脑各自使用独立的配置。")
		case "会话已失效":
			return issue("session", "服务器上的连接已失效。请检查是否有其他电脑使用了相同的客户端配置。")
		}
		return issue("rejected", "服务器拒绝了加入请求。请联系管理员检查服务端日志。")
	default:
		return issue("register", "已建立加密连接，但未收到有效的加入结果。\n请稍后重试。如果仍然失败，请检查 NetBridge 服务器的运行日志。")
	}
}

func udpProblem(server string, err error) error {
	host, port, _ := net.SplitHostPort(server)
	return &problem{"udp", "口令已通过，但无法与 " + host + " 建立 UDP 通信。\n请确认服务端也在使用 UDP " + port + "，并检查防火墙、云安全组及端口转发设置。", err}
}

func adapterProblem(err error) error {
	hint := "请确认本机支持 /dev/net/tun，并使用有网络管理权限的账户启动。"
	if runtime.GOOS == "windows" {
		hint = "请完整解压客户端，确认 wintun.dll 与 netbridge.exe 在同一目录，并以管理员身份运行。"
	}
	return &problem{"adapter", "本机无法启用虚拟网卡。\n" + hint, err}
}

func sharingProblem(err error) error {
	hint := "请检查网络管理权限，以及 iptables 和内核转发是否可用。"
	if runtime.GOOS == "windows" {
		hint = "请完整解压 windivert 文件夹，并以管理员身份启动客户端。"
		if strings.Contains(err.Error(), "保留临时端口失败") {
			hint = "本机没有可用的转发端口。请关闭占用大量端口的程序后重试。"
		}
	}
	return &problem{"sharing", "已加入网络，但其他电脑暂时无法访问本机局域网。\n" + hint, err}
}
