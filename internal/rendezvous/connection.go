package rendezvous

import (
	"crypto/tls"
	"errors"
	"net"
)

// ConnectionError 区分建立控制连接、注册和服务端明确拒绝。
// 保留原始原因，以便界面区分域名解析、超时及系统错误。
type ConnectionError struct {
	Stage string
	Err   error
}

func (e *ConnectionError) Error() string { return e.Err.Error() }
func (e *ConnectionError) Unwrap() error { return e.Err }

const (
	StageTCP             = "tcp"
	StageTLS             = "tls"
	StageRegister        = "register"
	StageRejected        = "rejected"
	StagePinChanged      = "pin_changed"
	StageCertificateTime = "certificate_time"
	StageProtocol        = "protocol"
)

func dialError(err error) error {
	var trust *TrustError
	var verified *ConnectionError
	if errors.As(err, &trust) || errors.As(err, &verified) {
		return err
	}
	var op *net.OpError
	if errors.As(err, &op) {
		if op.Op == "dial" {
			return &ConnectionError{StageTCP, err}
		}
		// crypto/tls 在 TCP 连接上使用未导出的 alert 类型。
		// 仅匹配对端发出的 no_application_protocol (120) 告警。
		if op.Op == "remote error" && op.Err.Error() == tls.AlertError(120).Error() {
			return &ConnectionError{StageProtocol, err}
		}
	}
	return &ConnectionError{StageTLS, err}
}

// 仅传递协议中已知的原因，避免服务端回显凭据或伪造本机提示。
func rejection(message string) error {
	switch message {
	case "网络口令错误，请检查后重试", "节点信息无效", "公钥指纹冲突", "虚拟网段地址已用完", "会话已失效",
		CreateDisabled, InvalidInvite, InvalidNetwork, InviteUnavailable, InviteLimit, UpgradeServer:
	default:
		message = "服务器拒绝了加入请求"
	}
	return &ConnectionError{StageRejected, errors.New(message)}
}
