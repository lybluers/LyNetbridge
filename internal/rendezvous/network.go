package rendezvous

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// 创建和兑换通过已核对指纹的 TLS 发送。邀请只能由在线成员从自己的控制会话发起。
type NetworkRequest struct {
	Action string `json:"action"`
	Code   string `json:"code,omitempty"`
}

type NetworkReply struct {
	Token     string `json:"token,omitempty"`
	Code      string `json:"code,omitempty"`
	ExpiresIn int    `json:"expiresIn,omitempty"`
}

const (
	CreateNetwork = "create"
	InviteDevice  = "invite"
	RedeemInvite  = "redeem"
	InviteTTL     = 10 * time.Minute

	CreateDisabled    = "服务器未开启独立建网"
	InvalidInvite     = "邀请码无效或已过期"
	InvalidNetwork    = "独立网络凭据无效"
	InviteUnavailable = "当前设备无法发出邀请"
	InviteLimit       = "待使用的邀请码过多"
	UpgradeServer     = "服务器版本不支持独立网络"
)

// 10 字节正好编码成 16 个字符。省去易混淆的 I/O/0/1。
var inviteEncoding = base32.NewEncoding("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")

func NewInviteCode() string {
	var raw [10]byte
	rand.Read(raw[:])
	s := inviteEncoding.EncodeToString(raw[:])
	return "NB-" + s[:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:]
}

// 仅保留完整的 NB-XXXX-XXXX-XXXX-XXXX 格式，普通口令的大小写和空格不变。
func InviteCode(input string) string {
	s := strings.ToUpper(strings.TrimSpace(input))
	if len(s) != 22 || !strings.HasPrefix(s, "NB-") || s[7] != '-' || s[12] != '-' || s[17] != '-' {
		return ""
	}
	if _, err := inviteEncoding.DecodeString(s[3:7] + s[8:12] + s[13:17] + s[18:]); err != nil {
		return ""
	}
	return s
}

// 只检查格式。服务端在每次注册和签发邀请时验证凭据。
func Independent(token string) bool {
	if len(token) != 132 || !strings.HasPrefix(token, "nb1.") {
		return false
	}
	_, err := hex.DecodeString(token[4:])
	return err == nil && strings.ToLower(token) == token
}

func Network(server, pin string, req NetworkRequest) (NetworkReply, error) {
	c, err := dialTLS(server, pin)
	if err != nil {
		return NetworkReply{}, err
	}
	defer c.Close()
	u, err := c.exchange(Request{Network: &req})
	if err != nil {
		var typed *ConnectionError
		if !errors.As(err, &typed) {
			return NetworkReply{}, &ConnectionError{StageRegister, err}
		}
		// v2.0 将没有 Join 的第一帧当成口令错误。此时还没有提交任何旧口令。
		if typed.Stage == StageRejected && typed.Err.Error() == "网络口令错误，请检查后重试" {
			return NetworkReply{}, rejection(UpgradeServer)
		}
		return NetworkReply{}, err
	}
	if r := u.Network; r != nil && Independent(r.Token) && r.Code == "" {
		return *r, nil
	}
	return NetworkReply{}, rejection(UpgradeServer)
}

func (c *Client) Invite() (NetworkReply, error) {
	u, err := c.exchange(Request{Network: &NetworkRequest{Action: InviteDevice}})
	if err != nil {
		var typed *ConnectionError
		if !errors.As(err, &typed) {
			err = &ConnectionError{StageRegister, err}
		}
		return NetworkReply{}, err
	}
	r := u.Network
	if r == nil || !u.InvitePending || r.Token != "" || r.Code == "" || InviteCode(r.Code) != r.Code || r.ExpiresIn != int(InviteTTL.Seconds()) {
		return NetworkReply{}, rejection(UpgradeServer)
	}
	return *r, nil
}
