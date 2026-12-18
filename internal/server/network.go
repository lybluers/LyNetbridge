package server

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"time"

	rv "netbridge/internal/rendezvous"
)

// AllowCreate 在 Listen 之前调用。默认只开放部署者设置的原口令网络。
func (s *Server) AllowCreate() { s.allowCreate = true }

// 凭据由随机网络 ID 和服务端认证码组成。只接受本服务器签发的 ID。
// 复用已持久化的服务器身份，避免开放建网后在磁盘上无限累积空网络。
func (s *Server) networkToken(id string) string {
	kdf := hmac.New(sha256.New, s.cert.PrivateKey.(ed25519.PrivateKey).Seed())
	kdf.Write([]byte("netbridge/independent/v1/" + s.Pin()))
	mac := hmac.New(sha256.New, kdf.Sum(nil))
	mac.Write([]byte(id))
	return "nb1." + id + hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) networkID(token string) (string, bool) {
	if !rv.Independent(token) {
		return "", false
	}
	id := token[4:68]
	return id, hmac.Equal([]byte(token), []byte(s.networkToken(id)))
}

type invitation struct {
	by      memberKey
	expires time.Time
}

// 调用方持有 s.mu，验证和删除在同一临界区完成。邀请仅存摘要，重启即作废。
func (s *Server) network(m *member, req *rv.NetworkRequest, now time.Time) (*rv.NetworkReply, string) {
	if m != nil && req.Action != rv.InviteDevice {
		return nil, rv.InviteUnavailable
	}
	if !s.allowCreate {
		if m != nil {
			return nil, rv.InviteUnavailable
		}
		return nil, rv.CreateDisabled
	}
	switch req.Action {
	case rv.CreateNetwork:
		var raw [32]byte
		rand.Read(raw[:])
		return &rv.NetworkReply{Token: s.networkToken(hex.EncodeToString(raw[:]))}, ""
	case rv.InviteDevice:
		if m == nil || m.key.network == "" || s.members[m.key] != m || !m.ready() {
			return nil, rv.InviteUnavailable
		}
		for hash, old := range s.invites {
			if old.by == m.key || !now.Before(old.expires) {
				delete(s.invites, hash)
			}
		}
		if len(s.invites) >= 1024 {
			return nil, rv.InviteLimit
		}
		for {
			code := rv.NewInviteCode()
			hash := sha256.Sum256([]byte(code))
			if _, exists := s.invites[hash]; !exists {
				s.invites[hash] = invitation{m.key, now.Add(rv.InviteTTL)}
				m.inviteHash = hash
				return &rv.NetworkReply{Code: code, ExpiresIn: int(rv.InviteTTL.Seconds())}, ""
			}
		}
	case rv.RedeemInvite:
		hash := sha256.Sum256([]byte(req.Code))
		invite, ok := s.invites[hash]
		delete(s.invites, hash)
		if !ok || !now.Before(invite.expires) {
			return nil, rv.InvalidInvite
		}
		return &rv.NetworkReply{Token: s.networkToken(invite.by.network)}, ""
	default:
		return nil, rv.UpgradeServer
	}
}
