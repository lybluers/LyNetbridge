package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"netbridge/internal/rendezvous"
)

type credentials struct {
	Certificate []byte
	Key         ed25519.PrivateKey
	Verifier    []byte
}

// Open 预置原有口令网络。独立建网需在 Listen 之前显式开启。
func Open(dir, password string, log *slog.Logger) (*Server, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "identity.json")
	var id credentials
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		if password == "" {
			return nil, fmt.Errorf("首次启动请设置 NETBRIDGE_PASSWORD")
		}
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		sn, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if err != nil {
			return nil, err
		}
		cert := &x509.Certificate{SerialNumber: sn, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
		if err != nil {
			return nil, err
		}
		id = credentials{der, key, verifier(rendezvous.DeriveToken(rendezvous.Pin(der), password))}
		data, err = json.Marshal(id)
		if err != nil {
			return nil, err
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return nil, err
		}
		_, err = f.Write(data)
		closeErr := f.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
	} else if err != nil {
		return nil, err
	} else if err = json.Unmarshal(data, &id); err != nil {
		return nil, err
	}
	crt, err := x509.ParseCertificate(id.Certificate)
	if err != nil || len(id.Key) != ed25519.PrivateKeySize || len(id.Verifier) != 32 || !id.Key.Public().(ed25519.PublicKey).Equal(crt.PublicKey) {
		return nil, fmt.Errorf("服务器身份文件损坏，请恢复备份")
	}
	s := &Server{
		log: log, members: map[memberKey]*member{}, sources: map[relaySource]*member{},
		invites: map[[32]byte]invitation{}, tickets: map[[32]byte]*member{}, conns: map[net.Conn]bool{},
		cert: tls.Certificate{Certificate: [][]byte{id.Certificate}, PrivateKey: id.Key}, verifier: id.Verifier,
	}
	if password != "" && !s.valid(rendezvous.DeriveToken(s.Pin(), password)) {
		return nil, fmt.Errorf("NETBRIDGE_PASSWORD 与已保存口令不符，请使用原口令或取消该变量")
	}
	return s, nil
}

func verifier(token string) []byte { h := sha256.Sum256([]byte(token)); return h[:] }
func (s *Server) Pin() string      { return rendezvous.Pin(s.cert.Certificate[0]) }
