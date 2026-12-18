// Package identity 管理节点身份：WireGuard Curve25519 密钥对的生成、
// 持久化，以及节点配置文件的读写。
package identity

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/crypto/curve25519"
)

// KeyLen 是 WireGuard 密钥长度（Curve25519）。
const KeyLen = 32

// GeneratePrivateKey 生成一个新的 Curve25519 私钥。
func GeneratePrivateKey() ([]byte, error) {
	key := make([]byte, KeyLen)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("读取随机数失败: %w", err)
	}
	// 按 WireGuard 惯例 clamp 私钥
	key[0] &= 248
	key[31] &= 127
	key[31] |= 64
	return key, nil
}

// PublicKeyFromPrivateKey 由私钥推导公钥。
func PublicKeyFromPrivateKey(privateKey []byte) ([]byte, error) {
	if len(privateKey) != KeyLen {
		return nil, errors.New("私钥长度必须为 32 字节")
	}
	var priv, pub [32]byte
	copy(priv[:], privateKey)
	curve25519.ScalarBaseMult(&pub, &priv)
	return pub[:], nil
}

// EncodeKey 将密钥编码为 WireGuard 风格的 base64 字符串。
func EncodeKey(key []byte) string { return base64.StdEncoding.EncodeToString(key) }

// DecodeKey 解码 base64 密钥。
func DecodeKey(s string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("密钥 base64 解码失败: %w", err)
	}
	if len(key) != KeyLen {
		return nil, fmt.Errorf("密钥长度错误: %d", len(key))
	}
	return key, nil
}

// Fingerprint 返回公钥的短指纹（前 8 字节 hex），用于界面展示与配对确认。
func Fingerprint(publicKey []byte) string {
	if len(publicKey) < 8 {
		return ""
	}
	return fmt.Sprintf("%02x%02x%02x%02x%02x%02x%02x%02x",
		publicKey[0], publicKey[1], publicKey[2], publicKey[3],
		publicKey[4], publicKey[5], publicKey[6], publicKey[7])
}

// DefaultConfigDir 返回配置目录：
// Windows: %LOCALAPPDATA%\NetBridge；Linux: ~/.config/netbridge。
func DefaultConfigDir() (string, error) {
	if dir := os.Getenv("NETBRIDGE_HOME"); dir != "" {
		return dir, nil
	}
	if runtime.GOOS == "windows" {
		if appdata := os.Getenv("LOCALAPPDATA"); appdata != "" {
			return filepath.Join(appdata, "NetBridge"), nil
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(home, "AppData", "Local", "NetBridge"), nil
	}
	return filepath.Join(home, ".config", "netbridge"), nil
}
