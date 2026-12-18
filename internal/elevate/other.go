//go:build !windows

// 非 Windows 平台：以 root 运行即可（sudo / pkexec）。
package elevate

import (
	"errors"
	"os"
)

// IsAdmin 判断是否 root。
func IsAdmin() bool { return os.Geteuid() == 0 }

// EnsureAdmin 非 Windows 下不做自动提权。
func EnsureAdmin() (bool, error) {
	if IsAdmin() {
		return false, nil
	}
	return false, errors.New("需要 root 权限：请使用 sudo 运行（或为二进制设置 CAP_NET_ADMIN）")
}
