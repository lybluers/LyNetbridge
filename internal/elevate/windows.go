//go:build windows

// Package elevate 处理 Windows 下的管理员提权（UAC）。
package elevate

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// IsAdmin 判断当前进程是否已提权。
func IsAdmin() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// RelaunchAsAdmin 以管理员身份重启自身（触发 UAC 弹窗）。
// 用户取消时返回错误。
func RelaunchAsAdmin(extraArgs string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}

	verb, err := syscall.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	exePtr, err := syscall.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	argsPtr, err := syscall.UTF16PtrFromString(extraArgs)
	if err != nil {
		return err
	}

	// ShellExecuteW(hwnd, verb, file, params, dir, show)
	// 返回值 >32 表示成功；SE_ERR_ACCESSDENIED(5) 且调用方报告取消时视为用户拒绝 UAC。
	ret, _, _ := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(exePtr)),
		uintptr(unsafe.Pointer(argsPtr)),
		0,
		1, // SW_SHOWNORMAL
	)
	if ret <= 32 {
		if ret == 5 { // SE_ERR_ACCESSDENIED：通常是用户在 UAC 弹窗点了"否"
			return fmt.Errorf("用户取消了管理员授权")
		}
		return fmt.Errorf("提权重启失败（ShellExecute 返回码 %d）", ret)
	}
	return nil
}

var procShellExecuteW = windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteW")

// EnsureAdmin 若未提权则尝试提权重启；成功重启后当前进程应退出。
// 返回值：restarted=已触发重启；err=提权失败。
func EnsureAdmin() (restarted bool, err error) {
	if IsAdmin() {
		return false, nil
	}
	// 保留原始参数，按 Windows 规则引用带空格和反斜杠的配置路径。
	args := append([]string{"-no-elevate"}, os.Args[1:]...)
	if err := RelaunchAsAdmin(windows.ComposeCommandLine(args)); err != nil {
		return false, err
	}
	return true, nil
}
