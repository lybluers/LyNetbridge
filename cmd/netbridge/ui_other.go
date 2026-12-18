//go:build !windows

// 非 Windows 平台：无内置窗口，UI 在系统浏览器中打开。
package main

import (
	"os/exec"
	"runtime"
)

// openWebView 非 Windows 平台不支持内置窗口。
func openWebView(url string) bool {
	return false
}

func openBrowser(url string) error {
	name := "xdg-open"
	if runtime.GOOS == "darwin" {
		name = "open"
	}
	return exec.Command(name, url).Run()
}

// 非 Windows 平台的启动错误已写到标准错误流。
func showError(string) {}
