//go:build windows

// Windows 的 WebView2 窗口承载本地 UI。
package main

import (
	"log/slog"
	"runtime"

	webview2 "github.com/jchv/go-webview2"
	"github.com/jchv/go-webview2/webviewloader"
	"golang.org/x/sys/windows"
)

// openWebView 打开 WebView2 窗口并阻塞直至关闭。
// 返回 false 表示 WebView2 运行时不可用。
func openWebView(url string) bool {
	// 窗口运行在独立 goroutine，COM 初始化和消息循环必须使用同一线程。
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// S_FALSE (1) 表示当前线程已按相同模式初始化，同样需要 CoUninitialize。
	if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); err != nil && err != windows.Errno(1) {
		return false
	}
	defer windows.CoUninitialize()
	if version, err := webviewloader.GetInstalledVersion(); err != nil || version == "" {
		return false
	}
	w, closed := createWindow()
	if closed {
		return true
	}
	if w == nil {
		return false
	}
	w.Navigate(url)
	w.Run()
	return true
}

// WebView2 在控制器就绪之前就显示窗口。此时关闭窗口，依赖的初始化回调
// 可能访问空控制器。只在创建期间处理此异常，让主流程仍能完整清理网络。
func createWindow() (view webview2.WebView, closed bool) {
	defer func() {
		if err := recover(); err != nil {
			slog.Warn("WebView2 初始化中断，正在退出", "err", err)
			closed = true
		}
	}()
	return webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: true,
		WindowOptions: webview2.WindowOptions{
			Title:  "NetBridge · 虚拟组网",
			Width:  980,
			Height: 760,
			Center: true,
		},
	}), false
}

func openBrowser(url string) error {
	target, err := windows.UTF16PtrFromString(url)
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, nil, target, nil, nil, windows.SW_SHOWNORMAL)
}

func showError(message string) {
	title, _ := windows.UTF16PtrFromString("NetBridge")
	text, _ := windows.UTF16PtrFromString(message)
	windows.MessageBox(0, text, title, windows.MB_OK|windows.MB_ICONERROR|windows.MB_SETFOREGROUND)
}
