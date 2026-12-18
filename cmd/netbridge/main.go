// netbridge 是客户端主程序：组网引擎 + 本地 Web UI。
// Windows 下以 WebView2 窗口呈现；Linux 下打开系统浏览器。
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"netbridge/internal/apiserver"
	"netbridge/internal/config"
	"netbridge/internal/elevate"
	"netbridge/internal/engine"
	"netbridge/internal/logbuf"
)

var version = "dev"

func main() {
	var (
		configDir   = flag.String("config", "", "配置目录（默认 %LOCALAPPDATA%\\NetBridge 或 ~/.config/netbridge）")
		uiAddr      = flag.String("ui", "127.0.0.1:47210", "本地 UI 监听地址")
		noWindow    = flag.Bool("no-window", false, "不打开窗口（后台运行）")
		useBrowser  = flag.Bool("browser", false, "用系统浏览器打开 UI")
		fake        = flag.Bool("fake", false, "无特权模拟模式（调试用，不创建真实虚拟网卡）")
		noElevate   = flag.Bool("no-elevate", false, "不请求管理员提权（调试用）")
		showVersion = flag.Bool("version", false, "显示版本")
	)
	flag.Parse()

	if *showVersion {
		fmt.Println("netbridge", version)
		return
	}

	interactive := !*noWindow
	fail := func(msg string, err error) {
		text := fmt.Sprintf("%s\n%v", msg, err)
		fmt.Fprintln(os.Stderr, text)
		if interactive {
			showError(text)
		}
		os.Exit(1)
	}

	level := slog.LevelInfo
	if os.Getenv("NETBRIDGE_DEBUG") != "" {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	logs := logbuf.New()
	// 从资源管理器启动时标准错误可能不可用，界面日志仍需独立接收。
	logger = slog.New(slog.NewMultiHandler(logs, logger.Handler()))
	slog.SetDefault(logger)

	// 读取配置（可能自动初始化身份）
	store, err := config.NewStore(*configDir)
	if err != nil {
		fail("初始化配置失败", err)
	}
	cfg, err := store.Load()
	if err != nil {
		fail("加载配置失败", err)
	}

	// 权限检查：真实模式需要管理员/root
	interactive = interactive && !cfg.UI.NoWindow
	browserOnly := *useBrowser || cfg.UI.LaunchBrowser
	if !*fake && !*noElevate && !cfg.UI.NoElevate {
		restarted, err := elevate.EnsureAdmin()
		if err != nil {
			logger.Warn("提权未成功，将以当前权限运行（虚拟网卡功能将不可用）", "err", err)
		} else if restarted {
			return // 已拉起新进程
		}
	}

	// 引擎
	eng, err := engine.New(engine.Options{Store: store, Log: logger, Fake: *fake})
	if err != nil {
		fail("初始化引擎失败", err)
	}
	if err := eng.Start(); err != nil {
		fail("启动引擎失败", err)
	}
	defer eng.Stop()

	// 本地 UI
	api := apiserver.New(eng, logs, logger)
	addr, err := api.Listen(*uiAddr)
	if err != nil {
		eng.Stop()
		fail("启动本地 UI 失败", err)
	}
	url := "http://" + addr
	logger.Info("NetBridge 已启动", "version", version, "ui", url, "fake", *fake)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	closed := make(chan struct{})
	if interactive {
		go openUI(url, browserOnly, closed)
	}
	select {
	case <-sig:
	case <-closed:
		// 内嵌窗口关闭后由 defer eng.Stop() 清理转发、路由和虚拟网卡。
	}
}

// 外部浏览器与后台模式没有可跟踪的应用窗口，继续等待退出信号。
func openUI(url string, browserOnly bool, closed chan<- struct{}) {
	if runtime.GOOS == "windows" && !browserOnly {
		if openWebView(url) {
			close(closed)
			return
		}
		slog.Warn("WebView2 不可用，改用系统浏览器", "url", url)
	}
	if err := openBrowser(url); err != nil {
		slog.Warn("打开浏览器失败", "url", url, "err", err)
		showError("无法自动打开界面，请在浏览器中访问 " + url)
	}
}
