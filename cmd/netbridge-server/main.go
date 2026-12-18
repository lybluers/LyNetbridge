// netbridge-server 是协调服务器：节点注册、成员发现、UDP 打洞协调与中继。
// 部署在有公网 IP 的机器上（跨网场景）；同局域网场景无需本服务。
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"netbridge/internal/server"
)

var version = "dev"

func main() {
	showVersion := flag.Bool("version", false, "显示版本")
	port := flag.Int("port", 8756, "TCP TLS 与 UDP 端口")
	allowCreate := flag.Bool("allow-create", os.Getenv("NETBRIDGE_ALLOW_CREATE") == "1", "允许客户端免口令创建独立网络，公网用户也可使用中继")
	statusAddr := flag.String("status", "127.0.0.1:8757", "HTTP 状态页监听地址（默认仅本机可访问；设为 off 关闭）")
	verbose := flag.Bool("v", false, "输出调试日志")
	data := flag.String("data", "netbridge-data", "服务器身份和口令验证信息目录")
	flag.Parse()
	if *showVersion {
		fmt.Println("netbridge-server", version)
		return
	}

	level := slog.LevelInfo
	if *verbose || os.Getenv("NETBRIDGE_DEBUG") != "" {
		level = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(logger)

	s, err := server.Open(*data, os.Getenv("NETBRIDGE_PASSWORD"), logger)
	os.Unsetenv("NETBRIDGE_PASSWORD")
	if err != nil {
		logger.Error("服务器初始化失败", "err", err)
		os.Exit(1)
	}
	if *allowCreate {
		s.AllowCreate()
		logger.Warn("已开放独立建网，能访问此服务的用户可创建各自的网络并使用中继")
	}
	if err := s.Listen(*port); err != nil {
		fmt.Fprintln(os.Stderr, "启动失败:", err)
		os.Exit(1)
	}

	defer s.Close()
	if !strings.EqualFold(*statusAddr, "off") {
		host, _, _ := net.SplitHostPort(*statusAddr)
		if !net.ParseIP(host).IsLoopback() && host != "localhost" {
			logger.Error("状态端口仅限回环地址")
			return
		}
		mux := http.NewServeMux()
		mux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			stats := s.Stats()
			stats["version"] = version
			json.NewEncoder(w).Encode(stats)
		})
		mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("ok"))
		})
		srv := &http.Server{
			Addr:              *statusAddr,
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		defer srv.Close()
		go func() {
			logger.Info("状态页已启动", "addr", *statusAddr,
				"查看命令", "curl http://"+*statusAddr+"/stats")
			if err := srv.ListenAndServe(); err != nil {
				logger.Warn("状态页退出", "err", err)
			}
		}()
	}

	logger.Info("NetBridge 协调服务器运行中", "version", version, "port", s.UDPAddr().Port)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
}
