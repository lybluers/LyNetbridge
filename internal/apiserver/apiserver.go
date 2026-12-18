// Package apiserver 提供本地 UI 的 HTTP API 与静态页面（仅监听 127.0.0.1）。
package apiserver

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"time"

	"netbridge/internal/engine"
	"netbridge/internal/logbuf"
	"netbridge/internal/rendezvous"
)

//go:embed static
var staticFS embed.FS

// Server 是本地 UI 服务。
type Server struct {
	eng    *engine.Engine
	logs   *logbuf.Handler
	logger *slog.Logger
	ln     net.Listener
}

// New 创建本地 UI 服务。
func New(eng *engine.Engine, logs *logbuf.Handler, logger *slog.Logger) *Server {
	return &Server{eng: eng, logs: logs, logger: logger}
}

// Listen 在本地回环地址启动（addr 形如 127.0.0.1:47210，端口 0 表示随机）。
func (s *Server) Listen(addr string) (string, error) {
	bind, err := net.ResolveTCPAddr("tcp4", addr)
	if err != nil || !bind.IP.IsLoopback() {
		return "", fmt.Errorf("控制台只允许 IPv4 回环地址")
	}
	ln, err := net.ListenTCP("tcp4", bind)
	if err != nil {
		return "", fmt.Errorf("监听本地 UI 端口失败: %w", err)
	}
	s.ln = ln
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("GET /api/logs", s.handleLogs)
	mux.HandleFunc("GET /api/localnets", s.handleLocalNets)
	mux.HandleFunc("POST /api/networks", s.handleJoin)
	mux.HandleFunc("POST /api/networks/{name}/invite", s.handleInvite)
	mux.HandleFunc("DELETE /api/networks/{name}", s.handleLeave)
	mux.HandleFunc("POST /api/networks/{name}/subnets", s.handleSubnets)
	mux.HandleFunc("POST /api/networks/{name}/enabled", s.handleEnabled)

	sub, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /", http.FileServerFS(sub))

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
			w.Header().Set("Cache-Control", "no-store")
			origin := r.Header.Get("Origin")
			if r.Host != ln.Addr().String() || origin != "" && origin != "http://"+r.Host {
				writeErr(w, http.StatusForbidden, fmt.Errorf("仅限本机同源请求"))
				return
			}
			if r.Method == "POST" {
				kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
				if kind != "application/json" {
					writeErr(w, http.StatusUnsupportedMediaType, fmt.Errorf("仅接受 JSON"))
					return
				}
				r.Body = http.MaxBytesReader(w, r.Body, 16384)
			}
			mux.ServeHTTP(w, r)
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go srv.Serve(ln)
	s.logger.Info("本地 UI 已启动", "addr", ln.Addr().String())
	return ln.Addr().String(), nil
}

// Addr 返回监听地址。
func (s *Server) Addr() string {
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, engine.Describe(err))
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.eng.Snapshot())
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.logs.Snapshot())
}

func (s *Server) handleLocalNets(w http.ResponseWriter, r *http.Request) {
	automatic, manual := s.eng.SubnetChoices()
	writeJSON(w, http.StatusOK, map[string]any{"subnets": automatic, "manualOnly": manual})
}

func (s *Server) handleJoin(w http.ResponseWriter, r *http.Request) {
	var req engine.JoinRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.eng.Join("main", req); err != nil {
		var trust *rendezvous.TrustError
		if errors.As(err, &trust) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": trust.Error(), "pin": trust.Pin})
			return
		}
		problem := engine.Describe(err)
		s.logger.Warn("连接网络失败", "code", problem.Code, "err", problem.Error)
		writeJSON(w, http.StatusBadRequest, problem)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"ok": "1"})
}

func (s *Server) handleInvite(w http.ResponseWriter, r *http.Request) {
	invite, err := s.eng.Invite(r.PathValue("name"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, invite)
}

func (s *Server) handleLeave(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := s.eng.LeaveNetwork(name); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"ok": "1"})
}

type subnetsReq struct {
	AutoShare bool     `json:"autoShare"`
	Subnets   []string `json:"subnets"`
}

func (s *Server) handleSubnets(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var req subnetsReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.eng.SetSharing(name, req.Subnets, req.AutoShare); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"ok": "1"})
}

type enabledReq struct {
	Enabled bool `json:"enabled"`
}

func (s *Server) handleEnabled(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var req enabledReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.eng.SetNetworkEnabled(name, req.Enabled); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"ok": "1"})
}
