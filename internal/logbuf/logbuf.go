// Package logbuf 提供一个环形缓冲 slog Handler，用于在本地 UI 中展示最近日志。
package logbuf

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

const capacity = 500

// Entry 是一条日志的展示视图。
type Entry struct {
	Time  time.Time `json:"time"`
	Level string    `json:"level"`
	Msg   string    `json:"msg"`
	Attrs []string  `json:"attrs,omitempty"` // "k=v" 形式
}

// Handler 是环形缓冲日志处理器。
type Handler struct {
	mu      sync.Mutex
	entries []Entry
	next    slog.Handler
}

// New 创建环形缓冲 Handler。
func New() *Handler {
	return &Handler{}
}

// Enabled 实现 slog.Handler。
func (h *Handler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= slog.LevelInfo
}

// Handle 实现 slog.Handler。
func (h *Handler) Handle(_ context.Context, r slog.Record) error {
	e := Entry{Time: r.Time, Level: r.Level.String(), Msg: r.Message}
	r.Attrs(func(a slog.Attr) bool {
		e.Attrs = append(e.Attrs, a.Key+"="+a.Value.String())
		return true
	})
	h.mu.Lock()
	if len(h.entries) >= capacity {
		h.entries = h.entries[1:]
	}
	h.entries = append(h.entries, e)
	h.mu.Unlock()
	return nil
}

// WithAttrs 实现 slog.Handler。
func (h *Handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return h
}

// WithGroup 实现 slog.Handler。
func (h *Handler) WithGroup(name string) slog.Handler {
	return h
}

// Snapshot 返回最近日志（旧的在前）。
func (h *Handler) Snapshot() []Entry {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]Entry, len(h.entries))
	copy(out, h.entries)
	return out
}
