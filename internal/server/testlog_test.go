package server

import (
	"io"
	"log/slog"
	"os"
)

func newTestLogger() *slog.Logger {
	if os.Getenv("NETBRIDGE_DEBUG") != "" {
		return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}
