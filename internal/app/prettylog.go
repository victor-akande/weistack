package app

import (
	"io"
	"log/slog"
	"os"

	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/logfmt"
)

// newLoggerForEnv constructs the server logger using env's stdout and
// environment lookup. It checks logfmt.IsTerminal directly rather than
// bannerHooks so banner tests do not change log output format.
func newLoggerForEnv(cfg config.Config, env Env) *slog.Logger {
	getenv := env.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	return buildLogger(cfg, env.Stdout, logfmt.IsTerminal(env.Stdout), getenv)
}

func buildLogger(cfg config.Config, w io.Writer, isTerm bool, getenv func(string) string) *slog.Logger {
	opts := &slog.HandlerOptions{Level: cfg.LogLevel}
	switch logfmt.ResolveFormat(cfg.LogFormat, isTerm) {
	case logfmt.FormatText:
		return slog.New(slog.NewTextHandler(w, opts))
	case logfmt.FormatPretty:
		return slog.New(logfmt.NewPrettyHandler(w, &logfmt.Options{
			Level:     cfg.LogLevel,
			Color:     logfmt.ColorEnabled(isTerm, getenv),
			WidthFunc: func() int { return logfmt.ResolveWidth(w, getenv) },
		}))
	default:
		return slog.New(slog.NewJSONHandler(w, opts))
	}
}
