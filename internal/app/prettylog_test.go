package app

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/logfmt"
	"github.com/victor-akande/weistack/internal/service"
)

func TestAutoLogFormatChoice(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		format    string
		isTerm    bool
		noColor   string
		wantKind  string // "pretty", "json", "text"
		wantColor bool
	}{
		{"auto at terminal without NO_COLOR", "auto", true, "", "pretty", true},
		{"auto at terminal with NO_COLOR", "auto", true, "1", "pretty", false},
		{"auto non-terminal without NO_COLOR", "auto", false, "", "json", false},
		{"auto non-terminal with NO_COLOR", "auto", false, "1", "json", false},
		{"pretty at terminal without NO_COLOR", "pretty", true, "", "pretty", true},
		{"pretty at terminal with NO_COLOR", "pretty", true, "1", "pretty", false},
		{"pretty non-terminal has no colour", "pretty", false, "", "pretty", false},
		{"text at terminal", "text", true, "", "text", false},
		{"text non-terminal", "text", false, "", "text", false},
		{"json at terminal", "json", true, "", "json", false},
		{"json non-terminal", "json", false, "", "json", false},
	}

	fixed := time.Date(2026, 12, 18, 23, 55, 33, 0, time.UTC)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			getenv := func(k string) string {
				if k == "NO_COLOR" {
					return tc.noColor
				}
				return ""
			}
			log := buildLogger(config.Config{LogFormat: tc.format, LogLevel: slog.LevelInfo}, &buf, tc.isTerm, getenv)
			h := log.Handler()

			switch tc.wantKind {
			case "pretty":
				if _, ok := h.(*logfmt.PrettyHandler); !ok {
					t.Fatalf("handler = %T, want *logfmt.PrettyHandler", h)
				}
			case "text":
				if _, ok := h.(*slog.TextHandler); !ok {
					t.Fatalf("handler = %T, want *slog.TextHandler", h)
				}
			case "json":
				if _, ok := h.(*slog.JSONHandler); !ok {
					t.Fatalf("handler = %T, want *slog.JSONHandler", h)
				}
			}

			r := slog.NewRecord(fixed, slog.LevelInfo, "request", 0)
			r.AddAttrs(
				slog.String("method", "GET"),
				slog.String("path", "/_weistack/services"),
				slog.String("operation", "ListServices"),
				slog.Int("status", 200),
				slog.Duration("latency", 10*time.Millisecond),
			)
			if err := h.Handle(context.Background(), r); err != nil {
				t.Fatalf("Handle: %v", err)
			}
			got := buf.String()
			hasANSI := strings.Contains(got, "\x1b[")
			if hasANSI != tc.wantColor {
				t.Errorf("hasANSI = %v, want %v; output = %q", hasANSI, tc.wantColor, got)
			}
		})
	}
}

func TestTextAndJSONLogFormatsByteIdentical(t *testing.T) {
	t.Parallel()

	fixed := time.Date(2026, 12, 18, 23, 55, 33, 123456789, time.UTC)
	records := []slog.Record{
		func() slog.Record {
			r := slog.NewRecord(fixed, slog.LevelInfo, "weistack started", 0)
			r.AddAttrs(slog.String("address", "127.0.0.1:8780"), slog.String("admin_access_key", "AKIA0000"))
			return r
		}(),
		func() slog.Record {
			r := slog.NewRecord(fixed.Add(time.Second), slog.LevelInfo, "request", 0)
			r.AddAttrs(
				slog.String("method", "GET"),
				slog.String("path", "/_weistack/services"),
				slog.String("operation", "ListServices"),
				slog.Int("status", 200),
				slog.Duration("latency", 10*time.Millisecond),
				slog.String("request_id", "0123456789abcdef0123456789abcdef"),
			)
			return r
		}(),
		func() slog.Record {
			r := slog.NewRecord(fixed.Add(2*time.Second), slog.LevelWarn, "using an in-memory CA", 0)
			r.AddAttrs(slog.String("error", "permission denied"))
			return r
		}(),
	}

	run := func(t *testing.T, h slog.Handler) string {
		t.Helper()
		for _, r := range records {
			if err := h.Handle(context.Background(), r); err != nil {
				t.Fatalf("Handle: %v", err)
			}
		}
		return ""
	}

	t.Run("text unchanged byte for byte", func(t *testing.T) {
		t.Parallel()
		var gotBuf, wantBuf bytes.Buffer
		gotLog := buildLogger(config.Config{LogFormat: "text", LogLevel: slog.LevelInfo}, &gotBuf, true, nil)
		wantH := slog.NewTextHandler(&wantBuf, &slog.HandlerOptions{Level: slog.LevelInfo})
		run(t, gotLog.Handler())
		run(t, wantH)
		if gotBuf.String() != wantBuf.String() {
			t.Fatalf("text output changed\n--- want ---\n%q\n--- got ---\n%q", wantBuf.String(), gotBuf.String())
		}
	})

	t.Run("json unchanged byte for byte", func(t *testing.T) {
		t.Parallel()
		var gotBuf, wantBuf bytes.Buffer
		gotLog := buildLogger(config.Config{LogFormat: "json", LogLevel: slog.LevelInfo}, &gotBuf, true, nil)
		wantH := slog.NewJSONHandler(&wantBuf, &slog.HandlerOptions{Level: slog.LevelInfo})
		run(t, gotLog.Handler())
		run(t, wantH)
		if gotBuf.String() != wantBuf.String() {
			t.Fatalf("json output changed\n--- want ---\n%q\n--- got ---\n%q", wantBuf.String(), gotBuf.String())
		}
	})

	t.Run("auto non-terminal unchanged byte for byte", func(t *testing.T) {
		t.Parallel()
		var gotBuf, wantBuf bytes.Buffer
		gotLog := buildLogger(config.Config{LogFormat: "auto", LogLevel: slog.LevelInfo}, &gotBuf, false, nil)
		wantH := slog.NewJSONHandler(&wantBuf, &slog.HandlerOptions{Level: slog.LevelInfo})
		run(t, gotLog.Handler())
		run(t, wantH)
		if gotBuf.String() != wantBuf.String() {
			t.Fatalf("auto non-terminal output changed\n--- want ---\n%q\n--- got ---\n%q", wantBuf.String(), gotBuf.String())
		}
	})
}

func TestServiceUnitsLogFormatUnchanged(t *testing.T) {
	t.Parallel()

	args := service.ServerArgs("/var/lib/weistack", nil)
	if !slices.Contains(args, "-log-format=json") {
		t.Fatalf("service ServerArgs = %v, want -log-format=json", args)
	}
	if _, _, err := service.ParseServerFlags([]string{"-log-format=pretty"}); err == nil {
		t.Fatal("service ParseServerFlags accepted -log-format=pretty, want refusal")
	}
}

func TestPrettyLogEndToEnd(t *testing.T) {
	t.Parallel()

	inst := startInstance(t, map[string]string{
		"WEISTACK_LOG_FORMAT": "pretty",
		"COLUMNS":             "100",
	})

	// 2xx request.
	status, _ := inst.get(t, "/_weistack/services")
	if status != http.StatusOK {
		t.Fatalf("GET /_weistack/services = %d, want 200", status)
	}

	// A malformed project ID is a client error (404 APIGW.0101, #269). The
	// 5xx failure line and its pairing are covered by the logfmt goldens.
	res, err := http.Post("http://"+inst.addr+"/vpc/v1//vpcs", "application/json",
		strings.NewReader(`{"vpc": {"name": "bad", "cidr": "192.168.0.0/16"}}`))
	if err != nil {
		t.Fatalf("POST /vpc/v1//vpcs: %v", err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("POST /vpc/v1//vpcs = %d, want 404", res.StatusCode)
	}
	reqID := res.Header.Get("X-Request-Id")
	if len(reqID) < 8 {
		t.Fatalf("X-Request-Id = %q", reqID)
	}

	if err := inst.stop(t); err != nil {
		t.Fatalf("stop: %v", err)
	}

	logs := inst.stdout.String()
	if strings.Contains(logs, "weistack started") {
		t.Errorf("pretty logs must omit weistack started:\n%s", logs)
	}
	if strings.Contains(logs, "\x1b[") {
		t.Errorf("non-terminal pretty logs must not contain ANSI escape codes:\n%s", logs)
	}
	if strings.Contains(logs, "vpc operation failed") {
		t.Errorf("paired operation-failed ERROR should not print as a separate record:\n%s", logs)
	}
	for _, want := range []string{
		"GET      200",
		"ListServices                /_weistack/services",
		"POST     404",
		"/vpc/v1//vpcs",
		"  shutting down  timeout=",
		"  stopped",
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("pretty logs missing %q:\n%s", want, logs)
		}
	}
}
