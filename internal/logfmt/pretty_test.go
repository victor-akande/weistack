package logfmt

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/victor-akande/weistack/internal/core/reqctx"
)

var updateGolden = flag.Bool("update", false, "rewrite golden files under testdata/golden")

var fixedTime = time.Date(2026, 12, 18, 23, 55, 15, 0, time.UTC)

func emit(ctx context.Context, t *testing.T, h slog.Handler, at time.Time, level slog.Level, msg string, attrs ...slog.Attr) {
	t.Helper()
	if !h.Enabled(ctx, level) {
		return
	}
	r := slog.NewRecord(at, level, msg, 0)
	r.AddAttrs(attrs...)
	if err := h.Handle(ctx, r); err != nil {
		t.Fatalf("Handle(%q): %v", msg, err)
	}
}

func checkGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", "golden", name+".golden")
	if *updateGolden {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir golden dir: %v", err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatalf("write golden %s: %v", path, err)
		}
		return
	}
	wantBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v (run with -update to generate)", path, err)
	}
	want := string(wantBytes)
	if got != want {
		t.Fatalf("golden %s mismatch\n--- want ---\n%q\n--- got ---\n%q\n--- want (raw) ---\n%s--- got (raw) ---\n%s",
			name, want, got, want, got)
	}
}

func TestGoldenRequest2xx(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	h := NewPrettyHandler(&buf, &Options{
		Level:    slog.LevelInfo,
		Color:    true,
		Width:    100,
		Location: time.UTC,
	})
	emit(context.Background(), t, h, fixedTime.Add(18*time.Second), slog.LevelInfo, "request",
		slog.String("method", "GET"),
		slog.String("path", "/_weistack/services"),
		slog.String("operation", "ListServices"),
		slog.Int("status", 200),
		slog.Duration("latency", 10*time.Millisecond),
		slog.String("request_id", "11111111222222223333333344444444"),
	)
	emit(context.Background(), t, h, fixedTime.Add(19*time.Second), slog.LevelInfo, "request",
		slog.String("method", "POST"),
		slog.String("path", "/vpc/v1/26c7a8b9c0d1e2f3a4b5c6d7e8f9071e/vpcs"),
		slog.String("operation", "CreateVpc"),
		slog.Int("status", 200),
		slog.Duration("latency", 7*time.Millisecond),
		slog.String("request_id", "22222222333333334444444455555555"),
	)
	emit(context.Background(), t, h, fixedTime.Add(20*time.Second), slog.LevelInfo, "request",
		slog.String("method", "DELETE"),
		slog.String("path", "/vpc/v1/26c7a8b9c0d1e2f3a4b5c6d7e8f9071e/vpcs/abcdef0123456789abcdef0123456789"),
		slog.String("operation", "DeleteVpc"),
		slog.Int("status", 204),
		slog.Duration("latency", 350*time.Microsecond),
		slog.String("request_id", "33333333444444445555555566666666"),
	)
	emit(context.Background(), t, h, fixedTime.Add(21*time.Second), slog.LevelInfo, "request",
		slog.String("method", "POST"),
		slog.String("path", "/ecs/v1/26c7a8b9c0d1e2f3a4b5c6d7e8f9071e/cloudservers"),
		slog.String("operation", "CreateServers"),
		slog.Int("status", 201),
		slog.Duration("latency", 1200*time.Millisecond),
		slog.String("request_id", "44444444555555556666666677777777"),
	)
	checkGolden(t, "request_2xx", buf.String())
}

func TestGoldenRequest4xx(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	h := NewPrettyHandler(&buf, &Options{
		Level:    slog.LevelInfo,
		Color:    true,
		Width:    100,
		Location: time.UTC,
	})
	emit(context.Background(), t, h, fixedTime, slog.LevelInfo, "request",
		slog.String("method", "GET"),
		slog.String("path", "/vpc/v1/26c7a8b9c0d1e2f3a4b5c6d7e8f9071e/vpcs/missing"),
		slog.String("operation", "ShowVpc"),
		slog.Int("status", 404),
		slog.Duration("latency", 3*time.Millisecond),
		slog.String("request_id", "aaaa1111bbbb2222cccc3333dddd4444"),
	)
	emit(context.Background(), t, h, fixedTime.Add(time.Second), slog.LevelInfo, "request",
		slog.String("method", "POST"),
		slog.String("path", "/unknown/route"),
		slog.String("operation", ""),
		slog.Int("status", 400),
		slog.Duration("latency", 450*time.Microsecond),
		slog.String("request_id", "bbbb2222cccc3333dddd4444eeee5555"),
	)
	checkGolden(t, "request_4xx", buf.String())
}

func TestGoldenRequest5xxAndFailure(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	h := NewPrettyHandler(&buf, &Options{
		Level:    slog.LevelInfo,
		Color:    true,
		Width:    100,
		Location: time.UTC,
	})

	// Paired operation-failed ERROR right before its 500 request record.
	reqCtx := reqctx.With(context.Background(), &reqctx.Info{
		RequestID: "f6001b36a1b2c3d4e5f6070809101112",
		Service:   "vpc",
	})
	emit(reqCtx, t, h, fixedTime, slog.LevelError, "vpc operation failed",
		slog.String("operation", "CreateVpc"),
		slog.Any("error", errors.New(`store: invalid scope "ap-southeast-1//vpc.vpc"`)),
	)
	emit(reqCtx, t, h, fixedTime, slog.LevelError, "request",
		slog.String("method", "POST"),
		slog.String("path", "/vpc/v1//vpcs"),
		slog.String("operation", "CreateVpc"),
		slog.Int("status", 500),
		slog.Duration("latency", 47*time.Millisecond),
		slog.String("request_id", "f6001b36a1b2c3d4e5f6070809101112"),
	)

	// Unpaired 501 request record (no prior operation-failed ERROR).
	emit(context.Background(), t, h, fixedTime.Add(2*time.Second), slog.LevelError, "request",
		slog.String("method", "GET"),
		slog.String("path", "/vpc/v1/26c7a8b9c0d1e2f3a4b5c6d7e8f9071e/unimplemented"),
		slog.String("operation", ""),
		slog.Int("status", 501),
		slog.Duration("latency", 2*time.Millisecond),
		slog.String("request_id", "a1b2c3d4e5f607080910111213141516"),
	)

	// Non-operation-failed ERROR record belonging to a request (e.g. audit error after request).
	auditCtx := reqctx.With(context.Background(), &reqctx.Info{
		RequestID: "deadbeef0123456789abcdef01234567",
	})
	emit(auditCtx, t, h, fixedTime.Add(3*time.Second), slog.LevelError, "recording the audit event",
		slog.Any("error", errors.New("audit disk full")),
		slog.String("request_id", "deadbeef0123456789abcdef01234567"),
	)

	checkGolden(t, "request_5xx_failure", buf.String())
}

func TestGoldenLongPathAt80And120(t *testing.T) {
	t.Parallel()
	longPath := "/vpc/v1/26c7a8b9c0d1e2f3a4b5c6d7e8f9071e/security-groups/0123456789abcdef0123456789abcdef/rules/very-long-security-group-rule-segment"

	for _, tc := range []struct {
		name  string
		width int
	}{
		{"long_path_80", 80},
		{"long_path_120", 120},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			h := NewPrettyHandler(&buf, &Options{
				Level:    slog.LevelInfo,
				Color:    false,
				Width:    tc.width,
				Location: time.UTC,
			})
			emit(context.Background(), t, h, fixedTime, slog.LevelInfo, "request",
				slog.String("method", "GET"),
				slog.String("path", longPath),
				slog.String("operation", "ShowSecurityGroupRule"),
				slog.Int("status", 200),
				slog.Duration("latency", 12*time.Millisecond),
				slog.String("request_id", "0123456789abcdef0123456789abcdef"),
			)
			got := buf.String()
			for _, line := range strings.Split(strings.TrimSuffix(got, "\n"), "\n") {
				if w := utf8.RuneCountInString(line); w > tc.width {
					t.Errorf("line width %d exceeds %d columns: %q", w, tc.width, line)
				}
			}
			if joined := strings.ReplaceAll(got, "\n"+contIndent, ""); !strings.Contains(joined, "/rules/very-long-security-group-rule-segment") || !strings.Contains(joined, "ShowSecurityGroupRule") {
				t.Errorf("the path or the operation was cut:\n%s", got)
			}
			checkGolden(t, tc.name, got)
		})
	}
}

func TestGoldenOtherRecords(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	h := NewPrettyHandler(&buf, &Options{
		Level:    slog.LevelDebug,
		Color:    true,
		Width:    80,
		Location: time.UTC,
	})

	// Suppressed in pretty mode.
	emit(context.Background(), t, h, fixedTime, slog.LevelInfo, "weistack started",
		slog.String("address", "127.0.0.1:8780"),
		slog.String("admin_access_key", "AKIA0000000000000000"),
	)

	emit(context.Background(), t, h, fixedTime, slog.LevelDebug, "not listening on the IPv6 loopback",
		slog.Any("error", errors.New("address family not supported")),
	)
	emit(context.Background(), t, h, fixedTime.Add(time.Second), slog.LevelInfo, "shutting down",
		slog.String("timeout", "10s"),
	)
	emit(context.Background(), t, h, fixedTime.Add(2*time.Second), slog.LevelWarn,
		"WeiStack listens beyond this machine and accepts any credentials: whoever can reach it can change or delete everything in it",
		slog.String("host", "0.0.0.0"),
		slog.String("fix", "listen on 127.0.0.1, publish a container's port as 127.0.0.1:8780:8780, or use -iam=enforce"),
	)
	emit(context.Background(), t, h, fixedTime.Add(3*time.Second), slog.LevelError, "proxy hijack failed",
		slog.Any("error", errors.New("connection reset by peer")),
	)
	emit(context.Background(), t, h, fixedTime.Add(4*time.Second), slog.LevelInfo, "stopped")

	checkGolden(t, "other_records", buf.String())
}

func TestGoldenNoColor(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	color := ColorEnabled(true, func(k string) string {
		if k == "NO_COLOR" {
			return "1"
		}
		return ""
	})
	if color {
		t.Fatal("ColorEnabled returned true with NO_COLOR=1")
	}
	h := NewPrettyHandler(&buf, &Options{
		Level:    slog.LevelInfo,
		Color:    color,
		Width:    100,
		Location: time.UTC,
	})

	reqCtx := reqctx.With(context.Background(), &reqctx.Info{
		RequestID: "f6001b36a1b2c3d4e5f6070809101112",
	})
	emit(reqCtx, t, h, fixedTime, slog.LevelError, "vpc operation failed",
		slog.String("operation", "CreateVpc"),
		slog.Any("error", errors.New(`store: invalid scope "ap-southeast-1//vpc.vpc"`)),
	)
	emit(reqCtx, t, h, fixedTime, slog.LevelError, "request",
		slog.String("method", "POST"),
		slog.String("path", "/vpc/v1//vpcs"),
		slog.String("operation", "CreateVpc"),
		slog.Int("status", 500),
		slog.Duration("latency", 47*time.Millisecond),
		slog.String("request_id", "f6001b36a1b2c3d4e5f6070809101112"),
	)
	emit(context.Background(), t, h, fixedTime.Add(18*time.Second), slog.LevelInfo, "request",
		slog.String("method", "GET"),
		slog.String("path", "/_weistack/services"),
		slog.String("operation", "ListServices"),
		slog.Int("status", 200),
		slog.Duration("latency", 10*time.Millisecond),
	)
	emit(context.Background(), t, h, fixedTime.Add(19*time.Second), slog.LevelInfo, "request",
		slog.String("method", "POST"),
		slog.String("path", "/vpc/v1/26c7a8b9c0d1e2f3a4b5c6d7e8f9071e/vpcs"),
		slog.String("operation", "CreateVpc"),
		slog.Int("status", 200),
		slog.Duration("latency", 7*time.Millisecond),
	)
	emit(context.Background(), t, h, fixedTime.Add(20*time.Second), slog.LevelInfo, "request",
		slog.String("method", "GET"),
		slog.String("path", "/vpc/v1/26c7a8b9c0d1e2f3a4b5c6d7e8f9071e/vpcs/missing"),
		slog.String("operation", "ShowVpc"),
		slog.Int("status", 404),
		slog.Duration("latency", 3*time.Millisecond),
	)
	emit(context.Background(), t, h, fixedTime.Add(21*time.Second), slog.LevelWarn, "using an in-memory CA",
		slog.Any("error", errors.New("permission denied")),
	)
	emit(context.Background(), t, h, fixedTime.Add(22*time.Second), slog.LevelError, "backup failed",
		slog.Any("error", errors.New("disk full")),
	)

	got := buf.String()
	if strings.Contains(got, "\x1b[") {
		t.Fatalf("NO_COLOR output contains ANSI escape codes:\n%q", got)
	}
	checkGolden(t, "no_color", got)
}

func TestAutoFormatAndColorSelection(t *testing.T) {
	t.Parallel()
	formatCases := []struct {
		name   string
		format string
		isTerm bool
		want   string
	}{
		{"auto at terminal", FormatAuto, true, FormatPretty},
		{"auto non-terminal", FormatAuto, false, FormatJSON},
		{"explicit pretty at terminal", FormatPretty, true, FormatPretty},
		{"explicit pretty non-terminal", FormatPretty, false, FormatPretty},
		{"explicit text at terminal", FormatText, true, FormatText},
		{"explicit text non-terminal", FormatText, false, FormatText},
		{"explicit json at terminal", FormatJSON, true, FormatJSON},
		{"explicit json non-terminal", FormatJSON, false, FormatJSON},
	}
	for _, tc := range formatCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := ResolveFormat(tc.format, tc.isTerm); got != tc.want {
				t.Errorf("ResolveFormat(%q, %v) = %q, want %q", tc.format, tc.isTerm, got, tc.want)
			}
		})
	}

	colorCases := []struct {
		name    string
		isTerm  bool
		noColor string
		want    bool
	}{
		{"terminal without NO_COLOR", true, "", true},
		{"terminal with NO_COLOR=1", true, "1", false},
		{"terminal with NO_COLOR=0 (non-empty)", true, "0", false},
		{"non-terminal without NO_COLOR", false, "", false},
		{"non-terminal with NO_COLOR=1", false, "1", false},
	}
	for _, tc := range colorCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			getenv := func(k string) string {
				if k == "NO_COLOR" {
					return tc.noColor
				}
				return ""
			}
			if got := ColorEnabled(tc.isTerm, getenv); got != tc.want {
				t.Errorf("ColorEnabled(%v, NO_COLOR=%q) = %v, want %v", tc.isTerm, tc.noColor, got, tc.want)
			}
		})
	}
}

type panicValuer struct{}

func (panicValuer) LogValue() slog.Value {
	panic("secret LogValue must never be evaluated")
}

func TestSecretFieldsNeverPrinted(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	h := NewPrettyHandler(&buf, &Options{
		Level:    slog.LevelDebug,
		Color:    false,
		Width:    120,
		Location: time.UTC,
	})
	log := slog.New(h).With("admin_secret_key", "ADMIN_SECRET_CANARY_1")

	canaries := []string{
		"ADMIN_SECRET_CANARY_1",
		"SECRET_KEY_CANARY_2",
		"PASSWORD_CANARY_3",
		"TOKEN_CANARY_4",
		"PRIVATE_KEY_CANARY_5",
		"USER_DATA_CANARY_6",
		"GROUP_SECRET_CANARY_7",
		"NESTED_TOKEN_CANARY_8",
		"API_KEY_CANARY_9",
		"AUTH_HEADER_CANARY_10",
		"COOKIE_CANARY_11",
	}

	log.Info("auth check",
		"admin_access_key", "AKIA_PUBLIC_OK",
		"secret_key", "SECRET_KEY_CANARY_2",
		"password", "PASSWORD_CANARY_3",
		"security_token", "TOKEN_CANARY_4",
		"private_key", "PRIVATE_KEY_CANARY_5",
		"user_data", "USER_DATA_CANARY_6",
		slog.Group("secret", "nested", "GROUP_SECRET_CANARY_7"),
		slog.Group("session", "access_token", "NESTED_TOKEN_CANARY_8"),
		"api_key", "API_KEY_CANARY_9",
		"authorization", "AUTH_HEADER_CANARY_10",
		"cookie", "COOKIE_CANARY_11",
		"vault_key", panicValuer{},
	)

	out := buf.String()
	for _, c := range canaries {
		if strings.Contains(out, c) {
			t.Errorf("secret canary %q leaked into pretty log:\n%s", c, out)
		}
	}
	if !strings.Contains(out, "admin_access_key=AKIA_PUBLIC_OK") {
		t.Errorf("non-secret admin_access_key missing from log:\n%s", out)
	}
	if !strings.Contains(out, "secret_key=[REDACTED]") {
		t.Errorf("expected redacted marker for secret_key:\n%s", out)
	}
}

func TestWeistackStartedSuppressed(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	log := slog.New(NewPrettyHandler(&buf, &Options{Location: time.UTC}))
	log.Info("weistack started", "address", "127.0.0.1:8780", "admin_access_key", "AKIA0000")
	if buf.Len() != 0 {
		t.Fatalf("expected empty output for weistack started, got %q", buf.String())
	}
}

func TestFormatLatency(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   time.Duration
		want string
	}{
		{-5 * time.Millisecond, "<1 ms"},
		{0, "<1 ms"}, // Windows: too quick for its clock
		{400 * time.Nanosecond, "0 µs"},
		{350 * time.Microsecond, "350 µs"},
		{999 * time.Microsecond, "999 µs"},
		{999500 * time.Nanosecond, "1 ms"},
		{7 * time.Millisecond, "7 ms"},
		{47 * time.Millisecond, "47 ms"},
		{999 * time.Millisecond, "999 ms"},
		{999500 * time.Microsecond, "1.0 s"},
		{1200 * time.Millisecond, "1.2 s"},
		{9900 * time.Millisecond, "9.9 s"},
		{12340 * time.Millisecond, "12 s"},
		{999 * time.Second, "999 s"},
		{100 * time.Hour, ">999 s"},
	}
	for _, tc := range cases {
		if got := formatLatency(tc.in); got != tc.want {
			t.Errorf("formatLatency(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestShortenHexSegments(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		want string
	}{
		{"/vpc/v1/26c7a8b9c0d1e2f3a4b5c6d7e8f9071e/vpcs", "/vpc/v1/26c7…71e/vpcs"},
		{"/vpc/v1//vpcs", "/vpc/v1//vpcs"},
		{"/v1/ABCDEF0123456789abcdef0123456789/x/00112233445566778899aabbccddeeff", "/v1/ABCD…789/x/0011…eff"},
		{"/v1/nothex00000000000000000000000000/vpcs", "/v1/nothex00000000000000000000000000/vpcs"},
		{"/v1/26c7a8b9c0d1e2f3a4b5c6d7e8f9071/vpcs", "/v1/26c7a8b9c0d1e2f3a4b5c6d7e8f9071/vpcs"},
		{"/_weistack/services", "/_weistack/services"},
	}
	for _, tc := range cases {
		if got := shortenHexSegments(tc.in); got != tc.want {
			t.Errorf("shortenHexSegments(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestResolveWidth(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	if got := ResolveWidth(&buf, nil); got != DefaultWidth {
		t.Errorf("ResolveWidth(buf, nil) = %d, want %d", got, DefaultWidth)
	}
	if got := ResolveWidth(&buf, func(k string) string {
		if k == "COLUMNS" {
			return "132"
		}
		return ""
	}); got != 132 {
		t.Errorf("ResolveWidth(COLUMNS=132) = %d, want 132", got)
	}
	if got := ResolveWidth(&buf, func(string) string { return "not-a-number" }); got != DefaultWidth {
		t.Errorf("ResolveWidth(bad COLUMNS) = %d, want %d", got, DefaultWidth)
	}
}

func TestControlCharSanitization(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	h := NewPrettyHandler(&buf, &Options{Width: 100, Location: time.UTC})
	emit(context.Background(), t, h, fixedTime, slog.LevelInfo, "request",
		slog.String("method", "GET"),
		slog.String("path", "/vpc/\x1b[31mevil\x1b[0m\nforged"),
		slog.String("operation", "List\tVpcs"),
		slog.Int("status", 200),
		slog.Duration("latency", time.Millisecond),
	)
	got := buf.String()
	if strings.Contains(got, "\x1b") {
		t.Errorf("escape byte leaked into output: %q", got)
	}
	if strings.Count(got, "\n") != 1 {
		t.Errorf("newline injected extra log line: %q", got)
	}
}

func TestConcurrentPairingAndGroups(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	base := NewPrettyHandler(&buf, &Options{Width: 100, Location: time.UTC})
	grouped := base.WithGroup("svc").WithAttrs([]slog.Attr{slog.String("name", "vpc")})

	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := fmt.Sprintf("f600%04da1b2c3d4e5f6070809101112", i)
			ctx := reqctx.With(context.Background(), &reqctx.Info{RequestID: id})
			emit(ctx, t, base, fixedTime, slog.LevelError, "vpc operation failed",
				slog.String("operation", "CreateVpc"),
				slog.Any("error", fmt.Errorf("err-%d", i)),
			)
			emit(ctx, t, base, fixedTime, slog.LevelError, "request",
				slog.String("method", "POST"),
				slog.String("path", "/vpc/v1//vpcs"),
				slog.String("operation", "CreateVpc"),
				slog.Int("status", 500),
				slog.Duration("latency", 5*time.Millisecond),
				slog.String("request_id", id),
			)
			emit(context.Background(), t, grouped, fixedTime, slog.LevelInfo, "tick",
				slog.Int("n", i),
			)
		}(i)
	}
	wg.Wait()

	out := buf.String()
	if strings.Contains(out, "vpc operation failed") {
		t.Errorf("paired operation-failed record was printed separately:\n%s", out)
	}
	for i := range 20 {
		wantErr := fmt.Sprintf("✗ err-%d   (request f600%04d…)", i, i)
		if !strings.Contains(out, wantErr) {
			t.Errorf("missing paired failure line %q", wantErr)
		}
		wantGroup := fmt.Sprintf("svc.name=vpc svc.n=%d", i)
		if !strings.Contains(out, wantGroup) {
			t.Errorf("missing grouped record %q", wantGroup)
		}
	}
}

// TestRequestColumnsStayAligned checks #285: however long a request's
// path or operation, its operation and path start in the same columns as
// every other request's, and the line fits the terminal.
func TestRequestColumnsStayAligned(t *testing.T) {
	t.Parallel()
	requests := []struct{ method, path, op string }{
		{"GET", "/_weistack/services", "ListServices"},
		{"POST", "/vpc/v3/0123456789abcdef0123456789abcdef/vpc/security-group-rules", "CreateSecurityGroupRule"},
		{"GET", "/ecs/v2.1/0123456789abcdef0123456789abcdef/os-availability-zone", "NovaListAvailabilityZones"},
		{"GET", "/rms/v1/resource-manager/domains/0123456789abcdef0123456789abcdef/tracked-resources/summary", "CollectTrackedResourcesSummary"},
		{"GET", "/ecs/v1/0123456789abcdef0123456789abcdef/cloudservers/49311e87-32bb-4092-837e-ec1fa9f1163b", "ShowServer"},
		{"POST", "/iam/v3.0/OS-PERMISSION/enterprise-projects/0/groups/0123456789abcdef0123456789abcdef/roles/x", "KeystoneListAllProjectPermissionsForGroup"},
		{"DELETE", "/v3/x", "X"},
		{"GET", "/obs/桶/对象/很长的名字/很长的名字/很长的名字/很长的名字", "Get\u202eObject"},
		{"PUT", "/v1/\u202ebucket\u2066/x", "PutObject"},
	}
	for _, width := range []int{80, 100, 120, 200} {
		var buf bytes.Buffer
		h := NewPrettyHandler(&buf, &Options{Level: slog.LevelInfo, Width: width, Location: time.UTC})
		for _, c := range requests {
			emit(context.Background(), t, h, fixedTime, slog.LevelInfo, "request",
				slog.String("method", c.method), slog.String("path", c.path), slog.String("operation", c.op),
				slog.Int("status", 200), slog.Duration("latency", 3*time.Millisecond))
		}
		out := buf.String()
		if strings.ContainsAny(out, "\u202e\u2066桶") {
			t.Errorf("width %d: a format control or a wide character was printed: %q", width, out)
		}
		// Group each request's first line with its continuation lines.
		var entries [][]string
		for _, l := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
			if strings.HasPrefix(l, contIndent) {
				entries[len(entries)-1] = append(entries[len(entries)-1], l)
				continue
			}
			entries = append(entries, []string{l})
		}
		if len(entries) != len(requests) {
			t.Fatalf("width %d: %d entries for %d requests:\n%s", width, len(entries), len(requests), out)
		}
		first := entries[0][0]
		opCol := strings.Index(first, "ListServices")
		for i, e := range entries {
			for _, l := range e {
				r := []rune(l)
				if len(r) > width {
					t.Errorf("width %d: %d columns: %q", width, len(r), l)
				}
				for _, c := range r {
					if c >= utf8.RuneSelf && c != '…' && c != 'µ' {
						t.Errorf("width %d: %q is not one cell wide: %q", width, c, l)
					}
				}
			}
			r := []rune(e[0])
			if r[opCol-1] != ' ' || r[opCol] != []rune(requests[i].op)[0] {
				t.Errorf("width %d: the operation does not start at column %d: %q", width, opCol, e[0])
			}
			// Nothing is cut: the ASCII operation and path appear in full.
			joined := e[0]
			for _, c := range e[1:] {
				joined += strings.TrimPrefix(c, contIndent)
			}
			if isASCII(requests[i].op) && !strings.Contains(joined, requests[i].op) {
				t.Errorf("width %d: operation %q cut: %q", width, requests[i].op, e)
			}
			if p := shortenHexSegments(requests[i].path); isASCII(requests[i].path) && !strings.Contains(joined, p) {
				t.Errorf("width %d: path %q cut: %q", width, p, e)
			}
		}
		t.Logf("width %d:\n%s", width, out)
	}
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// C-037-1: a tiny width lays the line out as for minRequestWidth, and an
// operation is bounded at maxOperationText (C-026-2) whatever its length.
func TestRequestTinyWidthAndLongOperation(t *testing.T) {
	t.Parallel()
	for _, width := range []int{1, 10, 20, 59, 79} {
		for _, opLen := range []int{43, 49, 256} {
			var buf bytes.Buffer
			h := NewPrettyHandler(&buf, &Options{Level: slog.LevelInfo, Width: width, Location: time.UTC})
			op := strings.Repeat("O", opLen)
			emit(context.Background(), t, h, fixedTime, slog.LevelInfo, "request",
				slog.String("method", "GET"), slog.String("path", "/vpc/v1/0123456789abcdef0123456789abcdef/subnets/"+strings.Repeat("s", 200)),
				slog.String("operation", op), slog.Int("status", 200), slog.Duration("latency", time.Millisecond))
			limit := max(width, minRequestWidth)
			if opLen > maxOperationText {
				limit = max(limit, 32+maxOperationText) // the fixed columns, then the bounded operation
			} else {
				limit = max(limit, 32+opLen)
			}
			for _, l := range strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n") {
				if n := utf8.RuneCountInString(l); n > limit {
					t.Errorf("width %d, op %d: line of %d columns > %d: %q", width, opLen, n, limit, l)
				}
			}
			if opLen <= 43 && !strings.Contains(buf.String(), op) {
				t.Errorf("width %d: a real-length operation was cut", width)
			}
			if opLen > maxOperationText && strings.Contains(buf.String(), op) {
				t.Errorf("width %d: an operation of %d runes was not bounded", width, opLen)
			}
		}
	}
}

// #290: a refused request whose answer carries a hint gets a ✗ line with
// it; a hint on a success, or a 4xx without one, adds nothing.
func TestRequestHintLine(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		status int
		hint   string
		want   bool
	}{
		{404, "the path has no service prefix: did you mean /vpc/v3/x?", true},
		{404, "", false},
		{200, "a hint on a success", false},
		{507, "delete resources or objects, or restart with a higher -max-data-bytes", true},
	} {
		var buf bytes.Buffer
		h := NewPrettyHandler(&buf, &Options{Level: slog.LevelInfo, Width: 120, Location: time.UTC})
		attrs := []slog.Attr{slog.String("method", "GET"), slog.String("path", "/v3/x"), slog.Int("status", tc.status),
			slog.Duration("latency", time.Millisecond), slog.String("request_id", "0123456789abcdef0123456789abcdef")}
		if tc.hint != "" {
			attrs = append(attrs, slog.String("hint", tc.hint))
		}
		emitAttrs(t, h, attrs)
		got := strings.Contains(buf.String(), "✗ "+tc.hint)
		if tc.hint == "" {
			got = strings.Contains(buf.String(), "✗")
		}
		if got != tc.want {
			t.Errorf("status %d, hint %q: ✗ line = %v, want %v:\n%s", tc.status, tc.hint, got, tc.want, buf.String())
		}
	}
}

func emitAttrs(t *testing.T, h slog.Handler, attrs []slog.Attr) {
	t.Helper()
	r := slog.NewRecord(fixedTime, slog.LevelInfo, "request", 0)
	r.AddAttrs(attrs...)
	if err := h.Handle(context.Background(), r); err != nil {
		t.Fatal(err)
	}
}
