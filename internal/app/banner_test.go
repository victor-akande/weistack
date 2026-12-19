package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/victor-akande/weistack/internal/core/agents"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/mcp"
	"github.com/victor-akande/weistack/internal/server"
	"github.com/victor-akande/weistack/internal/service"
)

var (
	ansiAllRE = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)
	ansiSGRRE = regexp.MustCompile(`\x1b\[[0-9;]*m`)
)

// frameRecorder captures each Write call separately so tests can inspect
// individual animation frames cleanly under -race.
type frameRecorder struct {
	mu     sync.Mutex
	frames []string
}

func (r *frameRecorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.frames = append(r.frames, string(p))
	return len(p), nil
}

func (r *frameRecorder) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.frames))
	copy(out, r.frames)
	return out
}

func (r *frameRecorder) String() string {
	return strings.Join(r.snapshot(), "")
}

func assertBannerGolden(t *testing.T, name string, got string) {
	t.Helper()
	path := filepath.Join("testdata", "banner", name)
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatalf("write golden %s: %v", path, err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v (run with -update to create)", path, err)
	}
	if got != string(want) {
		t.Errorf("golden mismatch for %s (run with -update to refresh)\n--- want ---\n%q\n--- got ---\n%q", path, string(want), got)
	}
}

func TestBannerGolden(t *testing.T) {
	t.Parallel()

	spec := bannerSpec{
		Version:    "0.7.0",
		StatusLine: "ready on https://127.0.0.1:8443",
		DetailLine: isolationBannerLine(server.IsolationView{ServerView: server.IsolationChecked}),
	}

	staticColor := renderBannerStatic(spec, true)
	staticNoColor := renderBannerStatic(spec, false)
	narrowColor := renderBannerNarrow(spec, true)
	narrowNoColor := renderBannerNarrow(spec, false)

	assertBannerGolden(t, "static_color.golden", staticColor)
	assertBannerGolden(t, "static_nocolor.golden", staticNoColor)
	assertBannerGolden(t, "narrow_color.golden", narrowColor)
	assertBannerGolden(t, "narrow_nocolor.golden", narrowNoColor)

	if strings.Contains(staticNoColor, "\x1b") {
		t.Errorf("NO_COLOR static banner contains escape codes: %q", staticNoColor)
	}
	if strings.Contains(narrowNoColor, "\x1b") {
		t.Errorf("NO_COLOR narrow banner contains escape codes: %q", narrowNoColor)
	}
	if got := ansiAllRE.ReplaceAllString(staticColor, ""); got != staticNoColor {
		t.Errorf("stripped colour static banner != NO_COLOR banner\nwant: %q\ngot:  %q", staticNoColor, got)
	}
	if got := ansiAllRE.ReplaceAllString(narrowColor, ""); got != narrowNoColor {
		t.Errorf("stripped colour narrow banner != NO_COLOR banner\nwant: %q\ngot:  %q", narrowNoColor, got)
	}

	// Never claim Isolated or separated in any isolation state.
	for _, view := range []server.IsolationView{
		{ServerView: server.IsolationOpen, SeparatedUser: false},
		{ServerView: server.IsolationOpen, SeparatedUser: true},
		{ServerView: server.IsolationChecked, SeparatedUser: false},
		{ServerView: server.IsolationChecked, SeparatedUser: true},
	} {
		s := bannerSpec{
			Version:    "0.7.0",
			StatusLine: "ready on http://127.0.0.1:8780",
			DetailLine: isolationBannerLine(view),
		}
		assertNoForbiddenWords(t, "visual banner", renderBannerStatic(s, false), false)
	}
}

func assertNoBannerControlChars(t *testing.T, label, s string) {
	t.Helper()
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			raw := s[i]
			if raw >= 0x80 && raw <= 0x9F {
				t.Errorf("%s contains raw C1 byte 0x%02x: %q", label, raw, s)
			}
			i++
			continue
		}
		if r <= 0x1F || r == 0x7F || (r >= 0x80 && r <= 0x9F) {
			t.Errorf("%s contains control rune U+%04X: %q", label, r, s)
		}
		i += size
	}
}

func TestBannerSanitizesControlBytes(t *testing.T) {
	t.Parallel()

	spec := bannerSpec{
		Version:    "0.7.0\x1b[2J\r\x00\x7f\u0080\u009b\x9b",
		StatusLine: "ready\x1b[2J\r\n on http://127.0.0.1:8780\x7f\u009f",
		DetailLine: "isolation: Open\x1b[2J\r\t\u0085\x80",
	}

	for i, line := range bannerStaticLines(spec, false) {
		assertNoBannerControlChars(t, "static line", line)
		if strings.Contains(line, "\x1b") || strings.Contains(line, "\r") {
			t.Errorf("static line %d retained ESC or CR: %q", i, line)
		}
	}

	staticNoColor := renderBannerStatic(spec, false)
	staticColor := renderBannerStatic(spec, true)
	if got := ansiSGRRE.ReplaceAllString(staticColor, ""); got != staticNoColor {
		t.Errorf("stripped coloured static banner != uncoloured static banner\nwant: %q\ngot:  %q", staticNoColor, got)
	}
	for _, want := range []string{"WeiStack 0.7.0[2J", "ready[2J on http://127.0.0.1:8780", "isolation: Open[2J"} {
		if !strings.Contains(staticNoColor, want) {
			t.Errorf("static banner missing sanitized text %q:\n%s", want, staticNoColor)
		}
	}

	narrowNoColor := renderBannerNarrow(spec, false)
	assertNoBannerControlChars(t, "narrow line", strings.TrimSuffix(narrowNoColor, "\n"))
	narrowColor := renderBannerNarrow(spec, true)
	if got := ansiSGRRE.ReplaceAllString(narrowColor, ""); got != narrowNoColor {
		t.Errorf("stripped coloured narrow banner != uncoloured narrow banner\nwant: %q\ngot:  %q", narrowNoColor, got)
	}

	for f, frame := range bannerFrames(spec, false) {
		for l, line := range frame {
			assertNoBannerControlChars(t, "animation frame line", line)
			if strings.Contains(line, "\x1b") || strings.Contains(line, "\r") {
				t.Errorf("frame %d line %d retained ESC or CR: %q", f, l, line)
			}
		}
	}

	// Verify every C0 byte (0x00-0x1F), DEL (0x7F), C1 rune (U+0080-U+009F),
	// and raw C1 byte (0x80-0x9F) is stripped.
	var dirty strings.Builder
	dirty.WriteString("A")
	for b := byte(0x00); b <= 0x1F; b++ {
		dirty.WriteByte(b)
	}
	dirty.WriteByte(0x7F)
	for r := rune(0x80); r <= 0x9F; r++ {
		dirty.WriteRune(r)
	}
	for b := byte(0x80); b <= 0x9F; b++ {
		dirty.WriteByte(b)
	}
	dirty.WriteString("B")
	if got := sanitizeBannerText(dirty.String()); got != "AB" {
		t.Errorf("sanitizeBannerText(all controls) = %q, want %q", got, "AB")
	}
}

func TestBannerConditions(t *testing.T) {
	t.Parallel()

	spec := bannerSpec{
		Version:    "0.7.0",
		StatusLine: "ready on http://127.0.0.1:8780",
		DetailLine: isolationBannerLine(server.IsolationView{ServerView: server.IsolationOpen}),
	}

	cases := []struct {
		name        string
		nilStderr   bool
		isTerm      bool
		env         map[string]string
		output      string
		width       int
		wantPrinted bool
		wantNarrow  bool
		wantNoColor bool
	}{
		{
			name:        "interactive terminal default",
			isTerm:      true,
			env:         map[string]string{"TERM": "xterm-256color"},
			output:      config.OutputText,
			width:       80,
			wantPrinted: true,
		},
		{
			name:        "stderr not a terminal",
			isTerm:      false,
			env:         map[string]string{"TERM": "xterm-256color"},
			output:      config.OutputText,
			width:       80,
			wantPrinted: false,
		},
		{
			name:        "nil stderr",
			nilStderr:   true,
			isTerm:      true,
			env:         map[string]string{"TERM": "xterm-256color"},
			output:      config.OutputText,
			width:       80,
			wantPrinted: false,
		},
		{
			name:        "CI=1 suppresses banner",
			isTerm:      true,
			env:         map[string]string{"CI": "1", "TERM": "xterm-256color"},
			output:      config.OutputText,
			width:       80,
			wantPrinted: false,
		},
		{
			name:        "CI=true suppresses banner",
			isTerm:      true,
			env:         map[string]string{"CI": "true", "TERM": "xterm-256color"},
			output:      config.OutputText,
			width:       80,
			wantPrinted: false,
		},
		{
			name:        "TERM=dumb suppresses banner",
			isTerm:      true,
			env:         map[string]string{"TERM": "dumb"},
			output:      config.OutputText,
			width:       80,
			wantPrinted: false,
		},
		{
			name:        "TERM=DUMB suppresses banner",
			isTerm:      true,
			env:         map[string]string{"TERM": "DUMB"},
			output:      config.OutputText,
			width:       80,
			wantPrinted: false,
		},
		{
			name:        "WEISTACK_NO_BANNER=1 suppresses banner",
			isTerm:      true,
			env:         map[string]string{"WEISTACK_NO_BANNER": "1"},
			output:      config.OutputText,
			width:       80,
			wantPrinted: false,
		},
		{
			name:        "WEISTACK_NO_BANNER empty allows banner",
			isTerm:      true,
			env:         map[string]string{"WEISTACK_NO_BANNER": ""},
			output:      config.OutputText,
			width:       80,
			wantPrinted: true,
		},
		{
			name:        "output format json suppresses banner",
			isTerm:      true,
			env:         map[string]string{"TERM": "xterm-256color"},
			output:      config.OutputJSON,
			width:       80,
			wantPrinted: false,
		},
		{
			name:        "WEISTACK_OUTPUT=json suppresses banner when output empty",
			isTerm:      true,
			env:         map[string]string{"WEISTACK_OUTPUT": "json"},
			output:      "",
			width:       80,
			wantPrinted: false,
		},
		{
			name:        "NO_COLOR=1 prints uncoloured banner",
			isTerm:      true,
			env:         map[string]string{"NO_COLOR": "1"},
			output:      config.OutputText,
			width:       80,
			wantPrinted: true,
			wantNoColor: true,
		},
		{
			// Per https://no-color.org/, NO_COLOR disables colour only when
			// present and not an empty string; NO_COLOR="" leaves colour on.
			name:        "NO_COLOR empty leaves colour on",
			isTerm:      true,
			env:         map[string]string{"NO_COLOR": ""},
			output:      config.OutputText,
			width:       80,
			wantPrinted: true,
			wantNoColor: false,
		},
		{
			name:        "narrow terminal under 60 columns",
			isTerm:      true,
			env:         map[string]string{"NO_COLOR": "1"},
			output:      config.OutputText,
			width:       59,
			wantPrinted: true,
			wantNarrow:  true,
			wantNoColor: true,
		},
		{
			name:        "narrow terminal via COLUMNS env",
			isTerm:      true,
			env:         map[string]string{"COLUMNS": "55", "NO_COLOR": "1"},
			output:      config.OutputText,
			width:       0, // exercise terminalWidth fallback to COLUMNS
			wantPrinted: true,
			wantNarrow:  true,
			wantNoColor: true,
		},
		{
			name:        "width 60 uses full banner",
			isTerm:      true,
			env:         map[string]string{"NO_COLOR": "1"},
			output:      config.OutputText,
			width:       60,
			wantPrinted: true,
			wantNarrow:  false,
			wantNoColor: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			var stderr io.Writer = &buf
			if tc.nilStderr {
				stderr = nil
			}
			hooks := &bannerHooks{
				isTerminal: func(io.Writer) bool { return tc.isTerm },
			}
			if tc.width > 0 {
				w := tc.width
				hooks.termWidth = func(io.Writer, func(string) string) int { return w }
			}
			env := Env{
				Getenv: func(k string) string { return tc.env[k] },
				Stderr: stderr,
				banner: hooks,
			}

			showStartupBanner(context.Background(), env, tc.output, spec, false)

			got := buf.String()
			if !tc.wantPrinted {
				if got != "" {
					t.Fatalf("expected no banner output, got %q", got)
				}
				return
			}
			if got == "" {
				t.Fatal("expected banner output, got empty string")
			}
			if tc.wantNoColor && strings.Contains(got, "\x1b") {
				t.Errorf("expected no ANSI codes with NO_COLOR, got %q", got)
			}
			if !tc.wantNoColor && !strings.Contains(got, "\x1b[") {
				t.Errorf("expected ANSI colour codes when NO_COLOR unset, got %q", got)
			}
			if tc.wantNarrow {
				want := renderBannerNarrow(spec, !tc.wantNoColor)
				if got != want {
					t.Errorf("narrow banner = %q, want %q", got, want)
				}
			} else {
				want := renderBannerStatic(spec, !tc.wantNoColor)
				if got != want {
					t.Errorf("static banner = %q, want %q", got, want)
				}
			}
		})
	}
}

// Per https://no-color.org/, NO_COLOR disables ANSI colour only when present
// and not an empty string. Pin that an explicitly empty NO_COLOR="" in the
// process environment leaves banner colour enabled.
func TestBannerEmptyNoColorLeavesColorOn(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	t.Setenv("CI", "")
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("WEISTACK_NO_BANNER", "")
	t.Setenv("WEISTACK_OUTPUT", "")
	if val, ok := os.LookupEnv("NO_COLOR"); !ok || val != "" {
		t.Fatalf("LookupEnv(NO_COLOR) = (%q, %v), want (\"\", true)", val, ok)
	}
	if !bannerColorEnabled(os.Getenv) {
		t.Fatal("bannerColorEnabled(os.Getenv) = false with NO_COLOR=\"\", want true")
	}

	spec := bannerSpec{
		Version:    "0.7.0",
		StatusLine: "ready on http://127.0.0.1:8780",
		DetailLine: isolationBannerLine(server.IsolationView{ServerView: server.IsolationOpen}),
	}
	var stderr bytes.Buffer
	showStartupBanner(context.Background(), Env{
		Getenv: os.Getenv,
		Stderr: &stderr,
		banner: &bannerHooks{
			isTerminal: func(io.Writer) bool { return true },
			termWidth:  func(io.Writer, func(string) string) int { return 80 },
		},
	}, config.OutputText, spec, false)

	want := renderBannerStatic(spec, true)
	if stderr.String() != want {
		t.Errorf("banner with NO_COLOR=\"\" =\n%q\nwant coloured banner:\n%q", stderr.String(), want)
	}
}

func TestBannerAnimation(t *testing.T) {
	t.Parallel()

	spec := bannerSpec{
		Version:    "0.7.0",
		StatusLine: "ready on http://127.0.0.1:8780",
		DetailLine: isolationBannerLine(server.IsolationView{ServerView: server.IsolationChecked}),
	}

	t.Run("writes exactly 3 frames with 150ms spacing", func(t *testing.T) {
		t.Parallel()
		rec := &frameRecorder{}
		var delays []time.Duration
		hooks := &bannerHooks{
			isTerminal: func(io.Writer) bool { return true },
			termWidth:  func(io.Writer, func(string) string) int { return 80 },
			after: func(d time.Duration) <-chan time.Time {
				delays = append(delays, d)
				ch := make(chan time.Time, 1)
				ch <- time.Now()
				return ch
			},
		}
		showStartupBanner(context.Background(), Env{
			Getenv: func(string) string { return "" },
			Stderr: rec,
			banner: hooks,
		}, config.OutputText, spec, true)

		frames := rec.snapshot()
		if len(frames) != 3 {
			t.Fatalf("frame count = %d, want 3\nframes=%q", len(frames), frames)
		}
		if len(delays) != 2 {
			t.Fatalf("delay count = %d, want 2", len(delays))
		}
		var total time.Duration
		for _, d := range delays {
			if d != bannerFrameDelay {
				t.Errorf("frame delay = %v, want %v", d, bannerFrameDelay)
			}
			total += d
		}
		if total >= 600*time.Millisecond {
			t.Errorf("total animation duration = %v, want < 600ms", total)
		}

		// Frame 1: bottom ▓ layer only, no cursor-up.
		if strings.HasPrefix(frames[0], ansiCursorUp7) {
			t.Errorf("frame 1 unexpectedly starts with cursor-up: %q", frames[0])
		}
		if !strings.Contains(frames[0], "▓▓▓▓▓▓▓▓▓") || strings.Contains(frames[0], "▒▒▒▒▒▒▒▒▒") || strings.Contains(frames[0], "░░░░░░░░░") {
			t.Errorf("frame 1 should contain only ▓ layer:\n%s", frames[0])
		}

		// Frame 2: redrawn in place, ▒ + ▓ layers, no ░ yet.
		if !strings.HasPrefix(frames[1], ansiCursorUp7) {
			t.Errorf("frame 2 missing cursor-up code: %q", frames[1])
		}
		if !strings.Contains(frames[1], "▒▒▒▒▒▒▒▒▒") || !strings.Contains(frames[1], "▓▓▓▓▓▓▓▓▓") || strings.Contains(frames[1], "░░░░░░░░░") {
			t.Errorf("frame 2 should contain ▒ and ▓ layers only:\n%s", frames[1])
		}

		// Frame 3: redrawn in place, complete static frame with ░, ▒, ▓ and metadata.
		if !strings.HasPrefix(frames[2], ansiCursorUp7) {
			t.Errorf("frame 3 missing cursor-up code: %q", frames[2])
		}
		for _, want := range []string{"░░░░░░░░░", "▒▒▒▒▒▒▒▒▒", "▓▓▓▓▓▓▓▓▓", "WeiStack 0.7.0", spec.StatusLine, spec.DetailLine} {
			if !strings.Contains(frames[2], want) {
				t.Errorf("frame 3 missing %q:\n%s", want, frames[2])
			}
		}
	})

	t.Run("NO_COLOR animation has cursor-up codes but zero SGR colour codes", func(t *testing.T) {
		t.Parallel()
		rec := &frameRecorder{}
		hooks := &bannerHooks{
			isTerminal: func(io.Writer) bool { return true },
			termWidth:  func(io.Writer, func(string) string) int { return 80 },
			after: func(time.Duration) <-chan time.Time {
				ch := make(chan time.Time, 1)
				ch <- time.Now()
				return ch
			},
		}
		showStartupBanner(context.Background(), Env{
			Getenv: func(k string) string {
				if k == "NO_COLOR" {
					return "1"
				}
				return ""
			},
			Stderr: rec,
			banner: hooks,
		}, config.OutputText, spec, true)

		frames := rec.snapshot()
		if len(frames) != 3 {
			t.Fatalf("frame count = %d, want 3", len(frames))
		}
		if ansiSGRRE.MatchString(rec.String()) {
			t.Errorf("NO_COLOR animation emitted SGR colour codes: %q", rec.String())
		}
	})

	t.Run("stops early on cancelled context and prints final static frame", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(context.Background())
		rec := &frameRecorder{}
		block := make(chan time.Time)
		waiting := make(chan struct{}, 1)
		hooks := &bannerHooks{
			isTerminal: func(io.Writer) bool { return true },
			termWidth:  func(io.Writer, func(string) string) int { return 80 },
			after: func(time.Duration) <-chan time.Time {
				select {
				case waiting <- struct{}{}:
				default:
				}
				return block
			},
		}

		done := make(chan struct{})
		go func() {
			defer close(done)
			showStartupBanner(ctx, Env{
				Getenv: func(string) string { return "" },
				Stderr: rec,
				banner: hooks,
			}, config.OutputText, spec, true)
		}()

		<-waiting
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("animation did not stop after context cancellation")
		}

		frames := rec.snapshot()
		if len(frames) != 2 {
			t.Fatalf("frame count on early cancel = %d, want 2 (frame 1 + final static)", len(frames))
		}
		if !strings.HasPrefix(frames[1], ansiCursorUp7) {
			t.Errorf("final frame after cancel missing cursor-up: %q", frames[1])
		}
		for _, want := range []string{"░░░░░░░░░", "▒▒▒▒▒▒▒▒▒", "▓▓▓▓▓▓▓▓▓", "WeiStack 0.7.0", spec.StatusLine, spec.DetailLine} {
			if !strings.Contains(frames[1], want) {
				t.Errorf("final frame after cancel missing %q:\n%s", want, frames[1])
			}
		}
	})

	t.Run("pre-cancelled context prints only final static frame immediately", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		rec := &frameRecorder{}
		waits := 0
		hooks := &bannerHooks{
			isTerminal: func(io.Writer) bool { return true },
			termWidth:  func(io.Writer, func(string) string) int { return 80 },
			after: func(time.Duration) <-chan time.Time {
				waits++
				return make(chan time.Time)
			},
		}
		showStartupBanner(ctx, Env{
			Getenv: func(string) string { return "" },
			Stderr: rec,
			banner: hooks,
		}, config.OutputText, spec, true)

		if waits != 0 {
			t.Errorf("waits = %d, want 0", waits)
		}
		frames := rec.snapshot()
		if len(frames) != 1 {
			t.Fatalf("frame count = %d, want 1", len(frames))
		}
		if frames[0] != renderBannerStatic(spec, true) {
			t.Errorf("got %q, want static frame %q", frames[0], renderBannerStatic(spec, true))
		}
	})
}

func TestServeBannerNeverBlocksServing(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stdout := &safeBuffer{}
	stderr := &frameRecorder{}
	ready := make(chan net.Addr, 1)
	bannerWaiting := make(chan struct{}, 2)
	bannerTick := make(chan time.Time, 2)
	bannerDone := make(chan struct{})
	runDone := make(chan error, 1)

	envMap := map[string]string{
		"WEISTACK_PORT":            "0",
		"WEISTACK_LIFECYCLE_DELAY": "0",
		"WEISTACK_TLS_DIR":         t.TempDir(),
	}

	go func() {
		runDone <- Run(ctx, Env{
			Getenv:  func(k string) string { return envMap[k] },
			Stdout:  stdout,
			Stderr:  stderr,
			OnReady: func(a net.Addr) { ready <- a },
			banner: &bannerHooks{
				isTerminal: func(io.Writer) bool { return true },
				termWidth:  func(io.Writer, func(string) string) int { return 80 },
				after: func(time.Duration) <-chan time.Time {
					bannerWaiting <- struct{}{}
					return bannerTick
				},
				onDone: func() { close(bannerDone) },
			},
		})
	}()

	var addr net.Addr
	select {
	case addr = <-ready:
	case err := <-runDone:
		t.Fatalf("emulator exited during startup: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("emulator did not become ready")
	}

	// Wait until animation has paused on frame 1 -> frame 2 delay.
	select {
	case <-bannerWaiting:
	case <-time.After(5 * time.Second):
		t.Fatal("banner animation did not start")
	}

	// While animation is paused, the HTTP listener must already be serving.
	res, err := http.Get("http://" + addr.String() + "/_weistack/health")
	if err != nil {
		t.Fatalf("health request blocked while banner animating: %v", err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("health status = %d, want 200", res.StatusCode)
	}

	// Advance both animation ticks and confirm all 3 frames complete.
	bannerTick <- time.Now()
	select {
	case <-bannerWaiting:
	case <-time.After(5 * time.Second):
		t.Fatal("banner did not reach second frame wait")
	}
	bannerTick <- time.Now()
	select {
	case <-bannerDone:
	case <-time.After(5 * time.Second):
		t.Fatal("banner did not finish")
	}

	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("Run returned %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("emulator did not shut down")
	}

	frames := stderr.snapshot()
	if len(frames) != 3 {
		t.Fatalf("stderr frame count = %d, want 3", len(frames))
	}
	if !strings.Contains(frames[2], "ready on http://"+addr.String()) {
		t.Errorf("final frame missing ready URL:\n%s", frames[2])
	}
	if !strings.Contains(frames[2], "isolation: Open") {
		t.Errorf("final frame missing isolation line:\n%s", frames[2])
	}
	// Stdout remains clean JSON logs (no visual banner box characters).
	if strings.Contains(stdout.String(), "╭───────────╮") {
		t.Errorf("visual banner leaked onto stdout:\n%s", stdout.String())
	}
}

func TestServeJSONOutputPrintsNoBanner(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		args []string
		env  map[string]string
	}{
		{
			name: "flag",
			args: []string{"-output", "json"},
		},
		{
			name: "env",
			env:  map[string]string{"WEISTACK_OUTPUT": "json"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			stdout := &safeBuffer{}
			stderr := &frameRecorder{}
			ready := make(chan net.Addr, 1)
			bannerDone := make(chan struct{})
			runDone := make(chan error, 1)

			envMap := map[string]string{
				"WEISTACK_PORT":            "0",
				"WEISTACK_LIFECYCLE_DELAY": "0",
				"WEISTACK_TLS_DIR":         t.TempDir(),
			}
			for k, v := range tc.env {
				envMap[k] = v
			}

			var termMu sync.Mutex
			stdoutChecked := false

			go func() {
				runDone <- Run(ctx, Env{
					Args:    tc.args,
					Getenv:  func(k string) string { return envMap[k] },
					Stdout:  stdout,
					Stderr:  stderr,
					OnReady: func(a net.Addr) { ready <- a },
					banner: &bannerHooks{
						isTerminal: func(w io.Writer) bool {
							if w == stdout {
								termMu.Lock()
								stdoutChecked = true
								termMu.Unlock()
							}
							return true
						},
						termWidth: func(io.Writer, func(string) string) int { return 80 },
						onDone:    func() { close(bannerDone) },
					},
				})
			}()

			select {
			case <-ready:
			case err := <-runDone:
				t.Fatalf("emulator exited: %v", err)
			case <-time.After(10 * time.Second):
				t.Fatal("emulator did not become ready")
			}
			<-bannerDone
			cancel()
			if err := <-runDone; err != nil {
				t.Fatalf("Run returned %v", err)
			}
			termMu.Lock()
			checked := stdoutChecked
			termMu.Unlock()
			if !checked {
				t.Fatal("expected stdout terminal check to run")
			}
			if got := stderr.String(); got != "" {
				t.Fatalf("expected no banner bytes on stderr in JSON mode, got %q", got)
			}
			raw := strings.TrimSpace(stdout.String())
			if raw == "" {
				t.Fatal("expected JSON log lines on stdout, got empty output")
			}
			for i, line := range strings.Split(raw, "\n") {
				var obj map[string]any
				if err := json.Unmarshal([]byte(line), &obj); err != nil {
					t.Errorf("stdout line %d is not JSON: %v\nline=%q", i+1, err, line)
				}
			}
		})
	}
}

func TestPrintBannerStdoutByteIdentical(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	printBanner(&buf, config.Config{IAM: config.IAMEnforce}, server.IsolationView{ServerView: server.IsolationChecked}, "127.0.0.1:8780", "", "0123456789abcdef0123456789abcdef", testAccount, testAdmin)

	trust := trustCALines(bannerShell, "http://127.0.0.1:8780")
	trustLines := "    Trust its CA  " + trust[0] + "\n"
	if trust[1] != "" {
		trustLines += "                  " + trust[1] + "\n"
	}
	want := "\n" +
		"  WeiStack dev is ready on http://127.0.0.1:8780\n" +
		"  isolation: Checked, unverified (run weistack doctor as each agent's OS user)\n\n" +
		"    Project ID    0123456789abcdef0123456789abcdef  (new on every start; -persist keeps it)\n" +
		"    Account       weistack  fedcba9876543210fedcba9876543210\n" +
		"    Admin keys    ADMINKEY000000000000  (secret: weistack credentials)\n" +
		"    Credentials   enforced: every request needs a valid signature or IAM token (-iam=enforce)\n" +
		"    As a proxy    " + proxyLine(bannerShell, "http://127.0.0.1:8780") + "\n" +
		trustLines +
		"    Directly      http://127.0.0.1:8780/vpc/v1/0123456789abcdef0123456789abcdef/vpcs, or /ecs, /ims, /evs, /obs, /rds\n" +
		"    Guide         https://github.com/victor-akande/weistack/blob/main/docs/getting-started.md\n\n"

	if buf.String() != want {
		t.Errorf("stdout banner changed\n--- want ---\n%q\n--- got ---\n%q", want, buf.String())
	}
}

func TestServeBannerNoDuplicateLines(t *testing.T) {
	t.Parallel()

	runCase := func(t *testing.T, stdoutTerm, stderrTerm bool, extraEnv map[string]string) (addr string, stdoutStr string, stderrFrames []string) {
		t.Helper()

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		stdout := &safeBuffer{}
		stderr := &frameRecorder{}
		ready := make(chan net.Addr, 1)
		bannerDone := make(chan struct{})
		runDone := make(chan error, 1)

		envMap := map[string]string{
			"WEISTACK_PORT":            "0",
			"WEISTACK_LIFECYCLE_DELAY": "0",
			"WEISTACK_TLS_DIR":         t.TempDir(),
			"NO_COLOR":                 "1",
		}
		for k, v := range extraEnv {
			envMap[k] = v
		}

		go func() {
			runDone <- Run(ctx, Env{
				Getenv:  func(k string) string { return envMap[k] },
				Stdout:  stdout,
				Stderr:  stderr,
				OnReady: func(a net.Addr) { ready <- a },
				banner: &bannerHooks{
					isTerminal: func(w io.Writer) bool {
						if w == stdout {
							return stdoutTerm
						}
						if w == stderr {
							return stderrTerm
						}
						return false
					},
					termWidth: func(io.Writer, func(string) string) int { return 80 },
					after: func(time.Duration) <-chan time.Time {
						ch := make(chan time.Time, 1)
						ch <- time.Now()
						return ch
					},
					onDone: func() { close(bannerDone) },
				},
			})
		}()

		var boundAddr net.Addr
		select {
		case boundAddr = <-ready:
		case err := <-runDone:
			t.Fatalf("emulator exited during startup: %v", err)
		case <-time.After(10 * time.Second):
			t.Fatal("emulator did not become ready")
		}
		select {
		case <-bannerDone:
		case <-time.After(5 * time.Second):
			t.Fatal("banner did not finish")
		}
		cancel()
		select {
		case err := <-runDone:
			if err != nil {
				t.Fatalf("Run returned %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("emulator did not shut down")
		}
		return boundAddr.String(), stdout.String(), stderr.snapshot()
	}

	t.Run("both terminals show ready and isolation lines once in banner only", func(t *testing.T) {
		t.Parallel()
		addr, stdoutStr, frames := runCase(t, true, true, nil)

		if len(frames) != 3 {
			t.Fatalf("stderr frame count = %d, want 3", len(frames))
		}
		finalFrame := frames[len(frames)-1]
		readyText := "ready on http://" + addr
		isoText := "isolation: Open (any request is accepted; see weistack doctor)"

		if !strings.Contains(finalFrame, readyText) {
			t.Errorf("banner missing ready line %q:\n%s", readyText, finalFrame)
		}
		if !strings.Contains(finalFrame, isoText) {
			t.Errorf("banner missing isolation line %q:\n%s", isoText, finalFrame)
		}
		if strings.Contains(stdoutStr, "is ready on") {
			t.Errorf("stdout plain block duplicated ready line:\n%s", stdoutStr)
		}
		if strings.Contains(stdoutStr, "isolation:") {
			t.Errorf("stdout plain block duplicated isolation line:\n%s", stdoutStr)
		}
		for _, want := range []string{"Project ID", "Account", "Admin keys", "Credentials", "As a proxy", "Trust its CA", "Directly", "Guide"} {
			if !strings.Contains(stdoutStr, want) {
				t.Errorf("stdout plain block missing %q:\n%s", want, stdoutStr)
			}
		}
		if got := strings.Count(stdoutStr+finalFrame, readyText); got != 1 {
			t.Errorf("ready line count across stdout+banner = %d, want 1", got)
		}
		if got := strings.Count(stdoutStr+finalFrame, isoText); got != 1 {
			t.Errorf("isolation line count across stdout+banner = %d, want 1", got)
		}
	})

	t.Run("stdout piped keeps the stderr banner and leaves stdout unchanged", func(t *testing.T) {
		t.Parallel()
		_, stdoutStr, frames := runCase(t, false, true, nil)

		// C-028-2: the banner follows its stderr conditions, so the person
		// at the terminal still sees the ready and isolation lines.
		if len(frames) == 0 {
			t.Fatal("expected the visual banner on stderr when only stdout is piped")
		}
		final := frames[len(frames)-1]
		if !strings.Contains(final, "ready on") || !strings.Contains(final, "isolation:") {
			t.Errorf("banner lacks the ready or isolation line:\n%s", final)
		}
		if strings.Contains(stdoutStr, "Project ID") || strings.Contains(stdoutStr, "is ready on") {
			t.Errorf("unexpected plain block when stdout is piped:\n%s", stdoutStr)
		}
		if !strings.Contains(stdoutStr, `"msg":"weistack started"`) {
			t.Errorf("expected JSON startup log on piped stdout:\n%s", stdoutStr)
		}
	})

	t.Run("stderr piped keeps full plain block unchanged", func(t *testing.T) {
		t.Parallel()
		addr, stdoutStr, frames := runCase(t, true, false, nil)

		if len(frames) != 0 {
			t.Fatalf("expected no visual banner when stderr is piped, got %q", strings.Join(frames, ""))
		}
		for _, want := range []string{
			"is ready on http://" + addr,
			"isolation: Open (any request is accepted; see weistack doctor)",
			"Project ID",
			"Account",
			"Admin keys",
		} {
			if !strings.Contains(stdoutStr, want) {
				t.Errorf("stdout plain block missing %q when stderr is piped:\n%s", want, stdoutStr)
			}
		}
	})

	t.Run("WEISTACK_NO_BANNER=1 keeps full plain block unchanged", func(t *testing.T) {
		t.Parallel()
		addr, stdoutStr, frames := runCase(t, true, true, map[string]string{"WEISTACK_NO_BANNER": "1"})

		if len(frames) != 0 {
			t.Fatalf("expected no visual banner with WEISTACK_NO_BANNER=1, got %q", strings.Join(frames, ""))
		}
		for _, want := range []string{
			"is ready on http://" + addr,
			"isolation: Open (any request is accepted; see weistack doctor)",
			"Project ID",
			"Account",
			"Admin keys",
		} {
			if !strings.Contains(stdoutStr, want) {
				t.Errorf("stdout plain block missing %q with WEISTACK_NO_BANNER=1:\n%s", want, stdoutStr)
			}
		}
	})
}

type blockingWriter struct {
	started chan struct{}
	unblock chan struct{}
	once    sync.Once
}

func (w *blockingWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.started) })
	<-w.unblock
	return len(p), nil
}

func TestServeShutdownDoesNotBlockOnStalledBannerWriter(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stdout := &safeBuffer{}
	stderr := &blockingWriter{
		started: make(chan struct{}),
		unblock: make(chan struct{}),
	}
	ready := make(chan net.Addr, 1)
	bannerDone := make(chan struct{})
	runDone := make(chan error, 1)
	t.Cleanup(func() {
		close(stderr.unblock)
		select {
		case <-bannerDone:
		case <-time.After(2 * time.Second):
		}
	})

	envMap := map[string]string{
		"WEISTACK_PORT":            "0",
		"WEISTACK_LIFECYCLE_DELAY": "0",
		"WEISTACK_TLS_DIR":         t.TempDir(),
	}

	go func() {
		runDone <- Run(ctx, Env{
			Getenv:  func(k string) string { return envMap[k] },
			Stdout:  stdout,
			Stderr:  stderr,
			OnReady: func(a net.Addr) { ready <- a },
			banner: &bannerHooks{
				isTerminal: func(io.Writer) bool { return true },
				termWidth:  func(io.Writer, func(string) string) int { return 80 },
				onDone:     func() { close(bannerDone) },
			},
		})
	}()

	select {
	case <-ready:
	case err := <-runDone:
		t.Fatalf("emulator exited during startup: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("emulator did not become ready")
	}

	select {
	case <-stderr.started:
	case <-time.After(5 * time.Second):
		t.Fatal("banner write never started")
	}

	cancel()
	select {
	case err := <-runDone:
		if err != nil {
			t.Fatalf("Run returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown blocked waiting for stalled banner writer")
	}

	select {
	case <-bannerDone:
		t.Fatal("banner goroutine unexpectedly finished while writer was blocked")
	default:
	}
}

func TestServiceInstallAndUninstallBanner(t *testing.T) {
	origInstall := runServiceInstall
	origUninstall := runServiceUninstall
	t.Cleanup(func() {
		runServiceInstall = origInstall
		runServiceUninstall = origUninstall
	})

	runServiceInstall = func(_ context.Context, _ *service.System, opts service.InstallOptions) (*service.InstallResult, *service.PrintPlan, error) {
		if opts.Print {
			return nil, &service.PrintPlan{}, nil
		}
		return &service.InstallResult{
			Platform:      service.PlatformSystemd,
			User:          service.LinuxUser,
			StateDir:      service.LinuxStateDir,
			Binary:        "/usr/local/bin/weistack",
			Listen:        service.ListenSummary{Loopback: []string{"127.0.0.1:8780"}},
			ProxyCASHA256: "abc123",
		}, nil, nil
	}
	runServiceUninstall = func(_ context.Context, _ *service.System, opts service.UninstallOptions) (*service.UninstallResult, *service.PrintPlan, error) {
		if opts.Print {
			return nil, &service.PrintPlan{}, nil
		}
		return &service.UninstallResult{
			Stopped:    true,
			BinaryLeft: "/usr/local/bin/weistack",
		}, nil, nil
	}

	termHooks := &bannerHooks{
		isTerminal: func(io.Writer) bool { return true },
		termWidth:  func(io.Writer, func(string) string) int { return 80 },
	}

	t.Run("service install prints static banner to stderr", func(t *testing.T) {
		var stdout bytes.Buffer
		stderr := &frameRecorder{}
		code := Main(context.Background(), Env{
			Args:   []string{"service", "install"},
			Getenv: func(k string) string { return map[string]string{"NO_COLOR": "1"}[k] },
			Stdout: &stdout,
			Stderr: stderr,
			banner: termHooks,
		})
		if code != exitOK {
			t.Fatalf("code = %d, want 0 (stderr=%q)", code, stderr.String())
		}
		frames := stderr.snapshot()
		if len(frames) != 1 {
			t.Fatalf("install banner frames = %d, want 1 static frame", len(frames))
		}
		if strings.Contains(frames[0], ansiCursorUp7) {
			t.Errorf("install banner must be static, got cursor-up: %q", frames[0])
		}
		if !strings.Contains(frames[0], "service installed on http://127.0.0.1:8780") {
			t.Errorf("install banner missing result line:\n%s", frames[0])
		}
		if !strings.Contains(stdout.String(), "listening on 127.0.0.1:8780") {
			t.Errorf("install stdout missing text result:\n%s", stdout.String())
		}
	})

	t.Run("service install -output json prints no banner", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"service", "install", "-output", "json"},
			Getenv: func(string) string { return "" },
			Stdout: &stdout,
			Stderr: &stderr,
			banner: termHooks,
		})
		if code != exitOK {
			t.Fatalf("code = %d, want 0", code)
		}
		if stderr.Len() != 0 {
			t.Fatalf("expected no banner on stderr for -output json, got %q", stderr.String())
		}
		var res service.InstallResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("invalid install JSON: %v", err)
		}
	})

	t.Run("service install -print prints no banner", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"service", "install", "-print"},
			Getenv: func(string) string { return "" },
			Stdout: &stdout,
			Stderr: &stderr,
			banner: termHooks,
		})
		if code != exitOK {
			t.Fatalf("code = %d, want 0", code)
		}
		if stderr.Len() != 0 {
			t.Fatalf("expected no banner on stderr for -print, got %q", stderr.String())
		}
	})

	t.Run("service uninstall prints static banner to stderr", func(t *testing.T) {
		var stdout bytes.Buffer
		stderr := &frameRecorder{}
		code := Main(context.Background(), Env{
			Args:   []string{"service", "uninstall"},
			Getenv: func(k string) string { return map[string]string{"NO_COLOR": "1"}[k] },
			Stdout: &stdout,
			Stderr: stderr,
			banner: termHooks,
		})
		if code != exitOK {
			t.Fatalf("code = %d, want 0 (stderr=%q)", code, stderr.String())
		}
		frames := stderr.snapshot()
		if len(frames) != 1 {
			t.Fatalf("uninstall banner frames = %d, want 1 static frame", len(frames))
		}
		if !strings.Contains(frames[0], "service uninstalled") {
			t.Errorf("uninstall banner missing result line:\n%s", frames[0])
		}
	})

	t.Run("service uninstall -purge -yes prints purged result line", func(t *testing.T) {
		var stdout bytes.Buffer
		stderr := &frameRecorder{}
		code := Main(context.Background(), Env{
			Args:   []string{"service", "uninstall", "-purge", "-yes"},
			Getenv: func(k string) string { return map[string]string{"NO_COLOR": "1"}[k] },
			Stdout: &stdout,
			Stderr: stderr,
			banner: termHooks,
		})
		if code != exitOK {
			t.Fatalf("code = %d, want 0", code)
		}
		if !strings.Contains(stderr.String(), "service uninstalled and purged") {
			t.Errorf("uninstall purge banner = %q", stderr.String())
		}
	})

	t.Run("service uninstall -output json prints no banner", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"service", "uninstall", "-output", "json"},
			Getenv: func(string) string { return "" },
			Stdout: &stdout,
			Stderr: &stderr,
			banner: termHooks,
		})
		if code != exitOK {
			t.Fatalf("code = %d, want 0", code)
		}
		if stderr.Len() != 0 {
			t.Fatalf("expected no banner on stderr for -output json, got %q", stderr.String())
		}
		var res service.UninstallResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("invalid uninstall JSON: %v", err)
		}
	})

	t.Run("service install respects WEISTACK_NO_BANNER", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := Main(context.Background(), Env{
			Args:   []string{"service", "install"},
			Getenv: func(k string) string { return map[string]string{"WEISTACK_NO_BANNER": "1"}[k] },
			Stdout: &stdout,
			Stderr: &stderr,
			banner: termHooks,
		})
		if code != exitOK {
			t.Fatalf("code = %d, want 0", code)
		}
		if stderr.Len() != 0 {
			t.Fatalf("expected no banner with WEISTACK_NO_BANNER=1, got %q", stderr.String())
		}
	})
}

func TestMCPAndJSONCommandsNeverPrintBanner(t *testing.T) {
	origMCPRun := mcpRun
	t.Cleanup(func() { mcpRun = origMCPRun })

	mcpCalled := false
	mcpRun = func(_ context.Context, _ *mcp.Server) error {
		mcpCalled = true
		return nil
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/_weistack/operations", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(mcp.Catalogue{IAM: "enforce"})
	})
	mux.HandleFunc("/_weistack/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"ok","isolation":{"server_view":"Checked","verdict":"unverified"}}`)
	})
	mux.HandleFunc("/sts/v5/agencies/assume", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"credentials": map[string]string{
			"access_key_id":     "SESSION1",
			"secret_access_key": "sk",
			"security_token":    "token-1",
			"expiration":        time.Now().Add(time.Hour).UTC().Format("2006-01-02T15:04:05.000Z"),
		}})
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	agentPath := filepath.Join(t.TempDir(), "bot.json")
	af := agents.File{
		Name:       "bot",
		Policy:     "readonly",
		Endpoint:   ts.URL,
		AgencyURN:  "iam::0:agency:weistack-agent-bot",
		AgencyName: "weistack-agent-bot",
		AccessKey:  "AK",
		SecretKey:  "SK",
		TTLSeconds: 3600,
	}
	raw, err := json.Marshal(af)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agentPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	termHooks := &bannerHooks{
		isTerminal: func(io.Writer) bool { return true },
		termWidth:  func(io.Writer, func(string) string) int { return 80 },
	}

	var mcpOut, mcpErr bytes.Buffer
	code := Main(context.Background(), Env{
		Args:   []string{"mcp", "bot", "-agent-file", agentPath},
		Getenv: func(string) string { return "" },
		Stdout: &mcpOut,
		Stderr: &mcpErr,
		banner: termHooks,
	})
	if code != exitOK {
		t.Fatalf("weistack mcp exit code = %d, want 0 (stderr=%q)", code, mcpErr.String())
	}
	if !mcpCalled {
		t.Fatal("mcpRun was not called")
	}
	if mcpOut.Len() != 0 || mcpErr.Len() != 0 {
		t.Fatalf("weistack mcp printed unexpected bytes: stdout=%q stderr=%q", mcpOut.String(), mcpErr.String())
	}

	// JSON commands with an interactive stderr terminal must print zero banner bytes.
	tlsDir := t.TempDir()
	for _, args := range [][]string{
		{"version", "-output", "json"},
		{"ca", "-output", "json", "-tls-dir", tlsDir},
	} {
		var out, errOut bytes.Buffer
		c := Main(context.Background(), Env{
			Args:   args,
			Getenv: func(string) string { return "" },
			Stdout: &out,
			Stderr: &errOut,
			banner: termHooks,
		})
		if c != exitOK {
			t.Fatalf("%v exit code = %d, stderr=%q", args, c, errOut.String())
		}
		if errOut.Len() != 0 {
			t.Errorf("%v wrote to stderr: %q", args, errOut.String())
		}
		if !json.Valid(out.Bytes()) {
			t.Errorf("%v stdout is not valid JSON: %q", args, out.String())
		}
	}
}

// TestBannerHidesAdminSecret checks #293: the banner names the access key
// and says where the secret is, but never prints the secret itself.
func TestBannerHidesAdminSecret(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	printBanner(&buf, config.Config{}, server.IsolationView{}, "127.0.0.1:8780", "127.0.0.1:8443", "0123456789abcdef0123456789abcdef", testAccount, testAdmin)
	out := buf.String()
	if strings.Contains(out, testAdmin.SecretKey) {
		t.Errorf("banner prints the admin secret key:\n%s", out)
	}
	if !strings.Contains(out, testAdmin.AccessKey+"  (secret: weistack credentials)") {
		t.Errorf("banner does not say where the secret is:\n%s", out)
	}
}

// TestBannerShellCommands checks #290: Windows gets PowerShell commands for
// the proxy and the CA, every other system POSIX ones.
func TestBannerShellCommands(t *testing.T) {
	t.Parallel()
	if got := defaultBannerShell("windows"); got != "powershell" {
		t.Errorf("defaultBannerShell(windows) = %q, want powershell", got)
	}
	for _, goos := range []string{"linux", "darwin", "freebsd"} {
		if got := defaultBannerShell(goos); got != "posix" {
			t.Errorf("defaultBannerShell(%s) = %q, want posix", goos, got)
		}
	}
	const base = "http://127.0.0.1:8780"
	if got, want := proxyLine("powershell", base), `$env:HTTPS_PROXY = "http://127.0.0.1:8780"`; got != want {
		t.Errorf("powershell proxy line = %q, want %q", got, want)
	}
	ps := trustCALines("powershell", base)
	if !strings.HasPrefix(ps[0], "Invoke-WebRequest http://127.0.0.1:8780/_weistack/ca -OutFile weistack-ca.pem") ||
		ps[1] != `Import-Certificate weistack-ca.pem -CertStoreLocation Cert:\CurrentUser\Root` {
		t.Errorf("powershell CA lines = %q", ps)
	}
	if got := trustCALines("posix", base); got[1] != "" || !strings.HasPrefix(got[0], "curl -o weistack-ca.pem ") {
		t.Errorf("posix CA lines = %q", got)
	}
}

// TestCredentialsExportsPerShell checks that weistack credentials prints
// code the user's shell runs: PowerShell on Windows, with quotes doubled.
func TestCredentialsExportsPerShell(t *testing.T) {
	t.Parallel()
	c := identity.Credentials{AccessKey: "AK1", SecretKey: "S'K"}
	if got, want := credentialsExports("powershell", c),
		"$env:HUAWEICLOUD_SDK_AK = 'AK1'; $env:HUAWEICLOUD_SDK_SK = 'S''K'\n$env:HW_ACCESS_KEY = 'AK1'; $env:HW_SECRET_KEY = 'S''K'\n"; got != want {
		t.Errorf("powershell = %q, want %q", got, want)
	}
	if got := credentialsExports("posix", identity.Credentials{AccessKey: "AK1", SecretKey: "SK1"}); got != "export HUAWEICLOUD_SDK_AK=AK1 HUAWEICLOUD_SDK_SK=SK1\nexport HW_ACCESS_KEY=AK1 HW_SECRET_KEY=SK1\n" {
		t.Errorf("posix = %q", got)
	}
}

// TestCredentialsPowerShellFlag checks that -powershell, and only it,
// switches weistack credentials to PowerShell: the default stays POSIX on
// every OS, since the GitHub Action and Git Bash scripts parse it.
func TestCredentialsPowerShellFlag(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		args       []string
		create, ps bool
		rest       []string
	}{
		{nil, false, false, nil},
		{[]string{"-powershell"}, false, true, nil},
		{[]string{"--powershell=true", "-create", "-tls-dir", "x"}, true, true, []string{"-tls-dir", "x"}},
		{[]string{"-powershell=false"}, false, false, nil},
	} {
		create, ps, rest, err := credentialsFlags(tc.args)
		if err != nil || create != tc.create || ps != tc.ps || strings.Join(rest, " ") != strings.Join(tc.rest, " ") {
			t.Errorf("credentialsFlags(%q) = %v, %v, %q, %v", tc.args, create, ps, rest, err)
		}
	}
	if _, _, _, err := credentialsFlags([]string{"-powershell=maybe"}); err == nil {
		t.Error("-powershell=maybe was accepted")
	}
}
