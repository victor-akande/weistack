package app

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/service"
)

const (
	bannerNarrowCols   = 60
	bannerDefaultCol   = 80
	bannerFrameDelay   = 150 * time.Millisecond
	bannerShutdownWait = 200 * time.Millisecond
	bannerSubtitle     = "Huawei Cloud, emulated on your machine"

	ansiReset      = "\x1b[0m"
	ansiBold       = "\x1b[1m"
	ansiDim        = "\x1b[2m"
	ansiGreen      = "\x1b[32m"
	ansiBlue       = "\x1b[34m"
	ansiCyan       = "\x1b[36m"
	ansiBrightCyan = "\x1b[96m"
	ansiCursorUp7  = "\x1b[7A"
	ansiClearToEOL = "\x1b[K"
)

// bannerSpec holds the variable lines rendered beside the three stacked layers.
type bannerSpec struct {
	Version    string
	StatusLine string
	DetailLine string
}

// bannerHooks overrides terminal detection, width lookup, and clock waits so
// banner tests run deterministically without a real terminal.
type bannerHooks struct {
	isTerminal func(io.Writer) bool
	termWidth  func(io.Writer, func(string) string) int
	after      func(time.Duration) <-chan time.Time
	onDone     func()
}

func (h bannerHooks) wait(ctx context.Context, d time.Duration) bool {
	if ctx.Err() != nil {
		return false
	}
	if h.after != nil {
		select {
		case <-ctx.Done():
			return false
		case <-h.after(d):
			return true
		}
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// shouldShowBanner reports whether the visual start-up banner may be written to
// stderr under the current terminal, environment, and output format.
func shouldShowBanner(stderr io.Writer, getenv func(string) string, outputFormat string, isTerm func(io.Writer) bool) bool {
	if stderr == nil || isTerm == nil || !isTerm(stderr) {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(outputFormat), config.OutputJSON) {
		return false
	}
	if getenv == nil {
		return true
	}
	if getenv("CI") != "" {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(getenv("TERM")), "dumb") {
		return false
	}
	if getenv("WEISTACK_NO_BANNER") != "" {
		return false
	}
	if outputFormat == "" && strings.EqualFold(strings.TrimSpace(getenv(config.EnvPrefix+"OUTPUT")), config.OutputJSON) {
		return false
	}
	return true
}

func bannerColorEnabled(getenv func(string) string) bool {
	if getenv == nil {
		return true
	}
	return getenv("NO_COLOR") == ""
}

func terminalWidth(w io.Writer, getenv func(string) string) int {
	if cols := osTerminalWidth(w); cols > 0 {
		return cols
	}
	if getenv != nil {
		if raw := strings.TrimSpace(getenv("COLUMNS")); raw != "" {
			if cols, err := strconv.Atoi(raw); err == nil && cols > 0 {
				return cols
			}
		}
	}
	return bannerDefaultCol
}

func ansiStyle(color bool, code, s string) string {
	if !color || s == "" {
		return s
	}
	return code + s + ansiReset
}

// sanitizeBannerText strips ESC, C0 control bytes (0x00-0x1F), DEL (0x7F),
// and C1 control bytes/runes (0x80-0x9F / U+0080-U+009F) from a banner field.
func sanitizeBannerText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			raw := s[i]
			i++
			if raw >= 0x80 && raw <= 0x9F {
				continue
			}
			b.WriteByte(raw)
			continue
		}
		i += size
		if r <= 0x1F || r == 0x7F || (r >= 0x80 && r <= 0x9F) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func sanitizeBannerSpec(spec bannerSpec) bannerSpec {
	return bannerSpec{
		Version:    sanitizeBannerText(spec.Version),
		StatusLine: sanitizeBannerText(spec.StatusLine),
		DetailLine: sanitizeBannerText(spec.DetailLine),
	}
}

func bannerBoxTop(color bool) string {
	return "    " + ansiStyle(color, ansiDim, "╭───────────╮")
}

func bannerBoxMid(color bool) string {
	return "    " + ansiStyle(color, ansiDim, "├───────────┤")
}

func bannerBoxBot(color bool) string {
	return "    " + ansiStyle(color, ansiDim, "╰───────────╯")
}

func bannerLayerRow(color bool, fillCode, fill string) string {
	bar := ansiStyle(color, ansiDim, "│")
	return "    " + bar + " " + ansiStyle(color, fillCode, fill) + " " + bar
}

func bannerWithSide(left, right string) string {
	if right == "" {
		return left
	}
	return left + "   " + right
}

func bannerStaticLines(spec bannerSpec, color bool) [7]string {
	spec = sanitizeBannerSpec(spec)
	title := ansiStyle(color, ansiBold, "WeiStack "+spec.Version)
	sub := ansiStyle(color, ansiDim, bannerSubtitle)
	status := ansiStyle(color, ansiGreen, spec.StatusLine)
	return [7]string{
		bannerBoxTop(color),
		bannerWithSide(bannerLayerRow(color, ansiBrightCyan, "░░░░░░░░░"), title),
		bannerWithSide(bannerBoxMid(color), sub),
		bannerLayerRow(color, ansiCyan, "▒▒▒▒▒▒▒▒▒"),
		bannerWithSide(bannerBoxMid(color), status),
		bannerWithSide(bannerLayerRow(color, ansiBlue, "▓▓▓▓▓▓▓▓▓"), spec.DetailLine),
		bannerBoxBot(color),
	}
}

func bannerFrames(spec bannerSpec, color bool) [3][7]string {
	spec = sanitizeBannerSpec(spec)
	status := ansiStyle(color, ansiGreen, spec.StatusLine)
	return [3][7]string{
		{
			"",
			"",
			"",
			"",
			bannerBoxTop(color),
			bannerLayerRow(color, ansiBlue, "▓▓▓▓▓▓▓▓▓"),
			bannerBoxBot(color),
		},
		{
			"",
			"",
			bannerBoxTop(color),
			bannerLayerRow(color, ansiCyan, "▒▒▒▒▒▒▒▒▒"),
			bannerWithSide(bannerBoxMid(color), status),
			bannerWithSide(bannerLayerRow(color, ansiBlue, "▓▓▓▓▓▓▓▓▓"), spec.DetailLine),
			bannerBoxBot(color),
		},
		bannerStaticLines(spec, color),
	}
}

func joinBannerLines(lines [7]string) string {
	var b strings.Builder
	for _, line := range lines {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

func redrawBannerLines(lines [7]string) string {
	var b strings.Builder
	b.WriteString(ansiCursorUp7)
	for _, line := range lines {
		b.WriteByte('\r')
		b.WriteString(line)
		b.WriteString(ansiClearToEOL)
		b.WriteByte('\n')
	}
	return b.String()
}

// renderBannerStatic returns the complete 7-line static banner frame.
func renderBannerStatic(spec bannerSpec, color bool) string {
	return joinBannerLines(bannerStaticLines(spec, color))
}

// renderBannerNarrow returns the single-line fallback for terminals narrower
// than 60 columns.
func renderBannerNarrow(spec bannerSpec, color bool) string {
	spec = sanitizeBannerSpec(spec)
	layers := "▓▒░"
	if color {
		layers = ansiBlue + "▓" + ansiCyan + "▒" + ansiBrightCyan + "░" + ansiReset
	}
	title := ansiStyle(color, ansiBold, "WeiStack "+spec.Version)
	status := ansiStyle(color, ansiGreen, spec.StatusLine)
	return fmt.Sprintf("%s %s · %s\n", layers, title, status)
}

func animateBanner(ctx context.Context, w io.Writer, spec bannerSpec, color bool, wait func(context.Context, time.Duration) bool) {
	frames := bannerFrames(spec, color)
	if ctx.Err() != nil {
		_, _ = io.WriteString(w, joinBannerLines(frames[2]))
		return
	}
	_, _ = io.WriteString(w, joinBannerLines(frames[0]))
	if !wait(ctx, bannerFrameDelay) {
		_, _ = io.WriteString(w, redrawBannerLines(frames[2]))
		return
	}
	_, _ = io.WriteString(w, redrawBannerLines(frames[1]))
	if !wait(ctx, bannerFrameDelay) {
		_, _ = io.WriteString(w, redrawBannerLines(frames[2]))
		return
	}
	_, _ = io.WriteString(w, redrawBannerLines(frames[2]))
}

// showStartupBanner writes the visual banner to env.Stderr when all interactive
// terminal conditions hold. When animate is true and the terminal is at least
// 60 columns wide, the three layers animate in place.
func showStartupBanner(ctx context.Context, env Env, outputFormat string, spec bannerSpec, animate bool) {
	var h bannerHooks
	if env.banner != nil {
		h = *env.banner
	}
	if h.onDone != nil {
		defer h.onDone()
	}
	isTerm := h.isTerminal
	if isTerm == nil {
		isTerm = isTerminal
	}
	if !shouldShowBanner(env.Stderr, env.Getenv, outputFormat, isTerm) {
		return
	}
	writeStartupBanner(ctx, env, h, spec, animate)
}

func writeStartupBanner(ctx context.Context, env Env, h bannerHooks, spec bannerSpec, animate bool) {
	color := bannerColorEnabled(env.Getenv)
	widthFn := h.termWidth
	if widthFn == nil {
		widthFn = terminalWidth
	}
	if width := widthFn(env.Stderr, env.Getenv); width > 0 && width < bannerNarrowCols {
		_, _ = io.WriteString(env.Stderr, renderBannerNarrow(spec, color))
		return
	}
	if !animate {
		_, _ = io.WriteString(env.Stderr, renderBannerStatic(spec, color))
		return
	}
	animateBanner(ctx, env.Stderr, spec, color, h.wait)
}

func serviceInstallBannerStatus(res *service.InstallResult) string {
	if res != nil && len(res.Listen.Loopback) > 0 {
		return "service installed on http://" + res.Listen.Loopback[0]
	}
	return "service installed"
}

func serviceUninstallBannerStatus(purge bool) string {
	if purge {
		return "service uninstalled and purged"
	}
	return "service uninstalled"
}
