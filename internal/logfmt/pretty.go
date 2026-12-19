// Package logfmt provides WeiStack's human-readable terminal slog.Handler
// and helpers for selecting log format, terminal width and colour output.
package logfmt

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// Log format names accepted by -log-format.
const (
	FormatAuto   = "auto"
	FormatJSON   = "json"
	FormatText   = "text"
	FormatPretty = "pretty"

	// DefaultWidth is the terminal width in columns used when the real
	// width cannot be determined.
	DefaultWidth = 100
)

const (
	ansiReset  = "\x1b[0m"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"

	timeLayout    = "15:04:05"
	contIndent    = "          " // 10 spaces: aligns after "HH:MM:SS  "
	contIndentLen = len(contIndent)
	methodWidth   = 7
	minPathFloor  = 10
	latencyWidth  = 6
	minWrapWidth  = 20

	maxPendingErrors = 256
	redactedValue    = "[REDACTED]"
)

// Options configures a PrettyHandler.
type Options struct {
	// Level is the minimum record level that will be logged.
	// If nil, slog.LevelInfo is used.
	Level slog.Leveler
	// Color enables ANSI colour codes for HTTP statuses and log levels.
	Color bool
	// Width fixes the terminal width in columns. When <= 0, WidthFunc is
	// called if non-nil, falling back to DefaultWidth (100).
	Width int
	// WidthFunc optionally resolves the current terminal width in columns
	// when Width <= 0. Non-positive results fall back to DefaultWidth.
	WidthFunc func() int
	// Location formats timestamps in this location. If nil, time.Local is used.
	Location *time.Location
}

// IsTerminal reports whether w is a character-device terminal.
func IsTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// ResolveFormat resolves a configured -log-format value ("auto", "json",
// "text" or "pretty") into a concrete format name for the output stream.
func ResolveFormat(format string, isTerm bool) string {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case FormatText:
		return FormatText
	case FormatPretty:
		return FormatPretty
	case FormatAuto:
		if isTerm {
			return FormatPretty
		}
		return FormatJSON
	default:
		return FormatJSON
	}
}

// ColorEnabled reports whether ANSI colour output should be enabled.
// Colour is off when the output is not a terminal or NO_COLOR is non-empty.
func ColorEnabled(isTerm bool, getenv func(string) string) bool {
	if !isTerm {
		return false
	}
	if getenv != nil && getenv("NO_COLOR") != "" {
		return false
	}
	return true
}

// ResolveWidth returns the terminal width for w, checking the OS terminal
// size first, then the COLUMNS environment variable, and finally DefaultWidth.
func ResolveWidth(w io.Writer, getenv func(string) string) int {
	if cols := TerminalWidth(w); cols > 0 {
		return cols
	}
	if getenv != nil {
		if raw := strings.TrimSpace(getenv("COLUMNS")); raw != "" {
			if cols, err := strconv.Atoi(raw); err == nil && cols > 0 {
				return cols
			}
		}
	}
	return DefaultWidth
}

type flatAttr struct {
	key      string
	val      slog.Value
	redacted bool
}

type prettyState struct {
	mu           sync.Mutex
	w            io.Writer
	opts         Options
	pending      map[string]string
	pendingOrder []string
}

// PrettyHandler is an slog.Handler that formats WeiStack logs for a human
// reader at a terminal.
type PrettyHandler struct {
	state  *prettyState
	groups []string
	attrs  []flatAttr
}

// NewPrettyHandler returns a PrettyHandler writing to w.
func NewPrettyHandler(w io.Writer, opts *Options) *PrettyHandler {
	var o Options
	if opts != nil {
		o = *opts
	}
	if o.Level == nil {
		o.Level = slog.LevelInfo
	}
	if o.Location == nil {
		o.Location = time.Local
	}
	return &PrettyHandler{
		state: &prettyState{
			w:       w,
			opts:    o,
			pending: make(map[string]string),
		},
	}
}

// Enabled reports whether the handler handles records at level.
func (h *PrettyHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.state.opts.Level.Level()
}

// WithAttrs returns a new PrettyHandler whose attributes include attrs.
func (h *PrettyHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	next := &PrettyHandler{
		state:  h.state,
		groups: append([]string(nil), h.groups...),
		attrs:  append([]flatAttr(nil), h.attrs...),
	}
	for _, a := range attrs {
		next.attrs = appendFlatAttr(next.attrs, next.groups, a)
	}
	return next
}

// WithGroup returns a new PrettyHandler with name appended to its group stack.
func (h *PrettyHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	return &PrettyHandler{
		state:  h.state,
		groups: append(append([]string(nil), h.groups...), name),
		attrs:  append([]flatAttr(nil), h.attrs...),
	}
}

// Handle formats and writes a single log record.
func (h *PrettyHandler) Handle(ctx context.Context, r slog.Record) error {
	// The start-up banner already shows the same facts as "weistack started".
	if r.Message == "weistack started" {
		return nil
	}

	attrs := make([]flatAttr, len(h.attrs), len(h.attrs)+r.NumAttrs())
	copy(attrs, h.attrs)
	r.Attrs(func(a slog.Attr) bool {
		attrs = appendFlatAttr(attrs, h.groups, a)
		return true
	})

	if r.Message == "request" {
		return h.handleRequest(ctx, r, attrs)
	}

	if r.Level >= slog.LevelError {
		reqID := requestIDFrom(ctx, attrs)
		if reqID != "" {
			if strings.HasSuffix(r.Message, "operation failed") {
				h.storePending(reqID, extractFailureText(r.Message, attrs, true))
				return nil
			}
			line := formatFailureLine(extractFailureText(r.Message, attrs, false), reqID)
			return h.write(line)
		}
	}

	line := h.formatOther(r, attrs)
	return h.write(line)
}

func (h *PrettyHandler) width() int {
	if h.state.opts.Width > 0 {
		return h.state.opts.Width
	}
	if h.state.opts.WidthFunc != nil {
		if w := h.state.opts.WidthFunc(); w > 0 {
			return w
		}
	}
	return DefaultWidth
}

func (h *PrettyHandler) write(s string) error {
	h.state.mu.Lock()
	defer h.state.mu.Unlock()
	_, err := io.WriteString(h.state.w, s)
	return err
}

func (h *PrettyHandler) storePending(reqID, errText string) {
	h.state.mu.Lock()
	defer h.state.mu.Unlock()
	if _, exists := h.state.pending[reqID]; !exists {
		if len(h.state.pendingOrder) >= maxPendingErrors {
			oldest := h.state.pendingOrder[0]
			h.state.pendingOrder = h.state.pendingOrder[1:]
			delete(h.state.pending, oldest)
		}
		h.state.pendingOrder = append(h.state.pendingOrder, reqID)
	}
	h.state.pending[reqID] = errText
}

func (h *PrettyHandler) popPendingLocked(reqID string) (string, bool) {
	if reqID == "" {
		return "", false
	}
	errText, ok := h.state.pending[reqID]
	if !ok {
		return "", false
	}
	delete(h.state.pending, reqID)
	for i, id := range h.state.pendingOrder {
		if id == reqID {
			h.state.pendingOrder = append(h.state.pendingOrder[:i], h.state.pendingOrder[i+1:]...)
			break
		}
	}
	return errText, true
}

func (h *PrettyHandler) handleRequest(ctx context.Context, r slog.Record, attrs []flatAttr) error {
	var (
		method  string
		path    string
		op      string
		status  int64
		latency time.Duration
		reqID   string
		errText string
		hint    string
	)
	for _, a := range attrs {
		if a.redacted {
			continue
		}
		switch a.key {
		case "method":
			method = a.val.String()
		case "path":
			path = a.val.String()
		case "operation":
			op = a.val.String()
		case "status":
			switch a.val.Kind() {
			case slog.KindInt64:
				status = a.val.Int64()
			case slog.KindUint64:
				// HTTP status codes are small non-negative integers.
				if u := a.val.Uint64(); u <= 999 {
					status = int64(u)
				}
			}
		case "latency":
			if a.val.Kind() == slog.KindDuration {
				latency = a.val.Duration()
			}
		case "request_id":
			reqID = a.val.String()
		case "error":
			errText = attrRawString(a.val)
		case "hint":
			hint = attrRawString(a.val)
		}
	}
	if reqID == "" {
		reqID = reqctx.From(ctx).RequestID
	}

	// Every column has a fixed width, and the path, the one value with
	// no useful bound, comes last: however long a path or an operation,
	// the columns stay aligned from one line to the next (#285). Nothing
	// is cut (#292): an operation longer than its column is written in
	// full and ends the line, and a path that does not fit the space left
	// moves to continuation lines under the time column, wrapped at the
	// terminal's width.
	ts := formatTime(r.Time, h.state.opts.Location)
	methodPadded := padRight(truncateWithEllipsis(sanitizeSingleLine(method), maxMethodCols), methodWidth)
	// Below minRequestWidth the fixed columns alone would not fit, so the
	// layout is computed as for that width (C-037-1).
	termW := max(h.width(), minRequestWidth)
	opW := maxOperationCols
	if termW < wideTerminal {
		opW = narrowOperationCols
	}
	opText := truncateWithEllipsis(escapeNonASCII(sanitizeSingleLine(op)), maxOperationText)
	pathText := shortenHexSegments(escapeNonASCII(sanitizeSingleLine(path)))

	statusPlain := fmt.Sprintf("%3d", status)
	statusStyled := styleStatus(status, statusPlain, h.state.opts.Color)
	latPadded := padLeft(formatLatency(latency), latencyWidth)

	fixedW := len(ts) + 2 + methodWidth + 2 + len(statusPlain) + 2 + latencyWidth + 2 + opW + 2
	maxPath := max(termW-fixedW, minPathFloor)
	opFits := utf8.RuneCountInString(opText) <= opW
	pathFits := opFits && utf8.RuneCountInString(pathText) <= maxPath

	var b strings.Builder
	b.WriteString(ts)
	b.WriteString("  ")
	b.WriteString(methodPadded)
	b.WriteString("  ")
	b.WriteString(statusStyled)
	b.WriteString("  ")
	b.WriteString(latPadded)
	b.WriteString("  ")
	if pathFits {
		b.WriteString(padRight(opText, opW))
		b.WriteString("  ")
		b.WriteString(pathText)
	} else {
		b.WriteString(opText)
	}
	b.WriteByte('\n')
	if !pathFits && pathText != "" {
		writeContinuation(&b, pathText, termW-len(contIndent))
	}

	h.state.mu.Lock()
	defer h.state.mu.Unlock()

	pendingErr, hadPending := h.popPendingLocked(reqID)
	if hadPending || status >= http.StatusInternalServerError {
		msg := pendingErr
		if msg == "" {
			msg = errText
		}
		if msg == "" {
			if st := http.StatusText(int(status)); st != "" {
				msg = st
			} else {
				msg = fmt.Sprintf("HTTP %d", status)
			}
		}
		b.WriteString(formatFailureLine(msg, reqID))
		if hint != "" && hint != msg {
			// A 5xx with a hint (data full, audit unavailable): the
			// failure, then what to do about it (C-040-1).
			b.WriteString(formatFailureLine(hint, ""))
		}
	} else if hint != "" && status >= http.StatusBadRequest {
		// A refused request whose answer carries a hint: show it, so the
		// reader learns why without reading the response (#290).
		b.WriteString(formatFailureLine(hint, reqID))
	}

	_, err := io.WriteString(h.state.w, b.String())
	return err
}

func (h *PrettyHandler) formatOther(r slog.Record, attrs []flatAttr) string {
	ts := formatTime(r.Time, h.state.opts.Location)
	prefix, prefixW := formatOtherPrefix(ts, r.Level, h.state.opts.Color)
	wrapW := max(h.width(), minWrapWidth)

	var b strings.Builder
	b.WriteString(prefix)
	col := prefixW

	msg := audit.HideSecrets(sanitizeSingleLine(r.Message))
	if msg != "" {
		col = writeWrappedWords(&b, msg, col, wrapW)
	}

	firstAttr := true
	for _, a := range attrs {
		token := formatFlatAttr(a)
		if token == "" {
			continue
		}
		sep := " "
		if firstAttr && msg != "" {
			sep = "  "
		}
		tokW := utf8.RuneCountInString(token)
		sepW := len(sep)
		switch {
		case col == prefixW && firstAttr && msg == "":
			// First token with an empty message: start right after prefix.
			col = writeWrappedToken(&b, token, col, wrapW)
		case col+sepW+tokW <= wrapW:
			b.WriteString(sep)
			b.WriteString(token)
			col += sepW + tokW
		default:
			if col > contIndentLen {
				b.WriteByte('\n')
				b.WriteString(contIndent)
				col = contIndentLen
			}
			col = writeWrappedToken(&b, token, col, wrapW)
		}
		firstAttr = false
	}

	b.WriteByte('\n')
	return b.String()
}

func formatOtherPrefix(ts string, level slog.Level, color bool) (prefix string, visibleWidth int) {
	switch {
	case level < slog.LevelInfo:
		return ts + "  DEBUG  ", len(ts) + 9
	case level < slog.LevelWarn:
		// INFO prints no level word.
		return ts + "  ", len(ts) + 2
	case level < slog.LevelError:
		return ts + "  " + ansiStyle(color, ansiYellow, "WARN") + "  ", len(ts) + 8
	default:
		return ts + "  " + ansiStyle(color, ansiRed, "ERROR") + "  ", len(ts) + 9
	}
}

func writeWrappedWords(b *strings.Builder, text string, col, width int) int {
	words := strings.Fields(text)
	for i, w := range words {
		ww := utf8.RuneCountInString(w)
		if i == 0 {
			b.WriteString(w)
			col += ww
			continue
		}
		if col+1+ww <= width {
			b.WriteByte(' ')
			b.WriteString(w)
			col += 1 + ww
		} else {
			b.WriteByte('\n')
			b.WriteString(contIndent)
			b.WriteString(w)
			col = contIndentLen + ww
		}
	}
	return col
}

func writeWrappedToken(b *strings.Builder, token string, col, width int) int {
	tokW := utf8.RuneCountInString(token)
	if col+tokW <= width || !strings.ContainsRune(token, ' ') {
		b.WriteString(token)
		return col + tokW
	}
	return writeWrappedWords(b, token, col, width)
}

// writeContinuation writes text on lines of at most width characters, each
// indented under the time column, breaking after a "/" where it can.
func writeContinuation(b *strings.Builder, text string, width int) {
	r := []rune(text)
	for len(r) > 0 {
		n := len(r)
		if n > width {
			n = width
			for i := width - 1; i > 0; i-- {
				if r[i] == '/' {
					n = i + 1
					break
				}
			}
		}
		b.WriteString(contIndent)
		b.WriteString(string(r[:n]))
		b.WriteByte('\n')
		r = r[n:]
	}
}

func formatFailureLine(errText, reqID string) string {
	var b strings.Builder
	b.WriteString(contIndent)
	b.WriteString("✗ ")
	b.WriteString(audit.HideSecrets(sanitizeSingleLine(errText)))
	if reqID != "" {
		b.WriteString("   (request ")
		b.WriteString(shortenRequestID(sanitizeSingleLine(reqID)))
		b.WriteByte(')')
	}
	b.WriteByte('\n')
	return b.String()
}

func extractFailureText(msg string, attrs []flatAttr, preferErrorOnly bool) string {
	var errVal, panicVal string
	for _, a := range attrs {
		if a.redacted {
			continue
		}
		switch a.key {
		case "error":
			errVal = attrRawString(a.val)
		case "panic":
			panicVal = attrRawString(a.val)
		}
	}
	if preferErrorOnly {
		if errVal != "" {
			return errVal
		}
		return msg
	}
	detail := errVal
	if detail == "" {
		detail = panicVal
	}
	if detail != "" {
		if msg == "" {
			return detail
		}
		return msg + ": " + detail
	}
	return msg
}

func requestIDFrom(ctx context.Context, attrs []flatAttr) string {
	for _, a := range attrs {
		if !a.redacted && a.key == "request_id" {
			if id := a.val.String(); id != "" {
				return id
			}
		}
	}
	if ctx != nil {
		return reqctx.From(ctx).RequestID
	}
	return ""
}

func appendFlatAttr(dst []flatAttr, groups []string, a slog.Attr) []flatAttr {
	if a.Equal(slog.Attr{}) {
		return dst
	}
	if a.Key != "" && isSecretSegment(a.Key) {
		return append(dst, flatAttr{key: joinKey(groups, a.Key), redacted: true})
	}
	v := a.Value.Resolve()
	if v.Kind() == slog.KindGroup {
		ga := v.Group()
		if len(ga) == 0 {
			return dst
		}
		nextGroups := groups
		if a.Key != "" {
			nextGroups = append(append([]string(nil), groups...), a.Key)
		}
		for _, sub := range ga {
			dst = appendFlatAttr(dst, nextGroups, sub)
		}
		return dst
	}
	key := joinKey(groups, a.Key)
	if key == "" {
		return dst
	}
	if isSecretKey(key) {
		return append(dst, flatAttr{key: key, redacted: true})
	}
	return append(dst, flatAttr{key: key, val: v})
}

func joinKey(groups []string, key string) string {
	if len(groups) == 0 {
		return key
	}
	if key == "" {
		return strings.Join(groups, ".")
	}
	return strings.Join(groups, ".") + "." + key
}

func formatFlatAttr(a flatAttr) string {
	if a.key == "" {
		return ""
	}
	key := sanitizeSingleLine(a.key)
	if a.redacted {
		return key + "=" + redactedValue
	}
	return key + "=" + formatAttrValue(a.val)
}

func formatAttrValue(v slog.Value) string {
	v = v.Resolve()
	switch v.Kind() {
	case slog.KindString:
		return quoteIfNeeded(audit.HideSecrets(sanitizeSingleLine(v.String())))
	case slog.KindInt64:
		return strconv.FormatInt(v.Int64(), 10)
	case slog.KindUint64:
		return strconv.FormatUint(v.Uint64(), 10)
	case slog.KindFloat64:
		return strconv.FormatFloat(v.Float64(), 'g', -1, 64)
	case slog.KindBool:
		return strconv.FormatBool(v.Bool())
	case slog.KindDuration:
		return v.Duration().String()
	case slog.KindTime:
		return v.Time().Format(time.RFC3339)
	default:
		if v.Any() == nil {
			return "<nil>"
		}
		return quoteIfNeeded(audit.HideSecrets(sanitizeSingleLine(fmt.Sprint(v.Any()))))
	}
}

func attrRawString(v slog.Value) string {
	v = v.Resolve()
	switch v.Kind() {
	case slog.KindString:
		return v.String()
	case slog.KindAny:
		if v.Any() == nil {
			return ""
		}
		return fmt.Sprint(v.Any())
	default:
		return v.String()
	}
}

func quoteIfNeeded(s string) string {
	if s == "" {
		return `""`
	}
	for _, r := range s {
		if r == ' ' || r == '"' || r == '=' || r < 0x20 || r == 0x7f {
			return strconv.Quote(s)
		}
	}
	return s
}

func isSecretKey(key string) bool {
	for _, seg := range strings.Split(key, ".") {
		if isSecretSegment(seg) {
			return true
		}
	}
	return false
}

var secretSubstrings = []string{
	"secret",
	"password",
	"passwd",
	"passphrase",
	"private_key",
	"privatekey",
	"token",
	"authorization",
	"cookie",
	"api_key",
	"apikey",
	"vault_key",
	"vaultkey",
}

func isSecretSegment(seg string) bool {
	if seg == "" {
		return false
	}
	if audit.IsSecretName(seg) {
		return true
	}
	lower := strings.ToLower(seg)
	for _, sub := range secretSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

func formatTime(t time.Time, loc *time.Location) string {
	if t.IsZero() {
		return "00:00:00"
	}
	if loc == nil {
		loc = time.Local
	}
	return t.In(loc).Format(timeLayout)
}

func styleStatus(status int64, text string, color bool) string {
	switch {
	case status >= 200 && status < 300:
		return ansiStyle(color, ansiGreen, text)
	case status >= 400 && status < 500:
		return ansiStyle(color, ansiYellow, text)
	case status >= 500:
		return ansiStyle(color, ansiRed, text)
	default:
		return text
	}
}

func ansiStyle(color bool, code, s string) string {
	if !color || s == "" {
		return s
	}
	return code + s + ansiReset
}

// escapeNonASCII percent-encodes, as a URL carries them, the bytes of
// every non-ASCII character: then each character takes one terminal
// cell, whatever its script, and the columns stay where they are
// (C-036-2). Text and JSON logs keep the decoded value.
func escapeNonASCII(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			var b strings.Builder
			for j := 0; j < len(s); j++ {
				if c := s[j]; c >= utf8.RuneSelf {
					fmt.Fprintf(&b, "%%%02X", c)
				} else {
					b.WriteByte(c)
				}
			}
			return b.String()
		}
	}
	return s
}

func formatLatency(d time.Duration) string {
	// Windows' clock is coarse: a quick request can measure 0, which
	// means "too quick to measure", not 0 µs.
	if d <= 0 {
		return "<1 ms"
	}
	if d < 999500*time.Nanosecond {
		us := (d + time.Microsecond/2) / time.Microsecond
		return fmt.Sprintf("%d µs", us)
	}
	if d < 999500*time.Microsecond {
		ms := (d + time.Millisecond/2) / time.Millisecond
		return fmt.Sprintf("%d ms", ms)
	}
	// At most six columns, latencyWidth (C-036-3).
	if d < 9950*time.Millisecond {
		return fmt.Sprintf("%.1f s", d.Seconds())
	}
	if d < 999500*time.Millisecond {
		return fmt.Sprintf("%d s", (d+time.Second/2)/time.Second)
	}
	return ">999 s"
}

func shortenHexSegments(path string) string {
	if path == "" {
		return ""
	}
	parts := strings.Split(path, "/")
	changed := false
	for i, seg := range parts {
		if isHex32(seg) {
			parts[i] = seg[:4] + "…" + seg[len(seg)-3:]
			changed = true
		}
	}
	if !changed {
		return path
	}
	return strings.Join(parts, "/")
}

func isHex32(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

func shortenRequestID(id string) string {
	if utf8.RuneCountInString(id) <= 8 {
		return id
	}
	var b strings.Builder
	n := 0
	for _, r := range id {
		if n == 8 {
			break
		}
		b.WriteRune(r)
		n++
	}
	b.WriteString("…")
	return b.String()
}

func truncateWithEllipsis(s string, maxCols int) string {
	if maxCols <= 0 || utf8.RuneCountInString(s) <= maxCols {
		return s
	}
	if maxCols == 1 {
		return "…"
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == maxCols-1 {
			break
		}
		b.WriteRune(r)
		n++
	}
	b.WriteString("…")
	return b.String()
}

func padRight(s string, width int) string {
	n := utf8.RuneCountInString(s)
	if n >= width {
		return s
	}
	return s + strings.Repeat(" ", width-n)
}

func padLeft(s string, width int) string {
	n := utf8.RuneCountInString(s)
	if n >= width {
		return s
	}
	return strings.Repeat(" ", width-n) + s
}

// maxMethodCols and maxOperationCols bound the request columns (C-026-2), so
// an overlong method or operation cannot widen the line; text and JSON logs
// keep the full values.
const (
	maxMethodCols    = 7
	maxOperationCols = 26
	// maxOperationText bounds an operation written in full past its
	// column: above the longest real name (43), so no real one is cut,
	// while a hostile or broken one cannot flood the terminal (C-026-2).
	maxOperationText = 48
	// minRequestWidth is the narrowest width the request layout uses: the
	// fixed columns, a narrow operation column and a short path.
	minRequestWidth = 60
	// narrowOperationCols is the operation column below wideTerminal
	// columns, so an 80-column terminal keeps room for the path.
	narrowOperationCols = 20
	wideTerminal        = 100
)

// sanitizeSingleLine strips terminal control characters (ESC, C0, DEL, C1)
// and collapses line breaks and tabs into single spaces.
func sanitizeSingleLine(s string) string {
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
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r <= 0x1F || r == 0x7F || (r >= 0x80 && r <= 0x9F):
			continue
		case unicode.Is(unicode.Cf, r):
			// Format controls, the bidi overrides among them, could
			// reorder what follows them on the terminal (C-036-4).
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
