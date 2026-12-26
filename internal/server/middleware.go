package server

import (
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"runtime/debug"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/printable"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// requestIDHeader is the header Huawei Cloud APIs return the request ID in.
const requestIDHeader = "X-Request-Id"

// requestContext assigns the request ID and the request's place in a W3C
// trace, and seeds the per-request info that routing, handlers and
// logging share.
func (s *Server) requestContext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := &reqctx.Info{RequestID: s.ids.Hex32(), Region: s.cfg.Region, SpanID: s.traces.Hex32()[:16]}
		if trace, parent, flags, ok := reqctx.ParseTraceParent(r.Header.Get(reqctx.TraceParent)); ok {
			info.TraceID, info.ParentSpanID, info.TraceFlags = trace, parent, flags
		} else {
			info.TraceID, info.TraceFlags = s.traces.Hex32(), "00"
		}
		w.Header().Set(requestIDHeader, info.RequestID)
		w.Header().Set(reqctx.TraceResponse, reqctx.FormatTraceResponse(info))
		next.ServeHTTP(w, r.WithContext(reqctx.With(r.Context(), info)))
	})
}

// observe logs every request and feeds the metrics.
func (s *Server) observe(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		began := time.Now()
		// The audit recorder, outside, already counts the response.
		sw, ok := w.(*statusWriter)
		if !ok {
			sw = &statusWriter{ResponseWriter: w}
		}

		next.ServeHTTP(sw, r)

		elapsed := time.Since(began)
		info := reqctx.From(r.Context())
		status := sw.statusCode()
		s.metrics.observe(info.Service, r.Method, status, elapsed)

		level := slog.LevelInfo
		switch {
		case status >= http.StatusInternalServerError:
			level = slog.LevelError
		case r.URL.Path == adminPrefix+"/health":
			// Container health probes would otherwise drown the log.
			level = slog.LevelDebug
		}
		attrs := []slog.Attr{
			slog.String("method", r.Method),
			// The host names the bucket of a virtual-hosted OBS request
			// and the endpoint a proxied client used.
			slog.String("host", r.Host),
			slog.String("path", logPath(r.URL.Path)),
			slog.String("service", info.Service),
			slog.String("operation", info.Operation()),
			slog.String("region", info.Region),
			slog.Int("status", status),
			slog.Int64("bytes", sw.bytes),
			slog.Duration("latency", elapsed),
			slog.String("request_id", info.RequestID),
			slog.String("trace_id", info.TraceID),
			slog.String("span_id", info.SpanID),
		}
		// A refused request's hint says why, for the person reading the log.
		if hint := sw.Header().Get(apierr.HintHeader); hint != "" && status >= http.StatusBadRequest {
			attrs = append(attrs, slog.String("hint", hint))
		}
		s.log.LogAttrs(r.Context(), level, "request", attrs...)
	})
}

// logPath is a request path as the log shows it. Characters that could
// split, hide or reorder a line are percent-encoded again, as the client
// sent them (/a%0Ab): control characters, format characters (Unicode Cf,
// the bidirectional overrides among them), the line and paragraph
// separators, what is drawn as nothing or as a space (printable.Hidden),
// and bytes that are not UTF-8. Printable Unicode stays readable. The two ReplaceAll calls are the form CodeQL's
// go/log-injection query recognises.
func logPath(p string) string {
	p = strings.ReplaceAll(p, "\n", "%0A")
	p = strings.ReplaceAll(p, "\r", "%0D")
	var b strings.Builder
	b.Grow(len(p))
	for i := 0; i < len(p); {
		r, size := utf8.DecodeRuneInString(p[i:])
		if (r == utf8.RuneError && size == 1) || printable.Hidden(r) {
			b.WriteString(url.PathEscape(p[i : i+size]))
		} else {
			b.WriteString(p[i : i+size])
		}
		i += size
	}
	return b.String()
}

// recoverPanics turns a handler panic into a 500 instead of a dropped
// connection, and logs the stack.
func (s *Server) recoverPanics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			rec := recover()
			if rec == nil {
				return
			}
			if rec == http.ErrAbortHandler { //nolint:errorlint // sentinel panic value, compared by identity as net/http does
				panic(rec)
			}
			s.log.ErrorContext(r.Context(), "handler panicked",
				"panic", rec,
				"method", r.Method,
				"path", logPath(r.URL.Path),
				"request_id", reqctx.From(r.Context()).RequestID,
				"stack", string(debug.Stack()),
			)
			if sw, ok := w.(*statusWriter); ok && sw.wrote {
				return // too late to send an error body
			}
			apierr.Write(w, r, apierr.StyleFlat, apierr.Internal(nil))
		}()
		next.ServeHTTP(w, r)
	})
}

// corsExposed lists response headers browser clients may read.
var corsExposed = strings.Join([]string{
	requestIDHeader, "ETag", "Content-Length", "Content-Range", "Last-Modified",
	"X-Obs-Request-Id", "X-Obs-Id-2", "X-Amz-Request-Id", "X-Subject-Token", "X-IAM-Trace-Id",
	reqctx.TraceResponse, apierr.HintHeader,
}, ", ")

// cors lets browser-based tools (and a future dashboard) call the
// emulated services. It is wide open on purpose: the emulator holds no
// real data. The admin API answers pages on this machine only: it can
// wipe persisted data and mint credentials.
func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "" || (isAdminPath(r.URL.Path) && !isLocalOrigin(origin)) {
			next.ServeHTTP(w, r)
			return
		}
		h := w.Header()
		h.Set("Access-Control-Allow-Origin", "*")
		h.Set("Access-Control-Expose-Headers", corsExposed)
		h.Add("Vary", "Origin")

		// Only a genuine preflight is answered here; a plain OPTIONS
		// request still reaches the service (OBS has an OPTIONS API).
		if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
			h.Set("Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")
			if req := r.Header.Get("Access-Control-Request-Headers"); req != "" {
				h.Set("Access-Control-Allow-Headers", req)
			}
			h.Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// statusWriter records the status and size of a response, and for the
// audit log the start of a JSON body.
type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
	wrote  bool
	// body, when set, keeps the response body for the audit event; keep
	// decides at the first write whether this response's is kept.
	body *bodyCapture
	keep func(http.Header) bool
}

// started notes the first write of the response.
func (w *statusWriter) started(status int) {
	w.status, w.wrote = status, true
	if w.body != nil && (w.keep == nil || !w.keep(w.Header())) {
		w.body = nil
	}
}

func (w *statusWriter) WriteHeader(status int) {
	if !w.wrote {
		w.started(status)
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) Write(p []byte) (int, error) {
	if !w.wrote {
		w.started(http.StatusOK)
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += int64(n)
	if w.body != nil {
		w.body.add(p[:n])
	}
	return n, err
}

// ReadFrom keeps the underlying writer's fast path (sendfile) available
// when a handler streams a file with io.Copy, unless the audit log keeps
// this response's body.
func (w *statusWriter) ReadFrom(src io.Reader) (int64, error) {
	if !w.wrote {
		w.started(http.StatusOK)
	}
	if w.body != nil {
		src = io.TeeReader(src, w.body)
	}
	n, err := io.Copy(w.ResponseWriter, src)
	w.bytes += n
	return n, err
}

// Unwrap lets http.ResponseController reach Flush, Hijack and deadlines.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statusWriter) statusCode() int {
	if !w.wrote {
		return http.StatusOK
	}
	return w.status
}
