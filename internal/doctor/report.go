package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Requirement levels accepted by -require.
const (
	RequireNone      = ""
	RequireChecked   = "checked"
	RequireSeparated = "separated"
)

// Options configures a doctor Run.
type Options struct {
	System     System
	HTTPClient *http.Client
	URL        string
}

// Report is the structured isolation report produced by weistack doctor.
type Report struct {
	User           string   `json:"user"`
	UID            int      `json:"uid"`
	CheckedAt      string   `json:"checked_at"`
	Level          string   `json:"level"`
	Separated      bool     `json:"separated"`
	Scope          string   `json:"scope"`
	RoutesVersion  int      `json:"routes_version"`
	RoutesChecked  []string `json:"routes_checked"`
	RoutesComplete bool     `json:"routes_complete"`
	Note           string   `json:"note,omitempty"`
	Checks         []Check  `json:"checks"`

	// Reachable reports whether /_weistack/health returned a valid response.
	Reachable bool `json:"-"`
}

// Run executes the doctor checks against the configured server and OS.
func Run(ctx context.Context, opts Options) Report {
	sys := opts.System
	if sys == nil {
		sys = RealSystem()
	}

	uid, username, userErr := sys.CurrentUser()
	if userErr != nil || username == "" {
		username = "unknown"
	}
	checkedAt := sys.Now().UTC().Format(time.RFC3339)

	marker, markerErr := sys.ReadMarker()

	baseURL := strings.TrimSpace(opts.URL)
	if baseURL == "" {
		baseURL = DefaultURL(sys)
	}

	isWindows := sys.GOOS() == "windows"
	routesChecked := make([]string, 0)
	if !isWindows {
		routesChecked = append([]string(nil), Routes...)
	}

	report := Report{
		User:           username,
		UID:            uid,
		CheckedAt:      checkedAt,
		Level:          LevelUnknown,
		Separated:      false,
		Scope:          Scope,
		RoutesVersion:  RoutesVersion,
		RoutesChecked:  routesChecked,
		RoutesComplete: RoutesComplete,
		Checks:         []Check{},
	}

	if isWindows {
		report.Note = WindowsNote
		h, err := FetchHealth(ctx, opts.HTTPClient, baseURL)
		if err != nil {
			return report
		}
		report.Reachable = true
		report.Level = h.ServerView
		report.Separated = false
		return report
	}

	h, err := FetchHealth(ctx, opts.HTTPClient, baseURL)
	if err != nil {
		report.Checks = unreachableChecks(marker, markerErr)
		return report
	}

	report.Reachable = true
	report.Level = h.ServerView
	report.Checks = runDirectChecks(ctx, sys, h, marker, markerErr)

	allPassed := len(report.Checks) > 0
	for _, c := range report.Checks {
		if c.Status != StatusPass {
			allPassed = false
			break
		}
	}
	report.Separated = RoutesComplete &&
		report.Level == LevelChecked &&
		h.SeparatedUser &&
		allPassed &&
		userErr == nil &&
		uid > 0

	return report
}

// Meets reports whether the server was reachable and satisfies the -require
// level (RequireNone, RequireChecked, or RequireSeparated).
func (r Report) Meets(req string) bool {
	if !r.Reachable {
		return false
	}
	switch req {
	case RequireNone:
		return true
	case RequireChecked:
		return r.Level == LevelChecked
	case RequireSeparated:
		return r.Level == LevelChecked && r.Separated
	default:
		return false
	}
}

// FormatText renders the human-readable report specified in §3.
func (r Report) FormatText(w io.Writer) error {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "WeiStack isolation for user %s, checked %s\n", r.User, r.CheckedAt)
	levelLine := r.Level
	if r.Level == LevelChecked && r.Separated {
		levelLine = LevelChecked + ", separated"
	}
	fmt.Fprintf(&buf, "level: %s\n", levelLine)
	fmt.Fprintf(&buf, "scope: %s\n", r.Scope)
	if r.Note != "" {
		fmt.Fprintf(&buf, "%s\n", r.Note)
	}
	for _, c := range r.Checks {
		fmt.Fprintf(&buf, "  %-4s  %-17s  %s\n", c.Status, c.ID, c.Detail)
	}
	fmt.Fprintf(&buf, "%s\n", ClosingParagraph)
	if w == nil {
		return nil
	}
	_, err := w.Write(buf.Bytes())
	return err
}

// FormatJSON renders the JSON report specified in §3.
func (r Report) FormatJSON(w io.Writer) error {
	if r.RoutesChecked == nil {
		r.RoutesChecked = []string{}
	}
	if r.Checks == nil {
		r.Checks = []Check{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		return err
	}
	if w == nil {
		return nil
	}
	_, err := w.Write(buf.Bytes())
	return err
}
