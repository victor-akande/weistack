package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

// Requirement levels accepted by -require.
const (
	RequireNone      = ""
	RequireChecked   = "checked"
	RequireSeparated = "separated"
	RequireIsolated  = "isolated"
)

// Options configures a doctor Run.
type Options struct {
	System     System
	HTTPClient *http.Client
	URL        string
	// Isolated asks for the checks of Isolated even where approvals are not
	// in passkey mode.
	Isolated bool
}

// Report is the structured isolation report produced by weistack doctor.
type Report struct {
	User          string   `json:"user"`
	UID           int      `json:"uid"`
	CheckedAt     string   `json:"checked_at"`
	Level         string   `json:"level"`
	Separated     bool     `json:"separated"`
	Isolated      bool     `json:"isolated"`
	Scope         string   `json:"scope"`
	RoutesVersion int      `json:"routes_version"`
	RoutesChecked []string `json:"routes_checked"`
	Note          string   `json:"note,omitempty"`
	Checks        []Check  `json:"checks"`
	// Rules is information, not a check: whether the rules are the right
	// ones is for a person to judge.
	Rules *RulesInfo `json:"rules,omitempty"`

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
		User:          username,
		UID:           uid,
		CheckedAt:     checkedAt,
		Level:         LevelUnknown,
		Separated:     false,
		Scope:         Scope,
		RoutesVersion: RoutesVersion,
		RoutesChecked: routesChecked,
		Checks:        []Check{},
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
	report.Checks = append(report.Checks, runRouteChecks(ctx, sys, marker, markerErr)...)

	allPassed := len(report.Checks) > 0
	for _, c := range report.Checks {
		if c.Status != StatusPass {
			allPassed = false
			break
		}
	}
	report.Separated = report.Level == LevelChecked &&
		h.SeparatedUser &&
		allPassed &&
		userErr == nil &&
		uid > 0

	if opts.Isolated || h.Approvals != nil && h.Approvals.Mode == passkeyMode {
		more := runIsolatedChecks(ctx, sys, baseURL, h.Approvals, marker, markerErr)
		report.Checks = append(report.Checks, more...)
		report.RoutesChecked = append(report.RoutesChecked, IsolatedRoutes...)
		report.Isolated = report.Separated && !slices.ContainsFunc(more, func(c Check) bool { return c.Status != StatusPass })
		report.Rules = rulesInfo(h.Approvals)
	}
	return report
}

// Meets reports whether the server was reachable and satisfies the -require
// level (RequireNone, RequireChecked, RequireSeparated or
// RequireIsolated).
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
	case RequireIsolated:
		return r.Level == LevelChecked && r.Separated && r.Isolated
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
	if r.Isolated {
		levelLine = "Isolated"
	}
	fmt.Fprintf(&buf, "level: %s\n", levelLine)
	fmt.Fprintf(&buf, "scope: %s\n", r.Scope)
	if r.Note != "" {
		fmt.Fprintf(&buf, "%s\n", r.Note)
	}
	for _, c := range r.Checks {
		fmt.Fprintf(&buf, "  %-4s  %-22s  %s\n", c.Status, c.ID, c.Detail)
		if c.Status == StatusFail && c.Fix != "" {
			fmt.Fprintf(&buf, "        fix: %s\n", c.Fix)
		}
	}
	if r.Rules != nil {
		fmt.Fprint(&buf, r.Rules.text(r.Isolated))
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
