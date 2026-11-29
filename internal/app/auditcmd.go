package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/version"
)

const auditUsage = "usage: weistack audit verify [flags]   check every event, the chain and the checkpoints\n" +
	"       weistack audit tail [-n 50] [-follow] [flags]   print the newest events"

// Tail's defaults, variables for tests.
var (
	tailDefault      = 50
	tailPollInterval = time.Second
)

// tailAgent is the User-Agent of tail's requests to the admin API, so
// that -follow can leave out its own reads, which are recorded too.
var tailAgent = "weistack-audit-tail/" + version.Version

// auditCommand is weistack audit verify|tail.
func auditCommand(ctx context.Context, env Env) error {
	args := env.Args[1:]
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		if len(args) == 0 {
			return usageError(errors.New(auditUsage))
		}
		if env.Stderr != nil {
			fmt.Fprintln(env.Stderr, auditUsage)
		}
		return nil
	}
	switch args[0] {
	case "verify":
		return auditVerify(env, args[1:])
	case "tail":
		return auditTail(ctx, env, args[1:])
	default:
		return usageError(fmt.Errorf("unknown audit command %q\n%s", args[0], auditUsage))
	}
}

type verifyOutput struct {
	Intact bool   `json:"intact"`
	Dir    string `json:"dir"`
	audit.Report
}

// auditVerify checks the log in the data directory, from the files: it
// takes no lock, so it works while WeiStack runs. A WeiStack without
// -persist keeps its log in a temporary directory, which it removes at
// exit, so there is nothing to verify.
func auditVerify(env Env, args []string) error {
	cfg, help, err := loadConfig(args, env)
	if help {
		return nil
	}
	if err != nil {
		return err
	}
	dir := filepath.Join(cfg.DataDir, auditDir)
	if _, err := os.Stat(dir); err != nil {
		return &exitError{kind: "data", code: exitData,
			err:  fmt.Errorf("audit verify: no audit log in %s: %w", cfg.DataDir, err),
			hint: "give the data directory of a WeiStack run with -persist (-data-dir)"}
	}
	key, err := auditKey(cfg)
	if err != nil {
		return err
	}
	rep, err := audit.Verify(dir, key)
	if te := (*audit.TamperError)(nil); errors.As(err, &te) {
		seq := te.Seq
		return &exitError{kind: "tampered", code: exitData, seq: &seq,
			err: fmt.Errorf("audit verify: %s: event %d does not verify: %s", dir, te.Seq, te.Reason),
			hint: "the log was changed after WeiStack wrote it, or is checked with another vault key; " +
				"compare it with a backup (its audit_last_seq) or an exported copy"}
	}
	if err != nil {
		return dataError(fmt.Errorf("audit verify: %w", err))
	}
	if cfg.Output == config.OutputJSON {
		return writeJSON(env.Stdout, verifyOutput{Intact: true, Dir: dir, Report: rep})
	}
	fmt.Fprintf(env.Stdout, "audit log intact: %d events (%d to %d) in %d segments, %d checkpoints, in %s\n",
		rep.Events, rep.FirstSeq, rep.LastSeq, rep.Segments, rep.Checkpoints, dir)
	if rep.Truncated {
		fmt.Fprintln(env.Stdout, "the last record was cut short (a crash, or a WeiStack writing it now); WeiStack cuts it off at its next start")
	}
	return nil
}

// tailFlags takes tail's own flags, -n and -follow, out of args, leaving
// the configuration flags.
func tailFlags(args []string) (n int, follow bool, rest []string, err error) {
	n = tailDefault
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		name, value, hasValue := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if !strings.HasPrefix(a, "-") {
			name = ""
		}
		switch name {
		case "n":
			if !hasValue {
				if i+1 == len(args) {
					return 0, false, nil, errors.New("flag needs an argument: -n")
				}
				i++
				value = args[i]
			}
			if n, err = strconv.Atoi(value); err != nil || n < 1 {
				return 0, false, nil, fmt.Errorf("invalid value %q for -n: give a positive number of events", value)
			}
		case "follow", "f":
			follow = true
			if hasValue {
				if follow, err = strconv.ParseBool(value); err != nil {
					return 0, false, nil, fmt.Errorf("invalid value %q for -follow", value)
				}
			}
		default:
			rest = append(rest, a)
		}
	}
	return n, follow, rest, nil
}

// eventPage reads one page of events, newest first, before seq before
// (0: from the newest), and says whether older ones remain.
type eventPage func(ctx context.Context, before uint64, limit int) ([]audit.Event, bool, error)

// auditTail prints the newest events, oldest of them first, and with
// -follow the ones recorded after, until interrupted. It reads the log
// in the data directory when there is one (no lock needed, so a running
// WeiStack's too), and otherwise asks the WeiStack on -port through the
// admin API: a WeiStack without -persist keeps its log in a temporary
// directory only it knows.
func auditTail(ctx context.Context, env Env, args []string) error {
	n, follow, rest, err := tailFlags(args)
	if err != nil {
		return usageError(err)
	}
	cfg, help, err := loadConfig(rest, env)
	if help {
		if env.Stderr != nil {
			fmt.Fprintln(env.Stderr, "  -n int\n    \tthe number of events to print (default 50)\n  -follow\n    \tkeep printing events as they are recorded")
		}
		return nil
	}
	if err != nil {
		return err
	}
	page := tailFromServer(cfg, env)
	if dir := filepath.Join(cfg.DataDir, auditDir); hasLog(dir) {
		page = func(ctx context.Context, before uint64, limit int) ([]audit.Event, bool, error) {
			return audit.QueryDir(ctx, dir, audit.Filter{Before: before, Limit: limit})
		}
	}
	events, err := newest(ctx, page, n, 0)
	if err != nil {
		return err
	}
	var last uint64
	if len(events) > 0 {
		last = events[0].Seq
	}
	if err := printEvents(env.Stdout, cfg.Output, events); err != nil {
		return err
	}
	if !follow {
		return nil
	}
	tick := time.NewTicker(tailPollInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
		events, err := newest(ctx, page, 0, last)
		if errors.Is(err, context.Canceled) {
			return nil
		}
		if err != nil {
			return err
		}
		if len(events) == 0 {
			continue
		}
		last = events[0].Seq
		if err := printEvents(env.Stdout, cfg.Output, ownReadsLeftOut(events)); err != nil {
			return err
		}
	}
}

// hasLog reports whether dir holds an audit log's segments.
func hasLog(dir string) bool {
	seq, err := audit.LastSeqIn(dir)
	return err == nil && seq > 0
}

// newest returns up to n events (n 0: all), newest first, with a
// sequence number after since, paging as needed.
func newest(ctx context.Context, page eventPage, n int, since uint64) ([]audit.Event, error) {
	var out []audit.Event
	var before uint64
	for {
		limit := audit.MaxQueryLimit
		if n > 0 {
			limit = min(limit, n-len(out))
		}
		events, more, err := page(ctx, before, limit)
		if err != nil {
			return nil, err
		}
		for _, e := range events {
			if e.Seq <= since {
				return out, nil
			}
			out = append(out, e)
		}
		if !more || len(events) == 0 || (n > 0 && len(out) >= n) {
			return out, nil
		}
		before = events[len(events)-1].Seq
	}
}

// ownReadsLeftOut drops -follow's own polls of the admin API, which are
// recorded like any request: printing them would print a new event at
// every poll. They stay in the log.
func ownReadsLeftOut(events []audit.Event) []audit.Event {
	out := events[:0:0]
	for _, e := range events {
		if e.Kind == audit.KindAdmin && e.Op.Operation == "ListAuditEvents" && e.Actor.UserAgent == tailAgent {
			continue
		}
		out = append(out, e)
	}
	return out
}

// printEvents prints events, given newest first, oldest first: one line
// each, or one JSON object each.
func printEvents(w io.Writer, output string, events []audit.Event) error {
	for i := len(events) - 1; i >= 0; i-- {
		e := events[i]
		if output == config.OutputJSON {
			if err := writeJSON(w, e); err != nil {
				return err
			}
			continue
		}
		if _, err := fmt.Fprintln(w, eventLine(e)); err != nil {
			return err
		}
	}
	return nil
}

// eventLine is an event in one line: time, outcome and status, actor,
// service, operation and request ID.
func eventLine(e audit.Event) string {
	dash := func(s string) string {
		if s == "" {
			return "-"
		}
		return s
	}
	status := "-"
	if e.Result.Status != 0 {
		status = strconv.Itoa(e.Result.Status)
	}
	actor := e.Actor.PrincipalURN
	if actor == "" {
		actor = e.Actor.Type
	}
	service := e.Op.Service
	if service == "" {
		service = e.Kind
	}
	return fmt.Sprintf("%s  %-11s %3s  %s  %s  %s  %s",
		e.Time.UTC().Format(time.RFC3339Nano), dash(e.Decision.Outcome), status,
		dash(actor), dash(service), dash(e.Op.Operation), dash(e.Links.RequestID))
}

// tailFromServer reads pages from GET /_weistack/audit of the WeiStack
// on -port.
func tailFromServer(cfg config.Config, env Env) eventPage {
	return func(ctx context.Context, before uint64, limit int) ([]audit.Event, bool, error) {
		q := url.Values{"limit": {strconv.Itoa(limit)}}
		if before > 0 {
			q.Set("marker", strconv.FormatUint(before, 10))
		}
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		res, err := adminRequestAs(ctx, cfg, env, tailAgent, http.MethodGet, adminPrefixPath+"/audit?"+q.Encode(), "")
		if err != nil {
			return nil, false, fmt.Errorf("audit tail: %w", err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(io.LimitReader(res.Body, 64<<20))
		if err != nil {
			return nil, false, fmt.Errorf("audit tail: reading the response: %w", err)
		}
		if res.StatusCode != http.StatusOK {
			return nil, false, apiError(res.StatusCode, body, res.Header.Get(apierr.HintHeader),
				fmt.Errorf("audit tail: the WeiStack on port %d answered %s", cfg.Port, res.Status))
		}
		var out struct {
			Events     []audit.Event `json:"events"`
			NextMarker string        `json:"next_marker"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			return nil, false, fmt.Errorf("audit tail: decoding the response: %w", err)
		}
		return out.Events, out.NextMarker != "", nil
	}
}
