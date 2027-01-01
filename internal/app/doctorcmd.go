package app

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"strings"

	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/doctor"
)

type doctorHooks struct {
	system doctor.System
	client *http.Client
}

func doctorCommand(ctx context.Context, env Env) error {
	var (
		buf        bytes.Buffer
		serverURL  string
		output     string
		requireLvl string
	)
	fs := flag.NewFlagSet("weistack doctor", flag.ContinueOnError)
	fs.SetOutput(&buf)
	fs.Usage = func() {
		fmt.Fprintln(&buf, "Check whether a running WeiStack instance is isolated from the invoking OS user.")
		fmt.Fprintln(&buf, "Never requires root and never switches users; run as each agent's OS user (for example: sudo -u agentuser weistack doctor).")
		fmt.Fprintln(&buf)
		fmt.Fprintln(&buf, "Usage: weistack doctor [-url URL] [-output text|json] [-require checked|separated|isolated]")
		fs.PrintDefaults()
	}
	fs.StringVar(&serverURL, "url", "", "WeiStack server URL (default: loopback health endpoint from the service marker or port 8780)")
	fs.StringVar(&output, "output", defaultServiceOutput(env), "command output format: text or json")
	fs.StringVar(&requireLvl, "require", "", "exit 1 unless this isolation level is met: checked, separated or isolated")

	if err := fs.Parse(env.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if env.Stderr != nil {
				_, _ = env.Stderr.Write(buf.Bytes())
			}
			return nil
		}
		if detectOutputMode(env.Args, env.Getenv) != config.OutputJSON && env.Stderr != nil {
			_, _ = env.Stderr.Write(buf.Bytes())
		}
		return usageError(err)
	}
	if fs.NArg() > 0 {
		return usageError(fmt.Errorf("unexpected argument %q", fs.Arg(0)))
	}

	outMode, err := validateServiceOutput(output)
	if err != nil {
		return err
	}

	req := strings.ToLower(strings.TrimSpace(requireLvl))
	switch req {
	case doctor.RequireNone, doctor.RequireChecked, doctor.RequireSeparated, doctor.RequireIsolated:
	default:
		return usageError(fmt.Errorf("-require %q must be checked, separated or isolated", requireLvl))
	}

	if serverURL != "" {
		if _, err := doctor.HealthURL(serverURL); err != nil {
			return usageError(err)
		}
	}

	opts := doctor.Options{
		URL:      serverURL,
		Isolated: req == doctor.RequireIsolated,
	}
	if env.doctor != nil {
		opts.System = env.doctor.system
		opts.HTTPClient = env.doctor.client
	}

	// The checks walk the system's executables and ask the package
	// manager about set-ID files, which can take a while: say so on a
	// terminal, so a quiet wait does not look like a hang.
	// JSON output never gets it, even on a terminal, so a combined
	// stream (2>&1) stays JSON (C-051-3).
	if outMode != config.OutputJSON && env.Stderr != nil && env.isTerminal(env.Stderr) {
		fmt.Fprintln(env.Stderr, "weistack doctor: checking direct access and 9 privilege routes; this can take a minute...")
	}
	report := doctor.Run(ctx, opts)
	if outMode == config.OutputJSON {
		if err := report.FormatJSON(env.Stdout); err != nil {
			return err
		}
	} else {
		if err := report.FormatText(env.Stdout); err != nil {
			return err
		}
	}

	if !report.Meets(req) {
		return &exitError{
			kind:     "doctor",
			code:     exitInternal,
			reported: true,
			err:      errors.New("doctor check did not meet requirement"),
		}
	}
	return nil
}
