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
		fmt.Fprintln(&buf, "Usage: weistack doctor [-url URL] [-output text|json] [-require checked|separated]")
		fs.PrintDefaults()
	}
	fs.StringVar(&serverURL, "url", "", "WeiStack server URL (default: loopback health endpoint from the service marker or port 8780)")
	fs.StringVar(&output, "output", defaultServiceOutput(env), "command output format: text or json")
	fs.StringVar(&requireLvl, "require", "", "exit 1 unless this isolation level is met: checked or separated")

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
	case doctor.RequireNone, doctor.RequireChecked, doctor.RequireSeparated:
	default:
		return usageError(fmt.Errorf("-require %q must be checked or separated", requireLvl))
	}

	if strings.TrimSpace(serverURL) != "" {
		if _, err := doctor.HealthURL(serverURL); err != nil {
			return usageError(err)
		}
	}

	opts := doctor.Options{
		URL: serverURL,
	}
	if env.doctor != nil {
		opts.System = env.doctor.system
		opts.HTTPClient = env.doctor.client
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
		if req == doctor.RequireSeparated && !doctor.RoutesComplete && report.Reachable && report.Note != doctor.WindowsNote {
			return &exitError{
				kind: "doctor",
				code: exitInternal,
				err:  errors.New(doctor.RoutesIncompleteReason),
			}
		}
		return &exitError{
			kind:     "doctor",
			code:     exitInternal,
			reported: true,
			err:      errors.New("doctor check did not meet requirement"),
		}
	}
	return nil
}
