package app

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"

	"github.com/victor-akande/weistack/internal/core/authority"
	"github.com/victor-akande/weistack/internal/core/config"
)

const approvalsUsage = "usage: weistack approvals init [-reset] [flags]"

// approvalsCommand manages the approval rules on this machine: it changes
// files and never asks a server.
func approvalsCommand(_ context.Context, env Env) error {
	args := env.Args[1:]
	if len(args) == 0 {
		return usageError(errors.New(approvalsUsage))
	}
	switch args[0] {
	case "init":
		return approvalsInit(env, args[1:])
	case "check":
		// It only proves that this binary knows approvals, for a service
		// manager to ask before it starts the server. The server itself
		// decides about the record, so nothing is read here, and no
		// setting can make it fail.
		if len(args) > 1 {
			return usageError(fmt.Errorf("weistack approvals check takes no arguments; unexpected argument %q", args[1]))
		}
		return nil
	case "-h", "-help", "--help":
		if env.Stderr != nil {
			fmt.Fprintln(env.Stderr, approvalsUsage)
		}
		return nil
	default:
		return usageError(fmt.Errorf("%s; unexpected argument %q", approvalsUsage, args[0]))
	}
}

// approvalsInit makes the approvals record, or with -reset a new one
// without rules, once a person has typed yes.
func approvalsInit(env Env, args []string) error {
	reset, args, err := extractResetFlag(args)
	if err != nil {
		return usageError(err)
	}
	cfg, rest, help, err := loadConfigArgs(args, env)
	if help {
		return nil
	}
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return usageError(fmt.Errorf("%s; unexpected argument %q", approvalsUsage, rest[0]))
	}
	jsonOut := cfg.Output == config.OutputJSON
	out := env.Stdout
	if jsonOut {
		out = env.Stderr // stdout is for programs
	}
	if out == nil {
		out = io.Discard
	}
	o := authority.Options{TLSDir: tlsDir(cfg)}
	if env.Stderr != nil {
		o.Log = slog.New(slog.NewTextHandler(env.Stderr, nil))
	}
	if reset {
		fmt.Fprintln(out, "This removes every approval rule. Calls will not wait for a person until you apply rules again.")
		fmt.Fprintln(out, "Type yes to go on:")
		if !saidYes(env.stdinReader()) {
			unchanged := errors.New("Nothing was changed.") //nolint:staticcheck,revive // what the person reads
			if jsonOut {
				return unchanged
			}
			fmt.Fprintln(out, unchanged)
			return &exitError{kind: "internal", code: exitInternal, reported: true, err: unchanged}
		}
		_, err = authority.Reset(o)
	} else {
		err = authority.Init(o)
	}
	if err != nil {
		return dataError(err)
	}
	fmt.Fprintln(out, "The approvals record is ready.")
	return nil
}

// saidYes reads one line and reports whether it is yes, and nothing else.
func saidYes(r io.Reader) bool {
	line, err := bufio.NewReader(io.LimitReader(r, 1<<10)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false
	}
	return strings.TrimRight(line, "\r\n") == "yes"
}

// extractResetFlag takes -reset out of args: it belongs to this command,
// and not to the server's flags.
func extractResetFlag(args []string) (reset bool, rest []string, err error) {
	for i, a := range args {
		if a == "--" {
			return reset, append(rest, args[i:]...), nil
		}
		name, value, hasValue := strings.Cut(a, "=")
		if name != "-reset" && name != "--reset" {
			rest = append(rest, a)
			continue
		}
		reset = true
		if hasValue {
			if reset, err = strconv.ParseBool(value); err != nil {
				return false, nil, fmt.Errorf("invalid value %q for -reset", value)
			}
		}
	}
	return reset, rest, nil
}
