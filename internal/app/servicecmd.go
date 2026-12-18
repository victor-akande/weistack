package app

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/service"
	"github.com/victor-akande/weistack/internal/version"
)

// newServiceSystem, runServiceInstall, and runServiceUninstall wire the service
// package into CLI subcommands. Tests override them to inject a fake OS without
// touching the host.
var (
	newServiceSystem    = service.RealSystem
	runServiceInstall   = service.Install
	runServiceUninstall = service.Uninstall
)

func serviceError(err error) error {
	if err == nil {
		return nil
	}
	var se *service.Error
	if errors.As(err, &se) {
		switch se.Kind {
		case service.KindUsage:
			return &exitError{kind: "usage", code: exitUsage, hint: se.Hint, err: se}
		case service.KindUnreachable:
			return &exitError{kind: "unreachable", code: exitUnreachable, hint: se.Hint, err: se}
		case service.KindData:
			return &exitError{kind: "data", code: exitData, hint: se.Hint, err: se}
		default:
			return &exitError{kind: "internal", code: exitInternal, hint: se.Hint, err: se}
		}
	}
	return &exitError{kind: "internal", code: exitInternal, err: err}
}

func defaultServiceOutput(env Env) string {
	if env.Getenv != nil {
		if v := strings.TrimSpace(env.Getenv(config.EnvPrefix + "OUTPUT")); v != "" {
			return v
		}
	}
	return config.DefaultOutput
}

func validateServiceOutput(out string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(out))
	switch norm {
	case config.OutputText, config.OutputJSON:
		return norm, nil
	default:
		return "", usageError(fmt.Errorf("output format %q must be text or json", out))
	}
}

func serviceCommand(ctx context.Context, env Env) error {
	if len(env.Args) < 2 {
		return usageError(errors.New("usage: weistack service install|uninstall [flags]"))
	}
	switch env.Args[1] {
	case "-h", "--help", "help":
		if env.Stderr != nil {
			_, _ = io.WriteString(env.Stderr,
				"Requires root (run: sudo weistack service install or sudo weistack service uninstall); use -print to preview without root.\n"+
					"Install creates a dedicated service user (weistack on Linux, _weistack on macOS) and its 0700 state directory,\n"+
					"writes the systemd units or launchd plist and /etc/weistack/service.json, then starts and verifies the service.\n\n"+
					"Usage:\n"+
					"  sudo weistack service install [-force] [-print] [-output text|json] [-- SERVER FLAGS]\n"+
					"  sudo weistack service uninstall [-purge -yes [-purge-unread-ok]] [-print] [-output text|json]\n",
			)
		}
		return nil
	case "install":
		return serviceInstallCommand(ctx, env)
	case "uninstall":
		return serviceUninstallCommand(ctx, env)
	default:
		return usageError(fmt.Errorf("unknown service subcommand %q (expected install or uninstall)", env.Args[1]))
	}
}

func splitDoubleDash(args []string) (before, after []string) {
	for i, a := range args {
		if a == "--" {
			return args[:i], args[i+1:]
		}
	}
	return args, nil
}

func serviceInstallCommand(ctx context.Context, env Env) error {
	cmdArgs, serverFlags := splitDoubleDash(env.Args[2:])

	var (
		buf       bytes.Buffer
		force     bool
		printOnly bool
		output    string
	)
	fs := flag.NewFlagSet("weistack service install", flag.ContinueOnError)
	fs.SetOutput(&buf)
	fs.Usage = func() {
		fmt.Fprintln(&buf, "Requires root (run: sudo weistack service install [-- SERVER FLAGS]); use -print to preview without root.")
		fmt.Fprintln(&buf, "Creates a dedicated service user (weistack on Linux, _weistack on macOS) and its 0700 state directory,")
		fmt.Fprintln(&buf, "writes the systemd units or launchd plist and /etc/weistack/service.json, then starts and verifies the service.")
		fmt.Fprintln(&buf)
		fmt.Fprintln(&buf, "Usage: sudo weistack service install [-force] [-print] [-output text|json] [-- SERVER FLAGS]")
		fs.PrintDefaults()
	}
	fs.BoolVar(&force, "force", false, "back up and replace an unmanaged unit or plist")
	fs.BoolVar(&printOnly, "print", false, "print planned files, commands, and checks without making changes")
	fs.StringVar(&output, "output", defaultServiceOutput(env), "command output format: text or json")

	if err := fs.Parse(cmdArgs); err != nil {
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
		return usageError(fmt.Errorf("unexpected argument %q (pass server flags after --)", fs.Arg(0)))
	}
	outFmt, err := validateServiceOutput(output)
	if err != nil {
		return err
	}

	res, plan, err := runServiceInstall(ctx, newServiceSystem(), service.InstallOptions{
		Force:       force,
		Print:       printOnly,
		ServerFlags: serverFlags,
	})
	if err != nil {
		return serviceError(err)
	}

	if printOnly {
		if outFmt == config.OutputJSON {
			return writeJSON(env.Stdout, plan)
		}
		if env.Stdout == nil {
			return nil
		}
		_, err = io.WriteString(env.Stdout, service.FormatPrintText(plan))
		return err
	}

	if outFmt == config.OutputJSON {
		return writeJSON(env.Stdout, res)
	}
	if env.Stdout != nil {
		if _, err = io.WriteString(env.Stdout, service.FormatInstallText(res)); err != nil {
			return err
		}
	}
	showStartupBanner(ctx, env, outFmt, bannerSpec{
		Version:    version.Version,
		StatusLine: serviceInstallBannerStatus(res),
	}, false)
	return nil
}

func serviceUninstallCommand(ctx context.Context, env Env) error {
	var (
		buf           bytes.Buffer
		purge         bool
		yes           bool
		purgeUnreadOK bool
		printOnly     bool
		output        string
	)
	fs := flag.NewFlagSet("weistack service uninstall", flag.ContinueOnError)
	fs.SetOutput(&buf)
	fs.BoolVar(&purge, "purge", false, "also remove state directory, log directory, service user, and marker (requires -yes)")
	fs.BoolVar(&yes, "yes", false, "confirm destructive removal with -purge")
	fs.BoolVar(&purgeUnreadOK, "purge-unread-ok", false, "proceed with -purge even when directories are unreadable or network filesystems are unscanned")
	fs.BoolVar(&printOnly, "print", false, "print planned removals, commands, and checks without making changes")
	fs.StringVar(&output, "output", defaultServiceOutput(env), "command output format: text or json")

	if err := fs.Parse(env.Args[2:]); err != nil {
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
	outFmt, err := validateServiceOutput(output)
	if err != nil {
		return err
	}

	res, plan, err := runServiceUninstall(ctx, newServiceSystem(), service.UninstallOptions{
		Purge:         purge,
		Yes:           yes,
		PurgeUnreadOK: purgeUnreadOK,
		Print:         printOnly,
	})
	if err != nil {
		return serviceError(err)
	}

	if printOnly {
		if outFmt == config.OutputJSON {
			return writeJSON(env.Stdout, plan)
		}
		if env.Stdout == nil {
			return nil
		}
		_, err = io.WriteString(env.Stdout, service.FormatPrintText(plan))
		return err
	}

	if outFmt == config.OutputJSON {
		return writeJSON(env.Stdout, res)
	}
	if env.Stdout != nil {
		if _, err = io.WriteString(env.Stdout, service.FormatUninstallText(res)); err != nil {
			return err
		}
	}
	showStartupBanner(ctx, env, outFmt, bannerSpec{
		Version:    version.Version,
		StatusLine: serviceUninstallBannerStatus(purge),
	}, false)
	return nil
}
