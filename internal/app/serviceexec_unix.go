//go:build unix

package app

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/victor-akande/weistack/internal/core/authority"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/hostpattern"
	"github.com/victor-akande/weistack/internal/service"
	"github.com/victor-akande/weistack/internal/tlsca"
)

const (
	serviceProofTimeout = 30 * time.Second
	darwinJobTarget     = "system/" + service.DarwinLabel
)

var (
	serviceStampRE = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z$`)

	// Injectable OS hooks for tests.
	serviceGetUID           = os.Getuid
	serviceNoDump           = noDump
	serviceCheckDroppedRoot = checkDroppedRoot
	serviceSetUmask         = func(mask int) { syscall.Umask(mask) }
	serviceIsTerminal       = isTerminal
	serviceRunChild         = runServiceChildExec
	serviceLookApprovals    = lookServiceApprovals
)

type serviceRuntime struct {
	marker service.Marker
	step   string
	stamp  string
	now    func() time.Time

	mu          sync.Mutex
	client      *http.Client
	baseURL     string
	endpointURL string
}

func (e Env) inService() bool {
	return e.service != nil
}

// onSystemd reports whether this process runs for the installed Linux service.
func (e Env) onSystemd() bool {
	return e.service != nil && e.service.marker.Platform == service.PlatformSystemd
}

func (e Env) serviceStep() (step, stamp string, ok bool) {
	if e.service == nil || e.service.step == "" {
		return "", "", false
	}
	return e.service.step, e.service.stamp, true
}

func (e Env) serviceStateDir() string {
	if e.service == nil {
		return ""
	}
	return e.service.marker.StateDir
}

func (e Env) serviceNow() time.Time {
	if e.service != nil && e.service.now != nil {
		return e.service.now()
	}
	return time.Now()
}

func (e Env) httpTarget(cfg config.Config) (client *http.Client, baseURL, endpointURL string, err error) {
	if e.service == nil {
		u := "http://" + net.JoinHostPort(clientHost(cfg), strconv.Itoa(cfg.Port))
		return http.DefaultClient, u, u, nil
	}
	return e.service.httpTarget()
}

type serviceConnectedKey struct{}

type serviceRoundTripper struct {
	base http.RoundTripper
	port int
}

func (t *serviceRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	connected := &atomic.Bool{}
	r := req.WithContext(context.WithValue(req.Context(), serviceConnectedKey{}, connected))
	resp, err := t.base.RoundTrip(r)
	if err != nil {
		if connected.Load() && !errors.Is(req.Context().Err(), context.Canceled) {
			return nil, dataError(fmt.Errorf(
				"the process on 127.0.0.1:%d is not WeiStack holding its CA key: another process may hold the port (see: sudo lsof -nP -iTCP:%d -sTCP:LISTEN): %w",
				t.port, t.port, err,
			))
		}
		return nil, err
	}
	return resp, nil
}

func (rt *serviceRuntime) httpTarget() (*http.Client, string, string, error) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.client != nil {
		return rt.client, rt.baseURL, rt.endpointURL, nil
	}

	caPath := filepath.Join(rt.marker.StateDir, "tls", tlsca.CertFile)
	caPEM, err := os.ReadFile(caPath) //nolint:gosec // trusted path from verified marker
	if err != nil {
		return nil, "", "", dataError(fmt.Errorf("reading service CA %s: %w", caPath, err))
	}
	bypass, err := compileServiceBypass(rt.marker.ProxyBypass)
	if err != nil {
		return nil, "", "", err
	}
	host, err := service.ProofHost(caPEM, rt.marker.ProxyDomains, bypass)
	if err != nil {
		return nil, "", "", serviceError(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, "", "", dataError(fmt.Errorf("parsing service CA %s: invalid PEM", caPath))
	}

	proxyAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(rt.marker.Port))
	proxyURL := &url.URL{Scheme: "http", Host: proxyAddr}
	var dialer net.Dialer
	tr := &http.Transport{
		Proxy: http.ProxyURL(proxyURL),
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, dialErr := dialer.DialContext(ctx, network, addr)
			if dialErr == nil {
				if flag, ok := ctx.Value(serviceConnectedKey{}).(*atomic.Bool); ok && flag != nil {
					flag.Store(true)
				}
			}
			return conn, dialErr
		},
		TLSClientConfig: &tls.Config{
			RootCAs:    pool,
			MinVersion: tls.VersionTLS12,
		},
		DisableKeepAlives: true,
		ForceAttemptHTTP2: false,
	}

	rt.client = &http.Client{
		Transport: &serviceRoundTripper{
			base: tr,
			port: rt.marker.Port,
		},
	}
	rt.baseURL = "https://" + host
	rt.endpointURL = "http://" + proxyAddr
	return rt.client, rt.baseURL, rt.endpointURL, nil
}

func compileServiceBypass(patterns []string) ([]*hostpattern.Pattern, error) {
	out := make([]*hostpattern.Pattern, 0, len(patterns))
	for _, p := range patterns {
		c, err := hostpattern.Compile(p)
		if err != nil {
			return nil, dataError(fmt.Errorf("compiling proxy bypass pattern %q: %w", p, err))
		}
		out = append(out, c)
	}
	return out, nil
}

type parsedServiceArgs struct {
	cmd         string
	subcmd      string
	isCARotate  bool
	wantLAN     bool
	outputMode  string
	outFile     string
	reviewStamp string
	needsStdin  bool
	step        string
	stamp       string
	cleanedArgs []string // operator args without -service, -out, -review, and -service-step
}

var serverFlagSetOnce sync.Once
var serverFlagSet map[string]bool

func isServerFlag(name string) bool {
	serverFlagSetOnce.Do(func() {
		names := config.FlagNames()
		serverFlagSet = make(map[string]bool, len(names))
		for _, n := range names {
			serverFlagSet[n] = true
		}
	})
	return serverFlagSet[name]
}

const serviceSupportedMsg = "-service applies to ca, credentials, admin, approve, approvals, backup, restore, audit, agent and obs"

// serviceSudoUser is who ran sudo. Variable for tests.
var serviceSudoUser = func() string { return os.Getenv("SUDO_USER") }

func parseServiceArgs(stripped []string, isChild bool, m service.Marker) (parsedServiceArgs, error) {
	if len(stripped) == 0 {
		return parsedServiceArgs{}, usageError(errors.New(serviceSupportedMsg))
	}
	cmd := stripped[0]
	switch cmd {
	case "ca", "credentials", "admin", "approve", "approvals", "backup", "restore", "audit", "agent", "obs":
	default:
		return parsedServiceArgs{}, usageError(errors.New(serviceSupportedMsg))
	}

	res := parsedServiceArgs{
		cmd:         cmd,
		outputMode:  config.DefaultOutput,
		cleanedArgs: make([]string, 0, len(stripped)),
	}
	res.cleanedArgs = append(res.cleanedArgs, cmd)

	var (
		positionals []string
		afterDash   bool
		hasDeny     bool
		hasReset    bool
		hasApprover bool
	)

	// Command-specific flags that take a separate value argument when no '=' is present.
	takesValue := func(name string) bool {
		switch name {
		case "output", "service-step", "agents-dir", "out":
			return true
		}
		switch cmd {
		case "agent":
			switch name {
			case "policy", "policy-file", "ttl", "reason":
				return true
			}
		case "approvals":
			switch name {
			case "f", "baseline", "approver":
				return true
			}
		case "audit":
			if name == "n" {
				return true
			}
		case "restore":
			if name == "review" {
				return true
			}
		}
		return false
	}

	// Scan arguments after cmd.
	rest := stripped[1:]
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		if afterDash {
			res.cleanedArgs = append(res.cleanedArgs, a)
			continue
		}
		if a == "--" {
			afterDash = true
			res.cleanedArgs = append(res.cleanedArgs, a)
			continue
		}
		if a == "-" || !strings.HasPrefix(a, "-") {
			positionals = append(positionals, a)
			res.cleanedArgs = append(res.cleanedArgs, a)
			continue
		}

		trimmed := strings.TrimLeft(a, "-")
		name, value, hasValue := strings.Cut(trimmed, "=")

		// 1. Internal -service-step check.
		if name == "service-step" {
			if !isChild {
				return parsedServiceArgs{}, usageError(errors.New("-service-step is internal and cannot be passed by the operator"))
			}
			if cmd != "restore" {
				return parsedServiceArgs{}, usageError(errors.New("-service-step is only valid for restore"))
			}
			if !hasValue {
				if i+1 >= len(rest) {
					return parsedServiceArgs{}, usageError(errors.New("flag needs an argument: -service-step"))
				}
				i++
				value = rest[i]
			}
			step, stamp, ok := parseServiceStepValue(value)
			if !ok {
				return parsedServiceArgs{}, usageError(fmt.Errorf("invalid -service-step %q", value))
			}
			res.step = step
			res.stamp = stamp
			continue
		}

		// 2. -agents-dir is always refused under -service.
		if name == "agents-dir" {
			return parsedServiceArgs{}, usageError(errors.New("-agents-dir cannot be used with -service"))
		}

		// 2a. -out FILE is opened by the parent for backup and agent create, and never passed to the child.
		if name == "out" {
			if isChild {
				return parsedServiceArgs{}, usageError(errors.New("-out cannot be passed to the service child"))
			}
			if cmd != "backup" && cmd != "agent" {
				return parsedServiceArgs{}, usageError(errors.New("-out applies only to backup and agent create"))
			}
			val := value
			if !hasValue {
				if i+1 >= len(rest) {
					return parsedServiceArgs{}, usageError(errors.New("flag needs an argument: -out"))
				}
				i++
				val = rest[i]
			}
			if val == "" || val == "-" {
				return parsedServiceArgs{}, usageError(errors.New("-out requires a file path"))
			}
			res.outFile = val
			continue
		}

		// 2b. -review STAMP runs the deferred post-restore review for STAMP.
		if cmd == "restore" && name == "review" {
			if isChild {
				return parsedServiceArgs{}, usageError(errors.New("-review cannot be passed to the service child"))
			}
			val := value
			if !hasValue {
				if i+1 >= len(rest) {
					return parsedServiceArgs{}, usageError(errors.New("flag needs an argument: -review"))
				}
				i++
				val = rest[i]
			}
			if !validRestoreStamp(val) {
				return parsedServiceArgs{}, usageError(fmt.Errorf("invalid -review stamp %q", val))
			}
			res.reviewStamp = val
			continue
		}

		// 3. -policy-file must be - under -service.
		if cmd == "agent" && name == "policy-file" {
			val := value
			if !hasValue {
				if i+1 >= len(rest) {
					return parsedServiceArgs{}, usageError(errors.New("flag needs an argument: -policy-file"))
				}
				i++
				val = rest[i]
			}
			if val != "-" {
				return parsedServiceArgs{}, usageError(errors.New("-policy-file must be - under -service"))
			}
			res.needsStdin = true
			if hasValue {
				res.cleanedArgs = append(res.cleanedArgs, a)
			} else {
				res.cleanedArgs = append(res.cleanedArgs, a, val)
			}
			continue
		}

		// 4. Server flags check.
		if isServerFlag(name) {
			switch name {
			case "output":
				val := value
				if !hasValue {
					if i+1 >= len(rest) {
						return parsedServiceArgs{}, usageError(errors.New("flag needs an argument: -output"))
					}
					i++
					val = rest[i]
				}
				res.outputMode = strings.ToLower(strings.TrimSpace(val))
				if hasValue {
					res.cleanedArgs = append(res.cleanedArgs, a)
				} else {
					res.cleanedArgs = append(res.cleanedArgs, a, val)
				}
				continue
			case "lan":
				if cmd == "ca" {
					want := true
					if hasValue {
						b, err := strconv.ParseBool(value)
						if err != nil {
							return parsedServiceArgs{}, usageError(fmt.Errorf("invalid value %q for -lan", value))
						}
						want = b
					}
					res.wantLAN = want
					res.cleanedArgs = append(res.cleanedArgs, a)
					continue
				}
				return parsedServiceArgs{}, usageError(fmt.Errorf("-service takes its configuration from %s; drop -%s", service.MarkerPath, name))
			default:
				return parsedServiceArgs{}, usageError(fmt.Errorf("-service takes its configuration from %s; drop -%s", service.MarkerPath, name))
			}
		}

		// Track -deny for approve and -reset for approvals init so parent
		// knows whether stdin must be forwarded to the service child.
		if cmd == "approve" && name == "deny" {
			on := true
			if hasValue {
				b, err := strconv.ParseBool(value)
				if err != nil {
					return parsedServiceArgs{}, usageError(fmt.Errorf("invalid value %q for -deny", value))
				}
				on = b
			}
			hasDeny = on
		}
		if cmd == "approvals" && name == "reset" {
			on := true
			if hasValue {
				b, err := strconv.ParseBool(value)
				if err != nil {
					return parsedServiceArgs{}, usageError(fmt.Errorf("invalid value %q for -reset", value))
				}
				on = b
			}
			hasReset = on
		}

		hasApprover = hasApprover || cmd == "approvals" && name == "approver"

		// Other command-specific flags.
		res.cleanedArgs = append(res.cleanedArgs, a)
		if !hasValue && takesValue(name) && i+1 < len(rest) {
			i++
			res.cleanedArgs = append(res.cleanedArgs, rest[i])
		}
	}

	switch cmd {
	case "ca":
		if len(positionals) > 0 && positionals[0] == "rotate" {
			res.isCARotate = true
			res.subcmd = "rotate"
			if res.wantLAN {
				return parsedServiceArgs{}, usageError(fmt.Errorf("-service takes its configuration from %s; drop -lan", service.MarkerPath))
			}
		} else if res.wantLAN && !m.LAN {
			return parsedServiceArgs{}, usageError(errors.New("this service runs without -lan, so it has no LAN CA"))
		}
	case "audit":
		if len(positionals) == 0 || (positionals[0] != "verify" && positionals[0] != "tail") {
			return parsedServiceArgs{}, usageError(errors.New("-service applies to audit verify and audit tail"))
		}
		res.subcmd = positionals[0]
	case "agent":
		if len(positionals) == 0 {
			return parsedServiceArgs{}, usageError(errors.New("-service applies to agent create, list, suspend, resume and revoke"))
		}
		switch positionals[0] {
		case "create", "list", "suspend", "resume", "revoke":
			res.subcmd = positionals[0]
		default:
			return parsedServiceArgs{}, usageError(errors.New("-service applies to agent create, list, suspend, resume and revoke"))
		}
		if res.outFile != "" && res.subcmd != "create" {
			return parsedServiceArgs{}, usageError(errors.New("-out applies only to backup and agent create"))
		}
		if res.subcmd == "create" && res.outputMode == config.OutputJSON {
			return parsedServiceArgs{}, usageError(errors.New("agent create -service cannot be used with -output json: stdout carries the agent file"))
		}
	case "approve":
		res.needsStdin = !hasDeny
	case "approvals":
		if len(positionals) == 0 {
			return parsedServiceArgs{}, usageError(errors.New("-service applies to approvals init, status, enroll, list, revoke, recover, rules apply and rules show"))
		}
		switch positionals[0] {
		case "init":
			res.subcmd = "init"
			res.needsStdin = hasReset
		case "status", "list", "revoke":
			res.subcmd = positionals[0]
		case "enroll", "recover":
			res.subcmd = positionals[0]
			if !hasApprover {
				// The child runs as the service's user, who is never the approver.
				who := serviceSudoUser()
				if !isChild && (who == "" || who == "root") {
					return parsedServiceArgs{}, usageError(errors.New("name the user who will approve with -approver USER"))
				}
				if !isChild {
					res.cleanedArgs = insertBeforeDoubleDash(res.cleanedArgs, "-approver="+who)
				}
			}
		case "rules":
			if len(positionals) < 2 {
				return parsedServiceArgs{}, usageError(errors.New("-service applies to approvals rules apply and rules show"))
			}
			switch positionals[1] {
			case "show":
				res.subcmd = "rules show"
			case "apply":
				res.subcmd = "rules apply"
				if len(positionals) != 3 || positionals[2] != "-" {
					return parsedServiceArgs{}, usageError(errors.New("approvals rules apply -service requires - as FILE (read the rules from stdin)"))
				}
				res.needsStdin = true
			default:
				return parsedServiceArgs{}, usageError(errors.New("-service applies to approvals rules apply and rules show"))
			}
		default:
			return parsedServiceArgs{}, usageError(errors.New("-service applies to approvals init, status, enroll, list, revoke, recover, rules apply and rules show"))
		}
	case "backup":
		if res.outFile != "" {
			if len(positionals) > 1 || (len(positionals) == 1 && positionals[0] != "-") {
				return parsedServiceArgs{}, usageError(errors.New("backup -service: give either - or -out FILE, not a file argument"))
			}
			if len(positionals) == 0 {
				res.cleanedArgs = insertBeforeDoubleDash(res.cleanedArgs, "-")
			}
		} else if len(positionals) != 1 || positionals[0] != "-" {
			return parsedServiceArgs{}, usageError(errors.New("backup -service requires - as FILE (or -out FILE)"))
		}
	case "restore":
		switch {
		case res.reviewStamp != "":
			if len(positionals) > 0 {
				return parsedServiceArgs{}, usageError(fmt.Errorf("restore -service -review takes no FILE argument (got %q)", positionals[0]))
			}
		case isChild && res.step == "review":
			if len(positionals) > 1 || (len(positionals) == 1 && positionals[0] != "-") {
				return parsedServiceArgs{}, usageError(errors.New("restore -service requires - as FILE (read the archive from stdin)"))
			}
		case len(positionals) != 1 || positionals[0] != "-":
			return parsedServiceArgs{}, usageError(errors.New("restore -service requires - as FILE (read the archive from stdin)"))
		}
	}

	return res, nil
}

func parseServiceStepValue(val string) (step, stamp string, ok bool) {
	step, stamp, found := strings.Cut(val, ":")
	if !found {
		return "", "", false
	}
	switch step {
	case "unpack", "swap", "review":
	default:
		return "", "", false
	}
	if !serviceStampRE.MatchString(stamp) {
		return "", "", false
	}
	if _, err := time.Parse("20060102T150405Z", stamp); err != nil {
		return "", "", false
	}
	return step, stamp, true
}

func verifyServiceBinary(sys *service.System, m service.Marker) error {
	exe, err := sys.Executable()
	if err != nil {
		return dataError(fmt.Errorf("cannot locate running binary: %w", err))
	}
	resolved, err := sys.EvalSymlinks(exe)
	if err != nil {
		return dataError(fmt.Errorf("resolving binary %s: %w", exe, err))
	}
	if resolved != m.Binary {
		return dataError(fmt.Errorf("this weistack is not the service's binary: run %s instead", m.Binary))
	}
	data, err := sys.ReadFile(resolved)
	if err != nil {
		return dataError(fmt.Errorf("reading binary %s: %w", resolved, err))
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != m.BinarySHA256 {
		return dataError(fmt.Errorf("the binary changed since install: run sudo %s service install to upgrade", m.Binary))
	}
	return nil
}

func validateServiceMarker(m service.Marker) error {
	if m.Platform != service.PlatformSystemd && m.Platform != service.PlatformLaunchd {
		return dataError(fmt.Errorf("the service marker %s cannot be trusted: unsupported platform %q", service.MarkerPath, m.Platform))
	}
	if m.UID == 0 {
		return dataError(fmt.Errorf("the service marker %s cannot be trusted: service uid must not be 0", service.MarkerPath))
	}
	if m.StateDir == "" || m.Binary == "" || m.BinarySHA256 == "" || m.Port <= 0 {
		return dataError(fmt.Errorf("the service marker %s cannot be trusted: incomplete marker", service.MarkerPath))
	}
	return nil
}

func runServiceMode(ctx context.Context, env Env, stripped []string) error {
	// Check supported command before reading marker so obvious usage mistakes
	// like "weistack version -service" give exit 2 immediately.
	if len(stripped) == 0 {
		return usageError(errors.New(serviceSupportedMsg))
	}
	switch stripped[0] {
	case "ca", "credentials", "admin", "approve", "approvals", "backup", "restore", "audit", "agent", "obs":
	default:
		return usageError(errors.New(serviceSupportedMsg))
	}

	sys := newServiceSystem()
	m, err := sys.ReadMarker(service.MarkerPath)
	if err != nil {
		return serviceError(err)
	}
	if err := validateServiceMarker(m); err != nil {
		return err
	}

	uid := serviceGetUID()
	isParent := uid == int(sys.RootUID)
	isChild := !isParent && uid >= 0 && uint64(uid) == uint64(m.UID)
	if !isParent && !isChild {
		return dataError(fmt.Errorf("-service needs root: sudo %s %s", m.Binary, strings.Join(env.Args, " ")))
	}

	if err := verifyServiceBinary(sys, m); err != nil {
		return err
	}

	parsed, err := parseServiceArgs(stripped, isChild, m)
	if err != nil {
		return err
	}

	if isParent {
		return runServiceParent(ctx, sys, env, m, parsed)
	}
	return runServiceChild(ctx, sys, env, m, parsed)
}

func openExclusiveOutFile(path string) (*os.File, error) {
	if path == "" || path == "-" {
		return nil, usageError(errors.New("-out requires a file path"))
	}
	fd, err := unix.Open(path, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, dataError(&os.PathError{Op: "open", Path: path, Err: err})
	}
	if fd < 0 {
		return nil, fmt.Errorf("open %s: invalid file descriptor %d", path, fd)
	}
	f := os.NewFile(uintptr(fd), path)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, dataError(fmt.Errorf("chmod %s: %w", path, err))
	}
	return f, nil
}

func runServiceParent(ctx context.Context, sys *service.System, env Env, m service.Marker, parsed parsedServiceArgs) error {
	if parsed.outFile == "" && (parsed.cmd == "backup" || (parsed.cmd == "agent" && parsed.subcmd == "create")) {
		if serviceIsTerminal(env.Stdout) {
			return usageError(fmt.Errorf("%s -service refuses to write to a terminal; redirect stdout or use -out FILE", parsed.cmd))
		}
	}

	// Build child arguments with -service included (before --).
	if parsed.cmd == "approvals" && (parsed.subcmd == "enroll" || parsed.subcmd == "recover") &&
		m.Platform == service.PlatformSystemd && !m.HasApprovalsSocket() && !asksForHelp(parsed.cleanedArgs) {
		if slices.Contains(m.ServerFlags, "-approvals="+config.ApprovalsDeny) {
			return dataError(errors.New("this service runs with -approvals=deny, so nothing can be approved: install it again without that flag first"))
		}
		// recover would remove every passkey, with no page to make a new one.
		return dataError(fmt.Errorf("this service has no port for the approval page yet: run sudo %s first, and then this command again", reinstall(m)))
	}

	baseChildArgs := insertBeforeDoubleDash(parsed.cleanedArgs, "-service")

	switch {
	case parsed.cmd == "restore":
		return runServiceRestoreParent(ctx, sys, env, m, parsed, baseChildArgs)
	case parsed.cmd == "approvals" && (parsed.subcmd == "init" || parsed.subcmd == "rules apply" || parsed.subcmd == "enroll"):
		return runServiceApprovalsParent(ctx, sys, env, m, parsed, baseChildArgs)
	case parsed.cmd == "ca" && parsed.isCARotate:
		code, err := serviceRunChild(ctx, m.Binary, baseChildArgs, m.UID, m.GID, nil, env.Stdout, env.Stderr)
		if err != nil {
			return err
		}
		if code != exitOK {
			return childExit(code)
		}
		if err := restartService(ctx, sys, m); err != nil {
			return serviceError(err)
		}
		if err := proveService(ctx, sys, m, serviceProofTimeout); err != nil {
			return serviceError(err)
		}
		return nil
	default:
		var stdin io.Reader
		if parsed.needsStdin {
			stdin = env.stdinReader()
		}
		stdout := env.Stdout
		var outFile *os.File
		if parsed.outFile != "" {
			var err error
			outFile, err = openExclusiveOutFile(parsed.outFile)
			if err != nil {
				return err
			}
			stdout = outFile
		}
		code, err := serviceRunChild(ctx, m.Binary, baseChildArgs, m.UID, m.GID, stdin, stdout, env.Stderr)
		if outFile != nil {
			if err != nil || code != exitOK {
				_ = outFile.Close()
				_ = os.Remove(parsed.outFile)
			} else if serr := errors.Join(outFile.Sync(), outFile.Close()); serr != nil {
				return dataError(fmt.Errorf("closing %s: %w", parsed.outFile, serr))
			}
		}
		if err != nil {
			return err
		}
		return childExit(code)
	}
}

// lookServiceApprovals checks whether authority/ or authority.created exists
// inside <stateDir>/tls without following any symlink that the service user
// could have planted at stateDir, tls, or either entry. With an error other
// than ENOENT nobody knows, and it counts as "in use".
func lookServiceApprovals(stateDir string) (bool, error) {
	fdState, err := unix.Open(stateDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return true, fmt.Errorf("inspecting %s: %w", stateDir, err)
	}
	defer func() { _ = unix.Close(fdState) }()

	fdTLS, err := unix.Openat(fdState, "tls", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return true, fmt.Errorf("inspecting %s: %w", filepath.Join(stateDir, "tls"), err)
	}
	defer func() { _ = unix.Close(fdTLS) }()

	for _, name := range []string{authority.DirName, authority.WitnessName, authority.PasskeyWitnessName} {
		var st unix.Stat_t
		err := unix.Fstatat(fdTLS, name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, unix.ENOENT) {
			return true, fmt.Errorf("inspecting %s: %w", filepath.Join(stateDir, "tls", name), err)
		}
	}
	return false, nil
}

// takeBackDropIn removes the drop-in that this run created, and then looks
// again, because another run may have saved rules in the meantime. A run that
// saves writes the drop-in after its save. So either that write comes after
// this removal, or the save came before this look: one of the two always
// leaves the drop-in in place. restored is true when it was this one.
func takeBackDropIn(sys *service.System, env Env, m service.Marker, removeDir bool) (restored bool, err error) {
	if _, err = sys.RemoveApprovalsDropIn(removeDir); err != nil {
		err = fmt.Errorf("could not remove %s: %w", service.LinuxApprovalsDropIn, err)
	}
	inUse, lookErr := serviceLookApprovals(m.StateDir)
	reportFailedLook(env, lookErr)
	if !inUse && !sys.HasApprovalsWitness() {
		return false, err
	}
	if _, _, _, werr := sys.WriteApprovalsDropIn(m.Binary); werr != nil {
		return false, errors.Join(err, fmt.Errorf("could not write %s: %w", service.LinuxApprovalsDropIn, werr))
	}
	return true, nil
}

func reportFailedLook(env Env, err error) {
	if err != nil && env.Stderr != nil {
		fmt.Fprintf(env.Stderr, "weistack: could not see whether approvals are in use: %v\n", err)
	}
}

func runServiceApprovalsParent(ctx context.Context, sys *service.System, env Env, m service.Marker, parsed parsedServiceArgs, baseChildArgs []string) error {
	var (
		createdDropIn bool
		dirExisted    bool
	)

	// Step 1: on Linux, write the drop-in if missing or different and reload
	// systemd without restarting the service. If either fails, restore any
	// change made in this step and stop before running the child.
	if m.Platform == service.PlatformSystemd {
		if _, err := sys.FindTool("systemctl"); err != nil {
			return serviceError(err)
		}
		change, prev, existed, err := sys.WriteApprovalsDropIn(m.Binary)
		if err != nil {
			return serviceError(err)
		}
		dirExisted = existed
		createdDropIn = change == "created"
		if err := runServiceTool(ctx, sys, "systemctl", "daemon-reload"); err != nil {
			var undoErr error
			switch change {
			case "created":
				var restored bool
				restored, undoErr = takeBackDropIn(sys, env, m, !dirExisted)
				if restored {
					undoErr = runServiceTool(ctx, sys, "systemctl", "daemon-reload")
				}
			case "updated":
				undoErr = sys.RestoreApprovalsDropIn(prev)
			}
			if undoErr != nil && env.Stderr != nil {
				fmt.Fprintf(env.Stderr, "weistack: %v\n", undoErr)
			}
			return serviceError(err)
		}
	}

	// Step 2: run the child as the service user, whatever its exit code.
	var stdin io.Reader
	if parsed.needsStdin {
		stdin = env.stdinReader()
	}
	code, childErr := serviceRunChild(ctx, m.Binary, baseChildArgs, m.UID, m.GID, stdin, env.Stdout, env.Stderr)

	// Step 3: inspect the service's TLS directory to decide whether approvals
	// are in use. The child's exit code never decides this, except when the
	// look fails: the drop-in stays in any case, since it stops no healthy
	// service, but a witness without a record would. So the witness is then
	// written only when the child says that it saved a record.
	inUse, lookErr := serviceLookApprovals(m.StateDir)
	reportFailedLook(env, lookErr)
	saved := childErr == nil && code == exitOK && !asksForHelp(baseChildArgs)
	var step3Err error
	if inUse {
		if lookErr == nil || saved {
			if _, err := sys.WriteApprovalsWitness(); err != nil {
				step3Err = fmt.Errorf("could not write %s: %w", service.ApprovalsPath, err)
			}
		}
		if m.Platform == service.PlatformSystemd {
			change, _, _, err := sys.WriteApprovalsDropIn(m.Binary)
			if err != nil {
				step3Err = errors.Join(step3Err, fmt.Errorf("could not write %s: %w", service.LinuxApprovalsDropIn, err))
			} else if change != "unchanged" {
				if err := runServiceTool(ctx, sys, "systemctl", "daemon-reload"); err != nil {
					step3Err = errors.Join(step3Err, fmt.Errorf("could not reload systemd after writing %s: %w", service.LinuxApprovalsDropIn, err))
				}
			}
		}
	} else if createdDropIn {
		_, step3Err = takeBackDropIn(sys, env, m, !dirExisted)
		if err := runServiceTool(ctx, sys, "systemctl", "daemon-reload"); err != nil {
			step3Err = errors.Join(step3Err, fmt.Errorf("could not reload systemd after removing %s: %w", service.LinuxApprovalsDropIn, err))
		}
	}

	if childErr != nil {
		if step3Err != nil && env.Stderr != nil {
			fmt.Fprintf(env.Stderr, "weistack: %v\n", step3Err)
		}
		return childErr
	}
	if step3Err != nil {
		if code == exitOK {
			return step3Err
		}
		if env.Stderr != nil {
			fmt.Fprintf(env.Stderr, "weistack: %v\n", step3Err)
		}
	}

	// Step 4: exit with the child's code.
	return childExit(code)
}

// asksForHelp reports whether the child only prints its usage, which also
// exits 0.
func asksForHelp(args []string) bool {
	return slices.ContainsFunc(args, func(a string) bool {
		return a == "-h" || a == "--h" || a == "-help" || a == "--help"
	})
}

func runServiceRestoreParent(ctx context.Context, sys *service.System, env Env, m service.Marker, parsed parsedServiceArgs, baseChildArgs []string) error {
	lock, err := acquireRestoreLock(m.StateDir, int(m.UID), int(m.GID))
	if err != nil {
		if errors.Is(err, errRestoreLockBusy) {
			return dataError(errRestoreLockBusy)
		}
		return dataError(fmt.Errorf("acquiring restore lock in %s: %w", m.StateDir, err))
	}
	defer func() { _ = lock.Release() }()

	if parsed.reviewStamp != "" {
		j, exists, err := readRestoreJournal(m.StateDir)
		if err != nil {
			return dataError(interruptedRestoreError(m.StateDir, err.Error()))
		}
		if !exists {
			return dataError(fmt.Errorf("no pending restore review for %s (no %s)", parsed.reviewStamp, filepath.Join(m.StateDir, restoreJournalFile)))
		}
		if j.Stamp != parsed.reviewStamp || j.Phase != restorePhaseStarted {
			return dataError(fmt.Errorf("restore journal %s has stamp %s phase %s, expected stamp %s phase %s",
				filepath.Join(m.StateDir, restoreJournalFile), j.Stamp, j.Phase, parsed.reviewStamp, restorePhaseStarted))
		}
		reviewArgs := insertBeforeDoubleDash(baseChildArgs, "-service-step=review:"+parsed.reviewStamp)
		reviewCode, reviewErr := serviceRunChild(ctx, m.Binary, reviewArgs, m.UID, m.GID, nil, env.Stdout, env.Stderr)
		if reviewErr != nil {
			return reviewErr
		}
		if reviewCode == exitOK {
			if err := removeRestoreJournal(m.StateDir); err != nil {
				return dataError(fmt.Errorf("removing restore journal: %w", err))
			}
		}
		return childExit(reviewCode)
	}

	// Reconcile any leftover journal before starting a new restore.
	rec, err := reconcileRestoreState(m.StateDir, int(m.UID), int(m.GID))
	if err != nil {
		return dataError(err)
	}
	if env.Stderr != nil {
		if rec.Warning != "" {
			fmt.Fprintln(env.Stderr, rec.Warning)
		}
		if rec.Hint != "" {
			fmt.Fprintln(env.Stderr, rec.Hint)
		}
	}

	now := time.Now
	if sys.Now != nil {
		now = sys.Now
	}
	stamp := now().UTC().Format("20060102T150405Z")

	// Step 2: unpack as child while the service is still running.
	unpackArgs := insertBeforeDoubleDash(baseChildArgs, "-service-step=unpack:"+stamp)
	code, err := serviceRunChild(ctx, m.Binary, unpackArgs, m.UID, m.GID, env.stdinReader(), env.Stdout, env.Stderr)
	if err != nil {
		return err
	}
	if code != exitOK {
		return childExit(code)
	}

	// Write the restore journal before stopping the service.
	if err := writeRestoreJournal(m.StateDir, restoreJournal{
		V:     restoreJournalVersion,
		Stamp: stamp,
		Phase: restorePhasePrepared,
	}, int(m.UID), int(m.GID)); err != nil {
		_ = os.RemoveAll(filepath.Join(m.StateDir, "data.restoring-"+stamp))
		return dataError(fmt.Errorf("writing restore journal: %w", err))
	}

	// Step 3: stop the service (and sockets on Linux).
	if err := stopService(ctx, sys, m); err != nil {
		return serviceError(err)
	}

	// Step 4: swap data directories as child.
	swapArgs := insertBeforeDoubleDash(baseChildArgs, "-service-step=swap:"+stamp)
	swapCode, swapErr := serviceRunChild(ctx, m.Binary, swapArgs, m.UID, m.GID, nil, env.Stdout, env.Stderr)

	var journalErr error
	if swapErr == nil && swapCode == exitOK {
		journalErr = writeRestoreJournal(m.StateDir, restoreJournal{
			V:     restoreJournalVersion,
			Stamp: stamp,
			Phase: restorePhaseSwapped,
		}, int(m.UID), int(m.GID))
	} else {
		// Reconcile before starting the service again so a failed swap leaves
		// data and the journal in a startable state while we still hold the lock.
		_, _ = reconcileRestoreState(m.StateDir, int(m.UID), int(m.GID))
	}

	// Step 5: start and prove ALWAYS, even when step 4 failed.
	startErr := startService(ctx, sys, m, env.Stderr)
	var proveErr error
	if startErr == nil {
		proveErr = proveService(ctx, sys, m, serviceProofTimeout)
	}

	if swapErr != nil {
		return swapErr
	}
	if swapCode != exitOK {
		return childExit(swapCode)
	}

	// Step 6: undo if step 4 succeeded but step 5 (or journal update) failed.
	if journalErr != nil || startErr != nil || proveErr != nil {
		_ = writeRestoreJournal(m.StateDir, restoreJournal{
			V:     restoreJournalVersion,
			Stamp: stamp,
			Phase: restorePhasePrepared,
		}, int(m.UID), int(m.GID))
		undoStopErr := stopService(ctx, sys, m)
		var undoSwapCode int
		var undoSwapErr error
		if undoStopErr == nil {
			undoSwapCode, undoSwapErr = serviceRunChild(ctx, m.Binary, swapArgs, m.UID, m.GID, nil, env.Stdout, env.Stderr)
		}
		var undoJournalErr, undoStartErr, undoProveErr error
		if undoStopErr == nil && undoSwapErr == nil && undoSwapCode == exitOK {
			undoJournalErr = writeRestoreJournal(m.StateDir, restoreJournal{
				V:     restoreJournalVersion,
				Stamp: stamp,
				Phase: restorePhaseUndone,
			}, int(m.UID), int(m.GID))
			if undoJournalErr == nil {
				undoStartErr = startService(ctx, sys, m, env.Stderr)
				if undoStartErr == nil {
					undoProveErr = proveService(ctx, sys, m, serviceProofTimeout)
				}
			}
		}
		if undoStopErr == nil && undoSwapErr == nil && undoSwapCode == exitOK && undoJournalErr == nil && undoStartErr == nil && undoProveErr == nil {
			return dataError(fmt.Errorf(
				"the restored data did not start; the old data is back, and the restored copy is in data.failed-restore-%s",
				stamp,
			))
		}
		return dataError(fmt.Errorf(
			"the restored data did not start and restoring the previous data also failed; inspect data.before-restore-%s and data.failed-restore-%s in %s",
			stamp, stamp, m.StateDir,
		))
	}

	// Mark started after step 5's proof succeeded.
	if err := writeRestoreJournal(m.StateDir, restoreJournal{
		V:     restoreJournalVersion,
		Stamp: stamp,
		Phase: restorePhaseStarted,
	}, int(m.UID), int(m.GID)); err != nil {
		return dataError(fmt.Errorf("updating restore journal to started: %w", err))
	}

	// Step 7: review child, only when steps 4 and 5 both succeeded.
	reviewArgs := insertBeforeDoubleDash(baseChildArgs, "-service-step=review:"+stamp)
	reviewCode, reviewErr := serviceRunChild(ctx, m.Binary, reviewArgs, m.UID, m.GID, nil, env.Stdout, env.Stderr)
	if reviewErr != nil {
		return reviewErr
	}
	if reviewCode == exitOK {
		if err := removeRestoreJournal(m.StateDir); err != nil {
			return dataError(fmt.Errorf("removing restore journal: %w", err))
		}
	}
	return childExit(reviewCode)
}

func runServiceChild(ctx context.Context, sys *service.System, env Env, m service.Marker, parsed parsedServiceArgs) error {
	if parsed.cmd == "restore" && parsed.step == "" {
		return usageError(errors.New("restore -service requires -service-step when run as the service user"))
	}
	if err := serviceNoDump(); err != nil {
		return fmt.Errorf("disabling process dumps: %w", err)
	}
	if err := serviceCheckDroppedRoot(m.GID); err != nil {
		return err
	}
	serviceSetUmask(0o077)

	serverFlags := m.ServerFlags
	if parsed.cmd == "ca" && !parsed.isCARotate && !parsed.wantLAN {
		serverFlags = stripLANFlags(serverFlags)
	}
	appended := service.ServerArgs(m.StateDir, serverFlags)
	finalArgs := insertBeforeDoubleDash(parsed.cleanedArgs, appended...)

	childEnv := env
	childEnv.Args = finalArgs
	childEnv.Getenv = func(string) string { return "" }
	childEnv.service = &serviceRuntime{
		marker: m,
		step:   parsed.step,
		stamp:  parsed.stamp,
		now:    sys.Now,
	}
	return Run(ctx, childEnv)
}

func stripLANFlags(flags []string) []string {
	out := make([]string, 0, len(flags))
	for _, f := range flags {
		name, _, _ := strings.Cut(strings.TrimLeft(f, "-"), "=")
		if name == "lan" || strings.HasPrefix(name, "lan-") {
			continue
		}
		out = append(out, f)
	}
	return out
}

func insertBeforeDoubleDash(args []string, extra ...string) []string {
	out := make([]string, 0, len(args)+len(extra))
	for i, a := range args {
		if a == "--" {
			out = append(out, extra...)
			out = append(out, args[i:]...)
			return out
		}
		out = append(out, a)
	}
	out = append(out, extra...)
	return out
}

func checkDroppedRoot(gid uint32) error {
	if err := syscall.Setuid(0); err == nil {
		return errors.New("the switch to the service user did not drop root")
	}
	groups, err := os.Getgroups()
	if err != nil {
		return fmt.Errorf("the switch to the service user did not drop root: reading groups: %w", err)
	}
	for _, g := range groups {
		if g < 0 || uint64(g) != uint64(gid) {
			return fmt.Errorf("the switch to the service user did not drop root: unexpected supplementary group %d", g)
		}
	}
	return nil
}

// stopGently lets a child that a terminal's Ctrl-C reached too say what it
// did not do, and end by itself. One that was not reached gets SIGTERM, and
// one that stays is killed.
func stopGently(cmd *exec.Cmd) {
	cmd.Cancel = func() error {
		for range 20 {
			time.Sleep(50 * time.Millisecond)
			if err := cmd.Process.Signal(syscall.Signal(0)); err != nil {
				return err
			}
		}
		return cmd.Process.Signal(syscall.SIGTERM)
	}
	cmd.WaitDelay = 5 * time.Second
}

func buildServiceChildCmd(ctx context.Context, binary string, args []string, uid, gid uint32, stdin io.Reader, stdout, stderr io.Writer) (*exec.Cmd, func(), error) {
	var cleanup func()
	if stdin == nil {
		devNull, err := os.Open(os.DevNull)
		if err != nil {
			return nil, nil, fmt.Errorf("opening %s: %w", os.DevNull, err)
		}
		stdin = devNull
		cleanup = func() { _ = devNull.Close() }
	} else {
		cleanup = func() {}
	}
	cmd := exec.CommandContext(ctx, binary, args...) //nolint:gosec // binary is verified against the root-owned marker
	stopGently(cmd)
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{
			Uid:    uid,
			Gid:    gid,
			Groups: []uint32{},
		},
	}
	return cmd, cleanup, nil
}

func runServiceChildExec(ctx context.Context, binary string, args []string, uid, gid uint32, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	cmd, cleanup, err := buildServiceChildCmd(ctx, binary, args, uid, gid, stdin, stdout, stderr)
	if err != nil {
		return exitInternal, err
	}
	defer cleanup()

	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), nil
		}
		return exitInternal, fmt.Errorf("running service child %s: %w", binary, err)
	}
	return exitOK, nil
}

func runServiceTool(ctx context.Context, sys *service.System, tool string, args ...string) error {
	p, err := sys.FindTool(tool)
	if err != nil {
		return err
	}
	_, stderr, err := sys.Run(ctx, p, args...)
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if msg != "" {
			return &service.Error{
				Kind: service.KindData,
				Err:  fmt.Errorf("%s %s failed: %s: %w", p, strings.Join(args, " "), msg, err),
			}
		}
		return &service.Error{
			Kind: service.KindData,
			Err:  fmt.Errorf("%s %s failed: %w", p, strings.Join(args, " "), err),
		}
	}
	return nil
}

func restartService(ctx context.Context, sys *service.System, m service.Marker) error {
	switch m.Platform {
	case service.PlatformSystemd:
		return runServiceTool(ctx, sys, "systemctl", "restart", "weistack.service")
	case service.PlatformLaunchd:
		return runServiceTool(ctx, sys, "launchctl", "kickstart", "-k", darwinJobTarget)
	default:
		return &service.Error{Kind: service.KindData, Err: fmt.Errorf("unsupported service platform %q", m.Platform)}
	}
}

func stopService(ctx context.Context, sys *service.System, m service.Marker) error {
	switch m.Platform {
	case service.PlatformSystemd:
		args := append([]string{"stop", "weistack.service"}, m.Sockets()...)
		return runServiceTool(ctx, sys, "systemctl", args...)
	case service.PlatformLaunchd:
		p, err := sys.FindTool("launchctl")
		if err != nil {
			return err
		}
		// bootout returns an error when the job is already unloaded; ignore it.
		_, _, _ = sys.Run(ctx, p, "bootout", darwinJobTarget)
		return nil
	default:
		return &service.Error{Kind: service.KindData, Err: fmt.Errorf("unsupported service platform %q", m.Platform)}
	}
}

func startService(ctx context.Context, sys *service.System, m service.Marker, warn io.Writer) error {
	switch m.Platform {
	case service.PlatformSystemd:
		args := []string{"start"}
		for _, unit := range m.Sockets() {
			if unit == service.LinuxApprovalsSocket {
				// First, as systemd starts no socket while its service runs,
				// and on its own: without it the rest still works.
				if err := runServiceTool(ctx, sys, "systemctl", "start", unit); err != nil && warn != nil {
					fmt.Fprintf(warn, "weistack: the approval page is not open, so no passkey can approve: %v\n", err)
				}
				continue
			}
			args = append(args, unit)
		}
		args = append(args, "weistack.service")
		return runServiceTool(ctx, sys, "systemctl", args...)
	case service.PlatformLaunchd:
		return runServiceTool(ctx, sys, "launchctl", "bootstrap", "system", service.DarwinPlistPath)
	default:
		return &service.Error{Kind: service.KindData, Err: fmt.Errorf("unsupported service platform %q", m.Platform)}
	}
}

func proveService(ctx context.Context, sys *service.System, m service.Marker, timeout time.Duration) error {
	bypass, err := compileServiceBypass(m.ProxyBypass)
	if err != nil {
		return &service.Error{Kind: service.KindData, Err: err}
	}
	caPath := filepath.Join(m.StateDir, "tls", tlsca.CertFile)
	readCA := func() ([]byte, error) {
		return sys.ReadServiceFileFn(caPath, m.UID)
	}
	proofCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	addrs := []string{net.JoinHostPort("127.0.0.1", strconv.Itoa(m.Port))}
	if m.IPv6Loopback {
		addrs = append(addrs, net.JoinHostPort("::1", strconv.Itoa(m.Port)))
	}
	for _, addr := range addrs {
		target := service.Target{
			Addr:    addr,
			Domains: m.ProxyDomains,
			Bypass:  bypass,
		}
		if _, err := sys.ProveFn(proofCtx, target, readCA); err != nil {
			return err
		}
	}
	return nil
}
