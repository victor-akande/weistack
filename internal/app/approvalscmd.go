package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authority"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/policy"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
	"github.com/victor-akande/weistack/internal/service"
)

const approvalsUsage = "usage: weistack approvals init [-reset] [flags]\n" +
	"       weistack approvals status [flags]\n" +
	"       weistack approvals rules starter\n" +
	"       weistack approvals rules show [flags]\n" +
	"       weistack approvals rules test -f FILE [-uncovered] [-baseline FILE|starter] [-strict] [flags]\n" +
	"       weistack approvals rules apply FILE [flags]"

// Polling bounds when waiting for a running server to pick up new rules
// or a reset. Variables for tests.
var (
	approvalPollInterval = 200 * time.Millisecond
	approvalPollTimeout  = 5 * time.Second
	// approvalCallTimeout is for one request, and not for the time a
	// person takes to read.
	approvalCallTimeout = 30 * time.Second
	// approvalsRootWitness is root's witness path when running as the
	// installed service. Variable for tests.
	approvalsRootWitness = service.ApprovalsPath
)

// authorityOptions builds authority.Options for cfg, attaching root's
// witness only when running as the installed service (server or -service
// child).
func authorityOptions(cfg config.Config, isService bool) authority.Options {
	o := authority.Options{TLSDir: tlsDir(cfg)}
	if isService {
		o.RootWitness = approvalsRootWitness
	}
	return o
}

// warnMissingRootWitness says so when the installed service has an approvals
// record that root does not know of: nothing would then notice that the
// record is removed, and on Linux an older version would start.
func warnMissingRootWitness(o authority.Options) {
	if _, err := os.Lstat(o.RootWitness); !errors.Is(err, fs.ErrNotExist) {
		return
	}
	for _, name := range []string{authority.DirName, authority.WitnessName} {
		if _, err := os.Lstat(filepath.Join(o.TLSDir, name)); err == nil {
			o.Log.Warn("approvals are in use, but the service's safeguards for them are missing: run weistack service install again, as root", "missing", o.RootWitness)
			return
		}
	}
}

// approvalsCommand manages the approval rules on this machine and shows
// the approvals status.
func approvalsCommand(ctx context.Context, env Env) error {
	args := env.Args[1:]
	if len(args) == 0 {
		return usageError(errors.New(approvalsUsage))
	}
	switch args[0] {
	case "init":
		return approvalsInit(ctx, env, args[1:])
	case "status":
		return approvalsStatus(ctx, env, args[1:])
	case "rules":
		return approvalsRules(ctx, env, args[1:])
	case "check":
		// For a service manager to ask before it starts the server. An
		// older version does not know the command, and fails. The server
		// itself decides about the record, and no setting can make this fail.
		if len(args) > 1 {
			return usageError(fmt.Errorf("weistack approvals check takes no arguments; unexpected argument %q", args[1]))
		}
		return checkServiceRunsThis(newServiceSystem())
	case "-h", "-help", "--help":
		if env.Stderr != nil {
			fmt.Fprintln(env.Stderr, approvalsUsage)
		}
		return nil
	default:
		return usageError(fmt.Errorf("%s; unexpected argument %q", approvalsUsage, args[0]))
	}
}

// checkServiceRunsThis fails when the installed service runs another binary
// than this one. The drop-in names this binary by its path, and an older
// version that is installed from another path rewrites the unit and the
// marker, but not the drop-in. Without a marker that can be read it says
// nothing: this check must never stop a healthy service.
func checkServiceRunsThis(sys *service.System) error {
	m, err := sys.ReadMarker(service.MarkerPath)
	if err != nil || m.Binary == "" {
		return nil //nolint:nilerr // see above
	}
	exe, err := sys.Executable()
	if err != nil {
		return nil //nolint:nilerr // see above
	}
	if resolved, err := sys.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	want := m.Binary
	if resolved, err := sys.EvalSymlinks(want); err == nil {
		want = resolved
	}
	if exe == want {
		return nil
	}
	this, err := os.Stat(exe)
	if err != nil {
		return nil //nolint:nilerr // see above
	}
	if other, err := os.Stat(want); err == nil && os.SameFile(this, other) {
		return nil
	}
	return dataError(fmt.Errorf("the service now runs %s, and this check is %s: "+
		"the service was installed again from another path, perhaps by an older version without approval rules; "+
		"to go on with this version, run: sudo %s service install; "+
		"to run without approval rules on purpose, remove %s, and then run: sudo systemctl daemon-reload",
		m.Binary, exe, exe, service.LinuxApprovalsDropIn))
}

// approvalsInit makes the approvals record, or with -reset a new one
// without rules, once a person has typed yes.
func approvalsInit(ctx context.Context, env Env, args []string) error {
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
	o := authorityOptions(cfg, env.inService())
	if env.Stderr != nil {
		o.Log = slog.New(slog.NewTextHandler(env.Stderr, nil))
	}
	if reset {
		fmt.Fprintln(out, "This removes every approval rule. Calls will not wait for a person until you apply rules again.")
		yes, err := askYes(ctx, env, out, "Type yes to go on:\n")
		if err != nil {
			return err
		}
		if !yes {
			unchanged := errors.New("Nothing was changed.") //nolint:staticcheck,revive // what the person reads
			if jsonOut {
				return unchanged
			}
			fmt.Fprintln(out, unchanged)
			return &exitError{kind: "internal", code: exitInternal, reported: true, err: unchanged}
		}
		epoch, err := authority.Reset(o)
		if err != nil {
			return dataError(err)
		}
		inForce, silent, err := waitForServerEpoch(ctx, cfg, env, epoch)
		if err != nil {
			return savedError("every rule is removed", err)
		}
		if jsonOut {
			return writeJSON(env.Stdout, map[string]any{"epoch": epoch, "in_force": inForce})
		}
		_, err = io.WriteString(out, formatInForce(0, inForce, silent))
		return err
	}
	if err := authority.Init(o); err != nil {
		return dataError(err)
	}
	if jsonOut {
		return writeJSON(env.Stdout, map[string]any{"ready": true})
	}
	fmt.Fprintln(out, "The approvals record is ready.")
	return nil
}

// approvalStateResp matches the server's state JSON.
type approvalStateResp struct {
	ID        string         `json:"id"`
	State     approval.State `json:"state"`
	Created   string         `json:"created"`
	ExpiresAt string         `json:"expires_at,omitempty"`
	EndedAt   string         `json:"ended_at,omitempty"`
}

// approvalBodyResp matches the server's shownBody JSON.
type approvalBodyResp struct {
	Bytes  int    `json:"bytes"`
	SHA256 string `json:"sha256,omitempty"`
	Hash   string `json:"hash,omitempty"`
	Kind   string `json:"kind"`
	Text   string `json:"text,omitempty"`
}

// approvalAskerResp matches the server's shownAsker JSON.
type approvalAskerResp struct {
	Name          string   `json:"name"`
	Session       string   `json:"session,omitempty"`
	AccessKeyID   string   `json:"access_key_id"`
	AccountID     string   `json:"account_id"`
	AgencyID      string   `json:"agency_id,omitempty"`
	UserID        string   `json:"user_id,omitempty"`
	Lineage       []string `json:"lineage,omitempty"`
	RootKeyID     string   `json:"root_key_id"`
	RootUserID    string   `json:"root_user_id,omitempty"`
	RootUserName  string   `json:"root_user_name,omitempty"`
	SessionPolicy string   `json:"session_policy_sha256"`
}

// approvalDetailResp matches the server's approvalDetails JSON.
type approvalDetailResp struct {
	approvalStateResp
	Set     string            `json:"set"`
	Rules   []string          `json:"rules"`
	Service string            `json:"service"`
	Region  string            `json:"region"`
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Bucket  string            `json:"bucket,omitempty"`
	Query   string            `json:"query,omitempty"`
	Headers []approval.Header `json:"headers"`
	Body    approvalBodyResp  `json:"body"`
	Asker   approvalAskerResp `json:"asker"`
	How     string            `json:"how,omitempty"`
	Reason  string            `json:"reason,omitempty"`
	Targets []approval.Target `json:"targets"`
}

// approvalListResp matches GET /_weistack/approvals.
type approvalListResp struct {
	Mode      string               `json:"mode"`
	Available bool                 `json:"available"`
	Reason    string               `json:"reason,omitempty"`
	Rules     int                  `json:"rules"`
	Epoch     string               `json:"epoch"`
	Approvals []approvalDetailResp `json:"approvals"`
}

// approvalsClient calls the admin approvals routes signed with existing
// administrator credentials. It never creates admin-credentials.json.
type approvalsClient struct {
	creds  identity.Credentials
	base   string
	client *http.Client
}

var errNoExistingAdmin = errors.New("no administrator keys found")

func loadExistingAdmin(cfg config.Config) (identity.Credentials, error) {
	if cfg.AdminAccessKey != "" {
		return identity.Credentials{AccessKey: cfg.AdminAccessKey, SecretKey: cfg.AdminSecretKey}, nil
	}
	dir := tlsDir(cfg)
	if dir == "" {
		return identity.Credentials{}, errNoExistingAdmin
	}
	path := filepath.Join(dir, adminCredentialsFile)
	creds, err := readJSON[identity.Credentials](path)
	if errors.Is(err, fs.ErrNotExist) {
		return identity.Credentials{}, errNoExistingAdmin
	}
	if err != nil {
		return identity.Credentials{}, dataError(fmt.Errorf("reading %s: %w", path, err))
	}
	if !creds.Valid() {
		return identity.Credentials{}, dataError(fmt.Errorf("%s does not hold valid credentials; delete it to generate new ones", path))
	}
	return creds, nil
}

func newApprovalsClient(cfg config.Config, env Env) (*approvalsClient, error) {
	creds, err := loadExistingAdmin(cfg)
	if err != nil {
		return nil, err
	}
	client, base, _, err := env.httpTarget(cfg)
	if err != nil {
		return nil, err
	}
	return &approvalsClient{creds: creds, base: base, client: client}, nil
}

func (c *approvalsClient) call(ctx context.Context, method, path string, body, out any) error {
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, approvalCallTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	sigcheck.SignSDKHMAC(req, c.creds.AccessKey, c.creds.SecretKey, req.URL.Path, raw, time.Now())
	res, err := c.client.Do(req)
	if err != nil {
		var ee *exitError
		if errors.As(err, &ee) {
			return ee
		}
		return unreachableError(err)
	}
	defer res.Body.Close()
	got, err := io.ReadAll(io.LimitReader(res.Body, 1<<24))
	if err != nil {
		return fmt.Errorf("reading the response to %s %s: %w", method, path, err)
	}
	if res.StatusCode/100 != 2 {
		msg := serverErrorMessage(got)
		if msg == "" {
			msg = fmt.Sprintf("%s %s returned %s: %s", method, path, res.Status, bytes.TrimSpace(got))
		}
		return apiError(res.StatusCode, got, shown(res.Header.Get(apierr.HintHeader)), errors.New(shown(msg)))
	}
	if out != nil && len(bytes.TrimSpace(got)) > 0 {
		if err := json.Unmarshal(got, out); err != nil {
			return fmt.Errorf("decoding the response to %s %s: %w", method, path, err)
		}
	}
	return nil
}

func serverErrorMessage(body []byte) string {
	var flat struct {
		ErrorMsg string `json:"error_msg"`
		Message  string `json:"message"`
	}
	if json.Unmarshal(body, &flat) != nil {
		return ""
	}
	if flat.ErrorMsg != "" {
		return flat.ErrorMsg
	}
	return flat.Message
}

// savedError is for a failure after the change is on disk: it says so, and
// exits with exitData whatever the cause was.
func savedError(saved string, err error) error {
	return &exitError{kind: "data", code: exitData, err: fmt.Errorf("%s on disk, but that is not in force yet: %w", saved, err)}
}

// formatInForce says since when, or from when, the saved rules count.
// silent is the address where no server answered, if one was asked.
func formatInForce(rules int, inForce bool, silent string) string {
	now, saved := "In force now.\n", "Saved. The rules take effect when the server starts.\n"
	if rules == 0 {
		now, saved = "No approval rules are in force now.\n", "Saved. The server starts without approval rules.\n"
	}
	switch {
	case inForce:
		return now
	case silent != "":
		return "No server answered on " + silent + ".\n" + saved
	}
	return saved
}

// waitForServerEpoch polls a running server until its epoch matches
// wantEpoch. If no server answers, inForce is false, silent is the address
// that was asked, and err is nil. If one answers and does not adopt
// wantEpoch, err says why.
func waitForServerEpoch(ctx context.Context, cfg config.Config, env Env, wantEpoch string) (inForce bool, silent string, err error) {
	c, err := newApprovalsClient(cfg, env)
	if errors.Is(err, errNoExistingAdmin) {
		return false, "", nil
	}
	if err != nil {
		return false, "", err
	}
	deadline := time.Now().Add(approvalPollTimeout)
	answered := false
	for {
		var list approvalListResp
		err := c.call(ctx, http.MethodGet, "/_weistack/approvals", nil, &list)
		var ee *exitError
		switch {
		case err == nil && list.Epoch == wantEpoch:
			return true, "", nil
		case err == nil:
			answered = true
			if err = errors.New(shown(list.Reason)); list.Reason == "" {
				err = errors.New("it still has the older ones")
			}
		case ctx.Err() != nil:
			return false, "", ctx.Err()
		case !errors.As(err, &ee) || ee.code != exitUnreachable:
			return false, "", fmt.Errorf("the running server did not take the new rules: %w", err)
		case !answered:
			return false, c.base, nil
		}
		if !time.Now().Before(deadline) {
			return false, "", fmt.Errorf("the running server did not take the new rules: %w", err)
		}
		select {
		case <-ctx.Done():
			return false, "", ctx.Err()
		case <-time.After(approvalPollInterval):
		}
	}
}

// approvalsStatus implements "weistack approvals status".
func approvalsStatus(ctx context.Context, env Env, args []string) error {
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
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	list, err := fetchApprovalsStatus(ctx, cfg, env)
	if err != nil {
		return err
	}
	if cfg.Output == config.OutputJSON {
		return writeJSON(env.Stdout, list)
	}
	out := env.Stdout
	if out == nil {
		out = io.Discard
	}
	width, err := showWidth(env, out)
	if err != nil {
		return err
	}
	_, err = io.WriteString(out, wrapLines(formatApprovalsStatus(list), width))
	return err
}

// fetchApprovalsStatus asks the server, and reads the record on disk when
// none answers or there are no keys to ask with.
func fetchApprovalsStatus(ctx context.Context, cfg config.Config, env Env) (approvalListResp, error) {
	c, err := newApprovalsClient(cfg, env)
	var why string
	if err == nil {
		var list approvalListResp
		callErr := c.call(ctx, http.MethodGet, "/_weistack/approvals", nil, &list)
		if callErr == nil {
			if list.Approvals == nil {
				list.Approvals = []approvalDetailResp{}
			}
			return list, nil
		}
		var ee *exitError
		if !errors.As(callErr, &ee) || ee.code != exitUnreachable {
			return approvalListResp{}, callErr
		}
		why = "no server answered on " + c.base
	} else {
		told := noAdminKeys(cfg, env, "approvals status", err)
		if !errors.Is(err, errNoExistingAdmin) {
			return approvalListResp{}, told
		}
		why = told.Error()
	}
	return offlineApprovalsStatus(cfg, env, why), nil
}

func offlineApprovalsStatus(cfg config.Config, env Env, why string) approvalListResp {
	out := approvalListResp{
		Mode:      "administrator",
		Available: false,
		Reason:    why,
		Approvals: []approvalDetailResp{},
	}
	o := authorityOptions(cfg, env.inService())
	a, err := authority.Open(o)
	if err != nil {
		out.Reason = err.Error()
		return out
	}
	rules, epoch, problem := a.Current()
	out.Epoch = epoch
	if rules != nil {
		out.Rules = len(rules.Rules)
	}
	if problem != nil {
		out.Reason = problem.Error()
	}
	return out
}

func formatApprovalsStatus(list approvalListResp) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%-12s%s\n", "Mode", shown(list.Mode))
	switch {
	case list.Available:
		fmt.Fprintf(&b, "%-12syes\n", "Available")
	case list.Reason != "":
		fmt.Fprintf(&b, "%-12sno (%s)\n", "Available", shown(list.Reason))
	default:
		fmt.Fprintf(&b, "%-12sno\n", "Available")
	}
	epochNum, _, _ := strings.Cut(list.Epoch, ":")
	if epochNum != "" {
		fmt.Fprintf(&b, "%-12s%d (epoch %s)\n", "Rules", list.Rules, shown(epochNum))
	} else {
		fmt.Fprintf(&b, "%-12s%d\n", "Rules", list.Rules)
	}
	var waiting []approvalDetailResp
	for _, a := range list.Approvals {
		if a.State == approval.Pending {
			waiting = append(waiting, a)
		}
	}
	fmt.Fprintf(&b, "%-12s%d\n", "Waiting", len(waiting))
	for _, a := range waiting {
		n := countActedResources(a.Targets)
		resWord := "resources"
		if n == 1 {
			resWord = "resource"
		}
		fmt.Fprintf(&b, "  %s  %s %s  %s  %d %s  until %s\n",
			shown(a.ID),
			shown(a.Service),
			shown(a.Method),
			shown(a.Asker.Name),
			n, resWord,
			formatShortTime(a.ExpiresAt),
		)
	}
	return b.String()
}

// isSelfTargetEntry reports whether t is a closer look at its parent
// target rather than another resource.
func isSelfTargetEntry(t approval.Target) bool {
	if t.For == "" || t.URN == "" || t.URN != t.Of {
		return false
	}
	return t.Action == "" || t.Effect == approval.EffectAttached || t.Effect == approval.EffectReleased
}

// isBucketDetailEntry reports whether t is the bucket entry that the
// server adds beside an OBS object target.
func isBucketDetailEntry(t approval.Target) bool {
	return t.For != "" && strings.HasPrefix(t.For, "obs:object:") &&
		t.Action == "" && t.Effect == approval.EffectUses && t.URN == "" && t.Found
}

// isMadeEntry reports whether t says what its parent target, a create, is
// going to make. A create names nothing yet, and neither does this entry.
func isMadeEntry(t approval.Target) bool {
	return t.For != "" && t.Action == "" && t.Effect == approval.EffectCreated && t.URN != "" && policy.NamesNone(t.URN)
}

// countActedResources counts targets and dependents acted on, excluding
// policy-refused entries, those that only say more of their target, and OBS
// object bucket rows.
func countActedResources(ts []approval.Target) int {
	n := 0
	for _, t := range ts {
		if t.Refused || isSelfTargetEntry(t) || isMadeEntry(t) || isBucketDetailEntry(t) {
			continue
		}
		n++
	}
	return n
}

func formatShortTime(ts string) string {
	if t, err := time.Parse(time.RFC3339, ts); err == nil {
		return t.UTC().Format("15:04:05 UTC")
	}
	return shown(ts)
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
			if reset, err = parseBoolFlag(value, "reset"); err != nil {
				return false, nil, err
			}
		}
	}
	return reset, rest, nil
}

func parseBoolFlag(value, name string) (bool, error) {
	switch strings.ToLower(value) {
	case "1", "t", "true":
		return true, nil
	case "0", "f", "false":
		return false, nil
	default:
		return false, fmt.Errorf("invalid value %q for -%s", value, name)
	}
}

// These notes are printed after rules apply when there are rules: the second
// for the installed Linux service, which has the drop-in.
const (
	downgradeNote        = "Note: WeiStack v0.7 and older do not know approval rules. If you go back to one, it runs without them and does not say so."
	downgradeNoteSystemd = "Note: WeiStack v0.7 and older do not know approval rules. If you go back to one, the service does not start, unless you remove " + service.LinuxApprovalsDropIn + "."
)
