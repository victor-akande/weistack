package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/victor-akande/weistack/internal/core/agents"
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
	iamsvc "github.com/victor-akande/weistack/internal/services/iam"
	"github.com/victor-akande/weistack/internal/tlsca"
)

// weistack agent (#156) gives an AI agent an identity of its own. create
// makes it through the IAM API, signed with the administrator's keys, so
// that every step is audited and is an ordinary IAM resource:
//
//   - a user weistack-agent-NAME with no password, whose only right is
//     sts:agencies:assume on the agent's agency, and one access key: the
//     bootstrap key;
//   - an IAM 5.0 agency weistack-agent-NAME that trusts only that user
//     and holds the agent's rights;
//
// then registers the agent with the admin API, and writes the agent file
// the agent starts its sessions from. list, suspend, resume and revoke
// are the admin API's.

const agentUsage = "usage: weistack agent create NAME [-policy readonly|operator | -policy-file FILE] [-ttl 1h] [flags]\n" +
	"       weistack agent list [flags]\n" +
	"       weistack agent suspend NAME [-reason TEXT] [flags]\n" +
	"       weistack agent resume NAME [flags]\n" +
	"       weistack agent revoke NAME [-now] [flags]\n" +
	"  the agent file goes to -agents-dir (default: agents beside the -tls-dir directory)"

// An agent's sessions last -ttl: variables, for tests. The shortest is
// STS's shortest session; the longest an agency's longest.
var (
	agentTTLDefault = time.Hour
	agentTTLMin     = 15 * time.Minute
	agentTTLMax     = 12 * time.Hour
)

const (
	// agentMaxName keeps agents.Prefix+NAME within an agency name's 64.
	agentMaxName = 64 - len(agents.Prefix)
	// agentMinMaxSession is the least max_session_duration IAM 5.0
	// takes, in seconds: a shorter -ttl is asked for by the agent.
	agentMinMaxSession = 3600
	// agentsDirName is the agent files' directory, beside -tls-dir.
	agentsDirName = "agents"
	// agentsDirEnv overrides it, as -agents-dir does.
	agentsDirEnv = config.EnvPrefix + "AGENTS_DIR"
)

// The policies an agent can have.
const (
	agentPolicyReadonly = "readonly"
	agentPolicyOperator = agents.PolicyOperator
	agentPolicyCustom   = "custom"
)

// agentRoles are the system roles whose statements each policy gives the
// agent's agency: Tenant Guest and CTS ReadOnlyAccess, or Tenant
// Administrator, which excludes IAM. No policy grants IAM rights: an
// agent with them could raise its own.
var agentRoles = map[string][]string{
	agentPolicyReadonly: {"readonly", "cts_readonly"},
	agentPolicyOperator: {"te_admin"},
}

// agentExtra are actions a policy gives the agent beyond its roles' own.
// A readonly agent may decode the authorization message a denial gives
// it, to learn why it was refused. Tenant Guest does not allow it; an
// agent only receives the messages of its own requests' denials.
var agentExtra = map[string][]string{
	agentPolicyReadonly: {"sts::decodeAuthorizationMessage"},
}

// agentDenied are actions a policy denies the agent although its roles
// allow them. Tenant Administrator excludes IAM's own actions but not
// assuming an agency: an operator agent could leave its policy for the
// rights of any agency that trusts the account, IAM's included.
var agentDenied = map[string][]string{
	agentPolicyOperator: {"sts:agencies:assume", "iam:tokens:assume"},
}

// withActions adds a statement that allows or denies actions to the 5.0
// policy doc, or returns doc when there are none.
func withActions(doc, effect string, actions []string) (string, error) {
	if len(actions) == 0 {
		return doc, nil
	}
	var p struct {
		Version   string           `json:"Version"`
		Statement []map[string]any `json:"Statement"`
	}
	if err := json.Unmarshal([]byte(doc), &p); err != nil {
		return "", err
	}
	p.Statement = append(p.Statement, map[string]any{"Effect": effect, "Action": actions})
	b, err := json.Marshal(p)
	return string(b), err
}

// agentFile is what an agent starts its sessions from.
type agentFile = agents.File

// agentCommand is weistack agent create|list|suspend|resume|revoke.
func agentCommand(ctx context.Context, env Env) error {
	args := env.Args[1:]
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		if len(args) == 0 {
			return usageError(errors.New(agentUsage))
		}
		if env.Stderr != nil {
			fmt.Fprintln(env.Stderr, agentUsage)
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	switch args[0] {
	case "create":
		return agentCreate(ctx, env, args[1:])
	case "list":
		return agentList(ctx, env, args[1:])
	case "suspend", "resume":
		return agentSwitch(ctx, env, args[0], args[1:])
	case "revoke":
		return agentRevoke(ctx, env, args[1:])
	default:
		return usageError(fmt.Errorf("unknown agent command %q\n%s", args[0], agentUsage))
	}
}

// agentFlags holds a subcommand's own flags.
type agentFlags struct {
	values map[string]*string
	bools  map[string]*bool
}

// take removes the flags f knows from args, in -name, --name, -name=value
// or -name value form, and returns the rest for loadConfigArgs.
func (f agentFlags) take(args []string) ([]string, error) {
	var rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		if !strings.HasPrefix(a, "-") {
			rest = append(rest, a)
			continue
		}
		name, value, hasValue := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if p, ok := f.values[name]; ok {
			if !hasValue {
				if i+1 == len(args) {
					return nil, fmt.Errorf("flag needs an argument: -%s", name)
				}
				i++
				value = args[i]
			}
			*p = value
			continue
		}
		if p, ok := f.bools[name]; ok {
			*p = true
			if hasValue {
				b, err := strconv.ParseBool(value)
				if err != nil {
					return nil, fmt.Errorf("invalid value %q for -%s", value, name)
				}
				*p = b
			}
			continue
		}
		rest = append(rest, a)
	}
	return rest, nil
}

// agentArgs parses a subcommand's arguments: its own flags, the
// configuration flags, and exactly want positional arguments.
// Every subcommand takes -agents-dir, so that one set of flags works for
// all of them.
func agentArgs(env Env, args []string, f agentFlags, want int) (cfg config.Config, pos []string, help bool, err error) {
	if f.values == nil {
		f.values = map[string]*string{}
	}
	if _, ok := f.values["agents-dir"]; !ok {
		var unused string
		f.values["agents-dir"] = &unused
	}
	rest, err := f.take(args)
	if err != nil {
		return cfg, nil, false, usageError(err)
	}
	cfg, pos, help, err = loadConfigArgs(rest, env)
	if help || err != nil {
		return cfg, nil, help, err
	}
	if len(pos) != want {
		return cfg, nil, false, usageError(errors.New(agentUsage))
	}
	return cfg, pos, false, nil
}

// validAgentName reports whether name is 1 to agentMaxName letters,
// digits, - or _.
func validAgentName(name string) bool {
	if name == "" || len(name) > agentMaxName {
		return false
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

func checkAgentName(name string) error {
	if !validAgentName(name) {
		return usageError(fmt.Errorf("agent name %q must be 1 to %d letters, digits, - or _", name, agentMaxName))
	}
	return nil
}

// agentsDir is where agent files go: -agents-dir, WEISTACK_AGENTS_DIR,
// or agents beside the TLS directory (~/.config/weistack/agents).
func agentsDir(cfg config.Config, env Env, flag string) (string, error) {
	if flag != "" {
		return flag, nil
	}
	if env.Getenv != nil {
		if dir := env.Getenv(agentsDirEnv); dir != "" {
			return dir, nil
		}
	}
	dir := tlsDir(cfg)
	if dir == "" {
		return "", dataError(errors.New("no directory for agent files: set -agents-dir"))
	}
	return filepath.Join(filepath.Dir(filepath.Clean(dir)), agentsDirName), nil
}

// agentClient calls a running WeiStack, signed with the administrator's
// keys: its admin API and, by the /{service} path prefix, IAM.
type agentClient struct {
	creds    identity.Credentials
	base     string
	endpoint string
	client   *http.Client
}

func newAgentClient(cfg config.Config, env Env) (*agentClient, error) {
	stderr := env.Stderr
	if stderr == nil {
		stderr = io.Discard
	}
	creds, _, err := loadAdmin(cfg, slog.New(slog.NewTextHandler(stderr, nil)))
	if err != nil {
		return nil, err
	}
	client, base, endpoint, err := env.httpTarget(cfg)
	if err != nil {
		return nil, err
	}
	return &agentClient{creds: creds, base: base, endpoint: endpoint, client: client}, nil
}

// call sends body (none when nil) as JSON and decodes the response into
// out (when not nil). A response other than 2xx is an API error.
func (c *agentClient) call(ctx context.Context, method, path string, body, out any) error {
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			return err
		}
	}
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
		return fmt.Errorf("agent: reading the response to %s %s: %w", method, path, err)
	}
	if res.StatusCode/100 != 2 {
		return apiError(res.StatusCode, got, res.Header.Get(apierr.HintHeader),
			fmt.Errorf("agent: %s %s returned %s: %s", method, path, res.Status, bytes.TrimSpace(got)))
	}
	if out != nil && len(bytes.TrimSpace(got)) > 0 {
		if err := json.Unmarshal(got, out); err != nil {
			return fmt.Errorf("agent: decoding the response to %s %s: %w", method, path, err)
		}
	}
	return nil
}

// agentCreate is weistack agent create NAME.
func agentCreate(ctx context.Context, env Env, args []string) error {
	var policyName, policyFile, ttlText, dirFlag, outFlag string
	f := agentFlags{values: map[string]*string{
		"policy": &policyName, "policy-file": &policyFile, "ttl": &ttlText, "agents-dir": &dirFlag, "out": &outFlag,
	}}
	cfg, pos, help, err := agentArgs(env, args, f, 1)
	if help || err != nil {
		return err
	}
	if outFlag != "" && dirFlag != "" {
		return usageError(errors.New("give -out or -agents-dir, not both"))
	}
	name := pos[0]
	if err := checkAgentName(name); err != nil {
		return err
	}
	ttl := agentTTLDefault
	if ttlText != "" {
		if ttl, err = time.ParseDuration(ttlText); err != nil {
			return usageError(fmt.Errorf("invalid -ttl %q: give a duration such as 1h or 30m", ttlText))
		}
	}
	if ttl < agentTTLMin || ttl > agentTTLMax || ttl%time.Second != 0 {
		return usageError(fmt.Errorf("-ttl %s must be whole seconds from %s to %s", ttl, agentTTLMin, agentTTLMax))
	}
	var document string
	switch {
	case policyName != "" && policyFile != "":
		return usageError(errors.New("give -policy or -policy-file, not both"))
	case policyFile != "":
		var raw []byte
		if policyFile == "-" {
			raw, err = io.ReadAll(io.LimitReader(env.stdinReader(), 1<<20))
		} else {
			raw, err = os.ReadFile(policyFile) //nolint:gosec // the administrator's choice
		}
		if err != nil {
			return usageError(fmt.Errorf("-policy-file: %w", err))
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
			return usageError(fmt.Errorf("-policy-file %s does not hold a JSON object", policyFile))
		}
		document = string(bytes.TrimSpace(raw))
		policyName = agentPolicyCustom
	case policyName == "":
		return usageError(errors.New("give the agent's rights: -policy readonly, -policy operator or -policy-file FILE"))
	case agentRoles[policyName] == nil:
		return usageError(fmt.Errorf("-policy %q must be readonly or operator (or give -policy-file)", policyName))
	}

	var (
		dir     string
		path    string
		outFile *os.File
	)
	if !env.inService() {
		if outFlag != "" {
			outFile, err = openExclusiveOutFile(outFlag)
			if err != nil {
				return err
			}
			path = outFlag
		} else {
			dir, err = agentsDir(cfg, env, dirFlag)
			if err != nil {
				return err
			}
			path = filepath.Join(dir, name+".json")
			if _, err := os.Stat(path); err == nil {
				return dataError(fmt.Errorf("agent file %s already exists: revoke the agent, or remove the file", path))
			}
		}
	}

	c, err := newAgentClient(cfg, env)
	if err != nil {
		if outFile != nil {
			_ = outFile.Close()
			_ = os.Remove(path)
		}
		return err
	}
	a := agentMaker{c: c, name: name, ttl: ttl, policy: policyName, document: document}
	rec, file, err := a.make(ctx, cfg)
	if err != nil {
		if outFile != nil {
			_ = outFile.Close()
			_ = os.Remove(path)
		}
		return err
	}

	if env.inService() {
		raw, err := json.MarshalIndent(file, "", "  ") //nolint:gosec // agent file written to stdout per -service contract
		if err != nil {
			a.undo(ctx)
			return err
		}
		if _, err := env.Stdout.Write(append(raw, '\n')); err != nil {
			a.undo(ctx)
			return dataError(fmt.Errorf("agent: writing agent file to stdout: %w", err))
		}
		if env.Stderr != nil {
			fmt.Fprintf(env.Stderr, "agent %s created: policy %s, sessions of up to %s\n", rec.Name, rec.Policy, ttl)
			fmt.Fprintf(env.Stderr, "  user and agency %s, in account %s\n", agents.IdentityName(name), file.AccountID)
			fmt.Fprintln(env.Stderr, "warning: the agent file holds a key that can start sessions as the agent: keep it private")
		}
		return nil
	}

	if outFile != nil {
		raw, err := json.MarshalIndent(file, "", "  ") //nolint:gosec // the agent file holds the bootstrap key, mode 0600
		if err != nil {
			_ = outFile.Close()
			_ = os.Remove(path)
			a.undo(ctx)
			return err
		}
		if _, err := outFile.Write(append(raw, '\n')); err != nil {
			_ = outFile.Close()
			_ = os.Remove(path)
			a.undo(ctx)
			return dataError(fmt.Errorf("agent: writing %s: %w", path, err))
		}
		if err := errors.Join(outFile.Sync(), outFile.Close()); err != nil {
			_ = os.Remove(path)
			a.undo(ctx)
			return dataError(fmt.Errorf("agent: closing %s: %w", path, err))
		}
	} else if err := writeAgentFile(dir, path, file); err != nil {
		a.undo(ctx)
		return dataError(fmt.Errorf("agent: writing %s: %w", path, err))
	}

	if cfg.Output == config.OutputJSON {
		return writeJSON(env.Stdout, struct {
			agents.Record
			File string `json:"file"`
		}{rec, path})
	}
	fmt.Fprintf(env.Stdout, "agent %s created: policy %s, sessions of up to %s\n", rec.Name, rec.Policy, ttl)
	fmt.Fprintf(env.Stdout, "  user and agency %s, in account %s\n", agents.IdentityName(name), file.AccountID)
	fmt.Fprintf(env.Stdout, "  agent file: %s\n", path)
	fmt.Fprintln(env.Stdout, "warning: the agent file holds a key that can start sessions as the agent: keep it private")
	return nil
}

// agentMaker makes an agent through the IAM API, and remembers how to
// undo each step.
type agentMaker struct {
	c        *agentClient
	name     string
	ttl      time.Duration
	policy   string // readonly, operator or custom
	document string // the custom policy

	undos []func(context.Context) error
}

// undo undoes what was made, newest first, best effort.
func (a *agentMaker) undo(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	for i := len(a.undos) - 1; i >= 0; i-- {
		_ = a.undos[i](ctx)
	}
	a.undos = nil
}

func (a *agentMaker) onUndo(method, path string, body any) {
	a.undos = append(a.undos, func(ctx context.Context) error { return a.c.call(ctx, method, path, body, nil) })
}

// make runs the steps of weistack agent create; when one fails it undoes
// the ones before and returns the failure.
func (a *agentMaker) make(ctx context.Context, cfg config.Config) (agents.Record, agentFile, error) {
	rec, file, err := a.steps(ctx, cfg)
	if err != nil {
		a.undo(ctx)
		return agents.Record{}, agentFile{}, err
	}
	return rec, file, nil
}

func (a *agentMaker) steps(ctx context.Context, cfg config.Config) (agents.Record, agentFile, error) {
	const iam = "/iam"
	identityName := agents.IdentityName(a.name)

	var services struct {
		Region    string `json:"region"`
		ProjectID string `json:"project_id"`
		AccountID string `json:"account_id"`
	}
	if err := a.c.call(ctx, http.MethodGet, adminPrefixPath+"/services", nil, &services); err != nil {
		return agents.Record{}, agentFile{}, err
	}
	if services.AccountID == "" {
		return agents.Record{}, agentFile{}, errors.New("agent: the server names no account")
	}

	// The user, with no password.
	var user struct {
		User struct {
			ID  string `json:"user_id"`
			URN string `json:"urn"`
		} `json:"user"`
	}
	if err := a.c.call(ctx, http.MethodPost, iam+"/v5/users", map[string]any{
		"name": identityName, "description": "WeiStack agent " + a.name,
	}, &user); err != nil {
		return agents.Record{}, agentFile{}, err
	}
	userID := user.User.ID
	a.onUndo(http.MethodDelete, iam+"/v5/users/"+url.PathEscape(userID), nil)

	// The agency, which trusts only that user.
	trust, err := json.Marshal(map[string]any{
		"Version": "5.0",
		"Statement": []any{map[string]any{
			"Effect": "Allow", "Action": []string{"sts:agencies:assume"},
			"Principal": map[string]any{"IAM": []string{user.User.URN}},
		}},
	})
	if err != nil {
		return agents.Record{}, agentFile{}, err
	}
	ttlSeconds := int(a.ttl / time.Second)
	var agency struct {
		Agency struct {
			ID  string `json:"agency_id"`
			URN string `json:"urn"`
		} `json:"agency"`
	}
	if err := a.c.call(ctx, http.MethodPost, iam+"/v5/agencies", map[string]any{
		"agency_name": identityName, "trust_policy": string(trust),
		"max_session_duration": max(ttlSeconds, agentMinMaxSession),
		"description":          "WeiStack agent " + a.name,
	}, &agency); err != nil {
		return agents.Record{}, agentFile{}, err
	}
	agencyID := agency.Agency.ID
	a.onUndo(http.MethodDelete, iam+"/v5/agencies/"+url.PathEscape(agencyID), nil)

	// The agent's rights, as an identity policy on its agency: the custom
	// one, or the statements of the system roles its policy names (a
	// trust agency takes no classic roles, as on Huawei). Retiring the
	// agent deletes it.
	document, policyName := a.document, identityName
	if a.policy != agentPolicyCustom {
		doc, err := iamsvc.RoleDocument(agentRoles[a.policy]...)
		if err != nil {
			return agents.Record{}, agentFile{}, err
		}
		if doc, err = withActions(doc, "Allow", agentExtra[a.policy]); err != nil {
			return agents.Record{}, agentFile{}, err
		}
		if doc, err = withActions(doc, "Deny", agentDenied[a.policy]); err != nil {
			return agents.Record{}, agentFile{}, err
		}
		document, policyName = doc, identityName+"-"+a.policy
	}
	rights, err := a.createPolicy(ctx, policyName, document)
	if err != nil {
		return agents.Record{}, agentFile{}, err
	}
	policyIDs := []string{rights}
	if err := a.attach(ctx, rights, "agency", agencyID); err != nil {
		return agents.Record{}, agentFile{}, err
	}

	// The bootstrap user's only right: to assume the agency.
	assume, err := json.Marshal(map[string]any{
		"Version": "5.0",
		"Statement": []any{map[string]any{
			"Effect": "Allow", "Action": []string{"sts:agencies:assume"}, "Resource": []string{agency.Agency.URN},
		}},
	})
	if err != nil {
		return agents.Record{}, agentFile{}, err
	}
	id, err := a.createPolicy(ctx, identityName+"-assume", string(assume))
	if err != nil {
		return agents.Record{}, agentFile{}, err
	}
	policyIDs = append(policyIDs, id)
	if err := a.attach(ctx, id, "user", userID); err != nil {
		return agents.Record{}, agentFile{}, err
	}

	// The bootstrap key. It goes with the user.
	var key struct {
		AccessKey struct {
			ID     string `json:"access_key_id"`
			Secret string `json:"secret_access_key"`
		} `json:"access_key"`
	}
	if err := a.c.call(ctx, http.MethodPost, iam+"/v5/users/"+url.PathEscape(userID)+"/access-keys", map[string]any{}, &key); err != nil {
		return agents.Record{}, agentFile{}, err
	}

	var rec agents.Record
	if err := a.c.call(ctx, http.MethodPost, adminPrefixPath+"/agents", map[string]any{
		"name": a.name, "user_id": userID, "agency_id": agencyID, "policy": a.policy,
		"policy_ids": policyIDs, "ttl_seconds": ttlSeconds,
	}, &rec); err != nil {
		return agents.Record{}, agentFile{}, err
	}
	// Revoking at once deletes the user, the agency, the policies made
	// for the agent and its record; the undos before it then find
	// nothing.
	a.onUndo(http.MethodPost, adminPrefixPath+"/agents/"+url.PathEscape(a.name)+"/revoke?now=true", nil)

	file := agentFile{
		Name: a.name, Endpoint: a.c.endpoint, Region: services.Region, ProjectID: services.ProjectID,
		AccountID: services.AccountID, AgencyURN: agency.Agency.URN, AgencyName: identityName,
		TTLSeconds: ttlSeconds, Policy: a.policy, AccessKey: key.AccessKey.ID, SecretKey: key.AccessKey.Secret,
	}
	if cfg.LAN {
		if urls := lanURLs(cfg.LANPort); len(urls) > 0 {
			file.LANEndpoint = urls[0]
		}
	}
	if dir := tlsDir(cfg); dir != "" {
		// The proxy CA, and the LAN CA that signs the LAN endpoint's
		// certificate.
		for _, name := range []string{tlsca.CertFile, tlsca.LANCertFile} {
			if pem, err := os.ReadFile(filepath.Join(dir, name)); err == nil { //nolint:gosec // the configured TLS directory
				file.CA += string(pem)
			}
		}
	}
	return rec, file, nil
}

// createPolicy creates an IAM 5.0 identity policy and returns its ID.
func (a *agentMaker) createPolicy(ctx context.Context, name, document string) (string, error) {
	var p struct {
		Policy struct {
			ID string `json:"policy_id"`
		} `json:"policy"`
	}
	if err := a.c.call(ctx, http.MethodPost, "/iam/v5/policies", map[string]any{
		"policy_name": name, "policy_document": document, "description": "WeiStack agent " + a.name,
	}, &p); err != nil {
		return "", err
	}
	a.onUndo(http.MethodDelete, "/iam/v5/policies/"+url.PathEscape(p.Policy.ID), nil)
	return p.Policy.ID, nil
}

// attach attaches a policy to a user or an agency.
func (a *agentMaker) attach(ctx context.Context, policyID, kind, id string) error {
	base := "/iam/v5/policies/" + url.PathEscape(policyID)
	body := map[string]string{kind + "_id": id}
	if err := a.c.call(ctx, http.MethodPost, base+"/attach-"+kind, body, nil); err != nil {
		return err
	}
	a.onUndo(http.MethodPost, base+"/detach-"+kind, body)
	return nil
}

// writeAgentFile writes the agent file, readable only by its owner, in
// dir (made readable only by its owner too).
func writeAgentFile(dir, path string, file agentFile) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(file, "", "  ") //nolint:gosec // the agent file is where the bootstrap key goes, mode 0600
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) //nolint:errcheck // gone after the rename
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// agentList is weistack agent list.
func agentList(ctx context.Context, env Env, args []string) error {
	cfg, _, help, err := agentArgs(env, args, agentFlags{}, 0)
	if help || err != nil {
		return err
	}
	c, err := newAgentClient(cfg, env)
	if err != nil {
		return err
	}
	var out struct {
		Agents []agents.Record `json:"agents"`
	}
	if err := c.call(ctx, http.MethodGet, adminPrefixPath+"/agents", nil, &out); err != nil {
		return err
	}
	if out.Agents == nil {
		out.Agents = []agents.Record{}
	}
	if cfg.Output == config.OutputJSON {
		return writeJSON(env.Stdout, out)
	}
	if len(out.Agents) == 0 {
		fmt.Fprintln(env.Stdout, "no agents: weistack agent create NAME -policy readonly makes one")
		return nil
	}
	tw := tabwriter.NewWriter(env.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tPOLICY\tSTATE\tCREATED")
	for _, a := range out.Agents {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", a.Name, a.Policy, agentState(a), a.CreatedAt.UTC().Format(time.RFC3339))
	}
	return tw.Flush()
}

// agentState describes an agent's state in a line.
func agentState(a agents.Record) string {
	switch {
	case a.RevokedAt != nil && a.RetireAt != nil:
		return "revoked, retires at " + a.RetireAt.UTC().Format(time.RFC3339)
	case a.RevokedAt != nil:
		return "revoked"
	case a.Suspended:
		return fmt.Sprintf("suspended (by %s: %s)", a.SuspendedBy, a.Cause)
	}
	return "active"
}

// agentSwitch is weistack agent suspend|resume NAME.
func agentSwitch(ctx context.Context, env Env, op string, args []string) error {
	var reason string
	f := agentFlags{}
	if op == "suspend" {
		f.values = map[string]*string{"reason": &reason}
	}
	cfg, pos, help, err := agentArgs(env, args, f, 1)
	if help || err != nil {
		return err
	}
	name := pos[0]
	if err := checkAgentName(name); err != nil {
		return err
	}
	c, err := newAgentClient(cfg, env)
	if err != nil {
		return err
	}
	var body any
	if reason != "" {
		body = map[string]string{"reason": reason}
	}
	var rec agents.Record
	if err := c.call(ctx, http.MethodPost, adminPrefixPath+"/agents/"+url.PathEscape(name)+"/"+op, body, &rec); err != nil {
		return err
	}
	if cfg.Output == config.OutputJSON {
		return writeJSON(env.Stdout, rec)
	}
	fmt.Fprintf(env.Stdout, "agent %s: %s\n", rec.Name, agentState(rec))
	return nil
}

// agentRevoke is weistack agent revoke NAME [-now]: the agent's user and
// bootstrap key go at once, its agency when its last session expires
// (with -now, at once, which ends its sessions). The agent file goes.
func agentRevoke(ctx context.Context, env Env, args []string) error {
	var now bool
	var dirFlag string
	f := agentFlags{values: map[string]*string{"agents-dir": &dirFlag}, bools: map[string]*bool{"now": &now}}
	cfg, pos, help, err := agentArgs(env, args, f, 1)
	if help || err != nil {
		return err
	}
	name := pos[0]
	if err := checkAgentName(name); err != nil {
		return err
	}
	c, err := newAgentClient(cfg, env)
	if err != nil {
		return err
	}
	path := adminPrefixPath + "/agents/" + url.PathEscape(name) + "/revoke"
	if now {
		path += "?now=true"
	}
	var rec agents.Record
	if err := c.call(ctx, http.MethodPost, path, nil, &rec); err != nil {
		return err
	}
	removed := ""
	if env.inService() {
		if env.Stderr != nil {
			fmt.Fprintln(env.Stderr, "remove the agent file from the agent's OS user")
		}
	} else if dir, err := agentsDir(cfg, env, dirFlag); err == nil {
		file := filepath.Join(dir, name+".json")
		if err := os.Remove(file); err == nil {
			removed = file
		} else if !errors.Is(err, os.ErrNotExist) {
			return dataError(fmt.Errorf("agent %s is revoked, but its agent file stays: %w", name, err))
		}
	}
	if cfg.Output == config.OutputJSON {
		return writeJSON(env.Stdout, struct {
			agents.Record
			FileRemoved string `json:"file_removed,omitempty"`
		}{rec, removed})
	}
	if now {
		fmt.Fprintf(env.Stdout, "agent %s revoked: its user, key and agency are deleted, and its sessions ended now\n", rec.Name)
	} else {
		retire := "they expire"
		if rec.RetireAt != nil {
			retire = rec.RetireAt.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(env.Stdout, "agent %s revoked: its user and bootstrap key are deleted; sessions already issued run until %s, when its agency goes\n", rec.Name, retire)
		fmt.Fprintf(env.Stdout, "  weistack agent revoke %s -now ends them now\n", rec.Name)
	}
	if removed != "" {
		fmt.Fprintf(env.Stdout, "  agent file %s removed\n", removed)
	}
	return nil
}
