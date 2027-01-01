package app

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/user"
	"regexp"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authority"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/netx"
	"github.com/victor-akande/weistack/internal/passkey"
	"github.com/victor-akande/weistack/internal/server"
	"github.com/victor-akande/weistack/internal/tlsca"
)

// currentUser is a variable for tests.
var currentUser = user.Current

// approverOr is the user who will approve: the one named, or who runs this.
func approverOr(env Env, name string) (string, error) {
	if name != "" {
		return name, nil
	}
	u, err := currentUser()
	if err != nil {
		return "", usageError(fmt.Errorf("name the user who will approve with -approver USER: %w", err))
	}
	if u.Uid == "0" || env.inService() { // neither is a person
		return "", usageError(errors.New("name the user who will approve with -approver USER"))
	}
	return u.Username, nil
}

// passkeyArgs reads the flags of a command about passkeys, and exactly
// want arguments.
func passkeyArgs(env Env, args []string, f agentFlags, want int, usage string) (cfg config.Config, o authority.Options, pos []string, help bool, err error) {
	rest, err := f.take(args)
	if err != nil {
		return cfg, o, nil, false, usageError(err)
	}
	cfg, pos, help, err = loadConfigArgs(rest, env)
	if help || err != nil {
		return cfg, o, nil, help, err
	}
	if len(pos) != want {
		return cfg, o, nil, false, usageError(errors.New(usage))
	}
	o = authorityOptions(cfg, env.inService())
	if env.Stderr != nil {
		o.Log = slog.New(slog.NewTextHandler(env.Stderr, nil))
	}
	return cfg, o, pos, false, nil
}

type invitationOutput struct {
	Code      string `json:"code"`
	Page      string `json:"page"`
	Approver  string `json:"approver"`
	ExpiresIn int    `json:"expires_in_seconds"`
}

// approvalsInvite implements "weistack approvals enroll", and with anew
// "weistack approvals recover". Both print a code for the page.
func approvalsInvite(ctx context.Context, env Env, args []string, anew bool) error {
	command, invite := "enroll", authority.Invite
	if anew {
		command, invite = "recover", authority.Recover
	}
	var approver string
	cfg, o, _, help, err := passkeyArgs(env, args, agentFlags{values: map[string]*string{"approver": &approver}}, 0,
		"usage: weistack approvals "+command+" [-approver USER] [flags]")
	if help || err != nil {
		return err
	}
	if approver, err = approverOr(env, approver); err != nil {
		return err
	}
	name, port, err := enrollPort(ctx, cfg, env)
	if err != nil { // before the code exists, and before recover removes anything
		return err
	}
	code, err := invite(o, approver, name)
	if err != nil {
		return dataError(err)
	}
	a, err := authority.Open(o)
	if err != nil {
		return dataError(err)
	}
	state, problem := a.State()
	if len(state.UserHandle) == 0 { // the code must not be typed at another address
		return dataError(fmt.Errorf("the address of the page is not known, so do not use a code: %w", problem))
	}
	page := "http://" + net.JoinHostPort(name+"."+state.Site(), port) + "/enroll"
	if cfg.Output == config.OutputJSON {
		return writeJSON(env.Stdout, invitationOutput{
			Code: code, Page: page, Approver: approver, ExpiresIn: int(authority.InvitationLife / time.Second),
		})
	}
	if env.Stdout == nil {
		return nil
	}
	var b strings.Builder
	if anew {
		b.WriteString("Every passkey is removed. Nothing can be approved until there is a new one. The rules stay in force.\n\n")
	}
	fmt.Fprintf(&b, "Open   %s\nCode   %s\n\n", page, code)
	fmt.Fprintf(&b, "Open the page in a browser on this machine and type the code there. It works once, for %d minutes.\n", int(authority.InvitationLife.Minutes()))
	fmt.Fprintf(&b, "The passkey is for %s. Do not give the code to anyone else, or to an agent.\n", shown(approver))
	switch {
	case !state.PasskeyMode:
		b.WriteString("Once it is made, only a passkey approves: weistack approve does not any more, and there is no way back.\n" +
			"From now on WeiStack v0.8 does not start with this data. v0.7 and older start and ignore the rules.\n")
	case !anew:
		b.WriteString("The page also asks for a passkey that approves here already.\n")
	}
	_, err = io.WriteString(env.Stdout, b.String())
	return err
}

// pageRE matches the address of an approval page.
var pageRE = regexp.MustCompile(`^http://(?:[a-z2-7]{10}\.weistack-[a-z2-7]{16}\.)?localhost:([1-9]\d{0,4})$`)

// enrollPort is the first part of the page's host, and its port, once the page has proven that it is
// this WeiStack's. The person types the code there, and whoever gets the code
// can make a passkey of their own, so without a proof there is no code.
func enrollPort(ctx context.Context, cfg config.Config, env Env) (name, port string, err error) {
	ctx, cancel := context.WithTimeout(ctx, approvalPollTimeout)
	defer cancel()
	port = strconv.Itoa(cfg.ApprovalsPort)
	if cfg.ApprovalsPort == 0 { // only the server knows which it got
		c, err := newApprovalsClient(cfg, env)
		if err != nil {
			return "", "", err
		}
		var list approvalListResp
		if err := c.call(ctx, http.MethodGet, "/_weistack/approvals", nil, &list); err != nil {
			return "", "", err
		}
		m := pageRE.FindStringSubmatch(list.Page)
		if m == nil {
			return "", "", dataError(fmt.Errorf("no code was made: the server on port %d has no approval page open. Start it with -iam=enforce, or see its log", cfg.Port))
		}
		port = m[1]
	}
	fix := "Start WeiStack with -iam=enforce first, and give this command the same -approvals-port and -tls-dir. If it runs, see its log: another program may have the port"
	if env.inService() {
		fix = "Another program may have the port: stop it, and run weistack service install again"
	}
	host := net.JoinHostPort("localhost", port)
	for _, ip := range []string{"127.0.0.1", "::1"} { // a browser may take either
		if ip == "::1" && !netx.HasIPv6Loopback() {
			continue
		}
		if name, err = provePage(ctx, tlsDir(cfg), net.JoinHostPort(ip, port), host); err != nil {
			return "", "", dataError(fmt.Errorf("no code was made: %w. %s", err, fix))
		}
	}
	return name, port, nil
}

var pageNameRE = regexp.MustCompile(`^[a-z2-7]{10}$`)

// provePage asks what listens on addr for what only a program that can read
// the files of WeiStack can answer. It returns the first part of the page's
// host.
func provePage(ctx context.Context, dir, addr, host string) (string, error) {
	question := rand.Text()
	prove := func(name string) (string, error) { return tlsca.Prove(dir, server.PageClaim(addr, question, name)) }
	_, err := prove("")
	if errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("WeiStack never ran with the directory %s", dir)
	}
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/proof?question="+question, nil)
	if err != nil {
		return "", err
	}
	req.Host = host
	client := &http.Client{ // a proxy or a redirect would lead elsewhere
		Transport:     &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("the approval page does not answer at %s", addr)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	name, proof, _ := strings.Cut(string(got), " ")
	want, noProof := prove(name)
	if err != nil || noProof != nil || !pageNameRE.MatchString(name) || !hmac.Equal([]byte(proof), []byte(want)) {
		return "", fmt.Errorf("what answers at %s is not the approval page of this WeiStack", addr)
	}
	return name, nil
}

// passkeyOutput is one passkey, for programs.
type passkeyOutput struct {
	ID       string    `json:"id"`
	Label    string    `json:"label"`
	Approver string    `json:"approver"`
	Status   string    `json:"status"`
	Synced   bool      `json:"synced"`
	Created  time.Time `json:"created"`
	LastUsed time.Time `json:"last_used"`
	// What the device and the browser said, "" when they did not.
	KeptIn     string `json:"kept_in"`
	Model      string `json:"model"`
	Attachment string `json:"attachment"`
}

// approvalsList implements "weistack approvals list". It reads the record,
// so it also works with the server stopped.
func approvalsList(env Env, args []string) error {
	cfg, o, _, help, err := passkeyArgs(env, args, agentFlags{}, 0, "usage: weistack approvals list [flags]")
	if help || err != nil {
		return err
	}
	a, err := authority.Open(o)
	if err != nil {
		return dataError(err)
	}
	state, problem := a.State()
	if none := (*authority.NoRulesError)(nil); problem != nil && !errors.As(problem, &none) {
		return dataError(problem)
	}
	keys := make([]passkeyOutput, 0, len(state.Passkeys))
	for _, p := range state.Passkeys {
		keys = append(keys, passkeyOutput{
			ID: p.Name(), Label: p.Label, Approver: p.Approver, Status: string(p.Status), Synced: p.Synced, Created: p.Created, LastUsed: p.LastUsed,
			KeptIn: passkey.Provider(p.Model), Model: p.Model, Attachment: p.Attachment,
		})
	}
	if cfg.Output == config.OutputJSON {
		return writeJSON(env.Stdout, map[string]any{"mode": state.Mode(), "passkeys": keys})
	}
	if env.Stdout == nil {
		return nil
	}
	if len(keys) == 0 {
		says := "No passkeys. The administrator approves, with weistack approve.\nTo approve with a passkey, run: " + approvalsCall(env, "enroll") + "\n"
		if state.PasskeyMode {
			says = "No passkeys, so nothing can be approved. Run: " + approvalsCall(env, "recover") + "\n"
		} else if !state.Exists {
			says += "This looked in " + shown(o.TLSDir) + ", where approvals have not been used. If your WeiStack keeps its files elsewhere, add its -tls-dir, or -service for the installed service.\n"
		}
		_, err := io.WriteString(env.Stdout, says)
		return err
	}
	w := tabwriter.NewWriter(env.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tNAME\tUSER\tSTATUS\tKEPT IN\tBACKED UP\tCREATED\tLAST USED\tLAST USED ON")
	const day = "2006-01-02 15:04 UTC"
	for _, k := range keys {
		synced := "no"
		if k.Synced {
			synced = "yes"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", k.ID, shown(k.Label), shown(k.Approver), k.Status, cmp.Or(k.KeptIn, "not known"), synced, k.Created.UTC().Format(day), k.LastUsed.UTC().Format(day), cmp.Or(passkey.From(k.Attachment), "not known"))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if len(state.Approvers().Active) == 1 {
		_, err = fmt.Fprintf(env.Stdout, "\nOnly one passkey can approve. Add a second one on another device, in case you lose it: %s\n", approvalsCall(env, "enroll"))
	}
	return err
}

// approvalsRevoke implements "weistack approvals revoke ID".
func approvalsRevoke(env Env, args []string) error {
	cfg, o, pos, help, err := passkeyArgs(env, args, agentFlags{}, 1, "usage: weistack approvals revoke ID [flags] (weistack approvals list shows the IDs)")
	if help || err != nil {
		return err
	}
	whose := "" // read before it is gone
	if a, err := authority.Open(o); err == nil {
		state, _ := a.State()
		for _, p := range state.Passkeys {
			if p.Name() == pos[0] {
				whose = fmt.Sprintf(" the passkey %s of %s", shown(p.Label), shown(p.Approver))
			}
		}
	}
	if err := authority.Revoke(o, pos[0]); err != nil {
		if errors.Is(err, authority.ErrUnknownPasskey) {
			err = fmt.Errorf("no passkey has the ID %q: see %s", shown(pos[0]), approvalsCall(env, "list"))
		}
		return dataError(err)
	}
	left := 0
	if a, err := authority.Open(o); err == nil {
		state, _ := a.State()
		left = len(state.Approvers().Active)
	}
	if cfg.Output == config.OutputJSON {
		return writeJSON(env.Stdout, map[string]any{"revoked": pos[0], "active": left})
	}
	if env.Stdout == nil {
		return nil
	}
	says := "Revoked" + whose + ". What it approved and was not used yet is not approved any more.\n"
	if left == 0 {
		says += "No passkey is left, so nothing can be approved. Run: " + approvalsCall(env, "recover") + "\n"
	}
	_, err = io.WriteString(env.Stdout, says)
	return err
}

// approvalsCall is how to run a command about passkeys from here.
func approvalsCall(env Env, command string) string {
	if env.inService() {
		return "sudo weistack approvals " + command + " -service"
	}
	return "weistack approvals " + command
}

// highNote says that nobody can approve what the rules of the high tier
// name, or "".
func highNote(env Env, rules *approval.Rules, state authority.State) string {
	if state.PasskeyMode {
		return ""
	}
	var ids []string
	for _, r := range rules.Rules {
		if r.Tier == approval.TierHigh {
			ids = append(ids, r.ID)
		}
	}
	if len(ids) == 0 {
		return ""
	}
	return "Note: only a passkey approves the calls of the high tier (" + strings.Join(ids, ", ") + "), and there is none here. They are refused until you run: " + approvalsCall(env, "enroll")
}
