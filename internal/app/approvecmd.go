package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/policy"
	coreprintable "github.com/victor-akande/weistack/internal/core/printable"
	"github.com/victor-akande/weistack/internal/server"
	"github.com/victor-akande/weistack/internal/service"
)

const approveUsage = "usage: weistack approve ID [-deny] [flags]"

// emptySessionPolicyHash is SHA-256 of no bytes, which IdentityOf uses
// when a request carries no session policy.
var emptySessionPolicyHash = func() string {
	sum := sha256.Sum256(nil)
	return hex.EncodeToString(sum[:])
}()

var executable = os.Executable // changed by tests

// howToApprove is the command that approves a call on this server, which
// listens on addr. isService is isInstalledService's answer.
func howToApprove(cfg config.Config, env Env, isService bool, src isolationSource, addr net.Addr) approval.Command {
	if isService {
		if m, err := src.readMarker(service.MarkerPath); err == nil && m.Binary != "" {
			return approval.Command{Service: m.Binary}
		}
	}
	// What docker exec runs gets the container's variables, as this did.
	given := func(name, value string) bool {
		return value != "" && (!cfg.InContainer || env.Getenv(config.EnvPrefix+name) != value)
	}
	c := approval.Command{
		OwnKeys: given("TLS_DIR", cfg.TLSDir) || given("ADMIN_ACCESS_KEY", cfg.AdminAccessKey) || given("ADMIN_SECRET_KEY", cfg.AdminSecretKey),
	}
	if exe, err := executable(); cfg.InContainer && err == nil {
		c.Image = exe == approval.ImageProgram
	}
	if host := clientHost(cfg); host != config.DefaultHost && host != "localhost" {
		c.Flags = append(c.Flags, "-host "+host)
	}
	if a, ok := addr.(*net.TCPAddr); ok && a.Port != config.DefaultPort {
		c.Flags = append(c.Flags, "-port "+strconv.Itoa(a.Port))
	}
	return c
}

// noAdminKeys says what to do when err is that this user has no
// administrator's keys, or may not read them. WeiStack may well be running,
// as another user. command is what was asked for, without its flags.
func noAdminKeys(cfg config.Config, env Env, command string, err error) error {
	if !errors.Is(err, errNoExistingAdmin) && !errors.Is(err, fs.ErrPermission) {
		return err
	}
	if env.inService() {
		return dataError(fmt.Errorf("%w: start the service first", errNoExistingAdmin))
	}
	way := "if WeiStack is running, give the -tls-dir that it was started with, as the user who started it; if not, start it first"
	if sys := newServiceSystem(); sys.GOOS != "windows" {
		if m, err := sys.ReadMarker(service.MarkerPath); err == nil && m.Binary != "" {
			way = fmt.Sprintf("for the service, run: sudo %s %s -service; for a WeiStack started from a terminal, give the -tls-dir that it was started with, as the user who started it", m.Binary, command)
		}
	}
	return dataError(fmt.Errorf("no administrator keys that this user can read in %s: %s", tlsDir(cfg), way))
}

// approveCommand implements "weistack approve ID [-deny]".
func approveCommand(ctx context.Context, env Env) error {
	args := env.Args[1:]
	if len(args) > 0 && (args[0] == "-h" || args[0] == "-help" || args[0] == "--help") {
		if env.Stderr != nil {
			fmt.Fprintln(env.Stderr, approveUsage)
		}
		return nil
	}
	var deny bool
	f := agentFlags{bools: map[string]*bool{"deny": &deny}}
	rest, err := f.take(args)
	if err != nil {
		return usageError(err)
	}
	cfg, pos, help, err := loadConfigArgs(rest, env)
	if help {
		return nil
	}
	if err != nil {
		return err
	}
	if len(pos) != 1 || strings.TrimSpace(pos[0]) == "" {
		return usageError(errors.New(approveUsage))
	}
	id := pos[0]

	c, err := newApprovalsClient(cfg, env)
	if err != nil {
		command := "approve " + shown(id)
		if deny {
			command += " -deny"
		}
		return noAdminKeys(cfg, env, command, err)
	}

	escapedID := url.PathEscape(id)
	details, sum, err := c.details(ctx, escapedID)
	if err != nil {
		var e *exitError
		if errors.As(err, &e) && e.status == http.StatusNotFound && e.hint == "" && err.Error() == approval.ErrNotFound.Error() {
			e.hint = "weistack approvals status, with the same flags (such as -service, -port and -tls-dir), lists the calls that wait, with their IDs"
		}
		return err
	}
	answer := map[string]string{"shown": sum}

	jsonOut := cfg.Output == config.OutputJSON

	if deny {
		var state approvalStateResp
		if err := c.call(ctx, http.MethodPost, "/_weistack/approvals/"+escapedID+"/deny", answer, &state); err != nil {
			return err
		}
		if jsonOut {
			return writeJSON(env.Stdout, state)
		}
		if env.Stdout != nil {
			fmt.Fprintln(env.Stdout, "Denied.")
		}
		return nil
	}

	if details.State != approval.Pending {
		if details.State == approval.Expired {
			return errApprovalExpired()
		}
		return apiError(http.StatusConflict, nil, "", approval.ErrEnded)
	}

	promptOut := env.Stdout
	if jsonOut {
		promptOut = env.Stderr // stdout stays clean JSON
	}
	if promptOut == nil {
		promptOut = io.Discard
	}
	width, err := showWidth(env, promptOut)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(promptOut, formatApprovalPrompt(details, width)); err != nil {
		return err
	}
	yes, err := askYes(ctx, env, promptOut, approveQuestion)
	if err != nil {
		return err
	}
	if !yes {
		declined := errors.New("Nothing was approved.") //nolint:staticcheck,revive // what the person reads
		if jsonOut {
			return declined
		}
		fmt.Fprintln(promptOut, declined)
		return &exitError{kind: "internal", code: exitInternal, reported: true, err: declined}
	}

	var state approvalStateResp
	if err := c.call(ctx, http.MethodPost, "/_weistack/approvals/"+escapedID+"/approve", answer, &state); err != nil {
		if c.expired(ctx, escapedID, details.ExpiresAt, err) {
			return errApprovalExpired()
		}
		return err
	}
	if jsonOut {
		return writeJSON(env.Stdout, state)
	}
	if env.Stdout != nil {
		fmt.Fprintf(env.Stdout, "Approved. The same call works once, until %s.\n", formatShortTime(state.ExpiresAt))
	}
	return nil
}

// details reads an approval, and gives the SHA-256 of what it read. The
// answer carries it, and counts only for exactly that.
func (c *approvalsClient) details(ctx context.Context, escapedID string) (d approvalDetailResp, sum string, err error) {
	var raw json.RawMessage
	if err := c.call(ctx, http.MethodGet, "/_weistack/approvals/"+escapedID+"/details", nil, &raw); err != nil {
		return d, "", err
	}
	if len(raw) == 0 || string(raw) == "null" {
		return d, "", dataError(errors.New("the answer was empty, so nothing was decided: check that the command reaches the right WeiStack (-host and -port)"))
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields() // it could not be shown
	if err := dec.Decode(&d); err != nil {
		return d, "", dataError(fmt.Errorf("this weistack cannot show all of the server's answer, so nothing was decided: use the same version as the server (%w)", err))
	}
	h := sha256.Sum256(raw)
	return d, hex.EncodeToString(h[:]), nil
}

func errApprovalExpired() error {
	return apiError(http.StatusConflict, nil, "", errors.New("the approval has expired, and nothing was approved: if the call is still wanted, it has to be sent again, and then waits under a new ID"))
}

// expired reports whether the server refused an answer because the
// approval's time had run out while the person was reading.
func (c *approvalsClient) expired(ctx context.Context, escapedID, expiresAt string, refused error) bool {
	if ee := (*exitError)(nil); !errors.As(refused, &ee) || ee.code != exitAPI {
		return false
	}
	var now approvalDetailResp
	if err := c.call(ctx, http.MethodGet, "/_weistack/approvals/"+escapedID+"/details", nil, &now); err == nil {
		return now.State == approval.Expired
	}
	end, err := time.Parse(time.RFC3339, expiresAt) // the server has forgotten it
	return err == nil && time.Now().After(end)
}

const approveQuestion = "Type yes to approve, anything else to stop:\n"

// formatApprovalPrompt renders what a person sees before approveQuestion,
// in lines of at most width columns. Every value from the request is
// escaped, and what does not fit goes on behind moreMargin, so that caller
// input cannot forge or hide lines.
func formatApprovalPrompt(d approvalDetailResp, width int) string {
	var b strings.Builder
	b.WriteString(wrapLines(formatApprovalHeader(d)+"\n"+formatApprovalTargets(d.Targets), width))
	b.WriteString("\nThis lets exactly this call through, once, within 10 minutes. It is for the\n")
	b.WriteString("resources listed, whatever their tags and settings are by then.\n")
	return b.String()
}

func formatApprovalHeader(d approvalDetailResp) string {
	var b strings.Builder
	if d.State == approval.Pending && d.ExpiresAt != "" {
		fmt.Fprintf(&b, "Approval %s, waiting until %s\n", shown(d.ID), formatShortTime(d.ExpiresAt))
	} else {
		fmt.Fprintf(&b, "Approval %s, %s", shown(d.ID), shown(string(d.State)))
		if d.EndedAt != "" {
			fmt.Fprintf(&b, " at %s", formatShortTime(d.EndedAt))
		}
		b.WriteByte('\n')
	}

	// Asked by
	asker := shown(d.Asker.Name)
	if asker == "" {
		asker = shown(d.Asker.AgencyID)
	}
	if asker == "" {
		asker = shown(d.Asker.UserID)
	}
	var askedParts []string
	if asker != "" {
		askedParts = append(askedParts, asker)
	}
	if d.Asker.Session != "" {
		askedParts = append(askedParts, "session "+shown(d.Asker.Session))
	}
	if d.Created != "" {
		askedParts = append(askedParts, "at "+formatShortTime(d.Created))
	}
	fmt.Fprintf(&b, "  %-11s%s\n", "Asked by", strings.Join(askedParts, ", "))

	// Identity details (account, agency, user, access key) so every bound
	// field of shownAsker is visible.
	var idParts []string
	if d.Asker.AccountID != "" {
		idParts = append(idParts, "account "+shown(d.Asker.AccountID))
	}
	if d.Asker.AgencyID != "" {
		idParts = append(idParts, "agency "+shown(d.Asker.AgencyID))
	}
	if d.Asker.UserID != "" {
		idParts = append(idParts, "user "+shown(d.Asker.UserID))
	}
	if d.Asker.AccessKeyID != "" {
		idParts = append(idParts, "key "+shown(d.Asker.AccessKeyID))
	}
	if len(idParts) > 0 {
		fmt.Fprintf(&b, "  %-11s%s\n", "Identity", strings.Join(idParts, ", "))
	}

	if len(d.Asker.Lineage) > 0 {
		links := make([]string, len(d.Asker.Lineage))
		for i, l := range d.Asker.Lineage {
			links[i] = shown(l)
		}
		fmt.Fprintf(&b, "  %-11s%s\n", "Lineage", strings.Join(links, " -> "))
	}

	// Started by
	var started string
	if d.Asker.RootKeyID == identity.RootPassword {
		started = "password"
	} else if d.Asker.RootKeyID != "" {
		started = "key " + shown(d.Asker.RootKeyID)
	}
	root := shown(d.Asker.RootUserID)
	if d.Asker.RootUserName != "" {
		root = shown(d.Asker.RootUserName) + " (" + root + ")"
	}
	switch {
	case root != "" && started != "":
		started += " of " + root
	case root != "":
		started = root
	}
	if d.Asker.SessionPolicy != "" && d.Asker.SessionPolicy != emptySessionPolicyHash {
		pol := "limited by session policies " + shortHash(d.Asker.SessionPolicy, 16)
		if started != "" {
			started += ", " + pol
		} else {
			started = pol
		}
	}
	if started != "" {
		fmt.Fprintf(&b, "  %-11s%s\n", "Started by", started)
	}

	// Call
	where := shown(d.Service)
	if d.Region != "" {
		where += ", " + shown(d.Region)
	}
	fmt.Fprintf(&b, "  %-11s%s %s (%s)\n", "Call", shown(d.Method), shown(d.Path), where)

	if d.Bucket != "" {
		fmt.Fprintf(&b, "  %-11s%s\n", "Bucket", shown(d.Bucket))
	}
	if d.Query != "" {
		fmt.Fprintf(&b, "  %-11s%s\n", "Query", shown(d.Query))
	}

	// Bound headers
	for _, h := range d.Headers {
		if h.Hidden {
			fmt.Fprintf(&b, "  %-11s%s: (hidden, hash %s)\n", "Header", shown(h.Name), shortHash(h.Hash, 16))
		} else {
			fmt.Fprintf(&b, "  %-11s%s: %s\n", "Header", shown(h.Name), shown(h.Value))
		}
	}

	// Body
	switch {
	case d.Body.Bytes == 0:
		fmt.Fprintf(&b, "  %-11snone\n", "Body")
	case d.Body.Kind == "json" || d.Body.Kind == "xml":
		hash := "sha256 " + shortHash(d.Body.SHA256, 16)
		if d.Body.SHA256 == "" { // a value is hidden
			hash = "hash " + shortHash(d.Body.Hash, 16)
		}
		fmt.Fprintf(&b, "  %-11s%d bytes (%s, %s):\n", "Body", d.Body.Bytes, d.Body.Kind, hash)
		b.WriteString(formatBody(d.Body.Text))
		if strings.Contains(d.Body.Text, audit.HiddenValue) {
			fmt.Fprintf(&b, "  %-11sthis body has secret values that are not shown (%s)\n", "Warning", audit.HiddenValue)
		}
	default:
		ct := headerValue(d.Headers, "Content-Type")
		if ct == "" {
			ct = "application/octet-stream"
		}
		fmt.Fprintf(&b, "  %-11s%d bytes of %s, sha256 %s\n", "Body", d.Body.Bytes, shown(ct), shown(d.Body.SHA256))
		if isOBSObjectContent(d) {
			b.WriteString("  The content itself is not shown; compare the SHA-256 above before approving.\n")
		} else {
			fmt.Fprintf(&b, "  %-11sWeiStack cannot show this body, so you cannot see what it asks for\n", "Warning")
		}
	}

	if d.How != "" {
		fmt.Fprintf(&b, "  %-11s%s\n", "How", shown(d.How))
	}
	if d.Reason != "" {
		fmt.Fprintf(&b, "  %-11s%s\n", "Reason", shown(d.Reason))
	}
	if len(d.Rules) > 0 && !allRulesOnTargets(d.Rules, d.Targets) {
		escaped := make([]string, len(d.Rules))
		for i, r := range d.Rules {
			escaped[i] = shown(r)
		}
		fmt.Fprintf(&b, "  %-11s%s\n", "Rules", strings.Join(escaped, ", "))
	}
	if d.Set != "" {
		fmt.Fprintf(&b, "  %-11s%s\n", "Set", shortHash(d.Set, 16))
	}
	return b.String()
}

func allRulesOnTargets(rules []string, targets []approval.Target) bool {
	seen := map[string]bool{}
	for _, t := range targets {
		for _, r := range t.Rules {
			seen[r] = true
		}
	}
	for _, r := range rules {
		if !seen[r] {
			return false
		}
	}
	return true
}

func headerValue(headers []approval.Header, name string) string {
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) && !h.Hidden {
			return h.Value
		}
	}
	return ""
}

// isOBSObjectContent reports whether d is an OBS PUT whose body only
// becomes an object's content (no query but a plain upload's, no copy source, both bucket and
// key present).
func isOBSObjectContent(d approvalDetailResp) bool {
	if d.Body.Kind != "other" || d.Service != "obs" || d.Method != http.MethodPut || !server.PlainPutQuery(d.Query) {
		return false
	}
	for _, h := range d.Headers {
		if strings.EqualFold(h.Name, "X-Obs-Copy-Source") || strings.EqualFold(h.Name, "X-Amz-Copy-Source") {
			return false
		}
	}
	path := strings.TrimPrefix(d.Path, "/")
	bucket := d.Bucket
	if bucket == "" {
		var rest string
		bucket, rest, _ = strings.Cut(path, "/")
		path = rest
		var err error
		if bucket, err = url.PathUnescape(bucket); err != nil {
			return false
		}
	}
	key, err := url.PathUnescape(path)
	return err == nil && bucket != "" && key != ""
}

// formatBody keeps the line breaks of a JSON or XML body, and puts
// bodyMargin before each line. A tab that indents is four spaces; any other
// one, and whatever else is hidden, is escaped.
func formatBody(text string) string {
	var b strings.Builder
	for line := range strings.Lines(text) {
		line = strings.TrimSuffix(line, "\n")
		rest := strings.TrimLeft(line, " \t")
		b.WriteString(bodyMargin)
		b.WriteString(strings.ReplaceAll(line[:len(line)-len(rest)], "\t", "    "))
		b.WriteString(coreprintable.Escape(rest))
		b.WriteByte('\n')
	}
	return b.String()
}

func formatApprovalTargets(ts []approval.Target) string {
	var b strings.Builder
	total := countActedResources(ts)
	ruled := countRuledResources(ts)
	switch {
	case total == 1:
		b.WriteString("It acts on 1 resource:\n")
	case ruled > 0:
		fmt.Fprintf(&b, "It acts on %d resources, %d of them named by a rule:\n", total, ruled)
	default:
		fmt.Fprintf(&b, "It acts on %d resources:\n", total)
	}

	var mains []approval.Target
	var deps []approval.Target
	for _, t := range ts {
		if t.For == "" {
			mains = append(mains, t)
		} else {
			deps = append(deps, t)
		}
	}

	usedDep := make([]bool, len(deps))
	shownBuckets := map[string]bool{}
	hasSMNTemplate := false

	for _, t := range mains {
		b.WriteString(formatMainTarget(t))
		// Bucket detail entries first, deduplicated across the approval.
		for i, dep := range deps {
			if usedDep[i] || dep.For != t.Action || dep.Of != t.URN {
				continue
			}
			if !isBucketDetailEntry(dep) {
				continue
			}
			usedDep[i] = true
			key := dep.Name + "|" + dep.Created.UTC().Format(time.RFC3339Nano)
			if shownBuckets[key] {
				continue
			}
			shownBuckets[key] = true
			b.WriteString(formatBucketDetail(dep))
		}
		// Other dependents of this target, in order.
		for i, dep := range deps {
			if usedDep[i] || dep.For != t.Action || dep.Of != t.URN {
				continue
			}
			usedDep[i] = true
			if dep.For == "smn:topic:publish" && dep.Effect == approval.EffectUses && !isSelfTargetEntry(dep) {
				hasSMNTemplate = true
			}
			b.WriteString(formatDependentTarget(dep))
		}
	}

	// Any dependents whose parent was not among the main targets are still
	// shown so nothing in the approval is ever hidden.
	for i, dep := range deps {
		if usedDep[i] {
			continue
		}
		if isBucketDetailEntry(dep) {
			key := dep.Name + "|" + dep.Created.UTC().Format(time.RFC3339Nano)
			if !shownBuckets[key] {
				shownBuckets[key] = true
				b.WriteString(formatBucketDetail(dep))
			}
			continue
		}
		if dep.For == "smn:topic:publish" && dep.Effect == approval.EffectUses && !isSelfTargetEntry(dep) {
			hasSMNTemplate = true
		}
		b.WriteString(formatDependentTarget(dep))
	}

	if hasSMNTemplate {
		b.WriteString("  This does not show the text of a template. Read it in SMN before you approve.\n")
	}
	return b.String()
}

func countRuledResources(ts []approval.Target) int {
	n := 0
	for _, t := range ts {
		if t.Refused || isSelfTargetEntry(t) || isMadeEntry(t) || isBucketDetailEntry(t) {
			continue
		}
		if len(t.Rules) > 0 {
			n++
		}
	}
	return n
}

func formatMainTarget(t approval.Target) string {
	var parts []string
	parts = append(parts, shown(t.Action))

	switch {
	case t.Found:
		if t.Name != "" {
			parts = append(parts, shown(t.Name))
		}
		if t.ID != "" && t.ID != t.Name {
			parts = append(parts, shown(t.ID))
		}
		if !t.Created.IsZero() {
			parts = append(parts, "created "+t.Created.UTC().Format("2006-01-02 15:04:05"))
		}
		if t.Name == "" && t.ID == "" && t.URN != "" {
			parts = append(parts, shown(t.URN))
		}
	case t.Name != "":
		parts = append(parts, shown(t.Name))
		if t.ID != "" && t.ID != t.Name {
			parts = append(parts, shown(t.ID))
		}
		if !t.Created.IsZero() {
			parts = append(parts, "created "+t.Created.UTC().Format("2006-01-02 15:04:05"))
		} else if t.Hash != "" {
			parts = append(parts, targetHash(t))
		}
	case t.ID != "":
		parts = append(parts, shown(t.ID))
		if !t.Created.IsZero() {
			parts = append(parts, "created "+t.Created.UTC().Format("2006-01-02 15:04:05"))
		}
	case t.Refused:
		if t.URN != "" {
			parts = append(parts, shown(t.URN))
		}
	case t.URN == "" || policy.NamesNone(t.URN):
		parts = append(parts, "does not exist yet: read Call")
	default:
		parts = append(parts, shown(t.URN), "WeiStack has no name for this type")
	}

	parts = append(parts, formatRuleBracket(t))
	return "  " + strings.Join(parts, "   ") + "\n"
}

func formatBucketDetail(dep approval.Target) string {
	desc := shown(dep.Name)
	if desc == "" {
		desc = shown(dep.ID)
	}
	if !dep.Created.IsZero() {
		desc += ", created " + dep.Created.UTC().Format("2006-01-02 15:04:05")
	}
	return fmt.Sprintf("    %-14s%s\n", "in bucket", desc)
}

// targetHash shows what pins t. An object's is not the SHA-256 of its
// content, and somebody could compare it with one.
func targetHash(t approval.Target) string {
	word := "sha256 "
	if u, ok := authz.ParseURN(t.URN); ok && u.Service == "obs" && u.Type == "object" {
		word = "version "
	}
	return word + shortHash(t.Hash, 12)
}

// namesNoObject reports whether dep says that a write finds no object under
// its key, or replaces none yet: it has no version to show.
func namesNoObject(dep approval.Target) bool {
	u, ok := authz.ParseURN(dep.URN)
	return ok && u.Service == "obs" && u.Type == "object" && dep.Effect == approval.EffectUses && dep.ID == "" && dep.For != "obs:object:getObject"
}

func formatDependentTarget(dep approval.Target) string {
	self := isSelfTargetEntry(dep)
	label := dependentEffectLabel(dep.Effect, self)

	var prefix string
	if len(label) < 14 {
		prefix = fmt.Sprintf("    %-14s", label)
	} else {
		prefix = fmt.Sprintf("    %s   ", label)
	}

	noun := ""
	if !self {
		noun = dependentNoun(dep.Action)
	}

	var main string
	switch {
	case dep.Name != "":
		main = shown(dep.Name)
	case dep.ID != "":
		main = shown(dep.ID)
	case dep.URN != "":
		main = shown(dep.URN)
	}
	if noun != "" {
		if main != "" {
			main = noun + " " + main
		} else {
			main = noun
		}
	}

	var details []string
	if main != "" {
		details = append(details, main)
	}
	if !self && dep.ID != "" && dep.ID != dep.Name && dep.Name != "" {
		details = append(details, shown(dep.ID))
	}

	line := strings.Join(details, "   ")
	if !dep.Created.IsZero() {
		if line != "" {
			line += ", created " + dep.Created.UTC().Format("2006-01-02 15:04:05")
		} else {
			line = "created " + dep.Created.UTC().Format("2006-01-02 15:04:05")
		}
	}
	// The hash of a thing that is not there yet tells a person nothing. An
	// entry with an ID is of a thing that is, such as an EIP's port.
	unmade := dep.Effect == approval.EffectCreated || (dep.ID == "" && dep.URN != "" && policy.NamesNone(dep.URN))
	if dep.Hash != "" && !unmade && !namesNoObject(dep) {
		h := targetHash(dep)
		if line != "" {
			line += ", " + h
		} else {
			line = h
		}
	}

	if dep.Refused || dep.Action != "" || len(dep.Rules) > 0 {
		line += "   " + formatRuleBracket(dep)
	}
	return prefix + line + "\n"
}

func dependentEffectLabel(effect string, self bool) string {
	if self {
		switch effect {
		case approval.EffectDeleted:
			return "this one"
		case "replaced":
			return "replaces"
		case approval.EffectReleased:
			return "lets go"
		case approval.EffectAttached:
			return "attaches"
		case approval.EffectUses:
			return "now"
		default:
			return "now"
		}
	}
	switch effect {
	case approval.EffectDeleted:
		return "also deleted"
	case "replaced":
		return "also replaced"
	case approval.EffectReleased:
		return "also released"
	case approval.EffectAttached:
		return "also attached"
	case "created":
		return "also made"
	case approval.EffectSentTo:
		return "will be sent to"
	case approval.EffectUses:
		return "uses"
	default:
		return shown(effect)
	}
}

func dependentNoun(action string) string {
	switch action {
	case "evs:volumes:delete":
		return "disk"
	case "evs:snapshots:delete":
		return "snapshot"
	case "eip:publicIps:delete", "eip:publicIps:associateInstance", "eip:publicIps:disassociateInstance":
		return "EIP"
	case "eip:bandwidths:delete", "eip:bandwidths:insertPublicIps":
		return "bandwidth"
	case "ecs:cloudServers:attach":
		return "server"
	case "elb:listeners:delete":
		return "listener"
	case "elb:pools:delete":
		return "pool"
	case "elb:members:delete":
		return "member"
	case "elb:healthmonitors:delete":
		return "health monitor"
	case "elb:l7policies:delete":
		return "L7 policy"
	case "elb:l7rules:delete":
		return "L7 rule"
	case "vpc:securityGroupRules:delete":
		return "rule:"
	case "smn:topic:deleteSubscription":
		return "subscription:"
	case "iam::deleteAccessKey", "iam:credentials:deleteCredentialV5":
		return "access key"
	case "obs:bucket:createBucket":
		return "bucket"
	default:
		return ""
	}
}

func formatRuleBracket(t approval.Target) string {
	if t.Refused {
		return "[will be refused by policy]"
	}
	if len(t.Rules) == 0 {
		return "[no rule]"
	}
	escaped := make([]string, len(t.Rules))
	for i, r := range t.Rules {
		escaped[i] = shown(r)
	}
	if len(escaped) == 1 {
		return "[rule " + escaped[0] + "]"
	}
	return "[rules " + strings.Join(escaped, ", ") + "]"
}

func shortHash(h string, n int) string {
	h = shown(h)
	if len(h) > n {
		return h[:n]
	}
	return h
}
