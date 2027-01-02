package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/authority"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/server"
)

const approvalsRulesUsage = "usage: weistack approvals rules starter\n" +
	"       weistack approvals rules show [flags]\n" +
	"       weistack approvals rules test -f FILE [-uncovered] [-baseline FILE|starter] [-strict] [flags]\n" +
	"       weistack approvals rules apply FILE [flags]"

// rulesOptions gives Analyze what the server knows about each action.
func rulesOptions(base *approval.Rules, name string) approval.AnalyzeOptions {
	return approval.AnalyzeOptions{
		Baseline:         base,
		BaselineName:     name,
		WhyNotApprovable: server.WhyNotApprovable,
		TakesAlong:       takenFromServer(server.TakesAlong()),
		AlsoHolds:        takenFromServer(server.AlsoHolds()),
	}
}

func takenFromServer(rows []server.Taken) []approval.Taken {
	out := make([]approval.Taken, 0, len(rows))
	for _, r := range rows {
		out = append(out, approval.Taken(r))
	}
	return out
}

func approvalsRules(ctx context.Context, env Env, args []string) error {
	if len(args) == 0 {
		return usageError(errors.New(approvalsRulesUsage))
	}
	switch args[0] {
	case "starter":
		return approvalsRulesStarter(env, args[1:])
	case "show":
		return approvalsRulesShow(env, args[1:])
	case "test":
		return approvalsRulesTest(env, args[1:])
	case "apply":
		return approvalsRulesApply(ctx, env, args[1:])
	case "-h", "-help", "--help":
		if env.Stderr != nil {
			fmt.Fprintln(env.Stderr, approvalsRulesUsage)
		}
		return nil
	default:
		return usageError(fmt.Errorf("%s; unexpected argument %q", approvalsRulesUsage, args[0]))
	}
}

func approvalsRulesStarter(env Env, args []string) error {
	_, rest, help, err := loadConfigArgs(args, env)
	if help {
		return nil
	}
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return usageError(fmt.Errorf("weistack approvals rules starter takes no arguments; unexpected argument %q", rest[0]))
	}
	if env.Stderr != nil {
		_, _ = io.WriteString(env.Stderr, approval.StarterNote())
	}
	if env.Stdout != nil {
		_, err = env.Stdout.Write(approval.StarterJSON())
		return err
	}
	return nil
}

func approvalsRulesShow(env Env, args []string) error {
	cfg, rest, help, err := loadConfigArgs(args, env)
	if help {
		return nil
	}
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return usageError(fmt.Errorf("weistack approvals rules show takes no arguments; unexpected argument %q", rest[0]))
	}
	o := authority.Options{TLSDir: tlsDir(cfg)}
	a, err := authority.Open(o)
	if err != nil {
		return dataError(err)
	}
	state, problem := a.State() // passkeys do not change what the rules are
	rules, epoch := state.Rules, state.Epoch
	if problem != nil {
		if none := (*authority.NoRulesError)(nil); !errors.As(problem, &none) {
			return dataError(problem)
		}
		rules = nil
	}
	if rules == nil {
		if env.Stderr != nil {
			fmt.Fprintln(env.Stderr, "No rules.")
		}
		return nil
	}
	raw, err := readVerifiedRulesBytes(o.TLSDir, epoch)
	if err != nil {
		return dataError(err)
	}
	if env.Stdout != nil {
		_, err = env.Stdout.Write(raw)
		return err
	}
	return nil
}

func readVerifiedRulesBytes(dir, epoch string) ([]byte, error) {
	_, wantHash, _ := strings.Cut(epoch, ":")
	for _, name := range []string{"rules.json", "rules.json.next"} {
		p := filepath.Join(dir, authority.DirName, name)
		b, err := os.ReadFile(p) //nolint:gosec // verified by authority.Open
		if err != nil {
			continue
		}
		sum := sha256.Sum256(b)
		if wantHash == "" || hex.EncodeToString(sum[:]) == wantHash {
			return b, nil
		}
	}
	return nil, errors.New("the approval rules file could not be read")
}

func approvalsRulesTest(env Env, args []string) error {
	var (
		fileFlag     string
		baselineFlag = "starter"
		uncovered    bool
		strict       bool
	)
	f := agentFlags{
		values: map[string]*string{"f": &fileFlag, "baseline": &baselineFlag},
		bools:  map[string]*bool{"uncovered": &uncovered, "strict": &strict},
	}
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
	if len(pos) > 0 {
		return usageError(fmt.Errorf("unexpected argument %q\n%s", pos[0], approvalsRulesUsage))
	}
	if fileFlag == "" {
		return usageError(errors.New("give a rules file with -f FILE (or -f - for stdin)"))
	}
	raw, err := readRulesInput(env, fileFlag)
	if err != nil {
		return err
	}
	parsed, err := approval.ParseRules(raw)
	if err != nil {
		return usageError(err)
	}
	base, baseName, err := loadBaseline(baselineFlag)
	if err != nil {
		return usageError(err)
	}
	analysis := approval.Analyze(parsed, rulesOptions(base, baseName))
	if !uncovered {
		analysis.Coverage.Uncovered = nil
	}
	if cfg.Output == config.OutputJSON {
		if err := writeJSON(env.Stdout, analysis); err != nil {
			return err
		}
	} else if env.Stdout != nil {
		if _, err := io.WriteString(env.Stdout, formatRulesAnalysis(analysis, uncovered)); err != nil {
			return err
		}
	}
	if a, err := authority.Open(authority.Options{TLSDir: tlsDir(cfg)}); err == nil && env.Stderr != nil {
		state, _ := a.State()
		note := highNote(env, parsed, state)
		if note != "" && !state.Exists { // the rules may be for another server, such as the service
			note = "Note: the high tier needs a passkey. This checks only the rules, and not whether their server has one: weistack approvals list says so."
		}
		if note != "" {
			fmt.Fprintln(env.Stderr, note)
		}
	}
	if strict && analysis.StrictFailed() {
		return &exitError{kind: "strict", code: exitInternal, reported: true, err: errors.New("rules failed strict check")}
	}
	return nil
}

type rulesApplyOutput struct {
	Analysis approval.Analysis `json:"analysis"`
	Added    []string          `json:"added"`
	Removed  []string          `json:"removed"`
	Changed  []string          `json:"changed"`
	Epoch    string            `json:"epoch"`
	InForce  bool              `json:"in_force"`
	Note     string            `json:"note,omitempty"`
}

func approvalsRulesApply(ctx context.Context, env Env, args []string) error {
	cfg, pos, help, err := loadConfigArgs(args, env)
	if help {
		return nil
	}
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError(errors.New("usage: weistack approvals rules apply FILE [flags] (use - to read from stdin)"))
	}
	fileArg := pos[0]
	if env.inService() && fileArg != "-" {
		return usageError(errors.New("approvals rules apply -service requires - as FILE (read the rules from stdin)"))
	}
	raw, err := readRulesInput(env, fileArg)
	if err != nil {
		return err
	}
	parsed, err := approval.ParseRules(raw)
	if err != nil {
		return usageError(err)
	}

	o := authority.Options{TLSDir: tlsDir(cfg)}
	if env.Stderr != nil {
		o.Log = slog.New(slog.NewTextHandler(env.Stderr, nil))
	}
	// Inspect existing rules first so a damaged authority stops before any
	// output and so we can report added, removed and changed IDs.
	var oldRules *approval.Rules
	existing, err := authority.Open(o)
	if err != nil {
		return dataError(err)
	}
	oldRules, _, _ = existing.Current()

	analysis := approval.Analyze(parsed, rulesOptions(approval.Starter(), "the starter"))
	analysis.Coverage.Uncovered = nil

	added, removed, changed := approval.DiffRules(oldRules, parsed)
	jsonOut := cfg.Output == config.OutputJSON
	if env.Stdout != nil && !jsonOut { // before anything changes, or can fail
		if _, err := io.WriteString(env.Stdout, formatRulesPlan(analysis, added, removed, changed)); err != nil {
			return err
		}
	}

	epoch, err := authority.Apply(o, raw)
	if err != nil {
		return dataError(err)
	}

	ctx, cancel := context.WithTimeout(ctx, approvalPollTimeout+5*time.Second)
	defer cancel()
	inForce, silent, err := waitForServerEpoch(ctx, cfg, env, epoch)
	if err != nil {
		return savedError("the rules are saved", err)
	}

	note := ""
	if len(parsed.Rules) > 0 {
		note = downgradeNote
		if env.onSystemd() {
			note = downgradeNoteSystemd
		}
		if state, _ := existing.State(); highNote(env, parsed, state) != "" {
			note = highNote(env, parsed, state) + "\n" + note
		}
	}

	if jsonOut {
		if added == nil {
			added = []string{}
		}
		if removed == nil {
			removed = []string{}
		}
		if changed == nil {
			changed = []string{}
		}
		return writeJSON(env.Stdout, rulesApplyOutput{
			Analysis: analysis,
			Added:    added,
			Removed:  removed,
			Changed:  changed,
			Epoch:    epoch,
			InForce:  inForce,
			Note:     note,
		})
	}
	if env.Stdout != nil {
		_, err = io.WriteString(env.Stdout, formatRulesResult(len(parsed.Rules), inForce, silent, note))
		return err
	}
	return nil
}

func readRulesInput(env Env, file string) ([]byte, error) {
	if file == "-" {
		b, err := io.ReadAll(io.LimitReader(env.stdinReader(), approval.MaxRulesBytes+1))
		if err != nil {
			return nil, usageError(fmt.Errorf("reading rules from stdin: %w", err))
		}
		return b, nil
	}
	f, err := os.Open(file) //nolint:gosec // operator-chosen rules file
	if err != nil {
		return nil, usageError(fmt.Errorf("reading rules file %s: %w", file, err))
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, approval.MaxRulesBytes+1))
	if err != nil {
		return nil, usageError(fmt.Errorf("reading rules file %s: %w", file, err))
	}
	return b, nil
}

func loadBaseline(spec string) (*approval.Rules, string, error) {
	if spec == "" || spec == "starter" {
		return approval.Starter(), "the starter", nil
	}
	f, err := os.Open(spec) //nolint:gosec // operator-chosen baseline file
	if err != nil {
		return nil, "", fmt.Errorf("reading -baseline %s: %w", spec, err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, approval.MaxRulesBytes+1))
	if err != nil {
		return nil, "", fmt.Errorf("reading -baseline %s: %w", spec, err)
	}
	rs, err := approval.ParseRules(b)
	if err != nil {
		return nil, "", fmt.Errorf("-baseline %s: %w", spec, err)
	}
	return rs, spec, nil
}

func formatRulesAnalysis(a approval.Analysis, uncovered bool) string {
	var b strings.Builder
	var forSome []string // the rules with approval.SomePrincipalsWarning
	for _, r := range a.Rules {
		label := "rule " + r.ID
		if r.Tier != "" && r.Tier != approval.TierStandard {
			label += " (" + r.Tier + ")"
		}
		value := formatActionCount(len(r.Actions)) + summarizeActions(r.Actions) + scopeSuffix(r.SomeResources, r.SomePrincipals)
		writeRuleRow(&b, label, value)
		for _, w := range r.Warnings {
			if w == approval.SomePrincipalsWarning {
				forSome = append(forSome, r.ID)
				continue
			}
			fmt.Fprintf(&b, "  warning: %s\n", w)
		}
		for _, n := range r.DoesNotCover {
			fmt.Fprintf(&b, "  does not cover: %s\n", n.Text)
		}
		for _, n := range r.AlsoRefuses {
			fmt.Fprintf(&b, "  also refuses: %s\n", n.Text)
		}
		for _, n := range r.AlsoHoldsBack {
			fmt.Fprintf(&b, "  also holds back: %s\n", n.Text)
		}
		for _, n := range r.CannotBeApproved {
			fmt.Fprintf(&b, "  cannot be approved: %s\n", n.Text)
		}
	}
	if len(forSome) > 0 {
		fmt.Fprintf(&b, "warning for %s: %s\n", strings.Join(forSome, ", "), approval.SomePrincipalsWarning)
	}
	writeRuleRow(&b, "changing actions",
		fmt.Sprintf("%d: %d covered, %d partly, %d not", a.Coverage.Total, a.Coverage.Covered, a.Coverage.Partly, a.Coverage.Not))
	if uncovered && len(a.Coverage.Uncovered) > 0 {
		b.WriteString("uncovered:\n")
		for _, act := range a.Coverage.Uncovered {
			fmt.Fprintf(&b, "  %s\n", act)
		}
	}
	if a.Baseline != nil {
		writeRuleRow(&b, "against "+a.Baseline.Name, formatBaselineValue(*a.Baseline))
	}
	b.WriteString("This does not say your rules are complete. It says what they leave out.\n")
	return b.String()
}

// formatRulesPlan is what apply is about to do.
func formatRulesPlan(a approval.Analysis, added, removed, changed []string) string {
	var b strings.Builder
	b.WriteString(formatRulesAnalysis(a, false))
	writeRuleRow(&b, "added", joinOrNone(added))
	writeRuleRow(&b, "removed", joinOrNone(removed))
	writeRuleRow(&b, "changed", joinOrNone(changed))
	return b.String()
}

// formatRulesResult is what apply did.
func formatRulesResult(rules int, inForce bool, silent, note string) string {
	s := formatInForce(rules, inForce, silent)
	if note != "" {
		s += note + "\n"
	}
	return s
}

func writeRuleRow(b *strings.Builder, label, value string) {
	if len(label) < 27 {
		fmt.Fprintf(b, "%-28s%s\n", label, value)
	} else {
		fmt.Fprintf(b, "%s  %s\n", label, value)
	}
}

func formatActionCount(n int) string {
	s := fmt.Sprintf("%d actions", n)
	if n == 1 {
		s = "1 action"
	}
	if len(s) < 10 {
		return fmt.Sprintf("%-11s", s)
	}
	return s + "  "
}

func summarizeActions(acts []string) string {
	const limit = 3
	if len(acts) <= limit {
		return strings.Join(acts, ", ")
	}
	return strings.Join(acts[:limit], ", ") + ", ..."
}

func scopeSuffix(someResources, somePrincipals bool) string {
	switch {
	case someResources && somePrincipals:
		return " (some resources, some principals)"
	case someResources:
		return " (some resources)"
	case somePrincipals:
		return " (some principals)"
	default:
		return ""
	}
}

func formatBaselineValue(br approval.BaselineReport) string {
	var parts []string
	if len(br.Missing) > 0 {
		parts = append(parts, "missing: "+strings.Join(br.Missing, ", "))
	}
	if len(br.Narrower) > 0 {
		parts = append(parts, "partly covered: "+strings.Join(br.Narrower, ", "))
	}
	if len(parts) == 0 {
		return "all covered"
	}
	return strings.Join(parts, "; ")
}

func joinOrNone(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(items, ", ")
}
