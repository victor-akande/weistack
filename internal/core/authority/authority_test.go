package authority

import (
	"bytes"
	"errors"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/approval"
)

const (
	otherRules = `{"version":1,"rules":[{"id":"buckets","actions":["obs:bucket:deleteBucket"]},{"id":"disks","actions":["evs:volumes:delete"]}]}`
	emptyRules = `{"version":1,"rules":[]}`
)

func mustApply(t *testing.T, o Options, rules string) string {
	t.Helper()
	epoch, err := Apply(o, []byte(rules))
	if err != nil {
		t.Fatal(err)
	}
	return epoch
}

func mustOpen(t *testing.T, o Options) *Authority {
	t.Helper()
	a, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// ids names the rules in force: "none" when there are none at all.
func ids(rs *approval.Rules) string {
	if rs == nil {
		return "none"
	}
	var out []string
	for _, r := range rs.Rules {
		out = append(out, r.ID)
	}
	return strings.Join(out, ",")
}

// wantRules checks what a new start has in force, and no problem.
func wantRules(t *testing.T, o Options, want string) {
	t.Helper()
	state, err := mustOpen(t, o).State()
	rules := state.Rules
	if err != nil || ids(rules) != want {
		t.Fatalf("a start has the rules %s (%v), want %s", ids(rules), err, want)
	}
}

func journalOf(t *testing.T, o Options) []Entry {
	t.Helper()
	b, err := os.ReadFile(o.inside(recordName))
	if err != nil {
		t.Fatal(err)
	}
	r, err := parseRecord(b)
	if err != nil {
		t.Fatal(err)
	}
	return r.Journal
}

func remove(t *testing.T, path string) {
	t.Helper()
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
}

func edit(t *testing.T, path, old, repl string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Replace(string(b), old, repl, 1)
	if s == string(b) {
		t.Fatalf("%q is not in %s", old, path)
	}
	mustWrite(t, path, s, fileMode)
}

// foreign makes lstat say that path belongs to somebody else.
func foreign(t *testing.T, path string) {
	set(t, &lstat, func(p string) (meta, error) {
		m, err := lstatFile(p)
		if p == path && err == nil {
			m.uid++
		}
		return m, err
	})
}

// row is a row of the start table: a good authority, and what happens to
// it.
type row struct {
	name  string
	rules string // applied first; "" for a record without rules
	spoil func(t *testing.T, o *Options)
	// The start: refuse with why, or go on with a problem that says why,
	// or simply go on, when why is empty.
	refuse, problem bool
	why             string
	path            string // of the refusal, relative to the TLS directory
	unix, notRoot   bool
	// A row that only a new start can meet.
	startOnly bool
}

func inDir(name string) string { return filepath.Join(DirName, name) }

func rows() []row {
	const missing = "the approvals record is missing"
	mode := func(name string, m fs.FileMode) func(*testing.T, *Options) {
		return func(t *testing.T, o *Options) { mustChmod(t, o.path(name), m) }
	}
	del := func(names ...string) func(*testing.T, *Options) {
		return func(t *testing.T, o *Options) {
			for _, n := range names {
				remove(t, o.path(n))
			}
		}
	}
	link := func(name string) func(*testing.T, *Options) {
		return func(t *testing.T, o *Options) {
			to := filepath.Join(t.TempDir(), "elsewhere")
			if err := os.Rename(o.path(name), to); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(to, o.path(name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	owner := func(name string) func(*testing.T, *Options) {
		return func(t *testing.T, o *Options) { foreign(t, o.path(name)) }
	}
	rec := func(old, repl string) func(*testing.T, *Options) {
		return func(t *testing.T, o *Options) { edit(t, o.inside(recordName), old, repl) }
	}
	rootWitness := func(t *testing.T, o *Options) {
		o.RootWitness = filepath.Join(t.TempDir(), "approvals.json")
		mustWrite(t, o.RootWitness, witness, 0o644)
	}
	return []row{
		{name: "nothing", spoil: del(DirName, WitnessName), startOnly: true},
		{name: "cannot look, root's witness", rules: testRules, refuse: true, why: "the approvals record cannot be read: permission denied", path: ".", unix: true, notRoot: true,
			spoil: func(t *testing.T, o *Options) {
				rootWitness(t, o)
				mustChmod(t, o.TLSDir, 0)
				t.Cleanup(func() { mustChmod(t, o.TLSDir, 0o700) })
			}},
		{name: "second witness, record missing", rules: testRules, refuse: true, why: missing, path: inDir(recordName),
			spoil: func(t *testing.T, o *Options) {
				mustWrite(t, o.path(PasskeyWitnessName), "", fileMode)
				del(DirName, WitnessName)(t, o)
			}},
		{name: "second witness mode", rules: testRules, refuse: true, why: "its mode is 0644", path: PasskeyWitnessName, unix: true,
			spoil: func(t *testing.T, o *Options) { mustWrite(t, o.path(PasskeyWitnessName), "", 0o644) }},
		{name: "second witness is a link", refuse: true, why: "it is not a regular file", path: PasskeyWitnessName, unix: true,
			spoil: func(t *testing.T, o *Options) {
				mustWrite(t, o.path(PasskeyWitnessName), "", fileMode)
				link(PasskeyWitnessName)(t, o)
			}},
		{name: "record missing", rules: testRules, refuse: true, why: missing, path: inDir(recordName), spoil: del(inDir(recordName))},
		{name: "directory missing", rules: testRules, refuse: true, why: missing, path: inDir(recordName), spoil: del(DirName)},
		{name: "directory missing, no rules", refuse: true, why: missing, path: inDir(recordName), spoil: del(DirName)},
		{name: "record and witness missing", rules: testRules, refuse: true, why: missing, path: inDir(recordName), spoil: del(inDir(recordName), WitnessName)},
		{name: "all missing but root's witness", rules: testRules, refuse: true, why: missing, path: inDir(recordName),
			spoil: func(t *testing.T, o *Options) { rootWitness(t, o); del(DirName, WitnessName)(t, o) }},
		{name: "root's witness cannot be looked at", refuse: true, why: missing, path: inDir(recordName), startOnly: true, unix: true, notRoot: true,
			spoil: func(t *testing.T, o *Options) {
				rootWitness(t, o)
				dir := filepath.Dir(o.RootWitness)
				remove(t, o.RootWitness)
				mustChmod(t, dir, 0)
				t.Cleanup(func() { mustChmod(t, dir, 0o700) })
				del(DirName, WitnessName)(t, o)
			}},
		{name: "directory mode, no rules", problem: true, why: "its mode is 0755, and must be 0700", path: DirName, unix: true, spoil: mode(DirName, 0o755)},
		{name: "record mode, no rules", problem: true, why: "its mode is 0644, and must be 0600", path: inDir(recordName), unix: true, spoil: mode(inDir(recordName), 0o644)},
		{name: "directory mode", rules: testRules, refuse: true, why: "its mode is 0755, and must be 0700", path: DirName, unix: true, spoil: mode(DirName, 0o755)},
		{name: "directory closed, no rules", refuse: true, why: "its mode is 0000", path: DirName, unix: true, notRoot: true,
			spoil: func(t *testing.T, o *Options) {
				mode(DirName, 0)(t, o)
				t.Cleanup(func() { mustChmod(t, o.path(DirName), 0o700) })
			}},
		{name: "record mode", rules: testRules, refuse: true, why: "its mode is 0640", path: inDir(recordName), unix: true, spoil: mode(inDir(recordName), 0o640)},
		{name: "record closed", rules: testRules, refuse: true, why: "its mode is 0000", path: inDir(recordName), unix: true, notRoot: true, spoil: mode(inDir(recordName), 0)},
		{name: "rules mode", rules: testRules, refuse: true, why: "its mode is 0666", path: inDir(rulesName), unix: true, spoil: mode(inDir(rulesName), 0o666)},
		{name: "witness mode", rules: testRules, refuse: true, why: "its mode is 0644", path: WitnessName, unix: true, spoil: mode(WitnessName, 0o644)},
		{name: "directory owner", rules: testRules, refuse: true, why: "it belongs to user ID", path: DirName, unix: true, spoil: owner(DirName)},
		{name: "record owner, no rules", refuse: true, why: "it belongs to user ID", path: inDir(recordName), unix: true, spoil: owner(inDir(recordName))},
		{name: "rules owner", rules: testRules, refuse: true, why: "it belongs to user ID", path: inDir(rulesName), unix: true, spoil: owner(inDir(rulesName))},
		{name: "directory is a link", rules: testRules, refuse: true, why: "it is not a directory", path: DirName, unix: true, spoil: link(DirName)},
		{name: "record is a link", rules: testRules, refuse: true, why: "it is not a regular file", path: inDir(recordName), unix: true, spoil: link(inDir(recordName))},
		{name: "rules are a link", rules: testRules, refuse: true, why: "it is not a regular file", path: inDir(rulesName), unix: true, spoil: link(inDir(rulesName))},
		{name: "record is a pipe", refuse: true, why: "it is not a regular file", path: inDir(recordName), unix: true,
			spoil: func(t *testing.T, o *Options) {
				remove(t, o.inside(recordName))
				if out, err := exec.Command("mkfifo", o.inside(recordName)).CombinedOutput(); err != nil {
					t.Skipf("mkfifo: %v %s", err, out)
				}
			}},
		{name: "format 3", rules: testRules, refuse: true, why: "this machine was used with a newer WeiStack", path: inDir(recordName), spoil: rec(`"format":1`, `"format":3`)},
		{name: "mode passkey in format 1", rules: testRules, refuse: true, why: "the approvals record is damaged", path: inDir(recordName), spoil: rec(`administrator`, `passkey`)},
		{name: "not JSON", rules: testRules, refuse: true, why: "the approvals record is damaged", path: inDir(recordName), spoil: rec(`{`, ``)},
		{name: "unknown field", rules: testRules, refuse: true, why: "the approvals record is damaged", path: inDir(recordName), spoil: rec(`{`, `{"x":1,`)},
		{name: "epoch 0", refuse: true, why: "the approvals record is damaged", path: inDir(recordName), spoil: rec(`"epoch":1`, `"epoch":0`)},
		{name: "rules missing", rules: testRules, refuse: true, why: "the approval rules are missing or changed", path: inDir(rulesName), spoil: del(inDir(rulesName))},
		{name: "rules changed", rules: testRules, refuse: true, why: "the approval rules are missing or changed", path: inDir(rulesName),
			spoil: func(t *testing.T, o *Options) { edit(t, o.inside(rulesName), "databases", "other") }},
		{name: "rules that do not parse", rules: testRules, refuse: true, why: "the approval rules are missing or changed", path: inDir(rulesName),
			spoil: func(t *testing.T, o *Options) {
				edit(t, o.inside(rulesName), testRules, "{}")
				edit(t, o.inside(recordName), hashOf([]byte(testRules)), hashOf([]byte("{}")))
			}},
		{name: "rules by hand", refuse: true, why: "rules.json was put there by hand; apply it instead", path: inDir(rulesName),
			spoil: func(t *testing.T, o *Options) { mustWrite(t, o.inside(rulesName), testRules, fileMode) }},
		{name: "rules by hand, copied", refuse: true, why: "rules.json was put there by hand; apply it instead", path: inDir(rulesName),
			spoil: func(t *testing.T, o *Options) { mustWrite(t, o.inside(rulesName), testRules, 0o644) }},
		{name: "no witness", rules: testRules, spoil: del(WitnessName)},
		{name: "good", rules: testRules, spoil: func(*testing.T, *Options) {}},
		{name: "good, no rules", spoil: func(*testing.T, *Options) {}},
	}
}

// each makes the good authority of each row.
func each(t *testing.T, run func(t *testing.T, r row, o Options)) {
	for _, r := range rows() {
		t.Run(r.name, func(t *testing.T) {
			if r.unix {
				needModes(t)
			}
			if r.notRoot && os.Geteuid() == 0 {
				t.Skip("root may read everything")
			}
			o := options(t)
			if err := Init(o); err != nil {
				t.Fatal(err)
			}
			if r.rules != "" {
				mustApply(t, o, r.rules)
			}
			run(t, r, o)
		})
	}
}

// check compares err with what the row says.
func (r row) check(t *testing.T, o Options, what string, err error) {
	t.Helper()
	var re *RefusedError
	if !errors.As(err, &re) {
		t.Fatalf("%s: %v, want a refusal: %s", what, err, r.why)
	}
	if !strings.HasPrefix(re.Why, r.why) || re.Path != filepath.Join(o.TLSDir, r.path) {
		t.Fatalf("%s: %v\nwant %s: %s", what, err, r.path, r.why)
	}
	if re.Error() != re.Path+": "+re.Why+"; "+re.Fix || re.Fix == "" {
		t.Fatalf("%s: the text is %q", what, re)
	}
	if strings.Contains(re.Why, "its mode is") && strings.Contains(re.Error(), "init") {
		t.Fatalf("%s: a mode is mended without losing the rules, but it says %q", what, re)
	}
}

func TestAuthorityStartupMatrix(t *testing.T) {
	before := "none"
	each(t, func(t *testing.T, r row, o Options) {
		if before = "none"; r.rules != "" {
			before = "databases"
		}
		running := mustOpen(t, o)
		if rules, _, err := running.Current(); err != nil || ids(rules) != before {
			t.Fatalf("before: %s, %v", ids(rules), err)
		}
		good := o
		r.spoil(t, &o)
		running.o = o

		var log bytes.Buffer
		o.Log = slog.New(slog.NewTextHandler(&log, nil))
		a, err := Open(o)
		if r.refuse {
			r.check(t, o, "start", err)
			r.check(t, o, "Init", Init(o))
			_, err = Apply(o, []byte(otherRules))
			r.check(t, o, "Apply", err)
		} else {
			if err != nil {
				t.Fatal(err)
			}
			rules, _, err := a.Current()
			if ids(rules) != before {
				t.Fatalf("a start has the rules %s, want %s", ids(rules), before)
			}
			if r.problem {
				r.check(t, o, "Current", err)
				r.check(t, o, "Init", Init(o))
				_, err = Apply(o, []byte(otherRules))
				r.check(t, o, "Apply", err)
			} else if err != nil {
				t.Fatal(err)
			}
		}
		if warnings := strings.Count(log.String(), "level=WARN"); warnings != map[bool]int{true: 1}[r.problem] {
			t.Errorf("%d warnings:\n%s", warnings, &log)
		}

		// The same while it runs: the last good rules stay.
		if r.startOnly {
			return
		}
		for range 2 {
			rules, _, err := running.Current()
			if ids(rules) != before {
				t.Fatalf("while running: the rules are %s, want %s", ids(rules), before)
			}
			if r.refuse || r.problem {
				r.check(t, good, "while running", err)
				var none *NoRulesError
				if errors.As(err, &none) != r.problem {
					t.Fatalf("while running: %T, want a NoRulesError only for a problem without rules", err)
				}
			} else if err != nil {
				t.Fatalf("while running: %v", err)
			}
		}
	})
}

// TestDirectoryThatCannotBeSeen is the start on a machine whose TLS
// directory lets nobody look: as before approvals, with a warning.
func TestDirectoryThatCannotBeSeen(t *testing.T) {
	needModes(t)
	if os.Geteuid() == 0 {
		t.Skip("root may look everywhere")
	}
	o := options(t)
	mustApply(t, o, testRules)
	running := mustOpen(t, o)
	mustChmod(t, o.TLSDir, 0)
	defer mustChmod(t, o.TLSDir, 0o700)

	var log bytes.Buffer
	o.Log = slog.New(slog.NewTextHandler(&log, nil))
	rules, epoch, err := mustOpen(t, o).Current()
	if rules != nil || epoch != "" || err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("Current: %v, %q, %v", rules, epoch, err)
	}
	if s := log.String(); strings.Count(s, "level=") != 1 || !strings.Contains(s, o.TLSDir) || !strings.Contains(s, "permission denied") {
		t.Fatalf("logged:\n%s\nwant one warning with the path and the error", s)
	}
	for op, err := range map[string]error{"Init": Init(o), "Apply": second(Apply(o, []byte(testRules))), "Reset": second(Reset(o))} {
		if err == nil || !strings.Contains(err.Error(), "make "+o.TLSDir+" readable for this user") {
			t.Errorf("%s: %v", op, err)
		}
	}
	// A server that has seen the rules does not forget them.
	if rules, _, err := running.Current(); ids(rules) != "databases" || err == nil {
		t.Fatalf("while running: %s, %v", ids(rules), err)
	}
}

// TestSeenDirectoryIsGone: for a running server a directory that is gone
// is a loss, also when the witness went with it.
func TestSeenDirectoryIsGone(t *testing.T) {
	for _, late := range []bool{false, true} {
		o := options(t)
		if late { // the directory appears while the server runs
			a := mustOpen(t, o)
			mustApply(t, o, testRules)
			if rules, _, err := a.Current(); err != nil || ids(rules) != "databases" {
				t.Fatalf("after the first apply: %s, %v", ids(rules), err)
			}
			remove(t, o.TLSDir)
			rules, _, err := a.Current()
			if ids(rules) != "databases" || err == nil || !strings.Contains(err.Error(), "the approvals record is missing") {
				t.Fatalf("%s, %v", ids(rules), err)
			}
			mustApply(t, o, otherRules) // and it goes on by itself
			if rules, _, err := a.Current(); err != nil || ids(rules) != "buckets,disks" {
				t.Fatalf("after it was mended: %s, %v", ids(rules), err)
			}
			continue
		}
		mustApply(t, o, testRules)
		a := mustOpen(t, o) // never asked for its rules before the loss
		remove(t, o.TLSDir)
		if rules, _, err := a.Current(); ids(rules) != "databases" || err == nil {
			t.Fatalf("%s, %v", ids(rules), err)
		}
	}
}

var (
	makeReadable = regexp.MustCompile(`^make (\S+) readable for this user$`)
	removeByHand = regexp.MustCompile(`^remove (\S+) by hand, and then run "weistack approvals init -reset`)
)

// TestEveryFixWorks does what the text says, and nothing else.
func TestEveryFixWorks(t *testing.T) {
	resetAndApply := func(t *testing.T, o Options) {
		t.Helper()
		if _, err := Reset(o); err != nil {
			t.Fatal(err)
		}
		wantRules(t, o, "none")
		mustApply(t, o, otherRules)
		wantRules(t, o, "buckets,disks")
	}
	each(t, func(t *testing.T, r row, o Options) {
		if !r.refuse && !r.problem {
			return
		}
		before := "none"
		if r.rules != "" {
			before = "databases"
		}
		copied := tree(t, o.TLSDir)
		original := lstat
		r.spoil(t, &o)
		err := Init(o)
		var re *RefusedError
		if !errors.As(err, &re) {
			t.Fatalf("%v, want a refusal", err)
		}
		switch fix := re.Fix; {
		case fix == "run that version":
		case strings.HasPrefix(fix, "chmod "):
			if out, err := exec.Command("sh", "-c", fix).CombinedOutput(); err != nil {
				t.Fatalf("%s: %v %s", fix, err, out)
			}
			wantRules(t, o, before)
		case strings.HasPrefix(fix, "chown "+userName()+" "+o.TLSDir):
			// Reset leaves it to that, too.
			if _, err := Reset(o); err == nil || err.Error() != re.Error() {
				t.Fatalf("Reset: %v, want %v", err, re)
			}
			lstat = original
			wantRules(t, o, before)
		case makeReadable.MatchString(fix):
			mustChmod(t, makeReadable.FindStringSubmatch(fix)[1], 0o700)
			wantRules(t, o, before)
		case removeByHand.MatchString(fix):
			if _, err := Reset(o); err == nil || err.Error() != re.Error() {
				t.Fatalf("Reset: %v, want %v", err, re)
			}
			remove(t, removeByHand.FindStringSubmatch(fix)[1])
			resetAndApply(t, o)
		case fix == fixReset:
			resetAndApply(t, o)
			if strings.Contains(re.Why, "by hand") {
				return
			}
			// The other way: every file as it was.
			remove(t, o.TLSDir)
			for _, p := range []string{".", DirName} {
				if err := os.MkdirAll(o.path(p), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			for p, s := range copied {
				if mode, data, ok := strings.Cut(s, " "); ok && strings.HasPrefix(mode, "-") {
					mustWrite(t, o.path(p), data, fileMode)
				}
			}
			wantRules(t, o, before)
		default:
			t.Fatalf("nobody has tried the fix %q", fix)
		}
	})
}

// stopped is what a test panics with where a command stops.
type stopped struct{}

// until runs op, and stops it after step n, counted from 0. It returns
// the steps that were done.
func until(t *testing.T, n int, op func() error) (steps []string) {
	t.Helper()
	old := afterStep
	defer func() {
		afterStep = old
		if r := recover(); r != nil {
			if _, ok := r.(stopped); !ok {
				panic(r)
			}
		}
	}()
	afterStep = func(s string) {
		steps = append(steps, s)
		if len(steps) == n+1 {
			panic(stopped{})
		}
	}
	if err := op(); err != nil {
		t.Fatalf("after %v: %v", steps, err)
	}
	return steps
}

// TestAuthorityCrashMatrix stops every operation after each of its steps.
// The next start has the rules named here, or refuses; the operation run
// again then does what it was asked to.
func TestAuthorityCrashMatrix(t *testing.T) {
	// Refusals: a stop leaves nothing worse than what this says.
	const (
		rulesGone  = "the approval rules are missing or changed"
		recordGone = "the approvals record is missing"
		damaged    = "the approvals record is damaged"
	)
	refusals := []string{rulesGone, recordGone, damaged}
	initOp := func(_ *testing.T, o Options) error { return Init(o) }
	apply := func(_ *testing.T, o Options) error { return second(Apply(o, []byte(otherRules))) }
	resetOp := func(_ *testing.T, o Options) error { return second(Reset(o)) }
	drain := func(t *testing.T, o Options) error {
		return mustOpen(t, o).Drain(func(Entry) error { return nil })
	}
	nothing := func(*testing.T, Options) {}
	ruled := func(t *testing.T, o Options) { mustApply(t, o, testRules) }
	// A command that stopped between the record and the last rename: the
	// rules in force are in rules.json.next.
	pending := func(t *testing.T, o Options) {
		mustApply(t, o, emptyRules)
		until(t, 1, func() error { return second(Apply(o, []byte(testRules))) })
		if _, err := os.Stat(o.inside(nextName)); err != nil {
			t.Fatal(err)
		}
	}
	const databases, others = "databases", "buckets,disks"
	for _, c := range []struct {
		name  string
		setup func(*testing.T, Options)
		op    func(*testing.T, Options) error
		steps []string // in this order
		want  []string // what a start finds after each
		after string   // once the operation ran again
	}{
		{"Init", nothing, initOp,
			[]string{stepCreateNew, stepCreateDir, stepWitness},
			[]string{"none", "none", "none"}, "none"},
		{"the first Apply", nothing, apply,
			[]string{stepCreateNew, stepCreateDir, stepWitness, stepApplyNext, stepApplyRecord, stepApplyRules},
			[]string{"none", "none", "none", "none", others, others}, others},
		{"Apply", ruled, apply,
			[]string{stepApplyNext, stepApplyRecord, stepApplyRules},
			[]string{databases, others, others}, others},
		{"Apply after a stopped Apply", pending, apply,
			[]string{stepApplyRules, stepApplyNext, stepApplyRecord, stepApplyRules},
			[]string{databases, databases, others, others}, others},
		{"Reset", ruled, resetOp,
			[]string{stepResetRemove, stepResetRecord},
			[]string{rulesGone, "none"}, "none"},
		{"Reset without the witness", func(t *testing.T, o Options) { ruled(t, o); remove(t, o.path(WitnessName)) }, resetOp,
			[]string{stepWitness, stepResetRemove, stepResetRecord},
			[]string{databases, rulesGone, "none"}, "none"},
		{"Reset of a damaged record without the witness", func(t *testing.T, o Options) {
			ruled(t, o)
			remove(t, o.path(WitnessName))
			mustWrite(t, o.inside(recordName), "{", fileMode)
		}, resetOp,
			[]string{stepResetRemove, stepResetRecord, stepWitness},
			[]string{damaged, "none", "none"}, "none"},
		{"Reset without the directory", func(t *testing.T, o Options) { ruled(t, o); remove(t, o.path(DirName)) }, resetOp,
			[]string{stepCreateNew, stepCreateDir},
			[]string{recordGone, "none"}, "none"},
		{"Drain", ruled, drain,
			[]string{stepDrainRecorded, stepDrainRecord},
			[]string{databases, databases}, databases},
	} {
		t.Run(c.name, func(t *testing.T) {
			whole := options(t)
			c.setup(t, whole)
			got := until(t, len(c.steps)+1, func() error { return c.op(t, whole) })
			if strings.Join(got, "; ") != strings.Join(c.steps, "; ") {
				t.Fatalf("the steps are\n%q\nwant\n%q", got, c.steps)
			}
			for i, step := range c.steps {
				t.Run(step, func(t *testing.T) {
					o := options(t)
					c.setup(t, o)
					until(t, i, func() error { return c.op(t, o) })
					// What the machine shows before anybody mends it.
					v, f := look(o, false)
					refuses := slices.Contains(refusals, c.want[i])
					switch {
					case refuses:
						if v.refused == nil || v.refused.Why != c.want[i] {
							t.Fatalf("a start has the rules %s (%v), want the refusal: %s", ids(v.rules), v.unusable(), c.want[i])
						}
					case step == stepCreateNew:
						if !v.none {
							t.Fatalf("not a new machine: %+v", v)
						}
					case v.unusable() != nil || ids(v.rules) != c.want[i]:
						t.Fatalf("a start has the rules %s (%v), want %s", ids(v.rules), v.unusable(), c.want[i])
					case step == stepCreateDir && c.name != "Reset without the directory" && f.created.exists:
						t.Fatal("the witness was there before the record")
					}
					if !refuses {
						wantRules(t, o, c.want[i])
					}
					if !refuses && step != stepCreateNew {
						// The start finished what was left.
						if _, f := look(o, false); !f.created.exists || f.next.exists && step != stepApplyNext {
							t.Errorf("the start did not finish it: %v", tree(t, o.TLSDir))
						}
					}
					if err := c.op(t, o); err != nil {
						t.Fatalf("again: %v", err)
					}
					wantRules(t, o, c.after)
					for p := range tree(t, o.TLSDir) {
						if strings.Contains(p, newDirPrefix) || strings.Contains(p, tmpMark) {
							t.Errorf("left behind: %s", p)
						}
					}
				})
			}
		})
	}
}

// TestDrain: an entry is recorded at least once, and goes only then.
func TestDrain(t *testing.T) {
	o := options(t)
	epoch := mustApply(t, o, testRules)
	mustApply(t, o, otherRules)
	a := mustOpen(t, o)
	want := journalOf(t, o)
	if len(want) != 2 || want[0].Op != OpRulesChanged || want[0].ID == want[1].ID ||
		want[0].Detail != "rules=1 sha256="+hashOf([]byte(testRules)) || !want[0].Time.Equal(o.Now().Truncate(time.Second)) {
		t.Fatalf("the journal is %+v", want)
	}
	if epoch != "2:"+hashOf([]byte(testRules)) {
		t.Fatalf("the epoch is %s", epoch)
	}

	var got []Entry
	failed := errors.New("disk full")
	err := a.Drain(func(e Entry) error {
		if len(got) == 1 {
			return failed
		}
		got = append(got, e)
		return nil
	})
	if left := journalOf(t, o); !errors.Is(err, failed) || len(left) != 1 || left[0] != want[1] {
		t.Fatalf("%v, and left are %+v", err, left)
	}
	// A stop between recording and removing: the same ID again.
	var twice []string
	note := func(e Entry) error { twice = append(twice, e.ID); return nil }
	until(t, 0, func() error { return a.Drain(note) })
	if err := a.Drain(note); err != nil {
		t.Fatal(err)
	}
	if len(twice) != 2 || twice[0] != want[1].ID || twice[1] != want[1].ID || len(journalOf(t, o)) != 0 {
		t.Fatalf("recorded %v, left %v", twice, journalOf(t, o))
	}
	_, before, _ := a.Current()
	if err := a.Drain(func(Entry) error { t.Error("an empty journal has an entry"); return nil }); err != nil {
		t.Fatal(err)
	}
	if rules, after, err := a.Current(); err != nil || after != before || ids(rules) != "buckets,disks" {
		t.Fatalf("draining changed the rules: %s %s, %v", ids(rules), after, err)
	}
}

func TestReset(t *testing.T) {
	last := func(t *testing.T, o Options) string {
		t.Helper()
		j := journalOf(t, o)
		if e := j[len(j)-1]; e.Op != OpAuthorityReset {
			t.Fatalf("the last entry is %+v", e)
		}
		return j[len(j)-1].Detail
	}
	t.Run("rules", func(t *testing.T) {
		o := options(t)
		mustApply(t, o, otherRules)
		epoch, err := Reset(o)
		if err != nil || epoch != "3:" {
			t.Fatalf("%q, %v", epoch, err)
		}
		if d := last(t, o); d != "epoch=3 rules_removed=2" || len(journalOf(t, o)) != 2 {
			t.Fatalf("%s, %v", d, journalOf(t, o))
		}
		if b, _ := os.ReadFile(o.inside(removedName)); string(b) != otherRules {
			t.Fatalf("set aside: %q", b)
		}
		if epoch, err := Reset(o); err != nil || epoch != "4:" || last(t, o) != "epoch=4 rules_removed=0" {
			t.Fatalf("%q, %v, %s", epoch, err, last(t, o))
		}
	})
	for name, spoil := range map[string]func(t *testing.T, o Options){
		"damaged": func(t *testing.T, o Options) { mustWrite(t, o.inside(recordName), "{", fileMode) },
		"missing": func(t *testing.T, o Options) { remove(t, o.path(DirName)) },
	} {
		t.Run(name, func(t *testing.T) {
			o := options(t)
			mustApply(t, o, testRules)
			spoil(t, o)
			unix := "1798884000"
			if epoch, err := Reset(o); err != nil || epoch != unix+":" || last(t, o) != "epoch="+unix+" rules_removed=unknown" {
				t.Fatalf("%q, %v, %s", epoch, err, last(t, o))
			}
		})
	}
	t.Run("nothing yet", func(t *testing.T) {
		o := options(t)
		if _, err := Reset(o); err != nil {
			t.Fatal(err)
		}
		wantRules(t, o, "none")
	})
	// A failed Reset must not leave an empty record: the next start would
	// take it for "no rules".
	t.Run("missing, and a widened witness", func(t *testing.T) {
		needModes(t)
		o := options(t)
		mustApply(t, o, testRules)
		remove(t, o.path(DirName))
		mustChmod(t, o.path(WitnessName), 0o644)
		if _, err := Reset(o); err != nil {
			t.Fatal(err)
		}
		if d := last(t, o); !strings.HasSuffix(d, "rules_removed=unknown") {
			t.Fatal(d)
		}
		wantRules(t, o, "none")
	})
	t.Run("missing, and a widened second witness", func(t *testing.T) {
		needModes(t)
		o := options(t)
		mustApply(t, o, testRules)
		mustWrite(t, o.path(PasskeyWitnessName), witness, 0o644)
		mustChmod(t, o.path(PasskeyWitnessName), 0o644)
		remove(t, o.path(DirName))
		if _, err := Reset(o); err != nil {
			t.Fatal(err)
		}
		a, err := Open(o)
		if err != nil {
			t.Fatal(err)
		}
		if s, err := a.State(); err != nil || !s.PasskeyMode || s.Rules != nil {
			t.Fatalf("%+v, %v", s, err)
		}
	})
	t.Run("widened modes", func(t *testing.T) {
		needModes(t)
		o := options(t)
		mustApply(t, o, testRules)
		if _, err := Reset(o); err != nil {
			t.Fatal(err)
		}
		mustApply(t, o, testRules)
		names := []string{recordName, rulesName, removedName, lockName}
		for _, n := range names {
			mustChmod(t, o.inside(n), 0o666)
		}
		mustChmod(t, o.path(WitnessName), 0o666)
		mustChmod(t, o.path(DirName), 0o777)
		if epoch, err := Reset(o); err != nil || epoch != "5:" {
			t.Fatalf("%q, %v", epoch, err)
		}
		for p, s := range tree(t, o.TLSDir) {
			if strings.Contains(s[:10], "rw-rw") || strings.HasPrefix(s, "drwxrwx") {
				t.Errorf("%s is still %s", p, s[:10])
			}
		}
	})
}

// TestRefusesNewerAuthority: nothing here may touch what a newer
// version left, or read it as its own.
func TestRefusesNewerAuthority(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, o Options){
		"format 3":   func(t *testing.T, o Options) { edit(t, o.inside(recordName), `"format":1`, `"format":3`) },
		"new fields": func(t *testing.T, o Options) { edit(t, o.inside(recordName), `"format":1`, `"format":3,"extra":[]`) },
		"with the second witness": func(t *testing.T, o Options) {
			mustWrite(t, o.path(PasskeyWitnessName), witness, fileMode)
			edit(t, o.inside(recordName), `"format":1`, `"format":3`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			o := options(t)
			mustApply(t, o, testRules)
			change(t, o)
			before := tree(t, o.TLSDir)
			for op, err := range map[string]error{
				"Open":  second(Open(o)),
				"Init":  Init(o),
				"Apply": second(Apply(o, []byte(otherRules))),
				"Reset": second(Reset(o)),
			} {
				if err == nil || !strings.HasSuffix(err.Error(), ": this machine was used with a newer WeiStack; run that version") {
					t.Errorf("%s: %v", op, err)
				}
			}
			if after := tree(t, o.TLSDir); !maps.Equal(before, after) {
				t.Errorf("changed:\n%v\nto\n%v", before, after)
			}
		})
	}
	t.Run("mode closed", func(t *testing.T) { // nobody can say what it is before the mode is set
		needModes(t)
		if os.Geteuid() == 0 {
			t.Skip("root may read everything")
		}
		o := options(t)
		mustApply(t, o, testRules)
		edit(t, o.inside(recordName), `"format":1`, `"format":3`)
		before := tree(t, o.TLSDir)
		mustChmod(t, o.inside(recordName), 0)
		if _, err := Reset(o); err == nil || !strings.Contains(err.Error(), "newer") {
			t.Fatalf("Reset: %v", err)
		}
		if after := tree(t, o.TLSDir); !maps.Equal(before, after) {
			t.Errorf("changed:\n%v\nto\n%v", before, after)
		}
	})
}

// TestNoAuthorityTouchesNothing: who does not use approvals sees nothing
// of them.
func TestNoAuthorityTouchesNothing(t *testing.T) {
	for name, mode := range map[string]fs.FileMode{"private": 0o700, "read-only": 0o500, "cannot be listed": 0o100, "open to all": 0o777} {
		t.Run(name, func(t *testing.T) {
			var log bytes.Buffer
			o := options(t)
			o.Log = slog.New(slog.NewTextHandler(&log, nil))
			if err := os.Mkdir(o.TLSDir, 0o700); err != nil {
				t.Fatal(err)
			}
			mustWrite(t, o.path("ca.pem"), "x", 0o644)
			before := tree(t, o.TLSDir)
			mustChmod(t, o.TLSDir, mode)
			a := mustOpen(t, o)
			rules, epoch, err := a.Current()
			derr := a.Drain(func(Entry) error { return errors.New("there is no entry") })
			mustChmod(t, o.TLSDir, 0o700)
			if rules != nil || epoch != "" || err != nil || derr != nil {
				t.Errorf("Current: %v, %q, %v; Drain: %v", rules, epoch, err, derr)
			}
			if log.Len() != 0 {
				t.Errorf("logged: %s", &log)
			}
			if after := tree(t, o.TLSDir); !maps.Equal(before, after) {
				t.Errorf("changed:\n%v\nto\n%v", before, after)
			}
		})
	}
	for name, o := range map[string]Options{"no TLS directory yet": options(t), "none at all": {}} {
		if rules, _, err := mustOpen(t, o).Current(); rules != nil || err != nil {
			t.Errorf("%s: %v, %v", name, rules, err)
		}
		if got := tree(t, filepath.Dir(o.path("x"))); o.TLSDir != "" && len(got) != 0 {
			t.Errorf("%s: made %v", name, got)
		}
	}
	for op, err := range map[string]error{
		"Init": Init(Options{}), "Apply": second(Apply(Options{}, []byte(testRules))), "Reset": second(Reset(Options{})),
	} {
		if !errors.Is(err, errNoDir) {
			t.Errorf("%s without a directory: %v", op, err)
		}
	}
	// Root's witness speaks also when the directory is not known.
	o := Options{RootWitness: filepath.Join(t.TempDir(), "approvals.json")}
	mustWrite(t, o.RootWitness, witness, 0o644)
	if _, err := Open(o); err == nil {
		t.Error("started without rules, against root's witness")
	}
}

// TestWitnessCannotBeWritten: without it, a later loss of the directory
// would pass for a new machine.
func TestWitnessCannotBeWritten(t *testing.T) {
	needModes(t)
	if os.Geteuid() == 0 {
		t.Skip("root may write everywhere")
	}
	o := options(t)
	mustApply(t, o, testRules)
	remove(t, o.path(WitnessName))
	mustChmod(t, o.TLSDir, 0o500)
	defer mustChmod(t, o.TLSDir, 0o700)
	if _, err := Open(o); err == nil || !strings.Contains(err.Error(), WitnessName) {
		t.Fatalf("Open: %v", err)
	}
}

// TestTwoWriters: many commands at once, on a new machine. Each change
// counts, whoever makes the record, and a reader never sees a mixture.
func TestTwoWriters(t *testing.T) {
	const writers, each = 4, 5
	o := options(t)
	a := mustOpen(t, o)
	done := make(chan struct{})
	var readers, wg sync.WaitGroup
	readers.Go(func() {
		for {
			select {
			case <-done:
				return
			default:
			}
			rules, epoch, err := a.Current()
			if err != nil {
				t.Errorf("a reader: %v", err)
				return
			}
			if want := map[string]string{"none": "", "databases": hashOf([]byte(testRules)), "buckets,disks": hashOf([]byte(otherRules))}; !strings.HasSuffix(epoch, want[ids(rules)]) {
				t.Errorf("the rules %s with the epoch %s", ids(rules), epoch)
				return
			}
		}
	})
	for w := range writers {
		wg.Go(func() {
			for range each {
				if _, err := Apply(o, []byte([]string{testRules, otherRules}[w%2])); err != nil {
					t.Errorf("a writer: %v", err)
				}
			}
		})
	}
	wg.Wait()
	close(done)
	readers.Wait()
	if n := len(journalOf(t, o)); n != writers*each {
		t.Errorf("%d entries, want %d", n, writers*each)
	}
	if _, epoch, _ := a.Current(); !strings.HasPrefix(epoch, "21:") {
		t.Errorf("the epoch is %s, want 21: one, and one for each change", epoch)
	}
	for p := range tree(t, o.TLSDir) {
		if strings.Contains(p, newDirPrefix) || strings.Contains(p, tmpMark) {
			t.Errorf("left behind: %s", p)
		}
	}
}

func TestLockTimeout(t *testing.T) {
	set(t, &lockTimeout, 50*time.Millisecond)
	o := options(t)
	mustApply(t, o, testRules)
	a := mustOpen(t, o)
	unlock, err := lock(o)
	if err != nil {
		t.Fatal(err)
	}
	before := tree(t, o.TLSDir)
	for op, err := range map[string]error{
		"Init":  Init(o),
		"Apply": second(Apply(o, []byte(otherRules))),
		"Reset": second(Reset(o)),
		"Drain": a.Drain(func(Entry) error { return errors.New("recorded without the lock") }),
	} {
		if !errors.Is(err, errBusy) || err.Error() != "another weistack command is changing the approvals" {
			t.Errorf("%s: %v", op, err)
		}
	}
	if after := tree(t, o.TLSDir); !maps.Equal(before, after) {
		t.Errorf("changed without the lock:\n%v\nto\n%v", before, after)
	}
	wantRules(t, o, "databases") // a reader needs no lock
	unlock()
	mustApply(t, o, otherRules)
}

func TestCurrentReadsOnlyWhatChanged(t *testing.T) {
	needModes(t)
	o := options(t)
	mustApply(t, o, testRules)
	// Files just written are read each time, because a second write could
	// leave the same times. Older ones are not.
	a := mustOpen(t, o)
	edit(t, o.inside(rulesName), "databases", "DATABASES")
	if _, _, err := a.Current(); err == nil {
		t.Fatal("an edit right after the last look went unseen")
	}
	edit(t, o.inside(rulesName), "DATABASES", "databases")
	time.Sleep(fileClockTick + 50*time.Millisecond)
	first, epoch, _ := a.Current()
	if again, e, err := a.Current(); again != first || e != epoch || err != nil {
		t.Fatal("it read files that had not changed")
	}
	// Even an edit that keeps size and modification time shows.
	path := o.inside(rulesName)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	edit(t, path, "databases", "DATABASES")
	if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if rules, e, err := a.Current(); rules != first || e != epoch || err == nil {
		t.Fatalf("%s, %s, %v: want the last good rules and an error", ids(rules), e, err)
	}
	edit(t, path, "DATABASES", "databases")
	if rules, _, err := a.Current(); ids(rules) != "databases" || err != nil {
		t.Fatalf("mended: %s, %v", ids(rules), err)
	}
	if want := mustApply(t, o, otherRules); want == epoch {
		t.Fatal("the epoch did not change")
	} else if rules, e, err := a.Current(); ids(rules) != "buckets,disks" || e != want || err != nil {
		t.Fatalf("after apply: %s, %s, %v", ids(rules), e, err)
	}
	// An empty list is rules, too: only Reset removes them.
	mustApply(t, o, emptyRules)
	if rules, _, err := a.Current(); rules == nil || len(rules.Rules) != 0 || err != nil {
		t.Fatalf("after an empty list: %v, %v", rules, err)
	}
	if _, err := Reset(o); err != nil {
		t.Fatal(err)
	}
	if rules, _, err := a.Current(); rules != nil || err != nil {
		t.Fatalf("after Reset: %v, %v", rules, err)
	}
}

// TestApplyRefusesBadRules: before anything is written.
func TestApplyRefusesBadRules(t *testing.T) {
	o := options(t)
	if _, err := Apply(o, []byte("{}")); err == nil {
		t.Fatal("applied")
	}
	if got := tree(t, o.TLSDir); len(got) != 0 {
		t.Fatalf("made %v", got)
	}
}
