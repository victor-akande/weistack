// Package authority keeps the approval rules in force, in the directory
// authority beside the administrator's credentials.
//
// It guarantees that rules are never lost in silence. The record says
// whether there are rules, and which; a witness outside the directory
// says that there once was a record. Whatever is missing, damaged,
// somebody else's or from a newer version is refused, with the way out:
// only a machine without any trace of an authority has no rules. A stop
// at any moment of a change leaves the old rules or the new ones.
//
// Nothing is made until approvals are first used, so a machine that never
// uses them has nothing here that could fail.
package authority

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/victor-akande/weistack/internal/core/approval"
)

// Options say where the authority is.
type Options struct {
	TLSDir string // "" when there is none
	// RootWitness is a file that only root can remove, and that says that
	// approvals are in use. It is set when this process runs as the
	// installed service's user, as the server and as the child of a
	// command with -service; else "". A user's own directory has no part
	// in it.
	RootWitness string
	Now         func() time.Time
	Log         *slog.Logger
}

func (o Options) now() time.Time {
	if o.Now == nil {
		return time.Now()
	}
	return o.Now()
}

func (o Options) warn(msg string, args ...any) {
	if o.Log != nil {
		o.Log.Warn(msg, args...)
	}
}

// RefusedError says why the authority cannot be used: Path is the file,
// Why the reason, Fix the way out.
type RefusedError struct{ Path, Why, Fix string }

func (e *RefusedError) Error() string { return e.Path + ": " + e.Why + "; " + e.Fix }

// NoRulesError is what is wrong with an authority whose record says that
// there are no rules, or that cannot be read and where no rules were ever
// seen. A server goes on without rules, as at its start. In the second
// case rules may exist; Root's witness rules that case out. After any
// other error of Current, a server must not go on without them.
type NoRulesError struct{ *RefusedError }

func (e *NoRulesError) Unwrap() error { return e.RefusedError }

const (
	reset    = `run "weistack approvals init -reset" (with the service: under sudo, by the full path of weistack, and with -service), which removes all rules, and then apply your rules again`
	fixReset = "put the file back, or " + reset
)

func newer(path string) *RefusedError {
	return &RefusedError{Path: path, Why: "this machine was used with a newer WeiStack", Fix: "run that version"}
}

func unreadable(path string, err error) *RefusedError {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err // the path is said already
	}
	return &RefusedError{
		Path: path, Why: fmt.Sprintf("the approvals record cannot be read: %v", err),
		Fix: "make " + shellWord(path) + " readable for this user",
	}
}

// refusal is what to say of an entry with a fault.
func (e entry) refusal() *RefusedError {
	r := &RefusedError{Path: e.path}
	word := shellWord(e.path)
	switch e.fault {
	case faultType:
		r.Why = "it is not a regular file"
		if e.isDir {
			r.Why = "it is not a directory"
		}
		r.Fix = "remove " + word + " by hand, and then " + reset
	case faultOwner:
		r.Why = fmt.Sprintf("it belongs to user ID %d, and must belong to %s", e.meta.uid, userName())
		r.Fix = "chown " + userName() + " " + word
	default:
		want := fileMode
		if e.isDir {
			want = dirMode
		}
		r.Why = fmt.Sprintf("its mode is %04o, and must be %04o", e.meta.perm, want)
		r.Fix = fmt.Sprintf("chmod %o %s", want, word)
	}
	return r
}

// shellWord quotes a path that a shell would split or expand, so that a
// Fix can be pasted.
func shellWord(s string) string {
	if !strings.ContainsFunc(s, func(r rune) bool {
		return !strings.ContainsRune("/._-+:@%,=", r) && (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
	}) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// The steps of each change, in their order. Which one comes first is what
// makes a stop between two of them safe.
const (
	stepCreateNew = "create 1: the new directory"
	stepCreateDir = "create 2: its rename"
	stepWitness   = "create 3: the witness" //nolint:gosec // the name of a step

	stepApplyNext   = "apply 1: rules.json.next"
	stepApplyRecord = "apply 2: the record"
	stepApplyRules  = "apply 3: its rename"

	stepResetRemove = "reset 1: the rules"
	stepResetRecord = "reset 2: the record"

	stepDrainRecorded = "drain 1: the entries"
	stepDrainRecord   = "drain 2: the record"

	stepPasskeyWitness = "the witness of passkey mode" //nolint:gosec // the name of a step
	stepPasskeyRecord  = "passkeys: the record"
)

var errNoWayBack = errors.New("this machine approves with passkeys, and never goes back to approving without")

var errNoDir = errors.New("no directory for the approvals record: set -tls-dir")

// Init makes the TLS directory (0700) if there is none, and the record if
// this machine never had one, which means no directory and no witness of
// any kind, root's included. It does nothing if a good one exists, and
// otherwise returns a *RefusedError.
func Init(o Options) error {
	unlock, _, err := begin(o)
	if err != nil {
		return err
	}
	unlock()
	return nil
}

// begin starts a change: it makes the record if this machine never had
// one, takes the lock, and finishes what a stopped command left. The
// verdict is of a good record.
func begin(o Options) (unlock func(), v verdict, err error) {
	if o.TLSDir == "" {
		return nil, verdict{}, errNoDir
	}
	v, _ = look(o, false)
	if v.none {
		// When another process is first, its record is as good.
		_, err = create(o, &record{base: base{Format: formatRules, Mode: modeAdministrator, Epoch: 1}})
	} else {
		err = v.unusable()
	}
	if err != nil {
		return nil, verdict{}, err
	}
	return lockGood(o)
}

// lockGood takes the lock of an authority that exists, and returns its
// good record with nothing left to finish, or an error.
func lockGood(o Options) (unlock func(), v verdict, err error) {
	release, err := lock(o)
	if err != nil {
		return nil, verdict{}, err
	}
	good := false
	defer func() {
		if !good {
			release()
		}
	}()
	v, f := look(o, true)
	if err = v.unusable(); err != nil {
		return nil, verdict{}, err
	}
	if err = finish(o, v, f); err != nil {
		return nil, verdict{}, err
	}
	good = true
	return release, v, nil
}

// finish does the steps that a stopped command did not get to. Only the
// holder of the lock may call it, with a good record. No change may start
// before it is done: the rules in force may lie in rules.json.next, which
// the next change writes over.
func finish(o Options, v verdict, f found) error {
	if err := writeWitness(f); err != nil {
		return err
	}
	if err := allowMode(o, v.rec.Mode); err != nil {
		return err
	}
	if v.fromNext {
		if err := takeNext(o); err != nil {
			return err
		}
	}
	sweep(o)
	return nil
}

func writeWitness(f found) error {
	if f.created.exists {
		return nil
	}
	if err := writeFile(f.created.path, []byte(witness)); err != nil {
		return fmt.Errorf("writing %s: %w", f.created.path, err)
	}
	afterStep(stepWitness)
	return nil
}

func takeNext(o Options) error {
	if err := renameFile(o.inside(nextName), o.inside(rulesName)); err != nil {
		return err
	}
	if err := syncDir(o.path(DirName)); err != nil {
		return err
	}
	afterStep(stepApplyRules)
	return nil
}

func writeRecord(o Options, r *record) error {
	b, err := r.marshal()
	if err != nil {
		return err
	}
	if err := allowMode(o, r.Mode); err != nil {
		return err
	}
	return writeFile(o.inside(recordName), b)
}

// allowMode is asked before a record with this mode is written. It keeps
// two promises: passkey mode has its witness before its record, and
// nothing writes administrator mode where passkey mode ever was.
func allowMode(o Options, mode string) error {
	w := entry{path: o.path(PasskeyWitnessName)}
	if err := w.look(); err != nil {
		return err
	}
	if mode == modePasskey {
		if w.exists {
			return nil
		}
		if err := writeFile(w.path, []byte(witness)); err != nil {
			return fmt.Errorf("writing %s: %w", w.path, err)
		}
		afterStep(stepPasskeyWitness)
		return nil
	}
	old := entry{path: o.inside(recordName)}
	if err := old.look(); err != nil {
		return err
	}
	old.read()
	if w.exists || saysPasskey(old.data) {
		return errNoWayBack
	}
	return nil
}

// Apply replaces the rules, and returns the new Current epoch string. On
// a machine that never had a record it makes one, as Init does. With a
// witness and no record it changes nothing and returns a *RefusedError.
func Apply(o Options, rules []byte) (epoch string, err error) {
	parsed, err := approval.ParseRules(rules)
	if err != nil {
		return "", err
	}
	unlock, v, err := begin(o)
	if err != nil {
		return "", err
	}
	defer unlock()

	r := *v.rec
	r.Epoch++
	r.RulesPresent, r.RulesSHA256 = true, hashOf(rules)
	r.Journal = append(slices.Clone(r.Journal),
		newEntry(o.now(), OpRulesChanged, fmt.Sprintf("rules=%d sha256=%s", len(parsed.Rules), r.RulesSHA256)))
	if err := writeFile(o.inside(nextName), rules); err != nil {
		return "", err
	}
	afterStep(stepApplyNext)
	// From here on the new rules are in force. If an error comes after
	// it, rules.json.next has to stay: the record may name it already.
	if err := writeRecord(o, &r); err != nil {
		return "", err
	}
	afterStep(stepApplyRecord)
	if err := takeNext(o); err != nil {
		return "", fmt.Errorf("the new rules are in force, and the next command puts them in place: %w", err)
	}
	return r.epochString(), nil
}

// Reset writes a new record without rules, and returns its epoch string.
// It repairs modes first, and keeps the journal of a record it can read.
// It changes nothing where a newer version was used, and leaves what is
// somebody else's, or no file, to a person.
func Reset(o Options) (epoch string, err error) {
	if o.TLSDir == "" {
		return "", errNoDir
	}
	f := observe(o)
	if err := f.notForReset(); err != nil {
		return "", err
	}
	if !f.dir.exists {
		count := "unknown"
		if !f.created.exists && !f.rootWitness {
			count = "0"
		}
		// Before there is a record: if this fails, the server still refuses.
		for _, w := range []entry{f.created, f.passkey} {
			if w.fault != faultMode {
				continue
			}
			if err := keepMode(w.path, fileMode); err != nil {
				return "", err
			}
		}
		r := resetRecord(o, nil, count, f.passkey.exists)
		won, err := create(o, r)
		if err != nil {
			return "", err
		}
		if won {
			unlock, _, err := lockGood(o)
			if err != nil {
				return "", err
			}
			unlock()
			return r.epochString(), nil
		}
	}
	if err := repairModes(o); err != nil {
		return "", err
	}
	unlock, err := lock(o)
	if err != nil {
		return "", err
	}
	defer unlock()

	v, f := look(o, true)
	if err := f.notForReset(); err != nil {
		return "", err
	}
	old, _ := parseRecord(f.record.data) // nil if it cannot be read
	count := "unknown"
	if v.unusable() == nil {
		if err := finish(o, v, f); err != nil {
			return "", err
		}
		count = "0"
		if v.rules != nil {
			count = strconv.Itoa(len(v.rules.Rules))
		}
	}
	r := resetRecord(o, old, count, f.passkey.exists || saysPasskey(f.record.data))

	if err := removeRules(o); err != nil {
		return "", err
	}
	afterStep(stepResetRemove)
	if err := writeRecord(o, r); err != nil {
		return "", err
	}
	afterStep(stepResetRecord)
	if v.unusable() != nil { // else finish wrote it
		if err := writeWitness(f); err != nil {
			return "", err
		}
	}
	sweep(o)
	return r.epochString(), nil
}

// notForReset is why Reset must not touch what it found.
func (f found) notForReset() error {
	if f.lookErr != nil {
		return unreadable(f.lookPath, f.lookErr)
	}
	for _, e := range []entry{f.dir, f.record, f.rules, f.next, f.created, f.passkey} {
		if e.exists && (e.fault == faultType || e.fault == faultOwner) {
			return e.refusal()
		}
	}
	if isNewer(f.record.data) {
		return newer(f.record.path)
	}
	// With a wrong mode, look again once it is repaired. Otherwise nobody
	// knows whether the record is a newer version's.
	if f.insideErr != nil && f.dir.fault == faultNone {
		return unreadable(f.dir.path, f.insideErr)
	}
	if f.record.err != nil && f.record.fault == faultNone && f.dir.fault == faultNone {
		return unreadable(f.record.path, f.record.err)
	}
	return nil
}

// repairModes makes the directory and its files the owner's alone. The
// directory comes first: then nobody else can replace what is in it.
func repairModes(o Options) error {
	// chmod follows links.
	dir := entry{path: o.path(DirName), isDir: true}
	if err := dir.look(); err != nil {
		return err
	}
	if dir.exists && (dir.fault == faultType || dir.fault == faultOwner) {
		return dir.refusal()
	}
	if err := keepMode(o.path(DirName), dirMode); err != nil {
		return err
	}
	var files []entry
	for _, p := range []string{
		o.inside(recordName), o.inside(rulesName), o.inside(nextName),
		o.inside(removedName), o.inside(lockName), o.path(WitnessName), o.path(PasskeyWitnessName),
	} {
		e := entry{path: p}
		if err := e.look(); err != nil {
			return err
		}
		if e.exists && (e.fault == faultType || e.fault == faultOwner) {
			return e.refusal()
		}
		if e.exists && e.fault == faultMode {
			files = append(files, e)
		}
	}
	for _, e := range files {
		if err := keepMode(e.path, fileMode); err != nil {
			return err
		}
	}
	return nil
}

// resetRecord is a record without rules, after old, which is nil when
// there is none to read. A machine that was in passkey mode stays there,
// without a passkey: only Recover goes on from that.
func resetRecord(o Options, old *record, removed string, passkeys bool) *record {
	r := &record{base: base{Format: formatRules, Mode: modeAdministrator}}
	detail := ""
	if passkeys {
		r = r.inPasskeyMode()
		detail = " mode=" + modePasskey
		if old != nil {
			r.UserHandle = old.UserHandle
		}
	}
	if old != nil && old.Epoch < math.MaxInt64-1 {
		r.Epoch = old.Epoch + 1
	} else {
		r.Epoch = max(o.now().Unix(), 1)
	}
	if old != nil {
		r.Journal = slices.Clone(old.Journal)
	}
	r.Journal = append(r.Journal, newEntry(o.now(), OpAuthorityReset, fmt.Sprintf("epoch=%d rules_removed=%s", r.Epoch, removed)+detail))
	return r
}

// removeRules sets the rules aside, where nothing reads them.
func removeRules(o Options) error {
	err := renameFile(o.inside(rulesName), o.inside(removedName))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := removeFile(o.inside(nextName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return syncDir(o.path(DirName))
}

// Authority is what a server reads the rules in force from.
type Authority struct {
	o Options

	mu sync.Mutex
	// seen: there was a directory. From then on its absence is a loss.
	seen bool
	// What was good last, and what is wrong since then.
	state State
	err   error
	// What they were read from, if looking again can tell.
	from    snapshot
	current bool
}

// Open reads the authority. On a machine that never had one it returns an
// Authority without rules, and writes nothing. A *RefusedError means that
// the server must not start.
func Open(o Options) (*Authority, error) {
	a := &Authority{o: o}
	v, f := look(o, false)
	if v.refused != nil {
		return nil, v.refused
	}
	if v.problem != nil {
		o.warn("approvals cannot be used", "path", v.problem.Path, "problem", v.problem.Why, "fix", v.problem.Fix)
	} else if !v.none && (!f.created.exists || v.fromNext || v.rec.Mode == modePasskey && !f.passkey.exists) {
		// A command was stopped. Without the witness a later loss of the
		// directory would look like a new machine, so that has to work.
		// The rules are in force wherever they lie.
		unlock, _, err := lockGood(o)
		switch {
		case err == nil:
			unlock()
		case !f.created.exists || v.rec.Mode == modePasskey && !f.passkey.exists:
			return nil, fmt.Errorf("the approvals record has no witness: %w", err)
		default:
			o.warn("the approval rules are in force, but not in their place", "path", f.next.path, "error", err)
		}
		if v, f = look(o, true); v.refused != nil {
			return nil, v.refused
		}
	}
	if v.lost {
		o.warn("nothing can be approved: this machine approves with passkeys, and its record has none", "path", f.record.path, "fix", "run weistack approvals recover")
	}
	a.take(v, f)
	return a, nil
}

// Peek reports whether there are rules, or could be that cannot be read, and
// whether they can be used now. Unlike Open it never changes anything: it is
// for commands that only want to say something about the rules.
func Peek(o Options) (exist, usable bool) {
	v, _ := look(o, false)
	return v.refused != nil || v.rules != nil, v.unusable() == nil && v.rules != nil
}

// take keeps a verdict. After a refusal the last good rules stay.
func (a *Authority) take(v verdict, f found) {
	a.seen = a.seen || f.dir.exists
	a.from = f.snapshot()
	a.current = !f.changed && !v.uncertain && a.from.settled(time.Now())
	switch {
	case v.refused != nil:
		a.err = v.refused
	case v.problem != nil:
		a.state, a.err = v.state(), &NoRulesError{v.problem}
	default:
		a.state, a.err = v.state(), nil
	}
}

// Current returns the last good rules, nil when there were none, a
// string that changes whenever they are replaced, and what is wrong with
// the authority now: a *NoRulesError when a server may go on without
// rules. It looks at the files on each call, and reads them again when
// they changed.
//
// In passkey mode it returns ErrPasskeyMode with the rules: who does not
// read State cannot check a passkey, and must not approve.
func (a *Authority) Current() (*approval.Rules, string, error) {
	s, err := a.State()
	if err == nil && s.PasskeyMode && s.Rules != nil {
		err = ErrPasskeyMode
	}
	return s.Rules, s.Epoch, err
}

// State is Current with the passkeys, all of one moment.
func (a *Authority) State() (State, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.current || stat(a.o).snapshot() != a.from {
		a.take(look(a.o, a.seen))
	}
	return a.state, a.err
}

// Drain passes each journal entry to record, which returns once it is on
// disk, and then removes it. An entry can be recorded twice after a
// crash, with the same ID, and is never lost.
func (a *Authority) Drain(record func(Entry) error) error {
	a.mu.Lock()
	seen := a.seen
	a.mu.Unlock()
	v, _ := look(a.o, seen)
	if v.refused != nil {
		return v.refused
	}
	if v.none || v.problem != nil || len(v.rec.Journal) == 0 {
		return nil // with a problem, the entries wait until it is solved
	}
	unlock, v, err := lockGood(a.o)
	if err != nil {
		return err
	}
	defer unlock()
	r := *v.rec
	done := 0
	for _, e := range r.Journal {
		if err = record(e); err != nil {
			break
		}
		done++
	}
	if done == 0 {
		return err
	}
	afterStep(stepDrainRecorded)
	r.Journal = r.Journal[done:]
	if werr := writeRecord(a.o, &r); werr != nil {
		return errors.Join(err, werr)
	}
	afterStep(stepDrainRecord)
	return err
}
