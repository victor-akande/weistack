package authority

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"time"

	"github.com/victor-akande/weistack/internal/core/approval"
)

// The formats of the record. A field added to the record raises the
// format. A machine keeps format 1 until its first invitation, so that
// until then the version before passkeys can read it.
const (
	formatRules    = 1
	formatPasskeys = 2
)

const (
	modeAdministrator = "administrator"
	modePasskey       = "passkey" // for good: see allowMode
)

// Changes that the journal names.
const (
	OpRulesChanged   = "approval.rules_changed"
	OpAuthorityReset = "approval.authority_reset"
	OpModeChanged    = "approval.mode_changed"

	OpPasskeyInvited   = "passkey.invited"
	OpPasskeyEnrolled  = "passkey.enrolled"
	OpPasskeySuspended = "passkey.suspended"
	OpPasskeyRevoked   = "passkey.revoked"
	OpPasskeyRecovered = "passkey.recovered"
)

// record is authority.json. Format 1 has only the fields of base.
type record struct {
	base
	// UserHandle names this server to a passkey device. It is empty until
	// the first invitation.
	UserHandle  []byte       `json:"user_handle"`
	Passkeys    []Passkey    `json:"passkeys"`
	Invitations []Invitation `json:"invitations"`
}

type base struct {
	Format       int     `json:"format"`
	Mode         string  `json:"mode"`
	Epoch        int64   `json:"epoch"`
	RulesPresent bool    `json:"rules_present"`
	RulesSHA256  string  `json:"rules_sha256"`
	Journal      []Entry `json:"journal"`
}

// Entry is a change made by a command, kept until the server has written
// it to the audit log.
type Entry struct {
	ID     string    `json:"id"`
	Time   time.Time `json:"time"`
	Op     string    `json:"op"`
	Detail string    `json:"detail"`
}

var (
	entryIDRE = regexp.MustCompile(`^[0-9a-f]{16}$`)
	sha256RE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

var (
	errNewer   = errors.New("the record is of a newer version")
	errDamaged = errors.New("the record is damaged")
)

// parseRecord reads a record. It is strict, because a field that it does
// not know could be one that it must not ignore. The format is read by
// itself first, so that a newer record is errNewer and not errDamaged.
func parseRecord(b []byte) (*record, error) {
	if isNewer(b) {
		return nil, errNewer
	}
	if dup, ok := approval.DuplicateKeys(b); dup || !ok {
		return nil, errDamaged
	}
	var r record
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, errDamaged
	}
	fields := []string{"format", "mode", "epoch", "rules_present", "rules_sha256", "journal"}
	if r.Format == formatPasskeys {
		fields = append(fields, "user_handle", "passkeys", "invitations")
	}
	var raw struct {
		Journal     []json.RawMessage `json:"journal"`
		Passkeys    []json.RawMessage `json:"passkeys"`
		Invitations []json.RawMessage `json:"invitations"`
	}
	if !hasExactly(b, fields...) || json.Unmarshal(b, &raw) != nil {
		return nil, errDamaged
	}
	for _, e := range raw.Journal {
		if !hasExactly(e, "id", "time", "op", "detail") {
			return nil, errDamaged
		}
	}
	for _, p := range raw.Passkeys {
		if !hasExactly(p, "id", "public_key", "algorithm", "counter", "synced", "backed_up", "label", "status", "approver", "created", "last_used", "model", "attachment") {
			return nil, errDamaged
		}
	}
	for _, i := range raw.Invitations {
		if !hasExactly(i, "id", "code_sha256", "expires", "approver") {
			return nil, errDamaged
		}
	}
	if r.Format < formatRules || r.Epoch < 1 || r.Epoch == math.MaxInt64 || !r.passkeysFit() {
		return nil, errDamaged
	}
	if r.RulesPresent != (r.RulesSHA256 != "") || r.RulesPresent && !sha256RE.MatchString(r.RulesSHA256) {
		return nil, errDamaged
	}
	for _, e := range r.Journal {
		if !entryIDRE.MatchString(e.ID) || e.Time.IsZero() || e.Op == "" {
			return nil, errDamaged
		}
	}
	return &r, nil
}

// isNewer reports whether b is a record that a newer version wrote,
// whatever else is in it.
func isNewer(b []byte) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(b, &fields) != nil {
		return false
	}
	var format float64
	return json.Unmarshal(fields["format"], &format) == nil && format > formatPasskeys
}

// saysPasskey reports whether b names passkey mode, even in a record that
// is damaged otherwise.
func saysPasskey(b []byte) bool {
	var fields map[string]json.RawMessage
	var mode string
	return json.Unmarshal(b, &fields) == nil && json.Unmarshal(fields["mode"], &mode) == nil && mode == modePasskey
}

// hasExactly reports whether b is a JSON object with these fields, spelled
// like this, none of them null, and no other.
func hasExactly(b []byte, names ...string) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(b, &fields) != nil || len(fields) != len(names) {
		return false
	}
	for _, n := range names {
		if v, ok := fields[n]; !ok || string(v) == "null" {
			return false
		}
	}
	return true
}

// marshal encodes r, and refuses a record that could not be read again.
func (r *record) marshal() ([]byte, error) {
	out := *r
	if out.Journal == nil {
		out.Journal = []Entry{}
	}
	var v any = out.base
	if out.Format == formatPasskeys {
		out.UserHandle = append([]byte{}, out.UserHandle...) // nil would be null
		out.Passkeys = append([]Passkey{}, out.Passkeys...)
		out.Invitations = append([]Invitation{}, out.Invitations...)
		v = out
	} else if len(out.UserHandle)+len(out.Passkeys)+len(out.Invitations) != 0 {
		return nil, errors.New("not writing the approvals record: its format has no passkeys")
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if _, err := parseRecord(b); err != nil {
		return nil, fmt.Errorf("not writing the approvals record: %w", err)
	}
	return append(b, '\n'), nil
}

// epochString changes whenever the rules are replaced or removed.
func (r *record) epochString() string {
	return strconv.FormatInt(r.Epoch, 10) + ":" + r.RulesSHA256
}

func newEntry(now time.Time, op, detail string) Entry {
	var id [8]byte
	_, _ = rand.Read(id[:]) // never fails
	return Entry{ID: hex.EncodeToString(id[:]), Time: now.UTC().Truncate(time.Second), Op: op, Detail: detail}
}

func hashOf(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// fault is what is wrong with a file or directory itself.
type fault int

const (
	faultNone  fault = iota
	faultType        // a link, a pipe, a directory in place of a file
	faultOwner       // somebody else's
	faultMode        // not the owner's alone
)

// entry is one path of the authority, as lstat and reading found it.
type entry struct {
	path   string
	isDir  bool // what it has to be
	exists bool
	meta   meta
	fault  fault
	data   []byte // of a file that is read
	err    error  // why it could not be read
}

// found is everything that a start looks at.
type found struct {
	// rootWitness: root's witness exists, or cannot be ruled out.
	rootWitness bool
	// seen: this process has seen the directory before.
	seen bool
	// lookErr: lstat in the TLS directory failed, because of lookPath.
	lookErr  error
	lookPath string

	dir, created, passkey entry
	// Inside the directory. insideErr is why lstat failed there.
	record, rules, next entry
	insideErr           error
	// changed: something was replaced between the first look and the last.
	changed bool
}

// verdict is what a start does with what it found.
type verdict struct {
	// none: this machine never had an authority.
	none  bool
	rec   *record
	rules *approval.Rules
	// fromNext: the rules in force are still in rules.json.next.
	fromNext bool
	// problem: a start goes on without rules, and nothing can be written.
	problem *RefusedError
	refused *RefusedError
	// lost: the machine was in passkey mode, and the record does not say
	// so. rec does, and has no passkey.
	lost bool
	// again: the cause may pass by itself, so look again. uncertain: it
	// may also pass without a change that lstat shows.
	again, uncertain bool
}

// unusable is why a command must not write.
func (v verdict) unusable() error {
	switch {
	case v.refused != nil:
		return v.refused
	case v.problem != nil:
		return v.problem
	default:
		return nil
	}
}

func (v verdict) epoch() string {
	if v.rec == nil {
		return ""
	}
	return v.rec.epochString()
}

// decide is the start table: the first row that fits decides. It fails
// closed: only a machine that shows no trace of an authority, or a record
// that says so, has no rules.
func decide(f found) verdict {
	refuse := func(r *RefusedError) verdict { return verdict{refused: r} }

	if f.lookErr != nil {
		r := unreadable(f.lookPath, f.lookErr)
		if f.rootWitness || f.seen {
			return refuse(r)
		}
		return verdict{problem: r}
	}
	if !f.dir.exists && !f.created.exists && !f.passkey.exists && !f.rootWitness && !f.seen {
		return verdict{none: true}
	}
	// A directory that is not ours says nothing about what is in it.
	if f.dir.exists && (f.dir.fault == faultType || f.dir.fault == faultOwner) {
		return refuse(f.dir.refusal())
	}
	if f.insideErr != nil {
		if f.dir.fault == faultMode {
			return refuse(f.dir.refusal())
		}
		v := refuse(unreadable(f.dir.path, f.insideErr))
		v.again, v.uncertain = true, true
		return v
	}
	if !f.record.exists {
		return refuse(&RefusedError{Path: f.record.path, Why: "the approvals record is missing", Fix: fixReset})
	}
	all := []entry{f.dir, f.record, f.rules, f.next, f.created, f.passkey}
	for _, e := range all {
		if e.exists && (e.fault == faultType || e.fault == faultOwner) {
			return refuse(e.refusal())
		}
	}
	rec, recErr := (*record)(nil), f.record.err
	if recErr == nil {
		rec, recErr = parseRecord(f.record.data)
	}
	lost := recErr == nil && f.passkey.exists && rec.Mode != modePasskey
	if lost {
		rec = rec.inPasskeyMode()
	}
	byHand := recErr == nil && !rec.RulesPresent && f.rules.exists
	for _, e := range all {
		if !e.exists || e.fault != faultMode {
			continue
		}
		if recErr == nil && !rec.RulesPresent && !byHand {
			return verdict{rec: rec, lost: lost, problem: e.refusal()}
		}
		if byHand {
			break // the way out is the same, and sets the modes too
		}
		return refuse(e.refusal())
	}
	switch {
	case errors.Is(recErr, errNewer):
		return refuse(newer(f.record.path))
	case errors.Is(recErr, errDamaged):
		return refuse(&RefusedError{Path: f.record.path, Why: "the approvals record is damaged", Fix: fixReset})
	case recErr != nil:
		return unread(f.record)
	case byHand:
		v := refuse(&RefusedError{Path: f.rules.path, Why: "rules.json was put there by hand; apply it instead", Fix: fixReset})
		v.again = true // or a command is just replacing the record
		return v
	case !rec.RulesPresent:
		return verdict{rec: rec, lost: lost}
	}
	for _, e := range []entry{f.rules, f.next} {
		if !e.exists || e.err != nil || hashOf(e.data) != rec.RulesSHA256 {
			continue
		}
		rules, err := approval.ParseRules(e.data)
		if err != nil {
			break
		}
		return verdict{rec: rec, lost: lost, rules: rules, fromNext: e.path == f.next.path}
	}
	for _, e := range []entry{f.rules, f.next} {
		if e.exists && e.err != nil {
			return unread(e)
		}
	}
	v := refuse(&RefusedError{Path: f.rules.path, Why: "the approval rules are missing or changed", Fix: fixReset})
	v.again = true
	return v
}

// unread is the verdict on a file of the right owner and mode that could
// not be read.
func unread(e entry) verdict {
	return verdict{refused: unreadable(e.path, e.err), again: true, uncertain: true}
}
