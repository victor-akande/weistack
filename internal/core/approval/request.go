// Package approval holds the calls that wait for a person: which rules
// match a call, what an approval is bound to, and the states it goes
// through. It keeps everything in memory, and knows nothing of HTTP
// servers, files or pages.
package approval

import (
	"bytes"
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/identity"
)

// Digest is what an approval is bound to.
type Digest [sha256.Size]byte

func (d Digest) String() string { return hex.EncodeToString(d[:]) }

// digestVersion separates these hashes from any other, and from those of
// a later format.
const digestVersion = "weistack-approval-v1"

// Identity is who may use an approval.
type Identity struct {
	AccountID string
	// AgencyID, or UserID when the caller is no agency's session.
	AgencyID, UserID string
	// Lineage are the sessions the caller came from, oldest first, each
	// "account/agency/user".
	Lineage []string
	// RootKey is the permanent access key at the root of the caller's
	// credentials, or identity.RootPassword.
	RootKey string
	// RootUserID is the user RootKey belongs to. Many users have the
	// root "password", and only this tells their sessions apart.
	RootUserID string
	// Session is the SHA-256 of the session's policies.
	Session [sha256.Size]byte
}

// IdentityOf is p as an approval sees it.
func IdentityOf(p identity.Principal) Identity {
	id := Identity{AccountID: p.AccountID, AgencyID: p.AgencyID, UserID: p.UserID, RootKey: p.RootKey, RootUserID: p.RootUserID}
	if p.Via != nil {
		for _, l := range p.Via.Links {
			id.Lineage = append(id.Lineage, l.AccountID+"/"+l.AgencyID+"/"+l.UserID)
		}
	}
	h := newHasher()
	if p.Session != nil {
		h.add("session")
		h.add(p.Session.Policy)
		h.list(p.Session.PolicyIDs)
		h.add(p.Session.OBSPolicy)
	}
	id.Session = h.sum()
	return id
}

func (i Identity) write(h *hasher) {
	h.add(i.AccountID)
	h.add(i.AgencyID)
	h.add(i.UserID)
	h.list(i.Lineage)
	h.add(i.RootKey)
	h.add(i.RootUserID)
	h.add(string(i.Session[:]))
}

// rooted reports whether it is known where i began: at a key, or at the
// password of a user who is known. Otherwise two callers could look the
// same, so nothing can be approved for i.
func (i Identity) rooted() bool {
	return i.RootKey != "" && (i.RootKey != identity.RootPassword || i.RootUserID != "")
}

// Key identifies i, for finding its own approvals.
func (i Identity) Key() Digest {
	h := newHasher()
	i.write(h)
	return h.sum()
}

// LimitKey is what the limit of waiting requests counts by: the root key,
// or the user at the root when that is a password or unknown. Session policies are left out, or a
// caller could raise its limit by changing them.
func (i Identity) LimitKey() string {
	if i.RootKey == "" || i.RootKey == identity.RootPassword {
		return "user/" + i.AccountID + "/" + cmp.Or(i.RootUserID, i.UserID)
	}
	return "key/" + i.AccountID + "/" + i.RootKey
}

// Request is a call as received, after authentication.
type Request struct {
	Identity Identity
	Service  string // the host's service: reqctx.Info.Service
	Region   string
	Method   string
	Path     string // escaped, without a /{service} prefix
	Bucket   string // the bucket an OBS host names, or ""
	RawQuery string
	Header   http.Header
	Body     []byte
	// ByToken says that X-Auth-Token is the credential of this request,
	// and not one that a signed request carries as well.
	ByToken bool
}

// digestKey is new at every start, and approvals do not outlive one.
// Without a key, a weak password could be guessed from a hash that is
// shown or logged, when all else in it is known.
var digestKey = func() []byte {
	k := make([]byte, sha256.Size)
	_, _ = rand.Read(k) // never fails: crypto/rand ends the program instead
	return k
}()

// KeyedHash stands for a value that is not shown: two values can be told
// apart by it, and neither can be guessed.
func KeyedHash(v []byte) string {
	m := hmac.New(sha256.New, digestKey)
	m.Write([]byte("value"))
	m.Write(v)
	return hex.EncodeToString(m.Sum(nil))
}

// Digest hashes the request, with digestKey. Each field is preceded by its length, so no
// two requests share an encoding. Whatever it covers, a person must be
// shown: a new field here is a new field in the approval's details.
func (r Request) Digest() Digest {
	h := newHasher()
	h.add(digestVersion)
	r.Identity.write(h)
	for _, s := range []string{r.Service, r.Region, r.Method, r.Path, r.Bucket} {
		h.add(s)
	}
	h.add(r.RawQuery) // as sent: handlers take the first of a repeated name
	var names []string
	for name := range r.Header {
		if r.binds(name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	h.count(len(names))
	for _, name := range names {
		h.add(name)
		h.list(r.Header[name])
	}
	body := sha256.Sum256(r.Body)
	h.add(string(body[:]))
	m := hmac.New(sha256.New, digestKey)
	m.Write(h.b)
	return Digest(m.Sum(nil))
}

// unboundHeaders do not change what a request does, and vary between a
// request and its retry. A header missing here makes a client that
// varies it ask again; one listed wrongly would let a changed request
// through. So the list is short, and names are in canonical form.
var unboundHeaders = map[string]bool{
	"Authorization": true, "Proxy-Authorization": true,
	"X-Security-Token":     true,
	"X-Obs-Security-Token": true, "X-Amz-Security-Token": true,
	"Date": true, "X-Sdk-Date": true, "X-Obs-Date": true, "X-Amz-Date": true,
	"X-Sdk-Content-Sha256": true, "X-Amz-Content-Sha256": true,
	"X-Request-Id": true, "X-Client-Request-Id": true,
	"Traceparent": true, "Tracestate": true,
	"Amz-Sdk-Invocation-Id": true, "Amz-Sdk-Request": true,
	"User-Agent": true, "Connection": true, "Proxy-Connection": true,
	"Content-Length": true,
}

// binds reports whether the digest covers the header name. X-Auth-Token
// is left out only where it is the caller's own credential: IAM acts as
// the token's user when a request is signed and carries one too. The root
// key cannot tell: a session made from a token's has the same one.
func (r Request) binds(name string) bool {
	if name == "X-Auth-Token" {
		return !r.ByToken
	}
	return !unboundHeaders[name] && !strings.HasPrefix(name, "Accept") && !strings.HasPrefix(name, "X-Weistack-")
}

// Header is a bound header as a person sees it.
type Header struct {
	Name string `json:"name"`
	// Value is absent when Hidden: it can be a secret. Hash, a KeyedHash,
	// is given in its place.
	Value  string `json:"value,omitempty"`
	Hidden bool   `json:"hidden,omitempty"`
	Hash   string `json:"hash,omitempty"`
}

// ShownHeaders returns every bound header, one entry for each value, by
// name and then in the order received.
func (r Request) ShownHeaders() []Header {
	var out []Header
	for name, values := range r.Header {
		if !r.binds(name) {
			continue
		}
		for _, v := range values {
			e := Header{Name: name, Value: v}
			if secretHeader(name) || r.Service != "obs" && sumHeader(name) {
				e = Header{Name: name, Hidden: true, Hash: KeyedHash([]byte(v))}
			}
			out = append(out, e)
		}
	}
	slices.SortStableFunc(out, func(a, b Header) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// secretWords are in the name of a header that can hold a secret. They
// err on hiding: a person sees a hash of such a value, and that there
// is one. visibleHeaders are the ones known to hold none.
var (
	secretWords = []string{
		"auth", "key", "pass", "pwd", "secret", "token", "cookie", "cred", "sign", "session", "private", "jwt", "bearer", "otp",
	}
	visibleHeaders = map[string]bool{
		"X-Amz-Bypass-Governance-Retention":                         true,
		"X-Amz-Copy-Source-Server-Side-Encryption-Customer-Key-Md5": true,
		"X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id":               true,
		"X-Amz-Server-Side-Encryption-Bucket-Key-Enabled":           true,
		"X-Amz-Server-Side-Encryption-Customer-Key-Md5":             true,
		"X-Obs-Copy-Source-Server-Side-Encryption-Customer-Key-Md5": true,
		"X-Obs-Server-Side-Encryption-Customer-Key-Md5":             true,
		"X-Obs-Server-Side-Encryption-Kms-Key-Id":                   true,
		"X-Obs-Sse-Kms-Key-Project-Id":                              true,
	}
	// sumWords are in the name of a header that can hold a plain hash of the
	// body. What is hidden in the body could be guessed from it.
	sumWords = []string{"md5", "digest", "checksum", "sha", "crc", "hash"}
	joiners  = strings.NewReplacer("-", "", "_", "", ".", "")
)

func secretHeader(name string) bool {
	if visibleHeaders[name] {
		return false
	}
	return namedWith(name, secretWords)
}

func sumHeader(name string) bool { return namedWith(name, sumWords) }

func namedWith(name string, words []string) bool {
	n := joiners.Replace(strings.ToLower(name))
	return slices.ContainsFunc(words, func(w string) bool { return strings.Contains(n, w) })
}

// ShownSize is how much of r a person has to read beside its body.
func (r Request) ShownSize() int {
	n := len(r.Path) + len(r.RawQuery)
	for name, values := range r.Header {
		if r.binds(name) {
			for _, v := range values {
				n += len(name) + len(v)
			}
		}
	}
	return n
}

type hasher struct{ b []byte }

func newHasher() *hasher { return &hasher{} }

func (h *hasher) count(n int) { h.b = binary.BigEndian.AppendUint64(h.b, uint64(n)) } //nolint:gosec // a length

func (h *hasher) add(s string) {
	h.count(len(s))
	h.b = append(h.b, s...)
}

func (h *hasher) list(v []string) {
	h.count(len(v))
	for _, s := range v {
		h.add(s)
	}
}

func (h *hasher) sum() Digest { return sha256.Sum256(h.b) }

// DuplicateKeys reports whether a JSON document has an object with two
// keys that Go decodes into the same field, which is so when they are
// equal without case. ok is false when b is not one JSON document.
func DuplicateKeys(b []byte) (dup, ok bool) {
	// Valid also sees what a decoder leaves: "{}}" and "{}]" are no document.
	if !json.Valid(b) {
		return false, false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber() // 1e999 is JSON, and no float64
	type level struct {
		keys   map[string]bool // nil in an array
		isName bool
	}
	var stack []level
	for {
		tok, err := dec.Token()
		if err != nil {
			return false, false
		}
		top := len(stack) - 1
		if d, isDelim := tok.(json.Delim); isDelim && (d == '}' || d == ']') {
			stack = stack[:top]
			top--
		} else {
			if top >= 0 && stack[top].keys != nil && stack[top].isName {
				name := audit.FoldKey(tok.(string))
				dup = dup || stack[top].keys[name]
				stack[top].keys[name] = true
				stack[top].isName = false
				continue
			}
			if isDelim {
				l := level{}
				if d == '{' {
					l = level{keys: map[string]bool{}, isName: true}
				}
				stack = append(stack, l)
				continue
			}
		}
		// A value ended.
		if top >= 0 {
			stack[top].isName = stack[top].keys != nil
			continue
		}
		return dup, true
	}
}

// State is where an approval is.
type State string

// The states. Used, Denied, Expired and Invalidated are final.
const (
	Pending     State = "pending"
	Approved    State = "approved"
	Used        State = "used"
	Denied      State = "denied"
	Expired     State = "expired"
	Invalidated State = "invalidated"
)

// Limits bound approvals. The server uses DefaultLimits; tests make
// their own.
type Limits struct {
	PendingFor  time.Duration // a request waits this long
	ApprovedFor time.Duration // an approval can be used this long
	DeniedFor   time.Duration // the same request is answered "denied" this long
	KeepFor     time.Duration // an ended approval is kept this long
	PerIdentity int           // waiting for one LimitKey
	Total       int           // waiting in all
	Targets     int           // in one approval, dependents included
	Ended       int           // ended and still kept, for one LimitKey
	EndedTotal  int           // the same, in all
}

// DefaultLimits are the limits of a server.
var DefaultLimits = Limits{
	PendingFor: 30 * time.Minute, ApprovedFor: 10 * time.Minute, DeniedFor: 10 * time.Minute,
	KeepFor: time.Hour, PerIdentity: 20, Total: 100, Targets: 100,
	Ended: 100, EndedTotal: 1000,
}

// Target is one resource a request acts on, or that goes with one: a
// dependent. Every one is shown, whether or not a rule names it.
type Target struct {
	// Action is what is done to it: for a dependent, the action that
	// would do the same by itself (evs:volumes:delete for the disk of a
	// deleted server), or "" when there is none.
	Action string `json:"action,omitempty"`
	// URN is the resource's name, or "" when the check named none.
	URN string `json:"urn,omitempty"`
	// ID, Name and Created are the inventory's. Found is false for a
	// resource it does not hold.
	ID      string    `json:"id,omitempty"`
	Name    string    `json:"name,omitempty"`
	Created time.Time `json:"created,omitzero"`
	Found   bool      `json:"found"`
	// For is set on a dependent, and only there: the action of the target
	// it goes with. Of is that target's URN, "" when its check named none.
	For string `json:"for,omitempty"`
	Of  string `json:"of,omitempty"`
	// Effect is what happens to a dependent: EffectDeleted and the like.
	Effect string `json:"effect,omitempty"`
	// Hash is a dependent's content, where its ID is not enough.
	Hash string `json:"hash,omitempty"`
	// Refused marks an entry of a batch that policy refuses. It is shown
	// and is not acted on.
	Refused bool `json:"refused,omitempty"`
	// Rules are the rules that name it. Without one, it is here because
	// the same request acts on it.
	Rules []string `json:"rules,omitempty"`
}

func (t Target) dependent() bool { return t.For != "" }

// The effects on a dependent.
const (
	EffectDeleted  = "deleted"
	EffectReplaced = "replaced"
	EffectCreated  = "created"
	EffectReleased = "released"
	EffectSentTo   = "sent_to"
	EffectAttached = "attached"
	EffectUses     = "uses"

	effectNothing = "nothing" // of Nothing, and never shown
)

// key compares targets with what the inventory says of them. Times are
// compared as instants.
func (t Target) key() string {
	h := newHasher()
	h.add(t.named())
	h.add(t.ID)
	h.add(t.Name)
	h.count(int(t.Created.UnixNano()))
	if t.Found {
		h.add("found")
	}
	return string(h.b)
}

// named compares targets as the service names them, before the inventory
// is asked. It is enough within one request.
func (t Target) named() string {
	h := newHasher()
	for _, s := range []string{t.Action, t.URN, t.For, t.Of, t.Effect, t.Hash} {
		h.add(s)
	}
	if t.Refused {
		h.add("refused")
	}
	return string(h.b)
}

// SetHash identifies a set of targets, whatever their order. A person's
// answer carries it, so that it applies only to what was shown.
func SetHash(ts []Target) Digest {
	keys := make([]string, 0, len(ts))
	for _, t := range ts {
		keys = append(keys, t.key())
	}
	slices.Sort(keys)
	keys = slices.Compact(keys)
	h := newHasher()
	h.list(keys)
	return h.sum()
}
