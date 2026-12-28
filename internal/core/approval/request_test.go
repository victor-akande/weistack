package approval

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"maps"
	"net/http"
	"net/textproto"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/identity"
)

// fullRequest sets every field, so that a change to any of them shows.
func fullRequest() Request {
	return Request{
		Identity: Identity{
			AccountID: "acct", AgencyID: "agency", UserID: "user", RootKey: "KEY1", RootUserID: "root",
			Lineage: []string{"acct/one/", "acct//two"}, Session: [32]byte{1},
		},
		Service: "obs", Region: "r", Method: "PUT", Path: "/a", Bucket: "b", RawQuery: "x=1&y=2",
		Header: http.Header{"X-Obs-Acl": {"private"}, "X-Auth-Token": {"token"}, "Content-Type": {"a", "b"}},
		Body:   []byte("{}"),
	}
}

// Every field needs a case, so a new one that the digest forgets fails.
func TestEveryBoundFieldChangesTheDigest(t *testing.T) {
	t.Parallel()
	changes := map[string]map[string]func(*Request){
		"Service":  {"value": func(r *Request) { r.Service = "ecs" }},
		"Region":   {"value": func(r *Request) { r.Region = "r2" }},
		"Method":   {"value": func(r *Request) { r.Method = "DELETE" }},
		"Path":     {"value": func(r *Request) { r.Path = "/%61" }},
		"Bucket":   {"value": func(r *Request) { r.Bucket = "" }},
		"RawQuery": {"value": func(r *Request) { r.RawQuery = "x=1&y=3" }, "order": func(r *Request) { r.RawQuery = "y=2&x=1" }},
		"Header": {
			"value":         func(r *Request) { r.Header["X-Obs-Acl"] = []string{"public-read"} },
			"another name":  func(r *Request) { r.Header["X-Obs-Meta-A"] = []string{""} },
			"one less":      func(r *Request) { delete(r.Header, "X-Obs-Acl") },
			"another value": func(r *Request) { r.Header["X-Obs-Acl"] = []string{"private", "private"} },
			"value order":   func(r *Request) { r.Header["Content-Type"] = []string{"b", "a"} },
		},
		"Body":    {"space": func(r *Request) { r.Body = []byte("{ }") }, "none": func(r *Request) { r.Body = nil }},
		"ByToken": {"value": func(r *Request) { r.ByToken = true }}, // the token is then left out
	}
	identities := map[string]map[string]func(*Identity){
		"AccountID":  {"value": func(i *Identity) { i.AccountID = "other" }},
		"AgencyID":   {"value": func(i *Identity) { i.AgencyID = "other" }},
		"UserID":     {"value": func(i *Identity) { i.UserID = "other" }},
		"RootKey":    {"value": func(i *Identity) { i.RootKey = "KEY2" }},
		"RootUserID": {"value": func(i *Identity) { i.RootUserID = "other" }, "none": func(i *Identity) { i.RootUserID = "" }},
		"Session":    {"value": func(i *Identity) { i.Session[31] = 1 }},
		"Lineage": {
			"value": func(i *Identity) { i.Lineage[1] = "acct//three" },
			"order": func(i *Identity) { slices.Reverse(i.Lineage) },
			"less":  func(i *Identity) { i.Lineage = i.Lineage[:1] },
		},
	}
	want := fullRequest().Digest()
	if fullRequest().Digest() != want {
		t.Fatal("the same request has two digests")
	}
	for f := range reflect.TypeFor[Request]().Fields() {
		if f.Name == "Identity" {
			continue
		}
		if len(changes[f.Name]) == 0 {
			t.Errorf("Request.%s has no case: bind it, show it, and add one", f.Name)
		}
		for what, change := range changes[f.Name] {
			r := fullRequest()
			if change(&r); r.Digest() == want {
				t.Errorf("Request.%s, %s: the same digest", f.Name, what)
			}
		}
	}
	key := fullRequest().Identity.Key()
	for f := range reflect.TypeFor[Identity]().Fields() {
		if len(identities[f.Name]) == 0 {
			t.Errorf("Identity.%s has no case: bind it, show it, and add one", f.Name)
		}
		for what, change := range identities[f.Name] {
			r := fullRequest()
			change(&r.Identity)
			if r.Digest() == want {
				t.Errorf("Identity.%s, %s: the same digest", f.Name, what)
			}
			if r.Identity.Key() == key {
				t.Errorf("Identity.%s, %s: the same key", f.Name, what)
			}
		}
	}
}

// Moving a character from one field to the next is another request.
func TestFieldsDoNotRunTogether(t *testing.T) {
	t.Parallel()
	header := func(name string, values ...string) Request { return Request{Header: http.Header{name: values}} }
	lineage := func(l ...string) Request { return Request{Identity: Identity{Lineage: l}} }
	for name, pair := range map[string][2]Request{
		"account, agency": {{Identity: Identity{AccountID: "ab", AgencyID: "c"}}, {Identity: Identity{AccountID: "a", AgencyID: "bc"}}},
		"agency, user":    {{Identity: Identity{AgencyID: "ab", UserID: "c"}}, {Identity: Identity{AgencyID: "a", UserID: "bc"}}},
		"agency or user":  {{Identity: Identity{AgencyID: "a"}}, {Identity: Identity{UserID: "a"}}},
		"lineage":         {lineage("ab", "c"), lineage("a", "bc")},
		"lineage, joined": {lineage("ab"), lineage("a", "b")},
		"service, region": {{Service: "ab", Region: "c"}, {Service: "a", Region: "bc"}},
		"region, method":  {{Region: "ab", Method: "c"}, {Region: "a", Method: "bc"}},
		"method, path":    {{Method: "ab", Path: "c"}, {Method: "a", Path: "bc"}},
		"path, bucket":    {{Path: "ab", Bucket: "c"}, {Path: "a", Bucket: "bc"}},
		"bucket, query":   {{Bucket: "ab", RawQuery: "c"}, {Bucket: "a", RawQuery: "bc"}},
		"header values":   {header("X-A", "ab", "c"), header("X-A", "a", "bc")},
		"values, joined":  {header("X-A", "a,b"), header("X-A", "a", "b")},
		"header name":     {header("X-Ab", "c"), header("X-A", "bc")},
		"query, header":   {{RawQuery: "X-A"}, header("X-A")},
	} {
		if pair[0].Digest() == pair[1].Digest() {
			t.Errorf("%s: two requests share a digest", name)
		}
	}
}

// The digest is the documented one: each string after its length, each
// list after its count.
func TestDigestFormat(t *testing.T) {
	t.Parallel()
	var b []byte
	count := func(n int) { b = binary.BigEndian.AppendUint64(b, uint64(n)) }
	add := func(ss ...string) {
		for _, s := range ss {
			count(len(s))
			b = append(b, s...)
		}
	}
	r := fullRequest()
	add("weistack-approval-v1", "acct", "agency", "user")
	count(2)
	add("acct/one/", "acct//two", "KEY1", "root", string(r.Identity.Session[:]))
	add("obs", "r", "PUT", "/a", "b", "x=1&y=2")
	count(3)
	add("Content-Type")
	count(2)
	add("a", "b", "X-Auth-Token")
	count(1)
	add("token", "X-Obs-Acl")
	count(1)
	body := sha256.Sum256([]byte("{}"))
	add("private", string(body[:]))
	m := hmac.New(sha256.New, digestKey)
	m.Write(b)
	if got, want := r.Digest(), Digest(m.Sum(nil)); got != want {
		t.Errorf("digest %s, want %s", got, want)
	}
}

// leftOut are the headers the digest leaves out, and no others.
var leftOut = []string{
	"Authorization", "Proxy-Authorization", "X-Security-Token", "X-Obs-Security-Token", "X-Amz-Security-Token",
	"Date", "X-Sdk-Date", "X-Obs-Date", "X-Amz-Date", "X-Sdk-Content-Sha256", "X-Amz-Content-Sha256",
	"X-Request-Id", "X-Client-Request-Id", "Traceparent", "Tracestate", "Amz-Sdk-Invocation-Id", "Amz-Sdk-Request",
	"User-Agent", "Connection", "Proxy-Connection", "Content-Length",
}

func TestLeftOutHeaders(t *testing.T) {
	t.Parallel()
	want := fullRequest().Digest()
	for _, name := range append([]string{"Accept", "Accept-Encoding", "X-Weistack-Anything"}, leftOut...) {
		if canonical := textproto.CanonicalMIMEHeaderKey(name); canonical != name {
			t.Errorf("%s never arrives: a server sees %s", name, canonical)
		}
		r := fullRequest()
		r.Header.Set(name, "varies")
		if r.Digest() != want {
			t.Errorf("%s changes the digest", name)
		}
		if len(r.ShownHeaders()) != len(fullRequest().ShownHeaders()) || r.ShownSize() != fullRequest().ShownSize() {
			t.Errorf("%s is shown, and not bound", name)
		}
	}
	if got := slices.Sorted(maps.Keys(unboundHeaders)); !slices.Equal(got, slices.Sorted(slices.Values(leftOut))) {
		t.Errorf("left out: %v", got)
	}
	for _, name := range []string{"X-Subject-Token", "X-Smn-Resourceid-Type", "Content-Type", "Content-Md5", "Cookie", "X-Unknown", "Range"} {
		r := fullRequest()
		if r.Header.Set(name, "varies"); r.Digest() == want {
			t.Errorf("%s is not bound", name)
		}
	}
}

// IAM acts as the token's user when a signed request carries a token. A
// session that began with a password signs with a key, and its root is
// still the password, so the root does not say which of the two it is.
func TestTokenOnASignedRequestIsBound(t *testing.T) {
	t.Parallel()
	with := func(token string, byToken bool) Request {
		r := fullRequest()
		r.Identity.RootKey, r.ByToken = identity.RootPassword, byToken
		r.Header.Set("X-Auth-Token", token)
		return r
	}
	if with("one", false).Digest() == with("two", false).Digest() {
		t.Error("two tokens on a signed request share a digest")
	}
	if with("one", true).Digest() != with("two", true).Digest() {
		t.Error("a renewed token, which is the credential, changes the digest")
	}
	shown := func(r Request) bool {
		return slices.ContainsFunc(r.ShownHeaders(), func(h Header) bool { return h.Name == "X-Auth-Token" && h.Hidden })
	}
	if !shown(with("one", false)) || shown(with("one", true)) {
		t.Error("the token must be shown, hidden, exactly when it is bound")
	}
}

// A plain hash of a body gives away what is hidden in it. On OBS it is shown
// all the same, to compare an object with.
func TestHashesOfTheBodyAreHidden(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"Content-Md5", "Digest", "Content-Digest", "Repr-Digest", "X-Amz-Checksum-Sha256", "X-Amz-Sdk-Checksum-Algorithm", "Content_md5"} {
		r := Request{Service: "iam", Header: http.Header{name: {"sum"}}}
		if got, want := r.ShownHeaders(), []Header{{Name: name, Hidden: true, Hash: KeyedHash([]byte("sum"))}}; !slices.Equal(got, want) {
			t.Errorf("shown: %+v, want %+v", got, want)
		}
		r.Service = "obs"
		if got, want := r.ShownHeaders(), []Header{{Name: name, Value: "sum"}}; !slices.Equal(got, want) {
			t.Errorf("on OBS: %+v, want %+v", got, want)
		}
	}
}

func TestHeadersAreShownInFull(t *testing.T) {
	t.Parallel()
	r := Request{Path: "/p", RawQuery: "q=1", Header: http.Header{
		"X-B": {"2", "1", ""}, "X-A": {"3"}, "X-Subject-Token": {"secret"}, "Date": {"now"},
	}}
	want := []Header{
		{Name: "X-A", Value: "3"}, {Name: "X-B", Value: "2"}, {Name: "X-B", Value: "1"}, {Name: "X-B"},
		{Name: "X-Subject-Token", Hidden: true, Hash: KeyedHash([]byte("secret"))},
	}
	if got := r.ShownHeaders(); !slices.Equal(got, want) {
		t.Errorf("shown: %+v", got)
	}
	size := len("/p") + len("q=1") + len("X-A3") + len("X-B2") + len("X-B1") + len("X-B") + len("X-Subject-Tokensecret")
	if got := r.ShownSize(); got != size {
		t.Errorf("size %d, want %d", got, size)
	}
	for _, name := range []string{"X-Auth-Token", "X-Secret", "X-Password", "Cookie", "X-Authorization", "X-Credential", "X-Api-Key",
		"X-Auth-Key", "X-Access-Key", "X-Passwd", "X-Apikey", "X-Api_key", "X-Pass-Phrase", "X-Pwd", "X-Signature", "X-Session-Id", "X-Password-Md5"} {
		if !secretHeader(name) {
			t.Errorf("%s is shown in the clear", name)
		}
	}
	// What a person has to read, and holds no secret.
	for _, name := range append(slices.Collect(maps.Keys(visibleHeaders)), "Content-Type", "X-Obs-Acl", "X-Obs-Copy-Source", "X-Smn-Resourceid-Type", "Range", "X-Project-Id") {
		if textproto.CanonicalMIMEHeaderKey(name) != name || secretHeader(name) {
			t.Errorf("%s is hidden", name)
		}
	}
}

func TestIdentityOf(t *testing.T) {
	t.Parallel()
	session := func(change func(*identity.Session)) identity.Principal {
		s := identity.Session{Policy: "ab", PolicyIDs: []string{"c", "d"}, OBSPolicy: "e"}
		if change != nil {
			change(&s)
		}
		p := alice
		p.Session = &s
		return p
	}
	changes := map[string][]func(*identity.Session){
		"Policy":    {func(s *identity.Session) { s.Policy = "a" }},
		"PolicyIDs": {func(s *identity.Session) { s.PolicyIDs = []string{"cd"} }, func(s *identity.Session) { s.PolicyIDs = nil }},
		"OBSPolicy": {func(s *identity.Session) { s.OBSPolicy = "" }},
	}
	want := IdentityOf(session(nil)).Session
	for f := range reflect.TypeFor[identity.Session]().Fields() {
		if len(changes[f.Name]) == 0 {
			t.Errorf("Session.%s has no case", f.Name)
		}
		for i, change := range changes[f.Name] {
			if IdentityOf(session(change)).Session == want {
				t.Errorf("Session.%s, %d: not bound", f.Name, i)
			}
		}
	}
	empty := alice
	empty.Session = &identity.Session{}
	if IdentityOf(empty).Session == IdentityOf(alice).Session {
		t.Error("an empty session policy is taken for none")
	}

	p := identity.Principal{AccountID: "a", AgencyID: "g", RootKey: "K", Via: &identity.Lineage{Links: []identity.Link{
		{AccountID: "a", UserID: "u"}, {AccountID: "b", AgencyID: "h"},
	}}}
	got := IdentityOf(p)
	if got.AccountID != "a" || got.AgencyID != "g" || got.UserID != "" || got.RootKey != "K" || !slices.Equal(got.Lineage, []string{"a//u", "b/h/"}) {
		t.Errorf("identity: %+v", got)
	}
	// A retry can come from another session of the same root.
	again := p
	again.SessionName, again.Temporary = "another", true
	if IdentityOf(again).Key() != got.Key() {
		t.Error("the session's name is bound")
	}
}

func TestLimitKey(t *testing.T) {
	t.Parallel()
	base := Identity{AccountID: "a", UserID: "u", RootKey: "K"}
	narrowed := base
	narrowed.Session[0] = 1
	if narrowed.LimitKey() != base.LimitKey() {
		t.Error("another session policy raises the limit")
	}
	other := base
	if other.RootKey = "L"; other.LimitKey() == base.LimitKey() {
		t.Error("two keys share a limit")
	}
	one, two := base, base
	one.RootKey, two.RootKey = identity.RootPassword, identity.RootPassword
	one.RootUserID, two.RootUserID = "u", "v"
	if one.LimitKey() == two.LimitKey() {
		t.Error("two users with passwords share a limit")
	}
}

// The package stays below the server and the gate.
func TestImports(t *testing.T) {
	t.Parallel()
	const module = "github.com/victor-akande/weistack/"
	out, err := exec.CommandContext(t.Context(), "go", "list", "-f", `{{join .Imports "\n"}}`, ".").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	allowed := []string{"actions", "agents", "apierr", "audit", "identity", "policy"}
	for _, imp := range strings.Fields(string(out)) {
		name, own := strings.CutPrefix(imp, module)
		if own && !slices.Contains(allowed, strings.TrimPrefix(name, "internal/core/")) ||
			!own && strings.Contains(strings.Split(imp, "/")[0], ".") {
			t.Errorf("imports %s", imp)
		}
	}
}
