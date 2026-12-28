package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
	coreprintable "github.com/victor-akande/weistack/internal/core/printable"
)

// approver is a server that has one approval, and records the answers.
type approver struct {
	mu      sync.Mutex
	details []approvalDetailResp // each GET takes the next one, and the last stays
	status  int                  // of the answer to a decision; 0 is OK
	gone    bool                 // the details are gone after the first GET
	gets    int
	decided []string // "approve SHOWN"
}

func waitingApproval() approvalDetailResp {
	return approvalDetailResp{
		approvalStateResp: approvalStateResp{ID: "ap-test", State: approval.Pending, Created: "2027-01-02T10:00:00Z", ExpiresAt: "2099-01-02T10:30:00Z"},
		Set:               strings.Repeat("a", 64), Service: "rds", Method: "DELETE", Path: "/v3/p/instances/1",
		Targets: []approval.Target{{Action: "rds:instance:deleteInstance", ID: "1", Name: "db", Found: true, Rules: []string{"databases"}}},
	}
}

func (a *approver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodGet {
		a.gets++
		if a.gone && a.gets > 1 {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error_code":"WeiStack.0404","error_msg":"no such approval"}`)
			return
		}
		_ = json.NewEncoder(w).Encode(a.details[min(a.gets, len(a.details))-1])
		return
	}
	var b struct{ Shown string }
	_ = json.NewDecoder(r.Body).Decode(&b)
	a.decided = append(a.decided, r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]+" "+b.Shown)
	if a.status != 0 {
		w.WriteHeader(a.status)
		_, _ = io.WriteString(w, `{"error_code":"WeiStack.0409","error_msg":"the server said no"}`)
		return
	}
	_ = json.NewEncoder(w).Encode(approvalStateResp{ID: "ap-test", State: approval.Approved, ExpiresAt: "2099-01-02T10:40:00Z"})
}

// against returns the flags that send a command to h.
func against(t *testing.T, h http.Handler) []string {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return []string{"-port", strings.TrimPrefix(srv.URL, "http://127.0.0.1:"), "-admin-access-key", "ADMINKEY1", "-admin-secret-key", "ADMINSECRET1"}
}

func runWith(ctx context.Context, env Env, stdin io.Reader, args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	env.Args, env.stdin, env.Stdout, env.Stderr = args, stdin, &out, &errOut
	env.Getenv = func(string) string { return "" }
	code = Main(ctx, env)
	return code, out.String(), errOut.String()
}

func (a *approver) answers() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.decided
}

// What is sent is the hash of what was shown, even when the server has
// something else by then.
func TestApproveSendsWhatWasShown(t *testing.T) {
	t.Parallel()
	first, second := waitingApproval(), waitingApproval()
	second.Method = http.MethodPost
	raw, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"approve", "ap-test"}, {"approve", "ap-test", "-output", "json"}, {"approve", "ap-test", "-deny"}} {
		a := &approver{details: []approvalDetailResp{first, second}}
		if code, _, errOut := runWith(t.Context(), Env{}, strings.NewReader("yes\n"), append(args, against(t, a)...)...); code != exitOK {
			t.Fatalf("%v: exit %d, %q", args, code, errOut)
		}
		want := "approve " + shownHash(string(raw))
		if args[len(args)-1] == "-deny" {
			want = "deny " + shownHash(string(raw))
		}
		if got := a.answers(); !reflect.DeepEqual(got, []string{want}) {
			t.Errorf("%v sent %q, want %q", args, got, want)
		}
	}
}

// Whatever this version cannot show, nobody can approve or deny with it.
func TestApproveNeedsToKnowEveryField(t *testing.T) {
	t.Parallel()
	raw, err := json.Marshal(waitingApproval())
	if err != nil {
		t.Fatal(err)
	}
	for _, details := range []string{
		strings.Replace(string(raw), `{`, `{"newer":"x",`, 1),
		strings.Replace(string(raw), `"targets":[{`, `"targets":[{"newer":"x",`, 1),
	} {
		for _, args := range [][]string{{"approve", "ap-test"}, {"approve", "ap-test", "-output", "json"}, {"approve", "ap-test", "-deny"}} {
			posts := 0
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					posts++
				}
				_, _ = io.WriteString(w, details)
			})
			code, out, errOut := runWith(t.Context(), Env{}, strings.NewReader("yes\n"), append(args, against(t, h)...)...)
			if code != exitData || posts != 0 || out != "" || !strings.Contains(errOut, "use the same version as the server") {
				t.Errorf("%v: exit %d, %d answers sent, %q, %q", args, code, posts, out, errOut)
			}
		}
	}
}

// What a server says in an error is escaped like every other value.
func TestApprovalErrorsAreEscaped(t *testing.T) {
	t.Parallel()
	const evil = "no\x1b[2J\u202e\nApproved."
	for name, h := range map[string]http.HandlerFunc{
		"message": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-WeiStack-Hint", "do\u202e\u009b this")
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{"error_code": "WeiStack.0409", "error_msg": evil})
		},
		"no message": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, evil)
		},
	} {
		for _, args := range [][]string{{"approve", "ap-test"}, {"approve", "ap-test", "-deny"}, {"approvals", "status"}} {
			code, out, errOut := runWith(t.Context(), Env{}, strings.NewReader("yes\n"), append(args, against(t, h)...)...)
			if code != exitAPI || out != "" || !strings.Contains(errOut, `no\u001b[2J\u202e\u000aApproved.`) || strings.ContainsAny(errOut, "\x1b\u202e\u009b") {
				t.Errorf("%s, %v: exit %d, %q, %q", name, args, code, out, errOut)
			}
			if name == "message" && !strings.Contains(errOut, `hint: do\u202e\u009b this`) {
				t.Errorf("%v: the hint: %q", args, errOut)
			}
		}
	}
}

func TestApproveNeedsYes(t *testing.T) {
	t.Parallel()
	for _, output := range []string{"text", "json"} {
		for _, answer := range []string{"", "no\n", "Yes\n", "y\n", "\nyes\n", " yes\n", "yes yes\n"} {
			a := &approver{details: []approvalDetailResp{waitingApproval()}}
			code, out, errOut := runWith(t.Context(), Env{}, strings.NewReader(answer), append([]string{"approve", "ap-test", "-output", output}, against(t, a)...)...)
			if code != exitInternal || len(a.answers()) != 0 || !strings.Contains(out+errOut, "Nothing was approved.") {
				t.Errorf("%s, %q: exit %d, sent %q, out %q, err %q", output, answer, code, a.answers(), out, errOut)
			}
			if output == "json" && out != "" {
				t.Errorf("%q: stdout is %q", answer, out)
			}
		}
	}
}

// One that is not waiting is not asked about.
func TestApproveOnlyWhatWaits(t *testing.T) {
	t.Parallel()
	for state, want := range map[approval.State]string{
		approval.Approved: "not waiting any more", approval.Denied: "not waiting any more", approval.Expired: "has expired, and nothing was approved",
	} {
		d := waitingApproval()
		d.State = state
		a := &approver{details: []approvalDetailResp{d}}
		code, out, errOut := runWith(t.Context(), Env{}, strings.NewReader("yes\n"), append([]string{"approve", "ap-test"}, against(t, a)...)...)
		if code != exitAPI || out != "" || !strings.Contains(errOut, want) || len(a.answers()) != 0 {
			t.Errorf("%s: exit %d, %q, %q, sent %q", state, code, out, errOut, a.answers())
		}
	}
}

func TestApprovalEndsWhileThePersonReads(t *testing.T) {
	t.Parallel()
	expired, past := waitingApproval(), waitingApproval()
	expired.State = approval.Expired
	past.ExpiresAt = "2020-01-02T10:30:00Z"
	const plain = "the approval has expired, and nothing was approved"
	for name, tt := range map[string]struct {
		a    *approver
		want string
	}{
		"expired":             {&approver{details: []approvalDetailResp{waitingApproval(), expired}, status: http.StatusConflict}, plain},
		"expired and deleted": {&approver{details: []approvalDetailResp{past}, gone: true, status: http.StatusNotFound}, plain},
		"another reason":      {&approver{details: []approvalDetailResp{waitingApproval()}, status: http.StatusConflict}, "the server said no"},
	} {
		code, _, errOut := runWith(t.Context(), Env{}, strings.NewReader("yes\n"), append([]string{"approve", "ap-test"}, against(t, tt.a)...)...)
		if code != exitAPI || !strings.Contains(errOut, tt.want) {
			t.Errorf("%s: exit %d, %q, want %q", name, code, errOut, tt.want)
		}
	}
}

// An ID that the server does not know: say where the IDs are.
func TestApproveUnknownID(t *testing.T) {
	const where = "weistack approvals status"
	for body, hint := range map[string]bool{
		`{"error_code":"WeiStack.0404","error_msg":"no such approval"}`: true,
		`{"error_code":"APIGW.0101","error_msg":"no such API"}`:         false,
	} {
		h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, body)
		})
		for _, more := range [][]string{nil, {"-deny"}} {
			args := append(append([]string{"approve", "ap-none"}, more...), against(t, h)...)
			code, _, errOut := runWith(t.Context(), Env{}, strings.NewReader(""), args...)
			if code != exitAPI || !strings.Contains(errOut, "no such") || strings.Contains(errOut, where) != hint {
				t.Errorf("%v, %s: exit %d, %q; says where the IDs are: want %v", more, body, code, errOut, hint)
			}
		}
	}
}

// slowReader answers after a while, as a person who reads does.
type slowReader struct {
	after time.Duration
	io.Reader
}

func (r *slowReader) Read(p []byte) (int, error) {
	time.Sleep(r.after)
	r.after = 0
	return r.Reader.Read(p)
}

// Not parallel: it changes the timeout.
func TestReadingTakesAsLongAsItTakes(t *testing.T) {
	old := approvalCallTimeout
	t.Cleanup(func() { approvalCallTimeout = old })

	approvalCallTimeout = time.Second
	a := &approver{details: []approvalDetailResp{waitingApproval()}}
	slow := &slowReader{after: approvalCallTimeout + approvalCallTimeout/2, Reader: strings.NewReader("yes\n")}
	if code, _, errOut := runWith(t.Context(), Env{}, slow, append([]string{"approve", "ap-test"}, against(t, a)...)...); code != exitOK {
		t.Errorf("a slow answer: exit %d, %q", code, errOut)
	}

	// A server that does not answer is not waited for without end.
	approvalCallTimeout = 50 * time.Millisecond
	stop := make(chan struct{})
	defer close(stop)
	hung := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-stop:
		case <-r.Context().Done():
		case <-time.After(10 * time.Second): // answers, and so fails the test
		}
	})
	if code, _, _ := runWith(t.Context(), Env{}, strings.NewReader("yes\n"), append([]string{"approve", "ap-test"}, against(t, hung)...)...); code != exitUnreachable {
		t.Errorf("a server that hangs: exit %d, want %d", code, exitUnreachable)
	}
}

// signalled cancels when it is read, and then blocks as a terminal does.
type signalled struct {
	cancel context.CancelFunc
	block  <-chan struct{}
}

func (s signalled) Read([]byte) (int, error) {
	s.cancel()
	<-s.block
	return 0, io.EOF
}

func TestCtrlCStopsTheQuestion(t *testing.T) {
	t.Parallel()
	tls := filepath.Join(t.TempDir(), "tls")
	applyApprovalRules(t, tls)
	a := &approver{details: []approvalDetailResp{waitingApproval()}}
	for want, args := range map[string][]string{
		"Nothing was approved.": append([]string{"approve", "ap-test"}, against(t, a)...),
		"Nothing was changed.":  {"approvals", "init", "-reset", "-tls-dir", tls},
	} {
		ctx, cancel := context.WithCancel(t.Context())
		block, done := make(chan struct{}), make(chan struct{})
		var code int
		var out string
		go func() {
			defer close(done)
			code, out, _ = runWith(ctx, Env{}, signalled{cancel, block}, args...)
		}()
		select {
		case <-done:
			if code != exitInternal || !strings.HasSuffix(out, "\n"+want+"\n") {
				t.Errorf("%v: exit %d, %q", args[0], code, out)
			}
		case <-time.After(20 * time.Second):
			t.Errorf("%v: still waiting after Ctrl-C", args[0])
		}
		close(block)
		<-done
	}
	if len(a.answers()) != 0 || approvalRules(t, tls) == nil {
		t.Error("Ctrl-C was taken for a yes")
	}
	// A yes that comes with it does not count either.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for range 200 { // either can be seen first
		if yes, _ := askYes(ctx, Env{stdin: strings.NewReader("yes\n")}, io.Discard, "?"); yes {
			t.Fatal("yes after Ctrl-C counts")
		}
	}
}

// hostile has what could split, hide or move a line, and what looks like
// one of ours.
const hostile = "x\n  Set        0\r\t\x1b[2J\u202e\u200b\u3164\u00a0\u2028\x00\xff   [no rule]"

// setStrings gives every string in v, one after the other, to set.
func setStrings(v reflect.Value, path string, set func(path string, s reflect.Value)) {
	switch v.Kind() {
	case reflect.String:
		set(path, v)
	case reflect.Struct:
		if v.Type() == reflect.TypeFor[time.Time]() {
			return
		}
		for i := range v.NumField() {
			// The embedded state is unexported, and its fields are not.
			setStrings(v.Field(i), path+"."+v.Type().Field(i).Name, set)
		}
	case reflect.Slice:
		for i := range v.Len() {
			setStrings(v.Index(i), fmt.Sprintf("%s[%d]", path, i), set)
		}
	}
}

// everyShape has each way in which a value can be printed.
func everyShape() approvalDetailResp {
	d := waitingApproval()
	d.EndedAt, d.Region, d.Bucket, d.Query, d.How, d.Reason, d.Rules = "e", "r", "b", "q", "h", "why", []string{"r1", "r2"}
	d.Headers = []approval.Header{{Name: "Content-Type", Value: "v"}, {Name: "X", Hidden: true, Hash: "s"}}
	d.Body = approvalBodyResp{Bytes: 1, SHA256: "s", Kind: "other"}
	d.Asker = approvalAskerResp{Name: "n", Session: "s", AccessKeyID: "k", AccountID: "a", AgencyID: "g", UserID: "u", Lineage: []string{"l"}, RootKeyID: "k", RootUserID: "u", RootUserName: "n", SessionPolicy: "p"}
	made := time.Unix(1, 0)
	const parent, of = "obs:object:deleteObject", "obs:::object:b/k"
	d.Targets = []approval.Target{
		{Action: "a", ID: "i", Name: "n", URN: "u", Created: made, Found: true, Rules: []string{"one", "two"}},
		{Action: "a", URN: "only-urn", Found: true},
		{Action: "a", ID: "i", Name: "n", Hash: "h"},
		{Action: "a", ID: "i"},
		{Action: "a", URN: "refused", Refused: true},
		{Action: "a", URN: "elb:r:a:l7rule:unknown"},
		{Action: parent, Name: "k", URN: of},
		{For: parent, Of: of, Effect: approval.EffectUses, ID: "b", Name: "b", Found: true, Created: made},
		{For: parent, Of: of, Effect: approval.EffectUses, ID: "bucket-without-a-name", Found: true},
		{For: parent, Of: of, URN: of, Effect: approval.EffectDeleted, Name: "1 byte", Hash: "h"},
		{For: parent, Of: of, Action: "evs:volumes:delete", ID: "i", Name: "n", Effect: approval.EffectDeleted, Rules: []string{"one"}},
		{For: parent, Of: of, ID: "i", URN: "x", Effect: "new effect"},
		{For: parent, Of: of, URN: "x", Effect: approval.EffectSentTo},
	}
	return d
}

func TestNoValueIsPrintedRaw(t *testing.T) {
	t.Parallel()
	check := func(path string, d approvalDetailResp, lines int) {
		t.Helper()
		got := approvalPrompt(d)
		for _, r := range got {
			if r != '\n' && coreprintable.Hidden(r) {
				t.Errorf("%s: %U is printed", path, r)
			}
		}
		if !utf8.ValidString(got) {
			t.Errorf("%s: a byte that is not UTF-8 is printed", path)
		}
		if n := strings.Count(got, "\n"); n != lines {
			t.Errorf("%s: %d lines, want %d:\n%s", path, n, lines, got)
		}
		if strings.Contains(got, `\u0000\xff   [no rule]`) {
			t.Errorf("%s: a value looks like the next part of its line:\n%s", path, got)
		}
	}
	for name, change := range map[string]func(*approvalDetailResp){
		"all":            func(*approvalDetailResp) {},
		"ended":          func(d *approvalDetailResp) { d.State = approval.Denied },
		"an agency":      func(d *approvalDetailResp) { d.Asker.Name = "" },
		"a user":         func(d *approvalDetailResp) { d.Asker.Name, d.Asker.AgencyID = "", "" },
		"a root user ID": func(d *approvalDetailResp) { d.Asker.RootUserName, d.Asker.RootKeyID = "", "" },
	} {
		t.Run(name, func(t *testing.T) { eachHostile(t, change, check) })
	}
}

func eachHostile(t *testing.T, change func(*approvalDetailResp), check func(string, approvalDetailResp, int)) {
	t.Helper()
	everyShape := func() approvalDetailResp {
		d := everyShape()
		change(&d)
		return d
	}
	skip := func(path string) bool { // not free text; the text of a body has a test of its own
		return path == ".Body.Kind" || path == ".Body.Text" || path == ".approvalStateResp.State" && everyShape().State == approval.Pending
	}
	base := everyShape()
	lines := strings.Count(approvalPrompt(base), "\n")
	n := 0
	setStrings(reflect.ValueOf(&base).Elem(), "", func(path string, v reflect.Value) {
		n++
		if skip(path) || v.Len() == 0 { // what is empty in this shape stays so
			return
		}
		d := everyShape()
		setStrings(reflect.ValueOf(&d).Elem(), "", func(p string, s reflect.Value) {
			if p == path {
				s.SetString(s.String() + hostile) // still what it was, to our code
			}
		})
		want := lines
		if strings.HasSuffix(path, ".URN") || strings.HasSuffix(path, ".Of") || strings.HasSuffix(path, ".For") || strings.HasSuffix(path, ".Effect") {
			want = strings.Count(approvalPrompt(d), "\n") // it can move under another target
		}
		check(path, d, want)
	})
	if n < 60 {
		t.Errorf("only %d strings were tried", n)
	}
	d := everyShape()
	setStrings(reflect.ValueOf(&d).Elem(), "", func(p string, s reflect.Value) {
		if !skip(p) && s.Len() > 0 {
			s.SetString(s.String() + hostile) // still what it was, to our code
		}
	})
	check("all of them", d, strings.Count(approvalPrompt(d), "\n"))
}

func TestBodyIsShownBehindAMargin(t *testing.T) {
	t.Parallel()
	d := waitingApproval()
	d.Body = approvalBodyResp{Bytes: 9, SHA256: strings.Repeat("d", 64), Kind: "xml", Text: "<a>\n\t<b>1\t2\r\u202e</b>\n\nIt acts on 1 resource:\n</a>\n"}
	want := "  Body       9 bytes (xml, sha256 dddddddddddddddd):\n" +
		"    | <a>\n    |     <b>1\\u00092\\u000d\\u202e</b>\n    | \n    | It acts on 1 resource:\n    | </a>\n"
	if got := approvalPrompt(d); !strings.Contains(got, want) || strings.Contains(got, "Warning") {
		t.Errorf("the prompt:\n%s\nwant in it:\n%s", got, want)
	}

	d.Body.Kind, d.Body.Text = "json", `{"password":"`+audit.HiddenValue+`"}`
	if got := approvalPrompt(d); !strings.Contains(got, "\n  Warning    this body has secret values that are not shown ("+audit.HiddenValue+")\n") {
		t.Errorf("hidden values without a warning:\n%s", got)
	}
	for _, kind := range []string{"other", "", "none", "new"} { // with bytes in it
		d.Body.Kind, d.Body.Text = kind, ""
		if got := approvalPrompt(d); !strings.Contains(got, "\n  Warning    WeiStack cannot show this body, so you cannot see what it asks for\n") {
			t.Errorf("kind %q: hidden without a warning:\n%s", kind, got)
		}
	}

	// OBS object content uploads keep kind: other without text and show size,
	// content type, full SHA-256, and a plain line that the content is not shown.
	sum := strings.Repeat("e", 64)
	for name, obj := range map[string]approvalDetailResp{
		"path style text": {
			approvalStateResp: d.approvalStateResp, Set: d.Set,
			Service: "obs", Method: http.MethodPut, Path: "/orders/notes.txt",
			Headers: []approval.Header{{Name: "Content-Type", Value: "text/plain"}},
			Body:    approvalBodyResp{Bytes: 12, SHA256: sum, Kind: "other"},
			Targets: d.Targets,
		},
		"host style binary": {
			approvalStateResp: d.approvalStateResp, Set: d.Set,
			Service: "obs", Method: http.MethodPut, Bucket: "orders", Path: "/report.pdf",
			Headers: []approval.Header{{Name: "Content-Type", Value: "application/pdf"}},
			Body:    approvalBodyResp{Bytes: 12, SHA256: sum, Kind: "other"},
			Targets: d.Targets,
		},
		"with an SDK's operation name": {
			approvalStateResp: d.approvalStateResp, Set: d.Set,
			Service: "obs", Method: http.MethodPut, Path: "/orders/notes.txt", Query: "x-id=PutObject",
			Headers: []approval.Header{{Name: "Content-Type", Value: "text/plain"}},
			Body:    approvalBodyResp{Bytes: 12, SHA256: sum, Kind: "other"},
			Targets: d.Targets,
		},
		"object named like config": {
			approvalStateResp: d.approvalStateResp, Set: d.Set,
			Service: "obs", Method: http.MethodPut, Path: "/orders/encryption",
			Headers: []approval.Header{{Name: "Content-Type", Value: "text/plain"}},
			Body:    approvalBodyResp{Bytes: 12, SHA256: sum, Kind: "other"},
			Targets: d.Targets,
		},
	} {
		got := approvalPrompt(obj)
		ct := obj.Headers[0].Value
		wantLine := fmt.Sprintf("  Body       12 bytes of %s, sha256 %s\n  The content itself is not shown; compare the SHA-256 above before approving.\n", ct, sum)
		if !strings.Contains(got, wantLine) || strings.Contains(got, "Warning") {
			t.Errorf("%s:\n%s\nwant:\n%s", name, got, wantLine)
		}
	}

	// Non-object OBS requests with kind: other keep the Warning line.
	for name, nonObj := range map[string]approvalDetailResp{
		"bucket config": {
			approvalStateResp: d.approvalStateResp, Set: d.Set,
			Service: "obs", Method: http.MethodPut, Path: "/orders", Query: "encryption",
			Body: approvalBodyResp{Bytes: 12, SHA256: sum, Kind: "other"}, Targets: d.Targets,
		},
		"another query too": {
			approvalStateResp: d.approvalStateResp, Set: d.Set,
			Service: "obs", Method: http.MethodPut, Path: "/orders/notes.txt", Query: "x-id=PutObject&acl",
			Body: approvalBodyResp{Bytes: 12, SHA256: sum, Kind: "other"}, Targets: d.Targets,
		},
		"copy source": {
			approvalStateResp: d.approvalStateResp, Set: d.Set,
			Service: "obs", Method: http.MethodPut, Path: "/orders/notes.txt",
			Headers: []approval.Header{{Name: "X-Obs-Copy-Source", Value: "/orders/src"}},
			Body:    approvalBodyResp{Bytes: 12, SHA256: sum, Kind: "other"}, Targets: d.Targets,
		},
	} {
		if got := approvalPrompt(nonObj); !strings.Contains(got, "\n  Warning    WeiStack cannot show this body, so you cannot see what it asks for\n") {
			t.Errorf("%s: missing warning:\n%s", name, got)
		}
	}
}

// columns is the most that a terminal can use for s.
func columns(s string) (n int) {
	for _, r := range s {
		n++
		if r >= utf8.RuneSelf {
			n++
		}
	}
	return n
}

// A value padded to the terminal's edge does not begin a line there.
func TestPaddingCannotForgeALine(t *testing.T) {
	t.Parallel()
	const forged = "It acts on 1 resource:"
	for _, wide := range []string{"", "报", "😀", "é"} {
		for _, terminal := range []int{minShowWidth, 33, 80, 132} {
			pad := func(s string) string {
				return s + strings.Repeat(wide, terminal/3) + strings.Repeat(" ", 2*terminal)[:max(0, terminal-len(s))]
			}
			evil := pad("ok") + pad("") + pad(forged) + pad("  a:b:c   harmless   [no rule]") + forged
			d := waitingApproval()
			d.Headers = []approval.Header{{Name: "X-Note", Value: evil}}
			d.Query, d.Path, d.Asker.Session, d.Targets[0].Name = evil, "/"+evil, evil, evil
			d.Body = approvalBodyResp{Bytes: len(evil), SHA256: "s", Kind: "json", Text: evil}
			env := Env{banner: &bannerHooks{termWidth: func(io.Writer, func(string) string) int { return terminal }}}
			width, err := showWidth(env, io.Discard)
			if err != nil || width >= terminal {
				t.Fatalf("a terminal of %d: %d, %v", terminal, width, err)
			}
			shown, _, _ := strings.Cut(formatApprovalPrompt(d, width), "\nThis lets exactly")
			own := 0
			for line := range strings.Lines(shown) {
				line = strings.TrimSuffix(line, "\n")
				if n := columns(line); n > width {
					t.Fatalf("%d columns on a terminal of %d: %q", n, terminal, line)
				}
				if strings.HasPrefix(line, "It acts") {
					own++
				}
				if line != "" && line[0] != ' ' && !strings.HasPrefix(line, "It acts on") && !strings.HasPrefix(line, "Approval ap-test") {
					t.Errorf("a terminal of %d: a line of the request at the left edge: %q", terminal, line)
				}
			}
			if own != 1 {
				t.Errorf("a terminal of %d: %d lines say what it acts on, want 1:\n%s", terminal, own, shown)
			}
			// Nothing is lost: without the margins the values are whole.
			if whole := strings.ReplaceAll(shown, "\n"+moreMargin, ""); !strings.Contains(whole, bodyMargin+evil+"\n") {
				t.Errorf("a terminal of %d: the body is not whole:\n%s", terminal, whole)
			}
		}
	}
}

func TestTooNarrowToShow(t *testing.T) {
	t.Parallel()
	a := &approver{details: []approvalDetailResp{waitingApproval()}}
	env := Env{banner: &bannerHooks{termWidth: func(io.Writer, func(string) string) int { return minShowWidth - 1 }}}
	code, out, errOut := runWith(t.Context(), env, strings.NewReader("yes\n"), append([]string{"approve", "ap-test"}, against(t, a)...)...)
	if code != exitInternal || out != "" || !strings.Contains(errOut, "too narrow") || len(a.answers()) != 0 {
		t.Errorf("exit %d, %q, %q, sent %q", code, out, errOut, a.answers())
	}
}

// A dependent whose target is not in the list is shown all the same.
func TestOrphanDependentsAreShown(t *testing.T) {
	t.Parallel()
	got := formatApprovalTargets([]approval.Target{
		{Action: "ecs:cloudServers:deleteServers", URN: "one", ID: "1", Found: true},
		{Action: "evs:volumes:delete", For: "ecs:cloudServers:deleteServers", Of: "two", ID: "lost-disk", Effect: approval.EffectDeleted},
		{For: "obs:object:deleteObject", Of: "three", Effect: approval.EffectUses, Name: "lost-bucket", Found: true},
	})
	if !strings.Contains(got, "lost-disk") || !strings.Contains(got, "lost-bucket") {
		t.Errorf("not shown:\n%s", got)
	}
}

// The server does not say when an effect comes, so the prompt does not.
func TestPromptClaimsNoTime(t *testing.T) {
	t.Parallel()
	for _, r := range approval.Starter().Rules {
		for _, act := range r.Actions {
			d := waitingApproval()
			d.Targets[0].Action = act
			got := approvalPrompt(d)
			for _, claim := range []string{"later", "in about", "unless", "cancel", "recover"} {
				if strings.Contains(got, claim) {
					t.Errorf("%s: the prompt says %q:\n%s", act, claim, got)
				}
			}
		}
	}
}

// rulesServer answers GET /_weistack/approvals.
func rulesServer(status int, body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	})
}

// Not parallel: it changes how long to wait.
func TestRulesAreSavedAndNotInForce(t *testing.T) {
	old := approvalPollTimeout
	approvalPollTimeout = 50 * time.Millisecond
	t.Cleanup(func() { approvalPollTimeout = old })

	for name, tt := range map[string]struct {
		h    http.Handler
		want string
	}{
		"an older epoch":  {rulesServer(200, `{"epoch":"1:old","reason":""}`), "it still has the older ones"},
		"it says why not": {rulesServer(200, `{"epoch":"1:old","reason":"authority.json is damaged"}`), "authority.json is damaged"},
		"it refuses":      {rulesServer(403, `{"error_code":"WeiStack.0403","error_msg":"own key only"}`), "own key only"},
		"it fails":        {rulesServer(500, `oops`), "500"},
	} {
		t.Run(name, func(t *testing.T) {
			for _, output := range []string{"text", "json"} {
				tls := filepath.Join(t.TempDir(), "tls")
				flags := append(against(t, tt.h), "-tls-dir", tls, "-output", output)
				code, out, errOut := runWith(t.Context(), Env{}, strings.NewReader(testApprovalRules), append([]string{"approvals", "rules", "apply", "-"}, flags...)...)
				if code != exitData || !strings.Contains(errOut, "the rules are saved on disk, but that is not in force yet") || !strings.Contains(errOut, tt.want) {
					t.Errorf("apply, %s: exit %d, %q", output, code, errOut)
				}
				if strings.Contains(out, "In force now") || strings.Contains(out, "Saved.") || approvalRules(t, tls) == nil {
					t.Errorf("apply, %s: %q", output, out)
				}
				if output == "text" && (!strings.Contains(out, "rule databases") || !strings.HasSuffix(out, "added                       databases\nremoved                     none\nchanged                     none\n")) {
					t.Errorf("apply does not say what it did: %q", out)
				}
				code, out, errOut = runWith(t.Context(), Env{}, strings.NewReader("yes\n"), append([]string{"approvals", "init", "-reset"}, flags...)...)
				if code != exitData || !strings.Contains(errOut, "every rule is removed on disk, but that is not in force yet") || strings.Contains(out, "in force now") {
					t.Errorf("reset, %s: exit %d, %q, %q", output, code, out, errOut)
				}
			}
		})
	}
}

// A server on another port may well be running.
func TestNoServerAnswered(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.NotFoundHandler())
	port := strings.TrimPrefix(srv.URL, "http://127.0.0.1:")
	srv.Close()
	flags := []string{"-tls-dir", filepath.Join(t.TempDir(), "tls"), "-port", port, "-admin-access-key", "ADMINKEY1", "-admin-secret-key", "ADMINSECRET1"}
	silent := "o server answered on http://127.0.0.1:" + port
	code, out, errOut := runWith(t.Context(), Env{}, strings.NewReader(testApprovalRules), append([]string{"approvals", "rules", "apply", "-"}, flags...)...)
	if code != exitOK || !strings.Contains(out, "\nN"+silent+".\nSaved. The rules take effect when the server starts.\n") {
		t.Errorf("apply: exit %d, %q, %q", code, out, errOut)
	}
	code, out, errOut = runWith(t.Context(), Env{}, nil, append([]string{"approvals", "status"}, flags...)...)
	if code != exitOK || !strings.Contains(out, "n"+silent) || strings.Contains(out, "not running") {
		t.Errorf("status: exit %d, %q, %q", code, out, errOut)
	}
}

// Both commands name a call that cannot be approved, and why, in text and
// in JSON.
func TestRulesTestSaysWhatCannotBeApproved(t *testing.T) {
	t.Parallel()
	const rules = `{"version":1,"rules":[{"id":"objects","actions":["obs:object:*"]}]}`
	tls := filepath.Join(t.TempDir(), "tls")
	for _, args := range [][]string{{"rules", "test", "-f", "-"}, {"rules", "test", "-f", "-", "-output", "json"}, {"rules", "apply", "-"}, {"rules", "apply", "-", "-output", "json"}} {
		code, out, errOut := approvals(t, tls, rules, args...)
		if code != exitOK {
			t.Errorf("%v: exit %d, %q, %q", args, code, out, errOut)
		}
		for _, want := range []string{
			"obs:object:abortMultipartUpload, because WeiStack does not list the parts that go with the upload. Only",
			"obs:object:putObject with a body over 16 KiB or in chunks, or with a query other than x-id=PutObject and a body that is not JSON or XML, because WeiStack cannot show it to a person. Only",
			"obs:object:getObject, except as the source of a copy, because it reads whatever is there. Only",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%v: %q does not say %q", args, out, want)
			}
		}
		if strings.Contains(out, "obs:object:deleteObject, because") {
			t.Errorf("%v: %q says that a delete cannot be approved", args, out)
		}
	}
}

// Under -service the child reads no file that the caller names either.
func TestServiceChildTakesNoRulesPath(t *testing.T) {
	t.Parallel()
	tls := t.TempDir()
	file := filepath.Join(tls, "rules.json")
	if err := os.WriteFile(file, []byte(testApprovalRules), 0o600); err != nil {
		t.Fatal(err)
	}
	env := Env{service: &serviceRuntime{}, Getenv: func(string) string { return "" }}
	if err := approvalsRulesApply(t.Context(), env, []string{file, "-tls-dir", tls}); ExitCode(err) != exitUsage || !strings.Contains(err.Error(), "-service requires -") {
		t.Errorf("%v", err)
	}
}

func TestRulesShowChecksTheHash(t *testing.T) {
	t.Parallel()
	tls := filepath.Join(t.TempDir(), "tls")
	applyApprovalRules(t, tls)
	if _, err := readVerifiedRulesBytes(tls, "2:"+strings.Repeat("0", 64)); err == nil {
		t.Error("rules with another hash are shown")
	}
}

// The error's own exit code is not the cause's.
func TestSavedError(t *testing.T) {
	t.Parallel()
	cause := errors.New("cause")
	if err := savedError("x", apiError(403, nil, "", cause)); ExitCode(err) != exitData || !errors.Is(err, cause) {
		t.Errorf("%v: exit %d", err, ExitCode(err))
	}
}
