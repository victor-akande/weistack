package app

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/authority"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/netx"
	"github.com/victor-akande/weistack/internal/passkey"
	"github.com/victor-akande/weistack/internal/server"
	"github.com/victor-akande/weistack/internal/service"
	"github.com/victor-akande/weistack/internal/tlsca"
)

// addPasskey registers a passkey as the page does, with the code.
func addPasskey(t *testing.T, tls, code, label string, by []byte) authority.Passkey {
	t.Helper()
	a, err := authority.Open(authority.Options{TLSDir: tls})
	if err != nil {
		t.Fatal(err)
	}
	inv, err := a.Redeem(code, "aaaaaaaaaa")
	if err != nil {
		t.Fatal(err)
	}
	p, err := a.Activate(inv.ID, by, passkey.Key{ID: []byte(label), PublicKey: []byte("key"), Algorithm: -7}, label)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

var codeRE = regexp.MustCompile(`Code   ([A-Z2-7]{4}(?:-[A-Z2-7]{4}){3})\n`)

func codeIn(t *testing.T, out string) string {
	t.Helper()
	m := codeRE.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no code in %q", out)
	}
	return m[1]
}

func TestPasskeyCommands(t *testing.T) {
	t.Parallel()
	tls := filepath.Join(t.TempDir(), "tls")
	page := openTestPage(t, tls)
	run := func(want int, args ...string) (string, string) {
		t.Helper()
		code, out, errOut := approvals(t, tls, "", args...)
		if code != want {
			t.Fatalf("%v: exit %d, %q, %q", args, code, out, errOut)
		}
		return out, errOut
	}
	has := func(got string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("no %q in %q", w, got)
			}
		}
	}
	out, _ := run(exitOK, "list")
	has(out, "No passkeys", "weistack approvals enroll", "This looked in "+tls)
	_, errOut := run(exitData, "recover", "-approver", "victor")
	has(errOut, "never had a passkey", "weistack approvals enroll")
	run(exitData, "revoke", "0123")
	run(exitUsage, "revoke")
	run(exitUsage, "enroll", "someone")
	run(exitUsage, "list", "x")

	out, _ = run(exitOK, "enroll", "-approver", "victor")
	has(out, "/enroll\n", "for victor", "10 minutes", "no way back", "v0.8 does not start", "v0.7 and older start and ignore the rules")
	first := addPasskey(t, tls, codeIn(t, out), "laptop", nil)
	out, _ = run(exitOK, "list")
	has(out, first.Name(), "laptop", "victor", "active", "Only one passkey")

	out, _ = run(exitOK, "enroll", "-approver=victor", "-approvals-port", page)
	has(out, ".localhost:"+page+"/enroll", "asks for a passkey that approves")
	if strings.Contains(out, "no way back") {
		t.Errorf("a second one: %q", out)
	}
	second := addPasskey(t, tls, codeIn(t, out), "phone", first.ID)
	if out, _ = run(exitOK, "list"); strings.Contains(out, "Only one") {
		t.Errorf("two passkeys: %q", out)
	}
	out, _ = run(exitOK, "list", "-output", "json")
	var list struct {
		Mode     string          `json:"mode"`
		Passkeys []passkeyOutput `json:"passkeys"`
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil || list.Mode != "passkey" || len(list.Passkeys) != 2 || list.Passkeys[1].ID != second.Name() || list.Passkeys[1].Status != "active" {
		t.Errorf("list as JSON: %q, %v", out, err)
	}

	_, errOut = run(exitData, "revoke", "0123")
	has(errOut, `no passkey has the ID "0123"`)
	if out, _ = run(exitOK, "revoke", first.Name()); !strings.HasPrefix(out, "Revoked the passkey "+first.Label+" of "+first.Approver+". ") || strings.Contains(out, "No passkey is left") {
		t.Errorf("revoking one of two: %q", out)
	}
	out, _ = run(exitOK, "revoke", second.Name())
	has(out, "No passkey is left", "weistack approvals recover")
	out, _ = run(exitOK, "list")
	has(out, "nothing can be approved", "weistack approvals recover")
	_, errOut = run(exitData, "enroll", "-approver", "victor")
	has(errOut, "weistack approvals recover")

	out, _ = run(exitOK, "recover", "-approver", "victor", "-output", "json")
	var inv invitationOutput
	if err := json.Unmarshal([]byte(out), &inv); err != nil || inv.Approver != "victor" || inv.ExpiresIn != 600 || !pageRE.MatchString(strings.TrimSuffix(inv.Page, "/enroll")) {
		t.Fatalf("recover as JSON: %q, %v", out, err)
	}
	addPasskey(t, tls, inv.Code, "new", nil)
	out, _ = run(exitOK, "recover", "-approver", "victor")
	has(out, "Every passkey is removed", "rules stay")
	codeIn(t, out)
}

// TestRevokingTheLastEndsInvitations: otherwise a code from before would
// add a passkey that no other confirmed, without recover.
func TestRevokingTheLastEndsInvitations(t *testing.T) {
	t.Parallel()
	tls := filepath.Join(t.TempDir(), "tls")
	_, out, _ := approvals(t, tls, "", "enroll", "-approver", "victor")
	first := addPasskey(t, tls, codeIn(t, out), "laptop", nil)
	_, out, _ = approvals(t, tls, "", "enroll", "-approver", "victor")
	if code, _, errOut := approvals(t, tls, "", "revoke", first.Name()); code != exitOK {
		t.Fatal(errOut)
	}
	a, err := authority.Open(authority.Options{TLSDir: tls})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Redeem(codeIn(t, out), "aaaaaaaaaa"); err == nil {
		t.Error("the code from before still works")
	}
}

func TestApproverIsWhoRunsIt(t *testing.T) { // not parallel: it changes currentUser
	before := currentUser
	t.Cleanup(func() { currentUser = before })
	for uid, want := range map[string]int{"1000": exitOK, "0": exitUsage} {
		currentUser = func() (*user.User, error) { return &user.User{Uid: uid, Username: "ada"}, nil }
		code, out, errOut := approvals(t, filepath.Join(t.TempDir(), "tls"), "", "enroll")
		if code != want || want == exitOK && !strings.Contains(out, "for ada") {
			t.Errorf("uid %s: exit %d, %q, %q", uid, code, out, errOut)
		}
	}
}

func TestHighTierWithoutPasskeySaysSo(t *testing.T) {
	t.Parallel()
	const says = "Note: only a passkey approves the calls of the high tier (databases)"
	high := strings.Replace(testApprovalRules, `"id":"databases"`, `"id":"databases","tier":"high"`, 1)
	tls := filepath.Join(t.TempDir(), "tls")
	for _, tt := range []struct {
		rules string
		want  bool
	}{{testApprovalRules, false}, {high, true}} {
		// Where there never were rules, they are for another server.
		if code, _, errOut := approvals(t, filepath.Join(t.TempDir(), "tls"), tt.rules, "rules", "test", "-f", "-"); code != exitOK || strings.Contains(errOut, "enroll") || strings.Contains(errOut, "the high tier needs a passkey") != tt.want {
			t.Errorf("test for another server: exit %d, %q", code, errOut)
		}
		if code, out, errOut := approvals(t, tls, tt.rules, "rules", "apply", "-"); code != exitOK || strings.Contains(out, says) != tt.want {
			t.Errorf("apply: exit %d, %q, %q", code, out, errOut)
		}
		if code, _, errOut := approvals(t, tls, tt.rules, "rules", "test", "-f", "-"); code != exitOK || strings.Contains(errOut, says) != tt.want {
			t.Errorf("test: exit %d, %q", code, errOut)
		}
	}
	_, out, _ := approvals(t, tls, "", "enroll", "-approver", "victor")
	addPasskey(t, tls, codeIn(t, out), "laptop", nil)
	if code, out, errOut := approvals(t, tls, high, "rules", "apply", "-"); code != exitOK || strings.Contains(out, says) {
		t.Errorf("with a passkey: exit %d, %q, %q", code, out, errOut)
	}
}

// launchd holds no port for its service, so in passkey mode the service does
// not start without the page, and launchd tries again. Anywhere else, and
// before there is a passkey, a taken port stops nothing.
func TestTakenApprovalsPort(t *testing.T) {
	t.Parallel()
	taken, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	port := strconv.Itoa(taken.Addr().(*net.TCPAddr).Port)
	for _, tc := range []struct{ passkey, launchd, starts bool }{
		{false, true, true}, {true, false, true}, {true, true, false},
	} {
		tls := filepath.Join(t.TempDir(), "tls")
		if tc.passkey {
			_, out, _ := approvals(t, tls, "", "enroll", "-approver", "victor")
			addPasskey(t, tls, codeIn(t, out), "laptop", nil)
		}
		vars := map[string]string{
			"WEISTACK_IAM": "enforce", "WEISTACK_TLS_DIR": tls, "WEISTACK_PORT": "0", "WEISTACK_APPROVALS_PORT": port,
		}
		if tc.launchd {
			vars["WEISTACK_REQUIRE_LOOPBACK"] = "1"
		}
		ctx, cancel := context.WithCancel(t.Context())
		started := false
		err := Run(ctx, Env{
			Getenv: func(k string) string { return vars[k] }, Stdout: io.Discard, Stderr: io.Discard,
			OnReady: func(net.Addr) { started = true; cancel() },
		})
		cancel()
		if started != tc.starts || (err == nil) != tc.starts || !tc.starts && !strings.Contains(err.Error(), "the approval page") {
			t.Errorf("%+v: started %v, %v", tc, started, err)
		}
	}
}

type markerSource struct {
	isolationSource
	marker *service.Marker
}

func (s markerSource) readMarker(string) (service.Marker, error) { return *s.marker, nil }

func TestNoPageSocket(t *testing.T) {
	t.Parallel()
	marker := service.Marker{Binary: "/usr/local/bin/weistack", ServerFlags: []string{"-lan"}}
	src := markerSource{marker: &marker}
	const again = "run sudo /usr/local/bin/weistack service install -- -lan"
	if got := noPageSocket(true, src); got != again {
		t.Errorf("an older version: %q", got)
	}
	marker.Files = []string{service.LinuxApprovalsSocketPath}
	if got := noPageSocket(true, src); !strings.HasPrefix(got, "free the port") || !strings.HasSuffix(got, again) {
		t.Errorf("the port was taken: %q", got)
	}
	if got := noPageSocket(false, src); strings.Contains(got, "service install") {
		t.Errorf("not our service: %q", got)
	}
}

// openTestPage opens a page that proves what only who can read the files in
// tls can, on both loopback addresses, and returns its port.
func openTestPage(t *testing.T, tls string) string {
	t.Helper()
	if _, err := tlsca.Load(tls); err != nil {
		t.Fatal(err)
	}
	return openPage(t, func(r *http.Request) string {
		addr := r.Context().Value(http.LocalAddrContextKey).(net.Addr).String()
		proof, _ := tlsca.Prove(tls, server.PageClaim(addr, r.URL.Query().Get("question"), "aaaaaaaaaa"))
		return "aaaaaaaaaa " + proof
	})
}

// openPage answers with what says says on both loopback addresses.
func openPage(t *testing.T, says func(*http.Request) string) string {
	t.Helper()
	listeners, err := listen(t.Context(), config.Config{Host: config.DefaultHost}, 0, true, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, says(r))
	})}
	for _, l := range listeners {
		go func() { _ = srv.Serve(l) }()
	}
	t.Cleanup(func() { _ = srv.Close() })
	return strconv.Itoa(listeners[0].Addr().(*net.TCPAddr).Port)
}

// TestEnrollNeedsTheRealPage: whoever has the port of the page would get the
// code, so there is none, and recover removes nothing, without a proof.
func TestEnrollNeedsTheRealPage(t *testing.T) {
	t.Parallel()
	tls := filepath.Join(t.TempDir(), "tls")
	genuine := openTestPage(t, tls)
	_, out, _ := approvals(t, tls, "", "enroll", "-approver", "victor", "-approvals-port", genuine)
	first := addPasskey(t, tls, codeIn(t, out), "laptop", nil)
	half, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "tls")
	passOn := func(r *http.Request) string {
		resp, err := http.Get("http://127.0.0.1:" + genuine + "/proof?" + r.URL.RawQuery) //nolint:noctx // a test
		if err != nil {
			return err.Error()
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	genuinely := func(r *http.Request) string {
		addr := r.Context().Value(http.LocalAddrContextKey).(net.Addr).String()
		proof, _ := tlsca.Prove(tls, server.PageClaim(addr, r.URL.Query().Get("question"), "aaaaaaaaaa"))
		return "aaaaaaaaaa " + proof
	}
	renamed := func(r *http.Request) string { return "b" + genuinely(r)[1:] }
	onlyIPv4 := func(r *http.Request) string {
		addr := r.Context().Value(http.LocalAddrContextKey).(net.Addr).String()
		if strings.HasPrefix(addr, "[") {
			return "ok"
		}
		proof, _ := tlsca.Prove(tls, server.PageClaim(addr, r.URL.Query().Get("question"), "aaaaaaaaaa"))
		return "aaaaaaaaaa " + proof
	}
	ports := map[string]string{
		"nothing":             noServerPort(t),
		"another program":     openPage(t, func(*http.Request) string { return "ok" }),
		"another WeiStack":    openTestPage(t, other),
		"it asks the genuine": openPage(t, passOn),
		"another name":        openPage(t, renamed),
		"no name":             openPage(t, func(r *http.Request) string { _, proof, _ := strings.Cut(genuinely(r), " "); return proof }),
		"it does not answer":  strconv.Itoa(half.Addr().(*net.TCPAddr).Port),
	}
	if netx.HasIPv6Loopback() {
		ports["another program on IPv6"] = openPage(t, onlyIPv4)
	}
	for name, port := range ports {
		for _, command := range []string{"enroll", "recover"} {
			code, out, errOut := approvals(t, tls, "", command, "-approver", "victor", "-approvals-port", port)
			if code != exitData || codeRE.MatchString(out) || !strings.Contains(errOut, "no code was made") {
				t.Errorf("%s, %s: exit %d, %q, %q", name, command, code, out, errOut)
			}
		}
	}
	_ = half.Close()
	a, err := authority.Open(authority.Options{TLSDir: tls})
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := a.State(); len(s.Passkeys) != 1 || s.Passkeys[0].Name() != first.Name() || len(s.Approvers().Active) != 1 {
		t.Errorf("the passkeys changed: %+v", s.Passkeys)
	}
}

// TestEnrollAsksForThePort: with port 0 only the server knows the page, and
// the page has to prove itself all the same.
func TestEnrollAsksForThePort(t *testing.T) {
	t.Parallel()
	tls := filepath.Join(t.TempDir(), "tls")
	port := openTestPage(t, tls)
	genuine, named := "http://localhost:"+port, "http://aaaaaaaaaa.weistack-aaaaaaaaaaaaaaaa.localhost:"+port
	fake := "http://localhost:" + openPage(t, func(*http.Request) string { return "ok" })
	for page, want := range map[string]string{
		genuine: "", named: "", fake: "is not the approval page", "http://evil.example": "no approval page open", genuine + "/x?" + genuine: "no approval page open", "": "no approval page open",
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"page": page})
		}))
		api := srv.URL[strings.LastIndexByte(srv.URL, ':')+1:]
		code, out, errOut := approvals(t, tls, "", "enroll", "-approver", "victor", "-admin-access-key", "ADMINADMINADMINADMIN", "-admin-secret-key", "onlyforthistest0123456789", "-port", api, "-approvals-port", "0")
		srv.Close()
		if want == "" {
			if code != exitOK || !strings.Contains(out, ".localhost:"+port+"/enroll\n") || strings.Contains(out, "weistack-aaaa") {
				t.Errorf("%s: exit %d, %q, %q", page, code, out, errOut)
			}
		} else if code == exitOK || codeRE.MatchString(out) || !strings.Contains(errOut, want) {
			t.Errorf("%s: exit %d, %q, %q", page, code, out, errOut)
		}
	}
}

// TestEnrollFindsTheRealServer: the page of a server that runs proves itself.
func TestEnrollFindsTheRealServer(t *testing.T) {
	t.Parallel()
	tls := filepath.Join(t.TempDir(), "tls")
	vars := map[string]string{"WEISTACK_IAM": "enforce", "WEISTACK_TLS_DIR": tls, "WEISTACK_PORT": "0", "WEISTACK_APPROVALS_PORT": "0"}
	ctx, cancel := context.WithCancel(t.Context())
	ready, done := make(chan net.Addr, 1), make(chan error, 1)
	go func() {
		done <- Run(ctx, Env{Getenv: func(k string) string { return vars[k] }, Stdout: io.Discard, Stderr: io.Discard, OnReady: func(a net.Addr) { ready <- a }})
	}()
	select {
	case at := <-ready:
		code, out, errOut := approvals(t, tls, "", "enroll", "-approver", "victor", "-approvals-port", "0", "-port", strconv.Itoa(at.(*net.TCPAddr).Port))
		if code != exitOK {
			t.Errorf("exit %d, %q, %q", code, out, errOut)
		}
		codeIn(t, out)
	case err := <-done:
		t.Fatal(err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
}
