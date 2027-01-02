// Package browser uses the approval page as a person does: a real Chromium,
// with a virtual authenticator (WebAuthn, section 11) in place of a finger
// on a sensor. It is a module of its own, so that the browser driver never
// becomes a dependency of WeiStack.
//
// It needs Chromium or Chrome: the one in WEISTACK_BROWSER, or else the
// first one on the PATH. Set WEISTACK_BROWSER_NO_SANDBOX=1 where Chromium
// cannot use its sandbox.
package browser

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/log"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/cdproto/webauthn"
	"github.com/chromedp/chromedp"

	"github.com/victor-akande/weistack/internal/core/sigcheck"
)

const (
	project = "0123456789abcdef0123456789abcdef"
	rules   = `{"version":1,"rules":[
{"id":"deletes","tier":"high","actions":["vpc:vpcs:delete","obs:object:deleteObject"]},
{"id":"changes","tier":"standard","actions":["vpc:vpcs:update"]}]}`
)

type keys struct{ access, secret string }

type env struct {
	t          *testing.T
	bin        string
	flags      []string // where the server keeps its files, and its ports
	addr       string
	admin, ann keys
	tab        context.Context
	down       func() // kills the server
	device     webauthn.AuthenticatorID

	mu       sync.Mutex
	problems []string // what the browser complained about
}

func TestApprovalPage(t *testing.T) {
	t.Parallel()
	e := start(t)

	// A code that was never given out makes no passkey.
	page, code := e.enroll()
	e.open(page)
	e.fits("enroll")
	e.set("label", "Laptop")
	e.set("code", "AAAABBBBCCCCDDDD")
	e.click("create")
	e.waitText("say", "code")
	if n := e.passkeys(); n != 0 {
		t.Fatalf("a wrong code made %d passkeys", n)
	}
	e.expected("403")

	// The person does not touch the sensor, and then does.
	e.set("code", code)
	e.touches(false)
	e.click("create")
	e.waitText("say", "did not use a passkey")
	e.waitText("create", "Go on")
	e.waitText("say", "You have 5 minutes.")
	// Later, the code has less time left than a try takes, and then none.
	e.eval(`{ const now = Date.now; globalThis.later = s => { Date.now = () => now.call(Date) + s * 1000; }; later(510); }`)
	e.click("create")
	e.waitText("say", "You have about a minute.")
	e.waitText("say", "did not use a passkey") // and the button works again
	e.eval(`later(555)`)
	e.click("create")
	e.waitText("say", "You have less than a minute.")
	e.waitText("say", "did not use a passkey")
	// It ends a little before the code does: the passkey made now could not
	// be checked in time, and would stay on the device for nothing.
	e.touches(true)
	e.eval(`later(595)`)
	e.click("create")
	e.waitText("say", "The code is over")
	if n := e.passkeys(); n != 0 {
		t.Fatalf("%d passkeys made too late", n)
	}
	e.waitText("create", "Create passkey")
	e.eval(`later(0)`)
	e.touches(true)
	e.click("create")
	e.waitShown("done")
	if n := e.passkeys(); n != 1 {
		t.Fatalf("%d passkeys on the device, want 1", n)
	}
	if out := e.cli("approvals", "list"); !strings.Contains(out, "Laptop") || !strings.Contains(out, "active") {
		t.Errorf("list: %s", out)
	}

	// The code works once.
	e.open(page)
	e.set("label", "Another")
	e.set("code", code)
	e.click("create")
	e.waitText("say", "code")
	e.expected("410")

	// A change: one touch.
	vpc := e.vpc("orders-net")
	rename := func(to string) (int, string) {
		return e.call(e.ann, http.MethodPut, "/v1/"+project+"/vpcs/"+vpc, `{"vpc":{"name":"`+to+`"}}`)
	}
	page = e.held(rename("orders"))
	e.open(page)
	e.fits("approval")
	e.sees("ann", "orders-net", vpc)
	e.click("approve")
	e.waitShown("approved")
	e.waitText("with", "Laptop, on the browser's device")
	if status, body := rename("other"); status == http.StatusOK {
		t.Fatalf("an approval for one request let another through: %s", body)
	}
	if status, body := rename("orders"); status != http.StatusOK {
		t.Fatalf("approved, and still %d %s", status, body)
	}
	if status, _ := rename("orders"); status == http.StatusOK {
		t.Error("an approval worked twice")
	}

	// Nothing to decide on a page that was used.
	e.open(page)
	if e.eval(`document.getElementById("approve") === null`) != true {
		t.Error("a used approval still has its button")
	}

	// A delete: first its name.
	remove := func() (int, string) { return e.call(e.ann, http.MethodDelete, "/v1/"+project+"/vpcs/"+vpc, "") }
	page = e.held(remove())
	e.open(page)
	e.sees("ann", "orders", vpc, "High risk")
	disabled := func() any { return e.eval(`document.getElementById("approve").disabled`) }
	if disabled() != true {
		t.Error("a high-risk approval needs no name")
	}
	e.set("typed", "orders-net")
	if disabled() != true {
		t.Error("the wrong name is enough")
	}

	// On a device without the passkey nothing is approved.
	e.set("typed", "orders")
	if disabled() != false {
		t.Fatal("the right name is not enough")
	}
	creds := e.credentials()
	use(e, webauthn.ClearCredentials, webauthn.ClearCredentialsParams{AuthenticatorID: e.device})
	e.click("approve")
	e.waitText("say", "did not use a passkey")
	if status, _ := remove(); status == http.StatusNoContent {
		t.Fatal("deleted without a passkey")
	}
	for _, c := range creds {
		use(e, addCredential, map[string]any{"authenticatorId": e.device, "credential": map[string]any{
			"credentialId": c.CredentialID, "isResidentCredential": c.IsResidentCredential, "rpId": c.RpID,
			"privateKey": c.PrivateKey, "userHandle": c.UserHandle, "signCount": c.SignCount,
		}})
	}
	e.click("approve")
	e.waitShown("approved")
	if status, body := remove(); status != http.StatusNoContent {
		t.Fatalf("approved, and still %d %s", status, body)
	}

	// A person says no.
	vpc = e.vpc("billing")
	page = e.held(remove())
	e.open(page)
	e.click("deny")
	e.waitShown("denied")
	if status, body := remove(); status != http.StatusForbidden {
		t.Errorf("denied, and then %d %s", status, body)
	}

	if len(e.problems) > 0 {
		t.Errorf("the browser complains: %s", strings.Join(e.problems, "\n"))
	}
}

// start runs before with the port of the page, and then the server.
func start(t *testing.T, before ...func(e *env, port string)) *env {
	t.Helper()
	dir := t.TempDir()
	e := &env{t: t, bin: filepath.Join(dir, "weistack"), admin: keys{"ADMINADMINADMINADMIN", "onlyforthistest0123456789"}}
	build := exec.Command("go", "build", "-o", e.bin, "./cmd/weistack")
	build.Dir = filepath.Join("..", "..")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	api, page := freePort(t), freePort(t)
	e.addr = "127.0.0.1:" + api
	e.flags = []string{"-tls-dir=" + filepath.Join(dir, "tls"), "-data-dir=" + filepath.Join(dir, "data"), "-port=" + api, "-approvals-port=" + page}

	file := filepath.Join(dir, "rules.json")
	if err := os.WriteFile(file, []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	e.cli("approvals", "rules", "apply", file)

	e.browser()
	for _, f := range before {
		f(e, page)
	}
	e.up()
	e.people()
	return e
}

// up starts the server.
func (e *env) up() {
	e.t.Helper()
	server := exec.Command(e.bin, append(e.flags, "-iam=enforce", "-project-id="+project, "-log-level=warn")...)
	server.Env = append(os.Environ(), "WEISTACK_ADMIN_ACCESS_KEY="+e.admin.access, "WEISTACK_ADMIN_SECRET_KEY="+e.admin.secret)
	server.Stdout, server.Stderr = os.Stderr, os.Stderr
	if err := server.Start(); err != nil {
		e.t.Fatal(err)
	}
	e.down = sync.OnceFunc(func() { _ = server.Process.Kill(); _ = server.Wait() })
	e.t.Cleanup(e.down)
	e.poll("the server", func() bool {
		res, err := http.Get("http://" + e.addr + "/_weistack/health")
		if err != nil {
			return false
		}
		res.Body.Close()
		return res.StatusCode == http.StatusOK
	})
}

// people makes ann, who may do everything that needs no approval.
func (e *env) people() {
	e.t.Helper()
	var user struct{ User struct{ ID string } }
	e.admins("/v3/users", `{"user":{"name":"ann"}}`, &user)
	var key struct {
		Credential struct{ Access, Secret string }
	}
	e.admins("/v3.0/OS-CREDENTIAL/credentials", `{"credential":{"user_id":"`+user.User.ID+`"}}`, &key)
	e.ann = keys{key.Credential.Access, key.Credential.Secret}
	var policy struct {
		Policy struct {
			ID string `json:"policy_id"`
		}
	}
	e.admins("/v5/policies", `{"policy_name":"all","policy_document":"{\"Version\":\"5.0\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"*:*:*\"]}]}"}`, &policy)
	e.admins("/v5/policies/"+policy.Policy.ID+"/attach-user", `{"user_id":"`+user.User.ID+`"}`, nil)
}

func (e *env) browser() {
	e.t.Helper()
	opts := chromedp.DefaultExecAllocatorOptions[:]
	if p := os.Getenv("WEISTACK_BROWSER"); p != "" {
		opts = append(opts, chromedp.ExecPath(p))
	}
	if os.Getenv("WEISTACK_BROWSER_NO_SANDBOX") == "1" {
		opts = append(opts, chromedp.NoSandbox)
	}
	ctx, cancel := chromedp.NewExecAllocator(context.Background(), opts...)
	e.t.Cleanup(cancel)
	e.tab, cancel = chromedp.NewContext(ctx)
	e.t.Cleanup(cancel)
	if err := chromedp.Listen(e.tab, func(ev any) {
		var problem string
		switch ev := ev.(type) {
		case *runtime.EventExceptionThrown:
			problem = fmt.Sprintf("%+v", ev.ExceptionDetails)
		case *log.EventEntryAdded:
			if strings.HasSuffix(ev.Entry.URL, "/favicon.ico") {
				return // Chrome asks for it with some settings, and the page has none
			}
			problem = ev.Entry.Text
		default:
			return
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		e.problems = append(e.problems, problem)
	}); err != nil {
		e.t.Fatal(err)
	}
	use(e, log.Enable, cdp.Empty{})
	use(e, webauthn.Enable, webauthn.EnableParams{})
	e.device = use(e, webauthn.AddVirtualAuthenticator, webauthn.AddVirtualAuthenticatorParams{Options: &webauthn.VirtualAuthenticatorOptions{
		Protocol: webauthn.AuthenticatorProtocolCtap2, Transport: webauthn.AuthenticatorTransportInternal,
		HasResidentKey: true, HasUserVerification: true, IsUserVerified: true, AutomaticPresenceSimulation: true,
	}}).AuthenticatorID
}

// addCredential is webauthn.AddCredential without the fields that this
// device refuses even when they are false.
var addCredential = cdp.Command[map[string]any, cdp.Empty]{Method: webauthn.CommandAddCredential}

// use sends one command to the browser.
func use[P, R any](e *env, cmd cdp.Command[P, R], params P) R {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(e.tab, 20*time.Second)
	defer cancel()
	res, err := chromedp.Call(ctx, cmd, params)
	if err != nil {
		e.t.Fatalf("%s: %v", cmd.Method, err)
	}
	return res
}

func (e *env) touches(yes bool) {
	e.t.Helper()
	use(e, webauthn.SetUserVerified, webauthn.SetUserVerifiedParams{AuthenticatorID: e.device, IsUserVerified: yes})
}

// expected takes away the one complaint that has text in it.
func (e *env) expected(text string) {
	e.t.Helper()
	e.poll("the browser to complain", func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return len(e.problems) > 0
	})
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.problems) != 1 || !strings.Contains(e.problems[0], text) {
		e.t.Errorf("the browser says %q, want one with %q", e.problems, text)
	}
	e.problems = nil
}

func (e *env) do(actions ...chromedp.Action[chromedp.Void]) {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(e.tab, 20*time.Second)
	defer cancel()
	if err := chromedp.Do(ctx, actions...); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) eval(js string) any {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(e.tab, 20*time.Second)
	defer cancel()
	v, err := chromedp.Run(ctx, chromedp.Evaluate[any](js))
	if err != nil {
		e.t.Fatalf("%s: %v", js, err)
	}
	return v
}

func (e *env) open(page string) {
	e.t.Helper()
	e.do(chromedp.Navigate(page))
}

func (e *env) set(id, value string) {
	e.t.Helper()
	e.do(chromedp.SetValue(chromedp.CSS("#"+id), ""), chromedp.SendKeys(chromedp.CSS("#"+id), value))
}

func (e *env) click(id string) {
	e.t.Helper()
	e.do(chromedp.Click(chromedp.CSS("#" + id)))
}

func (e *env) waitShown(id string) {
	e.t.Helper()
	e.poll(id+" to show; the page says "+fmt.Sprint(e.eval(`document.getElementById("say").textContent`)), func() bool {
		return e.eval(`document.getElementById("`+id+`").checkVisibility({visibilityProperty: true, opacityProperty: true})`) == true
	})
}

// sees checks that a person can see these texts without opening anything.
func (e *env) sees(texts ...string) {
	e.t.Helper()
	seen := fmt.Sprint(e.eval(`document.body.innerText`)) // without what is hidden
	for _, s := range texts {
		if !strings.Contains(seen, s) {
			e.t.Errorf("the page does not show %q: %s", s, seen)
		}
	}
}

func (e *env) waitText(id, text string) {
	e.t.Helper()
	var last any
	e.poll(fmt.Sprintf("%q in %s", text, id), func() bool {
		last = e.eval(`document.getElementById("` + id + `").textContent`)
		return strings.Contains(fmt.Sprint(last), text)
	})
}

// fits checks the page on a narrow screen, and that its own fonts came.
func (e *env) fits(name string) {
	e.t.Helper()
	for _, width := range []int64{320, 1280} {
		e.do(chromedp.EmulateViewport(width, 800))
		if e.eval(`document.documentElement.scrollWidth > innerWidth`) != false {
			e.t.Errorf("%s scrolls sideways at %d pixels", name, width)
		}
	}
	e.poll("the fonts of "+name, func() bool {
		return e.eval(`document.fonts.size > 0 && [...document.fonts].some(f => f.status === "loaded") && ![...document.fonts].some(f => f.status === "error")`) == true
	})
}

func (e *env) credentials() []*webauthn.Credential {
	e.t.Helper()
	return use(e, webauthn.GetCredentials, webauthn.GetCredentialsParams{AuthenticatorID: e.device}).Credentials
}

func (e *env) passkeys() int { e.t.Helper(); return len(e.credentials()) }

func (e *env) cli(args ...string) string {
	e.t.Helper()
	// A command's flags come after its name and before what it works on.
	n := len(args)
	if args[1] == "rules" {
		n--
	}
	args = append(append(append([]string{}, args[:n]...), e.flags...), args[n:]...)
	out, err := exec.Command(e.bin, args...).CombinedOutput()
	if err != nil {
		e.t.Fatalf("weistack %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

var enrolled = regexp.MustCompile(`(?m)^Open +(\S+)\nCode +(\S+)$`)

func (e *env) enroll() (page, code string) {
	e.t.Helper()
	out := e.cli("approvals", "enroll", "-approver=ann")
	m := enrolled.FindStringSubmatch(out)
	if m == nil {
		e.t.Fatalf("enroll says %s", out)
	}
	return m[1], m[2]
}

func (e *env) call(k keys, method, path, body string) (int, string) {
	e.t.Helper()
	req, err := http.NewRequest(method, "http://"+e.addr+path, strings.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Host = "vpc.ap-southeast-1.myhuaweicloud.com"
	if strings.HasPrefix(path, "/v3") || strings.HasPrefix(path, "/v5") {
		req.Host = "iam.ap-southeast-1.myhuaweicloud.com"
	}
	req.Header.Set("Host", req.Host)
	sigcheck.SignSDKHMAC(req, k.access, k.secret, path, []byte(body), time.Now())
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	out, err := io.ReadAll(res.Body)
	if err != nil {
		e.t.Fatal(err)
	}
	return res.StatusCode, string(out)
}

func (e *env) admins(path, body string, into any) {
	e.t.Helper()
	status, out := e.call(e.admin, http.MethodPost, path, body)
	if status/100 != 2 {
		e.t.Fatalf("POST %s = %d %s", path, status, out)
	}
	if into != nil {
		if err := json.NewDecoder(bytes.NewBufferString(out)).Decode(into); err != nil {
			e.t.Fatalf("%s: %v", out, err)
		}
	}
}

// vpc makes a network and returns its ID once it is ready.
func (e *env) vpc(name string) string {
	e.t.Helper()
	var made struct{ VPC struct{ ID string } }
	e.admins("/v1/"+project+"/vpcs", `{"vpc":{"name":"`+name+`","cidr":"10.0.0.0/16"}}`, &made)
	e.poll(name, func() bool {
		_, out := e.call(e.admin, http.MethodGet, "/v1/"+project+"/vpcs/"+made.VPC.ID, "")
		return strings.Contains(out, `"OK"`)
	})
	return made.VPC.ID
}

var approval = regexp.MustCompile(`http://[a-z2-7]{10}\.weistack-[a-z2-7]{16}\.localhost:\d+/a/ap-[a-z0-9]+`)

// held returns the page of the approval that an answer waits for.
func (e *env) held(status int, body string) string {
	e.t.Helper()
	page := approval.FindString(body)
	if status != http.StatusForbidden || page == "" {
		e.t.Fatalf("not held: %d %s", status, body)
	}
	return page
}

func (e *env) poll(what string, done func() bool) {
	e.t.Helper()
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if done() {
			return
		}
	}
	e.t.Fatalf("waited too long for %s", what)
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, port, err := net.SplitHostPort(l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port
}
