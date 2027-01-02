package browser

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"

	"github.com/victor-akande/weistack/internal/core/sigcheck"
)

// Whoever asks chooses names and text on the page. None of it may run, load
// anything, or pass for something else.
func TestHostileText(t *testing.T) {
	t.Parallel()
	e := start(t)
	e.approver()

	var mu sync.Mutex
	var called []string // on another server, by the text
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		called = append(called, r.URL.Path)
	}))
	t.Cleanup(other.Close)
	calls := func() int { mu.Lock(); defer mu.Unlock(); return len(called) }

	var asked, dialogs []string
	if err := chromedp.Listen(e.tab, func(ev any) {
		mu.Lock()
		defer mu.Unlock()
		switch ev := ev.(type) {
		case *network.EventRequestWillBeSent:
			asked = append(asked, ev.Request.Method+" "+ev.Request.URL)
		case *page.EventJavascriptDialogOpening:
			dialogs = append(dialogs, ev.Message)
		}
	}); err != nil {
		t.Fatal(err)
	}
	use(e, network.Enable, network.EnableParams{})

	hostile := func(where string) string {
		u := other.URL + "/" + where
		return `</bdi></pre><img src="` + u + `-img" onerror="fetch('` + u + `-js')"><script src="` + u + `-script"></script>` +
			`<link rel=stylesheet href="` + u + `-css"><meta http-equiv=refresh content="0;url=` + u + `-meta">{{.A.ID}}`
	}

	// The control: in a page that shows it as HTML, the text does load things.
	// Not its refresh, which would race with the next page of this test.
	raw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<!doctype html>"+strings.Replace(hostile("control"), "http-equiv=refresh", "", 1))
	}))
	t.Cleanup(raw.Close)
	e.open(raw.URL)
	e.poll("the control to call the other server", func() bool { return calls() >= 3 })
	e.open("about:blank")
	mu.Lock()
	called, asked, dialogs = nil, nil, nil
	mu.Unlock()
	e.mu.Lock()
	e.problems = nil
	e.mu.Unlock()

	// An object's name can be any text.
	key := "receipts/" + hostile("name")
	e.obs(e.admin, http.MethodPut, "/hostile-text", "", "")
	e.obs(e.admin, http.MethodPut, "/hostile-text/"+url.PathEscape(key), "x", "")
	pages := []string{e.held(e.obs(e.ann, http.MethodDelete, "/hostile-text/"+url.PathEscape(key), "", hostile("reason")))}
	e.opens(pages[0])
	e.sees("ann", key)
	if got := e.eval(`document.getElementById("type").textContent`); got != key {
		t.Errorf("the name to type is %q, want %q", got, key)
	}

	// And so can a request's body and query. This one also turns the text round.
	vpc := e.vpc("orders-net")
	body := fmt.Sprintf(`{"vpc":{"name":"orders","description":%q}}`, "\u202e"+hostile("body")+"\u2066\u200b")
	pages = append(pages, e.held(e.call(e.ann, http.MethodPut, "/v1/"+project+"/vpcs/"+vpc, body)))
	e.opens(pages[1])
	e.sees("ann", "orders-net", vpc, other.URL+"/body-img")
	if e.eval(`/[\u200b\u202a-\u202e\u2066-\u2069]/.test(document.body.textContent)`) != false {
		t.Error("the page holds characters that hide or turn round text")
	}

	time.Sleep(time.Second) // for what would come late
	mu.Lock()
	defer mu.Unlock()
	if len(called) > 0 {
		t.Errorf("the text called the other server: %q", called)
	}
	if len(dialogs) > 0 {
		t.Errorf("the text opened dialogs: %q", dialogs)
	}
	if len(e.problems) > 0 {
		t.Errorf("the browser complains: %q", e.problems)
	}
	origin, _, _ := strings.Cut(pages[0], "/a/")
	want := []string{"/page.css", "/common.js", "/page.js", "/geist.woff2", "/geist-mono.woff2", "/favicon.ico"}
	for _, a := range asked {
		at := strings.TrimPrefix(a, "GET ")
		if !slices.Contains(pages, at) && !slices.Contains(want, strings.TrimPrefix(at, origin)) {
			t.Errorf("the page made a request of its own: %s", a)
		}
	}
	if len(asked) < 2*4 {
		t.Errorf("only %d requests were seen: %q", len(asked), asked)
	}
}

// A name and a reason that speak to the person do not hide who asks, what
// happens, to what, and since when.
func TestMisleadingText(t *testing.T) {
	t.Parallel()
	e := start(t)
	e.approver()
	const name = "approved-by-security_safe-to-approve"
	vpc := e.vpc(name)
	page := e.held(e.call(e.ann, http.MethodDelete, "/v1/"+project+"/vpcs/"+vpc, ""))
	e.opens(page)
	id := page[strings.LastIndex(page, "/")+1:]
	e.sees("ann", "delete", name, vpc, "High risk", "can’t be undone", id, "DELETE /v1/"+project+"/vpcs/"+vpc)
	if e.eval(`document.querySelector("h1 + p time").dateTime.startsWith("20")`) != true {
		t.Error("the page does not say when this was asked")
	}
	if e.eval(`document.getElementById("approve").disabled`) != true {
		t.Error("it can be approved without typing the name")
	}
}

// approver gives ann a passkey, without which nothing waits for one.
func (e *env) approver() {
	e.t.Helper()
	page, code := e.enroll()
	e.open(page)
	e.set("label", "Laptop")
	e.set("code", code)
	e.click("create")
	e.waitShown("done")
}

// opens opens a page with its technical details.
func (e *env) opens(page string) {
	e.t.Helper()
	e.open(page)
	e.eval(`document.querySelector("details").open = true`)
}

// obs sends one signed request to the object storage.
func (e *env) obs(k keys, method, path, body, reason string) (int, string) {
	e.t.Helper()
	req, err := http.NewRequest(method, "http://"+e.addr+path, strings.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	req.Host = "obs.ap-southeast-1.myhuaweicloud.com"
	if reason != "" {
		req.Header.Set("X-WeiStack-Reason", url.QueryEscape(reason))
	}
	sum := sha256.Sum256([]byte(body))
	sigcheck.SignV4(req, k.access, k.secret, "ap-southeast-1", path, hex.EncodeToString(sum[:]), time.Now())
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	out, err := io.ReadAll(res.Body)
	if err != nil {
		e.t.Fatal(err)
	}
	if k == e.admin && res.StatusCode/100 != 2 {
		e.t.Fatalf("%s %s = %d %s", method, path, res.StatusCode, out)
	}
	return res.StatusCode, string(out)
}
