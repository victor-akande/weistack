package browser

import (
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"
)

// A browser keeps what an address once served: in its cache, or as a worker
// that answers for the server. A program that had the port before WeiStack
// must not be able to show its own page later.
func TestKeptPage(t *testing.T) {
	t.Parallel()
	var old string
	e := start(t, func(e *env, port string) {
		old = "http://localhost:" + port + "/enroll"
		e.keeps(old)
	})
	// The control: at the old address the browser still shows what it kept.
	e.open(old)
	e.waitText("say", "kept")

	e.approver() // at the address that the command names
	if e.eval(`document.title`) == "kept" || e.passkeys() != 1 {
		t.Error("the kept page answered in place of WeiStack's")
	}
	page := e.held(e.call(e.ann, http.MethodDelete, "/v1/"+project+"/vpcs/"+e.vpc("orders"), ""))
	e.open(page)
	e.sees("ann", "orders", "High risk")
}

// TestKeptWhileDown: the address is no secret, and while WeiStack is down
// another program can have the port. It is a new one after that.
func TestKeptWhileDown(t *testing.T) {
	t.Parallel()
	e := start(t)
	e.approver()
	old, _ := e.enroll() // a second code, never used
	e.down()
	e.keeps(old)
	e.up()
	e.open(old)
	e.waitText("say", "kept")

	page, _ := e.enroll()
	if e.open(page); page == old || e.eval(`document.title`) != "Create your passkey - WeiStack" {
		t.Errorf("%s shows %v", page, e.eval(`document.title`))
	}
}

// keeps has another program answer at page, whose port is free, so that the
// browser keeps what it says.
func (e *env) keeps(page string) {
	e.t.Helper()
	const fake = `<!doctype html><title>kept</title><p id="say">kept</p><input id="code">`
	at, err := url.Parse(page)
	if err != nil {
		e.t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:"+at.Port())
	if err != nil {
		e.t.Fatal(err)
	}
	other := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/worker.js" {
			w.Header().Set("Content-Type", "text/javascript")
			_, _ = io.WriteString(w, `self.addEventListener("fetch", e => e.respondWith(new Response('`+fake+`', {headers: {"Content-Type": "text/html"}})))`)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Cache-Control", "max-age=31536000, immutable")
		_, _ = io.WriteString(w, fake)
	})}
	go func() { _ = other.Serve(l) }()
	e.open(page)
	e.eval(`navigator.serviceWorker.register("/worker.js").then(() => navigator.serviceWorker.ready).then(() => { document.getElementById("say").textContent = "ready" }); 0`)
	e.waitText("say", "ready")
	_ = other.Close()
}
