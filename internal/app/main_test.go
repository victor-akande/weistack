package app

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"testing"
)

// TestMain gives http.DefaultClient, which the helpers of these tests and
// the commands they run send requests with, a transport of its own.
// Closing any httptest.Server closes the idle connections of
// http.DefaultTransport. The transport counts a connection as idle just
// before it hands over a response without a body, so a parallel test's
// request could fail at that moment (#378).
func TestMain(m *testing.M) {
	shared, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		fmt.Fprintf(os.Stderr, "http.DefaultTransport is a %T, not an *http.Transport\n", http.DefaultTransport)
		os.Exit(1)
	}
	http.DefaultClient = &http.Client{Transport: shared.Clone()}
	os.Exit(m.Run())
}

// TestClosingATestServerKeepsConnections: the tests' client keeps its
// idle connections when an httptest.Server closes. It is not parallel,
// so no other test uses the client meanwhile.
func TestClosingATestServerKeepsConnections(t *testing.T) {
	inst := startInstance(t, nil)
	inst.get(t, "/_weistack/health") // leaves an idle connection

	httptest.NewServer(http.NotFoundHandler()).Close()

	reused := false
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+inst.addr+"/_weistack/health", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if !reused {
		t.Error("closing an httptest.Server closed the idle connections of the tests' client")
	}
}
