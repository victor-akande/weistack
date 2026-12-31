package app

import (
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/audit"
)

// What a request changed is in its record, however its body names it.
func TestRecordShowsWhatChanged(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ user, want string }{
		"object twice": {`{"user":{"email":"new@example.com"},"user":{}}`, `{"user":{"email":"new@example.com"},"user (repeated 2)":{}}`},
		"a sent mark":  {`{"user":{"email":"new@example.com","email (repeated 2)":"old@example.com"}}`, `{"user":{"email":"new@example.com","email (repeated 2) (as sent)":"old@example.com"}}`},
		"two cases":    {`{"user":{"EMAIL":"old@example.com","email":"new@example.com"}}`, `{"user":{"EMAIL":"old@example.com","email (repeated 2)":"new@example.com"}}`},
		"padded":       {`{"user":{"email":"new@example.com"}}` + strings.Repeat(" ", audit.MaxBodyBytes), `"(not kept: larger than 16 KiB)"`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			data := t.TempDir()
			e := newAgentEnvWith(t, persistVars(data))
			id, u := e.newUser(t, "worker", false)
			path := "/iam/v3.0/OS-USER/users/" + id
			e.call(t, 204, u, "PUT", path+"/info", c.user)
			if got := e.call(t, 200, e.admin, "GET", path, ""); !strings.Contains(got, "new@example.com") {
				t.Fatalf("the address did not change: %s", got)
			}
			if err := e.inst.stop(t); err != nil {
				t.Fatal(err)
			}
			evs := auditEvents(t, data, audit.Filter{Operation: "UpdateUserInformation"})
			if len(evs) != 1 || evs[0].Request != c.want {
				t.Errorf("recorded %+v; want the request %s", evs, c.want)
			}
		})
	}
}

// A path that matches no operation leaves no body: which of its fields
// are secret is known only by the operation.
func TestRecordOfNoOperationHasNoBody(t *testing.T) {
	t.Parallel()
	data := t.TempDir()
	e := newAgentEnvWith(t, persistVars(data))
	code, _ := e.do(t, e.admin, "", "POST", "/kms/v1.0/0123456789abcdef0123456789abcdef/kms/signx", `{"message":"canary"}`)
	if code < 400 {
		t.Fatalf("status %d", code)
	}
	if err := e.inst.stop(t); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range auditEvents(t, data, audit.Filter{}) {
		if strings.Contains(ev.Request+ev.Response, "canary") {
			t.Errorf("recorded %s, %s", ev.Request, ev.Response)
		}
		found = found || strings.HasSuffix(ev.Op.Path, "/signx") && ev.Request == `"(not kept: no such operation)"`
	}
	if !found {
		t.Error("no event says that the body was not kept")
	}
}
