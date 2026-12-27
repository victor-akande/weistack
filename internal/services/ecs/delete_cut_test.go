package ecs

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/store"
)

func (e *env) send(ctx context.Context, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, strings.ReplaceAll(path, "{project}", testProject), strings.NewReader(body)).WithContext(ctx)
	req.Host = testHost
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, req)
	return w
}

// A batch delete that is accepted is carried out, also when the client goes
// away in the middle.
func TestDeleteServersOutlivesTheClient(t *testing.T) {
	e, cs, _, _ := newRollbackEnv(t, store.NewMemory())
	n := e.mustNetwork(t, testTenant, "192.168.1.0/24")
	a, b := e.mustServer(t, n), e.mustServer(t, n)
	e.settle(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cs.arm(func(op string, scope store.Scope) {
		if op == "cas" && scope.Kind == kindServer {
			cs.arm(nil)
			cancel()
		}
	})
	if w := e.send(ctx, serversPath+"/delete", `{"servers":[{"id":"`+a+`"},{"id":"`+b+`"}]}`); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if ctx.Err() == nil {
		t.Fatal("the client never went away")
	}
	e.settle(t)
	for _, id := range []string{a, b} {
		if _, err := e.svc.GetServer(t.Context(), testTenant, id); err == nil {
			t.Errorf("server %s is still there", id)
		}
	}
}

// A process that ends between the delete's job and the server's record
// leaves a server that nobody said what may go with: it stays.
func TestResumeLeavesAServerThatIsNotMarked(t *testing.T) {
	e, _, _, _ := newRollbackEnv(t, store.NewMemory())
	n := e.mustNetwork(t, testTenant, "192.168.1.0/24")
	id := e.mustServer(t, n)
	e.settle(t)
	job, err := e.svc.newJob(t.Context(), testTenant, jobDeleteServer, jobDeleteSingleServer, []string{id})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Resume(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.settle(t)
	if _, err := e.svc.GetServer(t.Context(), testTenant, id); err != nil {
		t.Errorf("the server: %v", err)
	}
	if j, err := e.svc.jobs(testTenant).Get(t.Context(), job.JobID); err != nil || j.Status != JobFail {
		t.Errorf("the job: %+v, %v", j, err)
	}

	// One that is marked goes, as an older release leaves it.
	if _, err := e.svc.servers(testTenant).Update(t.Context(), id, func(s *Server) error { s.TaskState = "deleting"; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.newJob(t.Context(), testTenant, jobDeleteServer, jobDeleteSingleServer, []string{id}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Resume(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.settle(t)
	if _, err := e.svc.GetServer(t.Context(), testTenant, id); err == nil {
		t.Error("the marked server is still there")
	}
}
