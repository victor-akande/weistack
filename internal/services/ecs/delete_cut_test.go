package ecs

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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

// serverWrites fails the writes of one server, and notes how long each
// write of a server may take.
type serverWrites struct {
	store.Store
	on        bool
	fail      string
	deadlines []time.Time
}

func (w *serverWrites) CompareAndSwap(ctx context.Context, scope store.Scope, id string, version uint64, data []byte) (store.Record, error) {
	if w.on && scope.Kind == kindServer {
		if id == w.fail {
			return store.Record{}, errors.New("disk full")
		}
		d, _ := ctx.Deadline()
		w.deadlines = append(w.deadlines, d)
		time.Sleep(30 * time.Millisecond)
	}
	return w.Store.CompareAndSwap(ctx, scope, id, version, data)
}

func (e *env) deleteJobs(t *testing.T) []Job {
	t.Helper()
	jobs, err := e.svc.jobs(testTenant).List(t.Context(), func(j Job) bool { return j.JobType == jobDeleteServer })
	if err != nil {
		t.Fatal(err)
	}
	return jobs
}

// When a server cannot be marked, those before it go, it stays and
// finishes what it was doing, and the job ends.
func TestDeleteServersStopsAtAFailedWrite(t *testing.T) {
	ws := &serverWrites{Store: store.NewMemory()}
	e, _, _, _ := newRollbackEnv(t, ws)
	n := e.mustNetwork(t, testTenant, "192.168.1.0/24")
	a := e.mustServer(t, n)
	e.settle(t)
	_, building := e.mustCreate(t, n.serverBody())
	b := building[0]
	ws.on, ws.fail = true, b
	if w := e.send(t.Context(), serversPath+"/delete", `{"servers":[{"id":"`+a+`"},{"id":"`+b+`"}]}`); w.Code < 500 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	ws.on = false
	e.settle(t)
	if _, err := e.svc.GetServer(t.Context(), testTenant, a); err == nil {
		t.Error("the marked server is still there")
	}
	if srv, err := e.svc.GetServer(t.Context(), testTenant, b); err != nil || srv.Status != StatusActive {
		t.Errorf("the other server: %s, %v; want it built", srv.Status, err)
	}
	if jobs := e.deleteJobs(t); len(jobs) != 1 || jobs[0].Status != JobFail {
		t.Errorf("the job: %+v", jobs)
	}
}

// Every server of a batch has the whole time limit.
func TestDeleteServersTimeLimitIsPerServer(t *testing.T) {
	ws := &serverWrites{Store: store.NewMemory()}
	e, _, _, _ := newRollbackEnv(t, ws)
	n := e.mustNetwork(t, testTenant, "192.168.1.0/24")
	a, b := e.mustServer(t, n), e.mustServer(t, n)
	e.settle(t)
	ws.on = true
	_, err := e.svc.DeleteServers(t.Context(), testTenant, []string{a, b})
	ws.on = false
	if err != nil {
		t.Fatal(err)
	}
	if d := ws.deadlines; len(d) != 2 || d[0].IsZero() || !d[1].After(d[0]) {
		t.Errorf("the deadlines %v", d)
	}
}

// A delete whose mark was cleared, by an earlier one that failed, takes
// nothing: what may go along is no longer known.
func TestDeleteWithoutItsMarkTakesNothing(t *testing.T) {
	e, _, _, _ := newRollbackEnv(t, store.NewMemory())
	n := e.mustNetwork(t, testTenant, "192.168.1.0/24")
	id := e.mustServer(t, n)
	e.settle(t)
	if _, err := e.svc.DeleteServers(t.Context(), testTenant, []string{id}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.servers(testTenant).Update(t.Context(), id, func(s *Server) error { s.TaskState, s.PinnedDelete = "", nil; return nil }); err != nil {
		t.Fatal(err)
	}
	e.settle(t)
	if _, err := e.svc.GetServer(t.Context(), testTenant, id); err != nil {
		t.Errorf("the server: %v", err)
	}
	if jobs := e.deleteJobs(t); len(jobs) != 1 || jobs[0].Status != JobFail {
		t.Errorf("the job: %+v", jobs)
	}
}

// Work that ends after a delete was accepted keeps the delete's mark, and
// its job fails; also when a restart comes in between.
func TestLateWorkKeepsTheMark(t *testing.T) {
	for _, restart := range []bool{false, true} {
		e, _, _, _ := newRollbackEnv(t, store.NewMemory())
		n := e.mustNetwork(t, testTenant, "192.168.1.0/24")
		stopping := e.mustServer(t, n)
		status, out := e.call(t, http.MethodPost, serversPath+"/action", actionBody("os-stop", "", stopping))
		if status != http.StatusOK {
			t.Fatalf("stopping: %d %s", status, out)
		}
		build, building := e.mustCreate(t, n.serverBody())
		work := map[string]string{stopping: decodeInto[jobResponse](t, out).JobID, building[0]: build}
		for id := range work {
			if _, err := e.svc.servers(testTenant).Update(t.Context(), id, func(s *Server) error {
				s.TaskState = taskStateDeleting
				if restart {
					s.Pending = nil // as the delete does
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
		if restart {
			e.engine.CancelAll()
			if err := e.svc.Resume(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		e.settle(t)
		for id, job := range work {
			if srv := e.server(t, id); srv.TaskState != taskStateDeleting {
				t.Errorf("restart %t: the task state is %q", restart, srv.TaskState)
			}
			if got := e.jobStatus(t, job); !strings.HasSuffix(got, ":"+JobFail) {
				t.Errorf("restart %t: the job is %s", restart, got)
			}
		}
	}
}
