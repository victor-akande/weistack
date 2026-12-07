package lifecycle

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/faults"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// sink keeps the events it is given.
type sink struct {
	mu  sync.Mutex
	got []audit.Event
}

func (s *sink) Failed() bool { return false }

func (s *sink) Record(_ context.Context, e audit.Event) error {
	s.mu.Lock()
	s.got = append(s.got, e)
	s.mu.Unlock()
	return nil
}

func (s *sink) events() []audit.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]audit.Event(nil), s.got...)
}

func (s *sink) only(t *testing.T) audit.Event {
	t.Helper()
	got := s.events()
	if len(got) != 1 {
		t.Fatalf("recorded %d events, want 1: %+v", len(got), got)
	}
	return got[0]
}

var testOrigin = Origin{
	RequestID: "req-1",
	TraceID:   "4bf92f3577b34da6a3ce929d0e0e4736",
	Principal: "iam::acct-1:user:alice",
	AccountID: "acct-1",
	Region:    "eu-west-101",
	ProjectID: "proj-1",
}

func TestTaskRecordsSystemEvent(t *testing.T) {
	t.Parallel()
	s := &sink{}
	e := start(t, Options{Audit: s})
	e.Schedule(Task{Key: "srv-1", Kind: "ecs.server.build", Origin: testOrigin, JobID: "job-1", Run: func(context.Context, error) {}})
	waitIdle(t, e)

	ev := s.only(t)
	if ev.Kind != audit.KindSystem || ev.Region != testOrigin.Region || ev.ProjectID != testOrigin.ProjectID || ev.AccountID != testOrigin.AccountID {
		t.Errorf("event = %+v", ev)
	}
	wantOp := audit.Op{Service: "ECS", Operation: "ecs.server.build", TraceName: "buildServer", ResourceType: "ecs", ResourceID: "srv-1", Derived: true}
	if ev.Op.Service != wantOp.Service || ev.Op.Operation != wantOp.Operation || ev.Op.TraceName != wantOp.TraceName ||
		ev.Op.ResourceType != wantOp.ResourceType || ev.Op.ResourceID != wantOp.ResourceID || ev.Op.Derived != wantOp.Derived {
		t.Errorf("op = %+v, want %+v", ev.Op, wantOp)
	}
	if want := (audit.Links{TraceID: testOrigin.TraceID, JobID: "job-1", Origin: testOrigin.RequestID}); ev.Links != want {
		t.Errorf("links = %+v, want %+v", ev.Links, want)
	}
	if ev.Actor != (audit.Actor{}) {
		t.Errorf("actor = %+v, want none: CTS shows no user for a system action", ev.Actor)
	}
	if ev.Result.Rating != audit.RatingNormal || ev.Decision != (audit.Decision{Outcome: audit.OutcomeNotChecked}) {
		t.Errorf("result = %+v, decision = %+v", ev.Result, ev.Decision)
	}
	if ev.Time.IsZero() {
		t.Error("no time")
	}
}

func TestFaultedTaskRecordsRule(t *testing.T) {
	t.Parallel()
	reg := faults.New(nil)
	rule, err := reg.Add(faults.Rule{Type: faults.TypeLifecycle, Transition: "vpc.vpc.create", Times: 1})
	if err != nil {
		t.Fatal(err)
	}
	s := &sink{}
	e := start(t, Options{Audit: s, Faults: reg})
	var given error
	e.Schedule(Task{Key: "vpc-1", Kind: "vpc.vpc.create", Run: func(_ context.Context, fault error) { given = fault }})
	waitIdle(t, e)

	if faults.RuleOf(given) != rule.ID {
		t.Fatalf("the task got fault %v, want rule %s", given, rule.ID)
	}
	ev := s.only(t)
	want := audit.Decision{Outcome: audit.OutcomeRefused, By: audit.ByFault, Detail: rule.ID}
	if ev.Decision != want || ev.Result.Rating != audit.RatingIncident {
		t.Errorf("decision = %+v, rating %q; want %+v, incident", ev.Decision, ev.Result.Rating, want)
	}
}

func TestPanickedTaskRecordsIncident(t *testing.T) {
	t.Parallel()
	s := &sink{}
	e := start(t, Options{Audit: s})
	e.Schedule(Task{Key: "k", Kind: "evs.volume.extend", Run: func(context.Context, error) { panic("boom") }})
	waitIdle(t, e)

	ev := s.only(t)
	if ev.Result.Rating != audit.RatingIncident || ev.Decision.Detail != detailPanicked || ev.Op.TraceName != "extendVolume" {
		t.Errorf("event = %+v", ev)
	}
}

func TestCancelledTaskRecordsNothing(t *testing.T) {
	t.Parallel()
	s := &sink{}
	clock := NewFakeClock(epoch)
	e := start(t, Options{Audit: s, Clock: clock, Delay: time.Minute})
	e.Schedule(Task{Key: "k", Kind: "ecs.server.build", Run: func(context.Context, error) {}})
	if e.Cancel("k") != 1 {
		t.Fatal("Cancel")
	}
	clock.Advance(time.Minute)
	waitIdle(t, e)
	if got := s.events(); len(got) != 0 {
		t.Errorf("recorded %+v for a cancelled task", got)
	}
}

func TestChainedTaskInheritsOrigin(t *testing.T) {
	t.Parallel()
	s := &sink{}
	e := start(t, Options{Audit: s})
	e.Schedule(Task{Key: "img-1", Kind: "ims.image.save", Origin: testOrigin, Run: func(ctx context.Context, _ error) {
		e.Schedule(Task{Key: "img-1", Kind: "ims.image.activate", Origin: OriginFrom(ctx), Run: func(context.Context, error) {}})
	}})
	waitIdle(t, e)

	got := s.events()
	if len(got) != 2 {
		t.Fatalf("recorded %d events, want 2", len(got))
	}
	if got[1].Op.Operation != "ims.image.activate" || got[1].Links.Origin != testOrigin.RequestID || got[1].ProjectID != testOrigin.ProjectID {
		t.Errorf("chained event = %+v", got[1])
	}
}

func TestOriginFrom(t *testing.T) {
	t.Parallel()
	if got := OriginFrom(context.Background()); got != (Origin{}) {
		t.Errorf("OriginFrom(background) = %+v, want empty", got)
	}

	info := &reqctx.Info{RequestID: "req-2", TraceID: "trace-2", Region: "eu-west-101"}
	info.SetActorIn("acct-2", audit.Actor{PrincipalURN: "iam::acct-2:user:bob", Verified: true})
	info.SetRoute("/v1/{project_id}/vpcs", "proj-2")
	ctx := reqctx.With(context.Background(), info)
	want := Origin{RequestID: "req-2", TraceID: "trace-2", Principal: "iam::acct-2:user:bob", AccountID: "acct-2", Region: "eu-west-101", ProjectID: "proj-2"}
	if got := OriginFrom(ctx); got != want {
		t.Errorf("OriginFrom(request) = %+v, want %+v", got, want)
	}

	// The tenant a call site names wins; empty values keep the request's.
	if got := OriginFrom(ctx).In("ap-southeast-1", ""); got.Region != "ap-southeast-1" || got.ProjectID != "proj-2" {
		t.Errorf("In = %+v", got)
	}
	// A resumed task has no request, but knows its tenant.
	if got := OriginFrom(context.Background()).In("r", "p"); got != (Origin{Region: "r", ProjectID: "p"}) {
		t.Errorf("resumed origin = %+v", got)
	}
}
