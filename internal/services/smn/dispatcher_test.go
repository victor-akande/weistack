package smn

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/faults"
	"github.com/victor-akande/weistack/internal/core/store"
)

type recordingAuditSink struct {
	mu     sync.Mutex
	events []audit.Event
	ch     chan audit.Event
}

func newRecordingAuditSink() *recordingAuditSink {
	return &recordingAuditSink{ch: make(chan audit.Event, 64)}
}

func (s *recordingAuditSink) Failed() bool { return false }

func (s *recordingAuditSink) Record(_ context.Context, ev audit.Event) error {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.mu.Unlock()
	select {
	case s.ch <- ev:
	default:
	}
	return nil
}

func (s *recordingAuditSink) list() []audit.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]audit.Event, len(s.events))
	copy(out, s.events)
	return out
}

func waitEvent(t *testing.T, ch <-chan audit.Event) audit.Event {
	t.Helper()
	select {
	case ev := <-ch:
		return ev
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for audit event")
		return audit.Event{}
	}
}

func ensureTopicAndSub(t *testing.T, e *env, topicName, subID, endpoint string, status int, headers map[string]string) Subscription {
	t.Helper()
	ctx := context.Background()
	tp := Topic{
		ID:                  e.svc.ids.Hex32(),
		Name:                topicName,
		EnterpriseProjectID: "0",
		CreatedAt:           e.clock.Now().UTC().UnixMilli(),
		UpdatedAt:           e.clock.Now().UTC().UnixMilli(),
	}
	if err := e.svc.topics(testTenant).Create(ctx, tp.Name, tp); err != nil {
		t.Fatalf("create topic: %v", err)
	}
	sub := Subscription{
		ID:        subID,
		TopicName: topicName,
		Protocol:  "http",
		Endpoint:  endpoint,
		Status:    status,
		Header:    headers,
		CreatedAt: e.clock.Now().UTC().UnixMilli(),
		UpdatedAt: e.clock.Now().UTC().UnixMilli(),
	}
	if err := e.svc.subscriptions(testTenant).Create(ctx, sub.ID, sub); err != nil {
		t.Fatalf("create subscription: %v", err)
	}
	return sub
}

func newTestDelivery(e *env, id, subID, topicName string, expiresAt int64) Delivery {
	now := e.clock.Now().UTC()
	return Delivery{
		ID:             id,
		SubscriptionID: subID,
		TopicName:      topicName,
		Type:           "Notification",
		MessageID:      e.svc.ids.Hex32(),
		Subject:        "hello",
		Message:        "world",
		Timestamp:      now.Format(timeFormat),
		NextAt:         now.UnixMilli(),
		ExpiresAt:      expiresAt,
		OriginRequest:  "req-1",
		OriginTrace:    "trace-1",
		AccountID:      "acct-1",
	}
}

func TestDispatcherSuccessDeletesAndVerifies(t *testing.T) {
	t.Parallel()
	sink := newRecordingAuditSink()
	e := newEnvWith(t, envOptions{audit: sink})
	rc := newTestReceiver(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r2 := r.Clone(r.Context())
		r2.URL.Scheme = ""
		r2.URL.Host = ""
		e.handler.ServeHTTP(w, r2)
	}))

	stop := e.svc.Start(context.Background(), Runtime{
		BaseURL: "http://127.0.0.1:8780/smn",
		Audit:   sink,
	})
	t.Cleanup(stop)

	subID := e.svc.ids.Hex32()
	ensureTopicAndSub(t, e, "t-ok", subID, rc.srv.URL+"/hook?token=SECRET", subStatusConfirmed, map[string]string{"x-custom": "val"})

	d := newTestDelivery(e, e.svc.ids.Hex32(), subID, "t-ok", e.clock.Now().Add(time.Hour).UnixMilli())
	if err := e.svc.enqueue(context.Background(), testTenant, d); err != nil {
		t.Fatalf("enqueue: %v", err)
	}

	ev := waitEvent(t, sink.ch)
	if ev.Kind != audit.KindSystem || ev.Op.Operation != taskDeliver {
		t.Fatalf("unexpected event op: %+v", ev)
	}
	if ev.Result.Status != http.StatusOK || ev.Result.Rating != audit.RatingNormal {
		t.Fatalf("unexpected result: %+v", ev.Result)
	}
	if ev.Decision.Outcome != audit.OutcomeNotChecked {
		t.Fatalf("unexpected decision: %+v", ev.Decision)
	}
	if strings.Contains(ev.Decision.Detail, "SECRET") || strings.Contains(ev.Decision.Detail, "/hook") {
		t.Fatalf("event detail leaked path or query: %q", ev.Decision.Detail)
	}

	msgs := rc.messages()
	if len(msgs) != 1 {
		t.Fatalf("got %d messages, want 1", len(msgs))
	}
	rc.verify(t, msgs[0])
	if got := msgs[0].Headers.Get("X-Smn-Message-Type"); got != "Notification" {
		t.Fatalf("X-SMN-MESSAGE-TYPE = %q, want Notification", got)
	}
	if got := msgs[0].Headers.Get("X-Custom"); got != "val" {
		t.Fatalf("X-Custom = %q, want val", got)
	}

	if _, err := e.svc.deliveries(testTenant).Get(context.Background(), d.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("delivery still in store: err = %v", err)
	}
}

func TestDispatcherRetriesAndGivesUp(t *testing.T) {
	t.Parallel()
	sink := newRecordingAuditSink()
	e := newEnvWith(t, envOptions{audit: sink})

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)

	stop := e.svc.Start(context.Background(), Runtime{
		BaseURL: "http://127.0.0.1:8780/smn",
		Audit:   sink,
	})
	t.Cleanup(stop)

	subID := e.svc.ids.Hex32()
	ensureTopicAndSub(t, e, "t-retry", subID, srv.URL+"/secret-path?token=SECRET", subStatusConfirmed, nil)
	d := newTestDelivery(e, e.svc.ids.Hex32(), subID, "t-retry", e.clock.Now().Add(time.Hour).UnixMilli())
	if err := e.svc.enqueue(context.Background(), testTenant, d); err != nil {
		t.Fatalf("enqueue: %v", err)
	}

	// Attempt 1 (immediate).
	ev1 := waitEvent(t, sink.ch)
	if ev1.Result.Rating != audit.RatingWarning || ev1.Result.Status != http.StatusInternalServerError {
		t.Fatalf("attempt 1 event = %+v", ev1)
	}

	// Expected backoffs: 1s, 2s, 4s.
	for i, backoff := range []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second} {
		e.clock.Advance(backoff - time.Millisecond)
		select {
		case ev := <-sink.ch:
			t.Fatalf("retry %d fired early before %v: %+v", i+2, backoff, ev)
		case <-time.After(15 * time.Millisecond):
		}
		e.clock.Advance(time.Millisecond)
		ev := waitEvent(t, sink.ch)
		if i < deliveryRetries-1 {
			if ev.Result.Rating != audit.RatingWarning {
				t.Fatalf("attempt %d rating = %q, want warning", i+2, ev.Result.Rating)
			}
		} else {
			if ev.Result.Rating != audit.RatingIncident || !strings.Contains(ev.Decision.Detail, "gave up") {
				t.Fatalf("final attempt event = %+v", ev)
			}
		}
	}

	if got := attempts.Load(); got != deliveryRetries+1 {
		t.Fatalf("attempts = %d, want %d", got, deliveryRetries+1)
	}
	if _, err := e.svc.deliveries(testTenant).Get(context.Background(), d.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("delivery not deleted after giving up: %v", err)
	}

	for _, ev := range sink.list() {
		raw, _ := json.Marshal(ev)
		if strings.Contains(string(raw), "SECRET") || strings.Contains(string(raw), "secret-path") {
			t.Fatalf("secret leaked in audit event: %s", raw)
		}
	}
	if strings.Contains(e.logs.String(), "SECRET") || strings.Contains(e.logs.String(), "secret-path") {
		t.Fatalf("secret leaked in logs: %s", e.logs.String())
	}
}

func TestDispatcherExpiredAndDropped(t *testing.T) {
	t.Parallel()
	sink := newRecordingAuditSink()
	e := newEnvWith(t, envOptions{audit: sink})

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	stop := e.svc.Start(context.Background(), Runtime{
		BaseURL: "http://127.0.0.1:8780/smn",
		Audit:   sink,
	})
	t.Cleanup(stop)

	// 1. Expired delivery.
	subID := e.svc.ids.Hex32()
	ensureTopicAndSub(t, e, "t-exp", subID, srv.URL+"/hook", subStatusConfirmed, nil)
	dExp := newTestDelivery(e, e.svc.ids.Hex32(), subID, "t-exp", e.clock.Now().Add(-time.Second).UnixMilli())
	if err := e.svc.enqueue(context.Background(), testTenant, dExp); err != nil {
		t.Fatalf("enqueue expired: %v", err)
	}
	evExp := waitEvent(t, sink.ch)
	if !strings.Contains(evExp.Decision.Detail, "expired") {
		t.Fatalf("expected expired event, got %+v", evExp.Decision)
	}
	if _, err := e.svc.deliveries(testTenant).Get(context.Background(), dExp.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired delivery not deleted: %v", err)
	}

	// 2. Deleted subscription.
	dDel := newTestDelivery(e, e.svc.ids.Hex32(), e.svc.ids.Hex32(), "t-exp", e.clock.Now().Add(time.Hour).UnixMilli())
	if err := e.svc.enqueue(context.Background(), testTenant, dDel); err != nil {
		t.Fatalf("enqueue deleted sub: %v", err)
	}
	evDel := waitEvent(t, sink.ch)
	if !strings.Contains(evDel.Decision.Detail, "dropped") {
		t.Fatalf("expected dropped event, got %+v", evDel.Decision)
	}
	if _, err := e.svc.deliveries(testTenant).Get(context.Background(), dDel.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("dropped delivery not deleted: %v", err)
	}

	if hits.Load() != 0 {
		t.Fatalf("receiver got %d requests, want 0", hits.Load())
	}
}

func TestDispatcherQueueBound(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if got := e.svc.dispatcher().maxPendingLimit(); got != maxPendingDeliveries {
		t.Fatalf("default maxPendingLimit = %d, want %d", got, maxPendingDeliveries)
	}
	e.svc.setMaxPending(3)

	subID := e.svc.ids.Hex32()
	d1 := newTestDelivery(e, e.svc.ids.Hex32(), subID, "t-q", e.clock.Now().Add(time.Hour).UnixMilli())
	d2 := newTestDelivery(e, e.svc.ids.Hex32(), subID, "t-q", e.clock.Now().Add(time.Hour).UnixMilli())
	if err := e.svc.enqueue(context.Background(), testTenant, d1, d2); err != nil {
		t.Fatalf("enqueue 2: %v", err)
	}

	// Batch of 2 would exceed 3: must return errQueueFull and enqueue neither.
	d3 := newTestDelivery(e, e.svc.ids.Hex32(), subID, "t-q", e.clock.Now().Add(time.Hour).UnixMilli())
	d4 := newTestDelivery(e, e.svc.ids.Hex32(), subID, "t-q", e.clock.Now().Add(time.Hour).UnixMilli())
	if err := e.svc.enqueue(context.Background(), testTenant, d3, d4); !errors.Is(err, errQueueFull) {
		t.Fatalf("enqueue overflow = %v, want errQueueFull", err)
	}
	if _, err := e.svc.deliveries(testTenant).Get(context.Background(), d3.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("d3 should not have been stored on errQueueFull")
	}

	// Single item brings pending to 3: succeeds.
	if err := e.svc.enqueue(context.Background(), testTenant, d3); err != nil {
		t.Fatalf("enqueue 3rd: %v", err)
	}
	if err := e.svc.enqueue(context.Background(), testTenant, d4); !errors.Is(err, errQueueFull) {
		t.Fatalf("enqueue 4th = %v, want errQueueFull", err)
	}
}

func TestDispatcherBoltReopenResume(t *testing.T) {
	t.Parallel()
	dbPath := filepath.Join(t.TempDir(), "smn.db")

	st1, err := store.OpenBolt(dbPath)
	if err != nil {
		t.Fatalf("OpenBolt(1): %v", err)
	}
	e1 := newEnvWith(t, envOptions{store: st1})

	var got atomic.Int32
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if got.Add(1) == 1 {
			close(done)
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	subID := e1.svc.ids.Hex32()
	ensureTopicAndSub(t, e1, "t-bolt", subID, srv.URL+"/hook", subStatusConfirmed, nil)
	d := newTestDelivery(e1, e1.svc.ids.Hex32(), subID, "t-bolt", e1.clock.Now().Add(time.Hour).UnixMilli())
	if err := e1.svc.enqueue(context.Background(), testTenant, d); err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	if err := st1.Close(); err != nil {
		t.Fatalf("Close(1): %v", err)
	}

	st2, err := store.OpenBolt(dbPath)
	if err != nil {
		t.Fatalf("OpenBolt(2): %v", err)
	}
	t.Cleanup(func() { _ = st2.Close() })
	sink := newRecordingAuditSink()
	e2 := newEnvWith(t, envOptions{store: st2, audit: sink})
	stop := e2.svc.Start(context.Background(), Runtime{
		BaseURL: "http://" + testHost + "/smn",
		Audit:   sink,
	})
	t.Cleanup(stop)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("resumed delivery did not arrive")
	}
	waitEvent(t, sink.ch)
	if _, err := e2.svc.deliveries(testTenant).Get(context.Background(), d.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("resumed delivery not deleted: %v", err)
	}
}

func TestDispatcherStopCancelsInFlightWithoutCounting(t *testing.T) {
	t.Parallel()
	sink := newRecordingAuditSink()
	e := newEnvWith(t, envOptions{audit: sink})

	inFlight := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(inFlight)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(func() {
		close(release)
		srv.Close()
	})

	stop := e.svc.Start(context.Background(), Runtime{
		BaseURL: "http://127.0.0.1:8780/smn",
		Audit:   sink,
	})

	subID := e.svc.ids.Hex32()
	ensureTopicAndSub(t, e, "t-stop", subID, srv.URL+"/hook", subStatusConfirmed, nil)
	d := newTestDelivery(e, e.svc.ids.Hex32(), subID, "t-stop", e.clock.Now().Add(time.Hour).UnixMilli())
	if err := e.svc.enqueue(context.Background(), testTenant, d); err != nil {
		t.Fatalf("enqueue: %v", err)
	}

	<-inFlight
	stop()

	stored, err := e.svc.deliveries(testTenant).Get(context.Background(), d.ID)
	if err != nil {
		t.Fatalf("delivery missing after stop: %v", err)
	}
	if stored.Attempts != 0 {
		t.Fatalf("Attempts = %d after stop, want 0", stored.Attempts)
	}
	if evs := sink.list(); len(evs) != 0 {
		t.Fatalf("expected 0 audit events for cancelled in-flight attempt, got %d", len(evs))
	}
}

func TestDispatcherFaultRule(t *testing.T) {
	t.Parallel()
	sink := newRecordingAuditSink()
	e := newEnvWith(t, envOptions{audit: sink})

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	subID := e.svc.ids.Hex32()
	ensureTopicAndSub(t, e, "t-fault", subID, srv.URL+"/hook", subStatusConfirmed, nil)
	subURN := subscriptionURN(testTenant, "t-fault", subID)

	reg := faults.New(e.clock.Now)
	rule, err := reg.Add(faults.Rule{
		Type:       faults.TypeLifecycle,
		Transition: taskDeliver,
		Resource:   subURN,
		Times:      1,
	})
	if err != nil {
		t.Fatalf("faults.Add: %v", err)
	}

	stop := e.svc.Start(context.Background(), Runtime{
		BaseURL: "http://" + testHost + "/smn",
		Audit:   sink,
		Faults:  reg,
	})
	t.Cleanup(stop)

	d := newTestDelivery(e, e.svc.ids.Hex32(), subID, "t-fault", e.clock.Now().Add(time.Hour).UnixMilli())
	if err := e.svc.enqueue(context.Background(), testTenant, d); err != nil {
		t.Fatalf("enqueue: %v", err)
	}

	ev1 := waitEvent(t, sink.ch)
	if ev1.Decision.Outcome != audit.OutcomeRefused || ev1.Decision.By != audit.ByFault {
		t.Fatalf("attempt 1 decision = %+v, want refused by fault", ev1.Decision)
	}
	if !strings.Contains(ev1.Decision.Detail, rule.ID) {
		t.Fatalf("attempt 1 detail = %q, want rule ID %q", ev1.Decision.Detail, rule.ID)
	}
	if hits.Load() != 0 {
		t.Fatalf("receiver hit during faulted attempt")
	}

	// Advance 1s for retry: fault was Times: 1, so attempt 2 succeeds.
	e.clock.Advance(retryBackoff)
	ev2 := waitEvent(t, sink.ch)
	if ev2.Result.Status != http.StatusOK || ev2.Result.Rating != audit.RatingNormal {
		t.Fatalf("attempt 2 event = %+v, want 200 normal", ev2)
	}
	if hits.Load() != 1 {
		t.Fatalf("receiver hits = %d, want 1", hits.Load())
	}
}

func TestWaitIdle(t *testing.T) {
	t.Parallel()
	sink := newRecordingAuditSink()
	e := newEnvWith(t, envOptions{audit: sink})
	arrived, answer := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		arrived <- struct{}{}
		<-answer
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)

	subID := e.svc.ids.Hex32()
	ensureTopicAndSub(t, e, "t-idle", subID, srv.URL, subStatusConfirmed, nil)
	d := newTestDelivery(e, e.svc.ids.Hex32(), subID, "t-idle", e.clock.Now().Add(time.Hour).UnixMilli())
	if err := e.svc.enqueue(t.Context(), testTenant, d); err != nil {
		t.Fatal(err)
	}
	over, cancel := context.WithCancel(t.Context())
	cancel()
	if err := e.svc.WaitIdle(over); !errors.Is(err, context.Canceled) {
		t.Errorf("one is due, and nobody works: %v", err)
	}

	t.Cleanup(e.svc.Start(context.Background(), Runtime{BaseURL: "http://127.0.0.1/smn", Audit: sink}))
	<-arrived
	if err := e.svc.WaitIdle(over); !errors.Is(err, context.Canceled) {
		t.Errorf("one is on its way: %v", err)
	}
	answer <- struct{}{}
	// It is tried again later, which nobody waits for.
	if err := e.svc.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := len(sink.list()); got != 1 {
		t.Errorf("idle with %d events, want 1", got)
	}
	e.clock.Advance(retryBackoff)
	if err := e.svc.WaitIdle(over); !errors.Is(err, context.Canceled) {
		t.Errorf("the next try is due: %v", err)
	}
	<-arrived
	answer <- struct{}{}
	if err := e.svc.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := len(sink.list()); got != 2 {
		t.Errorf("idle with %d events, want 2", got)
	}
}

// What a stop leaves, a second start finds: one that was cut off and one
// that waits, each delivered once.
func TestDispatcherStartsAgain(t *testing.T) {
	t.Parallel()
	sink := newRecordingAuditSink()
	e := newEnvWith(t, envOptions{audit: sink})
	var again atomic.Bool
	arrived := make(chan struct{})
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if again.Load() {
			hits.Add(1)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body) // or the server does not see the client go
		arrived <- struct{}{}
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)

	subID := e.svc.ids.Hex32()
	ensureTopicAndSub(t, e, "t-again", subID, srv.URL, subStatusConfirmed, nil)
	add := func(after time.Duration) {
		t.Helper()
		d := newTestDelivery(e, e.svc.ids.Hex32(), subID, "t-again", e.clock.Now().Add(time.Hour).UnixMilli())
		d.NextAt = e.clock.Now().Add(after).UnixMilli()
		if err := e.svc.enqueue(t.Context(), testTenant, d); err != nil {
			t.Fatal(err)
		}
	}
	rt := Runtime{BaseURL: "http://127.0.0.1/smn", Audit: sink}
	add(0)
	add(time.Minute)
	stop := e.svc.Start(t.Context(), rt)
	<-arrived
	stop()
	add(0) // nobody works now

	// A start that is over at once sends nothing, and loses nothing.
	over, cancel := context.WithCancel(t.Context())
	cancel()
	again.Store(true)
	e.svc.Start(over, rt)()
	if got := hits.Load(); got != 0 {
		t.Errorf("%d were sent by a start that was over", got)
	}

	t.Cleanup(e.svc.Start(t.Context(), rt))
	if err := e.svc.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := hits.Load(); got != 2 {
		t.Errorf("%d were sent, want the 2 that are due", got)
	}
	e.clock.Advance(time.Minute)
	if err := e.svc.WaitIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := hits.Load(); got != 3 {
		t.Errorf("%d were sent, want 3", got)
	}
	d := e.svc.dispatcher()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pending != 0 || len(d.inQueue) != 0 || d.heap.Len() != 0 {
		t.Errorf("after all: %d pending, %d queued, %d in the heap", d.pending, len(d.inQueue), d.heap.Len())
	}
}
