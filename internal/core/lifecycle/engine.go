// Package lifecycle runs the delayed state transitions that make emulated
// resources behave like real ones: a server that is BUILD for a moment
// before it turns ACTIVE, an asynchronous job that later reports SUCCESS.
//
// One goroutine drains a timer heap. There is no goroutine or timer per
// resource, so ten thousand pending transitions cost ten thousand small
// heap entries and nothing else.
package lifecycle

import (
	"container/heap"
	"context"
	"fmt"
	"log/slog"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/faults"
)

// Task is one deferred piece of work.
type Task struct {
	// Key groups tasks for Cancel. Use the resource ID, so deleting a
	// resource cancels its pending transitions.
	Key string
	// Kind names the transition, for example "ecs.server.build". It is
	// logged and is what a FaultInjector matches on.
	Kind string
	// Origin is the request (and tenant) the task follows from, for its
	// audit event: lifecycle.OriginFrom(ctx).In(region, projectID).
	Origin Origin
	// JobID is the asynchronous job the task completes, when there is one.
	JobID string
	// Run performs the transition. fault is non-nil when a FaultInjector
	// asked for this transition to fail; Run should then move the
	// resource to its error state instead. Run executes on the engine's
	// goroutine and must not block for long. Its context carries the
	// task's Origin, so the tasks it schedules inherit it (OriginFrom).
	Run func(ctx context.Context, fault error)
}

// FaultInjector lets a test or a teaching scenario force transitions to
// fail. It is consulted once per task, just before the task runs.
type FaultInjector interface {
	// Fault returns the error to inject into the task, or nil.
	Fault(kind, key string) error
}

// Options configures an Engine. The zero value is usable.
type Options struct {
	// Delay is how long Schedule waits before running a task. Zero runs
	// tasks as soon as the engine gets to them.
	Delay time.Duration
	// Clock defaults to SystemClock.
	Clock Clock
	// Logger defaults to slog.Default.
	Logger *slog.Logger
	// Faults is optional.
	Faults FaultInjector
	// Audit records a system event for every task that runs. It
	// defaults to audit.Discard.
	Audit audit.Sink
}

// Engine schedules and runs Tasks. Create one with New and start it with
// Run. All methods are safe for concurrent use.
type Engine struct {
	delay  time.Duration
	clock  Clock
	log    *slog.Logger
	faults FaultInjector
	audit  audit.Sink

	mu      sync.Mutex
	queue   taskHeap
	seq     uint64
	running bool
	// changed is closed and replaced whenever the engine may have become
	// idle, waking WaitIdle callers.
	changed chan struct{}
	// wake nudges the run loop when the head of the queue may have changed.
	wake chan struct{}
}

// New returns an Engine. It does nothing until Run is called.
func New(opts Options) *Engine {
	e := &Engine{
		delay:   opts.Delay,
		clock:   opts.Clock,
		log:     opts.Logger,
		faults:  opts.Faults,
		audit:   opts.Audit,
		changed: make(chan struct{}),
		wake:    make(chan struct{}, 1),
	}
	if e.clock == nil {
		e.clock = SystemClock{}
	}
	if e.log == nil {
		e.log = slog.Default()
	}
	if e.audit == nil {
		e.audit = audit.Discard
	}
	return e
}

// Delay returns the configured transition delay.
func (e *Engine) Delay() time.Duration { return e.delay }

// Clock returns the clock that the engine goes by.
func (e *Engine) Clock() Clock { return e.clock }

// Schedule runs t after the configured delay.
func (e *Engine) Schedule(t Task) { e.ScheduleAfter(e.delay, t) }

// ScheduleAfter runs t after d. Tasks due at the same instant run in the
// order they were scheduled. A task of a request whose permission is not
// decided does not run at all.
func (e *Engine) ScheduleAfter(d time.Duration, t Task) {
	if t.Run == nil {
		panic("lifecycle: Task.Run is nil")
	}
	if t.Origin.unchecked {
		return
	}
	if d < 0 {
		d = 0
	}
	e.mu.Lock()
	e.seq++
	heap.Push(&e.queue, &item{task: t, at: e.clock.Now().Add(d), seq: e.seq})
	e.mu.Unlock()

	select {
	case e.wake <- struct{}{}:
	default:
	}
}

// Cancel drops every pending task with the given key and returns how many
// were dropped. A task that is already running is not interrupted.
func (e *Engine) Cancel(key string) int {
	return e.cancel(func(t Task) bool { return t.Key == key })
}

// CancelAll drops every pending task and returns how many were dropped.
func (e *Engine) CancelAll() int {
	return e.cancel(func(Task) bool { return true })
}

func (e *Engine) cancel(match func(Task) bool) int {
	e.mu.Lock()
	defer e.mu.Unlock()

	kept := e.queue[:0]
	dropped := 0
	for _, it := range e.queue {
		if match(it.task) {
			dropped++
			continue
		}
		kept = append(kept, it)
	}
	clear(e.queue[len(kept):])
	e.queue = kept
	heap.Init(&e.queue)
	if dropped > 0 {
		e.notifyLocked()
	}
	return dropped
}

// Pending returns the number of tasks waiting to run.
func (e *Engine) Pending() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.queue)
}

// WaitIdle blocks until no task is running and none is due at the current
// clock time, or until ctx is done. Tasks scheduled for the future do not
// keep it waiting. With a zero Delay (or after advancing a FakeClock) it
// is the way for a test to wait for transitions to finish.
func (e *Engine) WaitIdle(ctx context.Context) error {
	for {
		e.mu.Lock()
		idle := !e.running && (len(e.queue) == 0 || e.queue[0].at.After(e.clock.Now()))
		changed := e.changed
		e.mu.Unlock()
		if idle {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("lifecycle: waiting for idle: %w", ctx.Err())
		case <-changed:
		}
	}
}

// notifyLocked wakes WaitIdle callers. The caller must hold e.mu.
func (e *Engine) notifyLocked() {
	close(e.changed)
	e.changed = make(chan struct{})
}

// Run executes tasks as they fall due until ctx is cancelled. Tasks still
// pending at that point are left unrun. Run must be called at most once.
func (e *Engine) Run(ctx context.Context) {
	for {
		e.mu.Lock()
		if len(e.queue) > 0 && !e.queue[0].at.After(e.clock.Now()) {
			it, _ := heap.Pop(&e.queue).(*item)
			e.running = true
			e.mu.Unlock()

			e.exec(ctx, it.task)

			e.mu.Lock()
			e.running = false
			e.notifyLocked()
			e.mu.Unlock()

			if ctx.Err() != nil {
				return
			}
			continue
		}

		// Nothing is due: sleep until the next deadline, a new task, or
		// shutdown.
		var (
			timer Timer
			fire  <-chan time.Time
		)
		if len(e.queue) > 0 {
			timer = e.clock.NewTimerAt(e.queue[0].at)
			fire = timer.C()
		}
		e.mu.Unlock()

		select {
		case <-ctx.Done():
		case <-e.wake:
		case <-fire:
		}
		if timer != nil {
			timer.Stop()
		}
		if ctx.Err() != nil {
			return
		}
	}
}

// exec runs one task, containing panics so a bug in one transition cannot
// take down every other resource's lifecycle, then records its system
// event.
func (e *Engine) exec(ctx context.Context, t Task) {
	start := e.clock.Now()
	var fault error
	defer func() {
		panicked := false
		if r := recover(); r != nil {
			panicked = true
			e.log.ErrorContext(ctx, "lifecycle task panicked",
				"kind", t.Kind, "key", t.Key, "panic", r, "stack", string(debug.Stack()))
		}
		e.record(ctx, t, start, fault, panicked)
	}()

	if e.faults != nil {
		fault = e.faults.Fault(t.Kind, t.Key)
	}
	e.log.DebugContext(ctx, "lifecycle transition", "kind", t.Kind, "key", t.Key, "fault", fault != nil,
		"origin", t.Origin.RequestID, "principal", t.Origin.Principal)
	t.Run(withOrigin(ctx, t.Origin), fault)
}

// detailPanicked is the Decision.Detail of a task that panicked.
const detailPanicked = "the task panicked"

// record writes the system event of a task that ran. Run reports no
// outcome, so the event's comes from the engine: a task given a fault
// ends in its error state (rating incident, refused by the fault's rule),
// one that panicked is an incident, any other is normal. The actor stays
// empty, as CTS shows no user for a SystemAction; Links.Origin leads to
// the request event that holds it.
func (e *Engine) record(ctx context.Context, t Task, start time.Time, fault error, panicked bool) {
	prefix, _, _ := strings.Cut(t.Kind, ".")
	ev := audit.Event{
		Time:      start,
		Kind:      audit.KindSystem,
		Region:    t.Origin.Region,
		ProjectID: t.Origin.ProjectID,
		AccountID: t.Origin.AccountID,
		Op: audit.Op{
			Service:    audit.ServiceType(prefix),
			Operation:  t.Kind,
			ResourceID: t.Key,
		},
		Result: audit.Result{
			Rating:    audit.RatingNormal,
			LatencyMS: e.clock.Now().Sub(start).Milliseconds(),
		},
		Decision: audit.Decision{Outcome: audit.OutcomeNotChecked},
		Links:    audit.Links{TraceID: t.Origin.TraceID, JobID: t.JobID, Origin: t.Origin.RequestID},
	}
	if tr, ok := actions.LookupTrace(prefix, t.Kind); ok {
		ev.Op.TraceName, ev.Op.ResourceType = tr.Name, tr.Resource
		ev.Op.Derived = tr.Source == actions.Derived
	}
	switch {
	case fault != nil:
		ev.Result.Rating = audit.RatingIncident
		ev.Decision = audit.Decision{Outcome: audit.OutcomeRefused, By: audit.ByFault, Detail: faults.RuleOf(fault)}
	case panicked:
		ev.Result.Rating = audit.RatingIncident
		ev.Decision.Detail = detailPanicked
	}
	// The event of a task that ran while the server shuts down is still
	// recorded: the audit log closes after the engine stops.
	if err := e.audit.Record(context.WithoutCancel(ctx), ev); err != nil {
		e.log.ErrorContext(ctx, "lifecycle: recording the system event", "kind", t.Kind, "key", t.Key, "err", err)
	}
}

type item struct {
	task Task
	at   time.Time
	seq  uint64
}

// taskHeap orders items by due time, then by scheduling order.
type taskHeap []*item

func (h taskHeap) Len() int { return len(h) }
func (h taskHeap) Less(i, j int) bool {
	if h[i].at.Equal(h[j].at) {
		return h[i].seq < h[j].seq
	}
	return h[i].at.Before(h[j].at)
}
func (h taskHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }

// Push implements heap.Interface.
func (h *taskHeap) Push(x any) {
	it, _ := x.(*item)
	*h = append(*h, it)
}

// Pop implements heap.Interface.
func (h *taskHeap) Pop() any {
	old := *h
	n := len(old)
	it := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return it
}
