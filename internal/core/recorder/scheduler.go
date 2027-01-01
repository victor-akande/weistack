package recorder

import (
	"context"
	"time"
)

// FollowUpSlack is added to the lifecycle delay before a follow-up capture,
// so the transition has finished when it runs (A4).
const FollowUpSlack = time.Second

// Notify records a successful mutating request (A4). It never blocks: the
// capture runs about DebounceDelay later on Run's goroutine.
func (r *Recorder) Notify() {
	r.pending.Add(1)
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

// Wrote reports whether a request has changed a resource since the last
// capture, whatever its method.
func (r *Recorder) Wrote(requestID string) bool { return r.writers.Wrote(requestID) }

func timerChan(t Timer) <-chan time.Time {
	if t == nil {
		return nil
	}
	return t.C()
}

// Run drives the recorder until ctx ends:
//   - a capture DebounceDelay after the first mutation of a burst, so a
//     burst gives one capture, not one per request;
//   - a sweep every SweepInterval, which also prunes expired items;
//   - a follow-up capture LifecycleDelay+FollowUpSlack after a capture
//     that saw a resource in a transitional status.
//
// Captures run one at a time on this goroutine; a mutation during a
// capture schedules exactly one more. With no account recording, a capture
// returns without collecting the inventory (A5).
func (r *Recorder) Run(ctx context.Context) {
	// What a previous run could not deliver goes out now, not at the
	// next capture (C-042-2).
	r.runHooks(ctx)
	sweep := r.clock.NewTicker(r.sweepInterval)
	defer sweep.Stop()
	var debounce, followUp Timer
	defer func() {
		if debounce != nil {
			debounce.Stop()
		}
		if followUp != nil {
			followUp.Stop()
		}
	}()

	capture := func() {
		res, err := r.CaptureAll(ctx)
		if err != nil {
			if ctx.Err() == nil {
				r.log.WarnContext(ctx, "config recorder capture failed", "error", err)
			}
			return
		}
		if res.HasTransitional && followUp == nil {
			followUp = r.clock.NewTimer(r.lifecycleDelay + FollowUpSlack)
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-r.kick:
			if debounce == nil {
				debounce = r.clock.NewTimer(r.debounceDelay)
			}
		case <-timerChan(debounce):
			debounce = nil
			// A kick still waiting is from this burst: its mutation was
			// counted before the kick, so this capture covers it.
			select {
			case <-r.kick:
			default:
			}
			capture()
		case <-timerChan(followUp):
			followUp = nil
			capture()
		case <-sweep.C():
			capture()
			if _, err := r.Prune(ctx); err != nil && ctx.Err() == nil {
				r.log.WarnContext(ctx, "config recorder pruning failed", "error", err)
			}
		}
	}
}

// PendingMutations reports how many successful mutations are waiting for
// the next capture.
func (r *Recorder) PendingMutations() int {
	return int(r.pending.Load())
}
