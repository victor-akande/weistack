package smn

import (
	"container/heap"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/faults"
	"github.com/victor-akande/weistack/internal/core/store"
)

var dispatchers sync.Map // *Service -> *dispatcher

type deliveryKey struct {
	region    string
	projectID string
	id        string
}

type deliveryItem struct {
	key deliveryKey
	at  time.Time
	seq uint64
}

type deliveryHeap []*deliveryItem

func (h deliveryHeap) Len() int { return len(h) }

func (h deliveryHeap) Less(i, j int) bool {
	if h[i].at.Equal(h[j].at) {
		return h[i].seq < h[j].seq
	}
	return h[i].at.Before(h[j].at)
}

func (h deliveryHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }

func (h *deliveryHeap) Push(x any) {
	it, _ := x.(*deliveryItem)
	*h = append(*h, it)
}

func (h *deliveryHeap) Pop() any {
	old := *h
	n := len(old)
	it := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return it
}

type dispatcher struct {
	mu         sync.Mutex
	maxPending int
	pending    int
	inQueue    map[deliveryKey]struct{}
	heap       deliveryHeap
	seq        uint64
	wakeup     chan struct{}
	busy       int           // taken from the heap, and not yet dealt with
	changed    chan struct{} // closed and replaced when less is left to do

	started bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

func newDispatcher() *dispatcher {
	return &dispatcher{
		inQueue: make(map[deliveryKey]struct{}),
		wakeup:  make(chan struct{}, 1),
		changed: make(chan struct{}),
	}
}

func (s *Service) dispatcher() *dispatcher {
	if v, ok := dispatchers.Load(s); ok {
		return v.(*dispatcher)
	}
	d := newDispatcher()
	actual, _ := dispatchers.LoadOrStore(s, d)
	return actual.(*dispatcher)
}

func (s *Service) setMaxPending(n int) {
	d := s.dispatcher()
	d.mu.Lock()
	d.maxPending = n
	d.mu.Unlock()
}

func (d *dispatcher) maxPendingLimit() int {
	if d.maxPending > 0 {
		return d.maxPending
	}
	return maxPendingDeliveries
}

func (d *dispatcher) signal() {
	select {
	case d.wakeup <- struct{}{}:
	default:
	}
}

func (d *dispatcher) scheduleLocked(key deliveryKey, at time.Time, countPending bool) {
	if _, exists := d.inQueue[key]; exists {
		return
	}
	d.inQueue[key] = struct{}{}
	if countPending {
		d.pending++
	}
	d.seq++
	heap.Push(&d.heap, &deliveryItem{key: key, at: at, seq: d.seq})
	d.signal()
}

func (d *dispatcher) reschedule(key deliveryKey, at time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, exists := d.inQueue[key]; !exists {
		return
	}
	d.seq++
	heap.Push(&d.heap, &deliveryItem{key: key, at: at, seq: d.seq})
	d.signal()
}

func (d *dispatcher) finish(key deliveryKey) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, exists := d.inQueue[key]; exists {
		delete(d.inQueue, key)
		if d.pending > 0 {
			d.pending--
		}
	}
}

// done says that a delivery taken from the heap is dealt with: it is
// recorded, and if it has to be tried again, it is back in the heap.
func (d *dispatcher) done() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.busy--
	d.notifyLocked()
}

func (d *dispatcher) notifyLocked() {
	close(d.changed)
	d.changed = make(chan struct{})
}

// WaitIdle blocks until no delivery is due at the current clock time and
// no worker is busy, or until ctx is done. Retries due later do not keep it
// waiting. It is for tests, between Start and its stop.
func (s *Service) WaitIdle(ctx context.Context) error {
	d := s.dispatcher()
	for {
		d.mu.Lock()
		idle := d.busy == 0 && (d.heap.Len() == 0 || d.heap[0].at.After(s.clock.Now()))
		changed := d.changed
		d.mu.Unlock()
		if idle {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("smn: waiting for idle: %w", ctx.Err())
		case <-changed:
		}
	}
}

func (d *dispatcher) start(ctx context.Context, s *Service) func() {
	workerCtx, cancel := context.WithCancel(ctx)
	dueCh := make(chan deliveryKey, deliveryWorkers*16)

	d.mu.Lock()
	if d.started {
		d.mu.Unlock()
		cancel()
		return func() {}
	}
	d.started = true
	d.cancel = cancel
	d.mu.Unlock()

	// Only now: a stop that was not over yet would have cleared the queue.
	if scopes, err := s.store.Scopes(ctx, kindDelivery); err == nil {
		for _, sc := range scopes {
			recs, listErr := store.Of[Delivery](s.store, sc).List(ctx, nil)
			if listErr != nil {
				continue
			}
			d.mu.Lock()
			for _, rec := range recs {
				d.scheduleLocked(deliveryKey{region: sc.Region, projectID: sc.ProjectID, id: rec.ID}, time.UnixMilli(rec.NextAt), true)
			}
			d.mu.Unlock()
		}
	}

	d.wg.Add(1 + deliveryWorkers)
	go func() {
		defer d.wg.Done()
		d.runScheduler(workerCtx, s, dueCh)
	}()
	for range deliveryWorkers {
		go func() {
			defer d.wg.Done()
			d.runWorker(workerCtx, s, dueCh)
		}()
	}

	var once sync.Once
	return func() {
		once.Do(func() {
			cancel()
			d.wg.Wait()
			d.mu.Lock()
			// What was cut off, or still waits, stays in the store. The next
			// start reads it from there. An enqueue that is not done yet
			// keeps its part of pending.
			d.busy = 0
			d.pending = max(d.pending-len(d.inQueue), 0)
			d.heap = nil
			clear(d.inQueue)
			d.started = false
			d.cancel = nil
			d.mu.Unlock()
		})
	}
}

func (d *dispatcher) runScheduler(ctx context.Context, s *Service, dueCh chan<- deliveryKey) {
	for {
		if ctx.Err() != nil {
			return
		}

		var due []deliveryKey
		var nextAt time.Time
		hasNext := false

		d.mu.Lock()
		now := s.clock.Now()
		for d.heap.Len() > 0 && !d.heap[0].at.After(now) {
			it := heap.Pop(&d.heap).(*deliveryItem)
			if _, ok := d.inQueue[it.key]; ok {
				due = append(due, it.key)
			} else {
				d.notifyLocked()
			}
		}
		d.busy += len(due)
		if len(due) == 0 && d.heap.Len() > 0 {
			nextAt = d.heap[0].at
			hasNext = true
		}
		d.mu.Unlock()

		if len(due) > 0 {
			for _, key := range due {
				select {
				case <-ctx.Done():
					return
				case dueCh <- key:
				}
			}
			continue
		}

		if !hasNext {
			select {
			case <-ctx.Done():
				return
			case <-d.wakeup:
			}
			continue
		}

		timer := s.clock.NewTimerAt(nextAt)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C():
		case <-d.wakeup:
			timer.Stop()
		}
	}
}

func (d *dispatcher) runWorker(ctx context.Context, s *Service, dueCh <-chan deliveryKey) {
	for {
		select {
		case <-ctx.Done():
			return
		case key := <-dueCh:
			s.deliverOne(ctx, d, key)
			d.done()
		}
	}
}

type deliveryPayload struct {
	Type             string `json:"type"`
	Signature        string `json:"signature"`
	Subject          string `json:"subject,omitempty"`
	TopicURN         string `json:"topic_urn"`
	MessageID        string `json:"message_id"`
	SignatureVersion string `json:"signature_version"`
	Message          string `json:"message"`
	SubscribeURL     string `json:"subscribe_url,omitempty"`
	UnsubscribeURL   string `json:"unsubscribe_url,omitempty"`
	SigningCertURL   string `json:"signing_cert_url"`
	Timestamp        string `json:"timestamp"`
}

func (s *Service) deliverOne(ctx context.Context, d *dispatcher, key deliveryKey) {
	if ctx.Err() != nil {
		return
	}
	start := s.clock.Now()
	t := Tenant{Region: key.region, ProjectID: key.projectID}
	rt := s.runtime()

	deliv, err := s.deliveries(t).Get(ctx, key.id)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		d.finish(key)
		return
	}

	subURN := subscriptionURN(t, deliv.TopicName, deliv.SubscriptionID)
	attemptNum := deliv.Attempts + 1

	sub, subErr := s.subscriptions(t).Get(ctx, deliv.SubscriptionID)
	if subErr != nil {
		if ctx.Err() != nil {
			return
		}
		if errors.Is(subErr, store.ErrNotFound) {
			_ = s.deliveries(t).Delete(context.WithoutCancel(ctx), deliv.ID)
			d.finish(key)
			s.recordDeliveryEvent(ctx, rt, start, t, deliv, subURN, "(unknown)", attemptNum, 0, audit.RatingNormal, audit.OutcomeNotChecked, "", "dropped")
			return
		}
		d.finish(key)
		return
	}

	target := safeEndpointTarget(sub.Endpoint)

	if deliv.Type == "Notification" && sub.Status != subStatusConfirmed {
		_ = s.deliveries(t).Delete(context.WithoutCancel(ctx), deliv.ID)
		d.finish(key)
		s.recordDeliveryEvent(ctx, rt, start, t, deliv, subURN, target, attemptNum, 0, audit.RatingNormal, audit.OutcomeNotChecked, "", "dropped")
		return
	}

	nowMS := s.clock.Now().UTC().UnixMilli()
	if deliv.ExpiresAt > 0 && nowMS > deliv.ExpiresAt {
		_ = s.deliveries(t).Delete(context.WithoutCancel(ctx), deliv.ID)
		d.finish(key)
		s.recordDeliveryEvent(ctx, rt, start, t, deliv, subURN, target, attemptNum, 0, audit.RatingNormal, audit.OutcomeNotChecked, "", "expired")
		return
	}

	if rt.Faults != nil {
		if faultErr := rt.Faults.Fault(taskDeliver, subURN); faultErr != nil {
			ruleID := faults.RuleOf(faultErr)
			outcome := "refused by fault"
			if ruleID != "" {
				outcome = "refused by fault " + ruleID
			}
			s.handleFailedAttempt(ctx, d, rt, start, t, key, deliv, subURN, target, 0, audit.OutcomeRefused, audit.ByFault, outcome)
			return
		}
	}

	body, err := s.buildAndSignPayload(ctx, rt, t, deliv, subURN)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		s.handleFailedAttempt(ctx, d, rt, start, t, key, deliv, subURN, target, 0, audit.OutcomeNotChecked, "", "signing error")
		return
	}

	if len(body) > maxDeliveryBodyBytes {
		_ = s.deliveries(t).Delete(context.WithoutCancel(ctx), deliv.ID)
		d.finish(key)
		s.recordDeliveryEvent(ctx, rt, start, t, deliv, subURN, target, attemptNum, 0, audit.RatingIncident, audit.OutcomeNotChecked, "", "body too large")
		return
	}

	headers := make(http.Header)
	if deliv.Type == "Notification" {
		for k, v := range sub.Header {
			headers.Set(k, v)
		}
	}
	headers.Set("Content-Type", "application/json; charset=UTF-8")
	headers.Set("User-Agent", "WeiStack-SMN")
	headers.Set("X-SMN-MESSAGE-TYPE", deliv.Type)
	headers.Set("X-SMN-MESSAGE-ID", deliv.MessageID)
	headers.Set("X-SMN-TOPIC-URN", topicURN(t, deliv.TopicName))

	status, err := s.deliverHTTP(ctx, rt, sub.Endpoint, headers, body)
	if ctx.Err() != nil {
		return
	}

	if errors.Is(err, errHostGuardRefused) {
		_ = s.deliveries(t).Delete(context.WithoutCancel(ctx), deliv.ID)
		d.finish(key)
		s.recordDeliveryEvent(ctx, rt, start, t, deliv, subURN, target, attemptNum, 0, audit.RatingWarning, audit.OutcomeRefused, audit.ByHostGuard, "refused by host guard")
		return
	}

	if err == nil && status >= 200 && status < 300 {
		_ = s.deliveries(t).Delete(context.WithoutCancel(ctx), deliv.ID)
		d.finish(key)
		s.recordDeliveryEvent(ctx, rt, start, t, deliv, subURN, target, attemptNum, status, audit.RatingNormal, audit.OutcomeNotChecked, "", fmt.Sprintf("%d", status))
		return
	}

	outcome := safeErrorOutcome(status, err)
	s.handleFailedAttempt(ctx, d, rt, start, t, key, deliv, subURN, target, status, audit.OutcomeNotChecked, "", outcome)
}

func (s *Service) handleFailedAttempt(
	ctx context.Context,
	d *dispatcher,
	rt Runtime,
	start time.Time,
	t Tenant,
	key deliveryKey,
	deliv Delivery,
	subURN, target string,
	status int,
	decisionOutcome, decisionBy, outcome string,
) {
	if ctx.Err() != nil {
		return
	}
	deliv.Attempts++
	attemptNum := deliv.Attempts

	if deliv.Attempts > deliveryRetries {
		_ = s.deliveries(t).Delete(context.WithoutCancel(ctx), deliv.ID)
		d.finish(key)
		s.recordDeliveryEvent(ctx, rt, start, t, deliv, subURN, target, attemptNum, status, audit.RatingIncident, decisionOutcome, decisionBy, "gave up: "+outcome)
		return
	}

	backoff := retryBackoff << (deliv.Attempts - 1)
	nextAt := s.clock.Now().UTC().Add(backoff)
	deliv.NextAt = nextAt.UnixMilli()
	if err := s.deliveries(t).Put(ctx, deliv.ID, deliv); err != nil {
		if ctx.Err() != nil {
			return
		}
		d.finish(key)
		return
	}
	d.reschedule(key, nextAt)
	s.recordDeliveryEvent(ctx, rt, start, t, deliv, subURN, target, attemptNum, status, audit.RatingWarning, decisionOutcome, decisionBy, outcome)
}

func (s *Service) buildAndSignPayload(ctx context.Context, rt Runtime, t Tenant, deliv Delivery, subURN string) ([]byte, error) {
	keyRec, priv, err := s.ensureSigningKey(ctx, t.Region)
	if err != nil {
		return nil, err
	}
	topic := topicURN(t, deliv.TopicName)
	base := strings.TrimRight(rt.BaseURL, "/")
	certURL := base + "/smn/" + keyRec.ID

	fields := map[string]any{
		"type":       deliv.Type,
		"message_id": deliv.MessageID,
		"topic_urn":  topic,
		"message":    deliv.Message,
		"timestamp":  deliv.Timestamp,
	}

	var subscribeURL, unsubscribeURL string
	if deliv.Type == "Notification" {
		if deliv.Subject != "" {
			fields["subject"] = deliv.Subject
		}
		unsubscribeURL = base + "/rest/v2/notifications/subscription/unsubscribe?subscription_urn=" + url.QueryEscape(subURN)
	} else {
		rawLink, openErr := s.vault.Open(deliv.SealedLink, vaultLabelLink)
		if openErr != nil {
			return nil, openErr
		}
		subscribeURL = rawLink
		fields["subscribe_url"] = subscribeURL
	}

	sig, err := signSMNMessage(priv, fields)
	if err != nil {
		return nil, err
	}

	payload := deliveryPayload{
		Type:             deliv.Type,
		Signature:        sig,
		Subject:          deliv.Subject,
		TopicURN:         topic,
		MessageID:        deliv.MessageID,
		SignatureVersion: "v1",
		Message:          deliv.Message,
		SubscribeURL:     subscribeURL,
		UnsubscribeURL:   unsubscribeURL,
		SigningCertURL:   certURL,
		Timestamp:        deliv.Timestamp,
	}
	return json.Marshal(payload)
}

func (s *Service) recordDeliveryEvent(
	ctx context.Context,
	rt Runtime,
	start time.Time,
	t Tenant,
	deliv Delivery,
	subURN, target string,
	attemptNum, status int,
	rating, decisionOutcome, decisionBy, outcome string,
) {
	if rt.Audit == nil {
		return
	}
	ev := audit.Event{
		Time:      start,
		Kind:      audit.KindSystem,
		Region:    t.Region,
		ProjectID: t.ProjectID,
		AccountID: deliv.AccountID,
		Op: audit.Op{
			Service:      audit.ServiceType("smn"),
			Operation:    taskDeliver,
			ResourceID:   subURN,
			ResourceName: deliv.TopicName,
		},
		Result: audit.Result{
			Status:    status,
			Rating:    rating,
			LatencyMS: s.clock.Now().Sub(start).Milliseconds(),
		},
		Decision: audit.Decision{
			Outcome: decisionOutcome,
			By:      decisionBy,
			Detail:  fmt.Sprintf("%s attempt %d of %d to %s: %s", deliv.Type, attemptNum, deliveryRetries+1, target, outcome),
		},
		Links: audit.Links{
			TraceID: deliv.OriginTrace,
			Origin:  deliv.OriginRequest,
		},
	}
	if tr, ok := actions.LookupTrace("smn", taskDeliver); ok {
		ev.Op.TraceName, ev.Op.ResourceType = tr.Name, tr.Resource
		ev.Op.Derived = tr.Source == actions.Derived
	}
	if err := rt.Audit.Record(context.WithoutCancel(ctx), ev); err != nil {
		s.log.ErrorContext(ctx, "smn: recording system event", "operation", taskDeliver, "resource_id", subURN, "err", err)
	}
}

func safeEndpointTarget(raw string) string {
	_, _, target, err := parseEndpointTarget(raw)
	if err != nil {
		return "(invalid)"
	}
	return target
}

func safeErrorOutcome(status int, err error) string {
	if err == nil {
		return fmt.Sprintf("HTTP %d", status)
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	if errors.Is(err, http.ErrUseLastResponse) {
		return "redirect refused"
	}
	return err.Error()
}
