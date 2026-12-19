package rms

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/inventory"
)

// published is one message a fake topic received.
type published struct {
	region, project, urn, subject string
	body                          map[string]any
}

type fakePublisher struct {
	mu   sync.Mutex
	msgs []published
	fail error
}

func (p *fakePublisher) Publish(_ context.Context, region, project, urn, subject, message string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.fail != nil {
		return "", p.fail
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(message), &body); err != nil {
		return "", err
	}
	p.msgs = append(p.msgs, published{region, project, urn, subject, body})
	return "msg", nil
}

func (p *fakePublisher) take() []published {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.msgs
	p.msgs = nil
	return out
}

// fakeTrust says whether the account's agency exists and is delegated to Config.
type fakeTrust struct {
	mu             sync.Mutex
	exists, trusts bool
}

func (f *fakeTrust) AgencyTrustsService(_ context.Context, account, name, classic string, principals ...string) (bool, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if account != acctID || name != "rms_tracker_agency" || classic != "op_svc_rms" || len(principals) == 0 {
		return false, false
	}
	return f.exists, f.trusts
}

func (f *fakeTrust) set(exists, trusts bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exists, f.trusts = exists, trusts
}

type fakeSink struct {
	mu     sync.Mutex
	events []audit.Event
}

func (s *fakeSink) Record(_ context.Context, e audit.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, e)
	return nil
}
func (s *fakeSink) Failed() bool { return false }

func (s *fakeSink) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.events)
}

type deliveryEnv struct {
	*env
	pub   *fakePublisher
	trust *fakeTrust
	sink  *fakeSink
}

var deliveryNow = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

func newDeliveryEnv(t *testing.T) *deliveryEnv {
	t.Helper()
	d := &deliveryEnv{pub: &fakePublisher{}, trust: &fakeTrust{exists: true, trusts: true}, sink: &fakeSink{}}
	d.env = newEnvWith(t, func(deps *Deps) {
		deps.Publisher, deps.Trust, deps.Audit = d.pub, d.trust, d.sink
		deps.Now = func() time.Time { return deliveryNow }
	})
	return d
}

func detail(t *testing.T, m published) map[string]any {
	t.Helper()
	d, ok := m.body["detail"].(map[string]any)
	if !ok {
		t.Fatalf("no detail: %v", m.body)
	}
	return d
}

// TestDeliveryResourceChanged: create, update and delete of a VPC each
// reach the topic as Huawei's ResourceChanged [user-rms_06_0301], in order.
func TestDeliveryResourceChanged(t *testing.T) {
	e := newDeliveryEnv(t)
	e.enable(t)
	e.vpc.set(vpcRes("web", nil))
	e.capture(t)
	e.vpc.set(vpcRes("web", map[string]string{"env": "staging"}))
	e.capture(t)
	e.vpc.set()
	e.capture(t)

	msgs := e.pub.take()
	if len(msgs) != 3 {
		t.Fatalf("got %d messages, want 3: %+v", len(msgs), msgs)
	}
	for i, want := range []string{"CREATE", "UPDATE", "DELETE"} {
		m := msgs[i]
		if m.subject != "ResourceChanged" || m.urn != topicURN || m.region != testRegion || m.project != testProject {
			t.Fatalf("message %d: %+v", i, m)
		}
		if m.body["notification_type"] != "ResourceChanged" || m.body["domain_id"] != acctID ||
			m.body["notification_creation_time"] != "2026-12-19T12:00:00.000Z" {
			t.Fatalf("message %d envelope: %v", i, m.body)
		}
		d := detail(t, m)
		if d["event_type"] != want || d["resource_id"] != "vpc-1" || d["resource_type"] != "vpc.vpcs" {
			t.Fatalf("message %d detail: %v", i, d)
		}
		res := d["resource"].(map[string]any)
		for _, k := range []string{"id", "name", "provider", "type", "region_id", "project_id", "checksum", "tags", "properties"} {
			if _, ok := res[k]; !ok {
				t.Fatalf("message %d: resource has no %q: %v", i, k, res)
			}
		}
		if res["provider"] != "vpc" || res["type"] != "vpcs" {
			t.Fatalf("message %d resource: %v", i, res)
		}
	}
	if tags := detail(t, msgs[1])["resource"].(map[string]any)["tags"].(map[string]any); tags["env"] != "staging" {
		t.Fatalf("update tags: %v", tags)
	}
}

// TestDeliveryRelationChanged: an EIP joining a VPC adds a
// ResourceRelationChanged message [user-rms_06_0302].
func TestDeliveryRelationChanged(t *testing.T) {
	e := newDeliveryEnv(t)
	e.enable(t)
	e.vpc.set(vpcRes("web", nil), eipRes())
	e.capture(t)
	var rel []published
	for _, m := range e.pub.take() {
		if m.subject == "ResourceRelationChanged" {
			rel = append(rel, m)
		}
	}
	if len(rel) == 0 {
		t.Fatal("no ResourceRelationChanged message")
	}
	for _, m := range rel {
		// Each side's message names the other side.
		d := detail(t, m)
		other := map[string]string{"eip-1": "vpc-1", "vpc-1": "eip-1"}
		if d["event_type"] != "CHANGE" || d["from_resource_id"] != other[d["resource_id"].(string)] || d["relation_type"] == "" {
			t.Fatalf("relation detail: %v", d)
		}
	}
}

// TestDeliveryStartsFromNow: history recorded before SMN was configured
// is not sent; history recorded while SMN was off is not sent either.
func TestDeliveryStartsFromNow(t *testing.T) {
	e := newDeliveryEnv(t)
	noSMN := strings.Replace(trackerBodyJSON, `"smn": {"region_id": "`+testRegion+`", "project_id": "`+testProject+`", "topic_urn": "`+topicURN+`"},`, "", 1)
	if code, body := e.do(t, http.MethodPut, base+acctID+"/tracker-config", noSMN); code != http.StatusOK {
		t.Fatalf("PUT without SMN: %d %s", code, body)
	}
	e.vpc.set(vpcRes("web", nil))
	e.capture(t)
	if got := e.pub.take(); len(got) != 0 {
		t.Fatalf("delivered without an SMN channel: %+v", got)
	}
	e.enable(t)
	e.capture(t)
	if got := e.pub.take(); len(got) != 0 {
		t.Fatalf("enabling SMN replayed the past: %+v", got)
	}
	e.vpc.set(vpcRes("web-2", nil))
	e.capture(t)
	if got := e.pub.take(); len(got) != 1 || detail(t, got[0])["event_type"] != "UPDATE" {
		t.Fatalf("after enabling: %+v", got)
	}
}

// TestDeliveryNotReplayedAfterSMNWasOff: changes made while the tracker
// had no SMN channel are not sent when it gets one again.
func TestDeliveryNotReplayedAfterSMNWasOff(t *testing.T) {
	e := newDeliveryEnv(t)
	e.enable(t)
	e.vpc.set(vpcRes("web", nil))
	e.capture(t)
	e.pub.take()
	noSMN := strings.Replace(trackerBodyJSON, `"smn": {"region_id": "`+testRegion+`", "project_id": "`+testProject+`", "topic_urn": "`+topicURN+`"},`, "", 1)
	if code, body := e.do(t, http.MethodPut, base+acctID+"/tracker-config", noSMN); code != http.StatusOK {
		t.Fatalf("PUT without SMN: %d %s", code, body)
	}
	e.vpc.set(vpcRes("web-off", nil))
	e.capture(t)
	e.enable(t)
	e.capture(t)
	if got := e.pub.take(); len(got) != 0 {
		t.Fatalf("replayed changes made while SMN was off: %+v", got)
	}
}

// TestDeliveryAtLeastOnce: a failing publish keeps the cursor, and the
// next capture sends the same change again, then moves on.
func TestDeliveryAtLeastOnce(t *testing.T) {
	e := newDeliveryEnv(t)
	e.enable(t)
	e.pub.fail = errors.New("smn down")
	e.vpc.set(vpcRes("web", nil))
	e.capture(t)
	e.pub.fail = nil
	e.capture(t)
	msgs := e.pub.take()
	if len(msgs) != 1 || detail(t, msgs[0])["event_type"] != "CREATE" {
		t.Fatalf("after recovery: %+v", msgs)
	}
	e.capture(t)
	if got := e.pub.take(); len(got) != 0 {
		t.Fatalf("delivered twice after success: %+v", got)
	}
}

// TestDeliveryRefused: an agency that is gone or not delegated to Config,
// or a topic gone from the account, stops delivery, audits it, and keeps
// the changes for when it is fixed (B1.3).
func TestDeliveryRefused(t *testing.T) {
	for _, tc := range []struct {
		name    string
		breakIt func(e *deliveryEnv)
		fix     func(e *deliveryEnv)
		want    string
	}{
		{"agency deleted", func(e *deliveryEnv) { e.trust.set(false, false) }, func(e *deliveryEnv) { e.trust.set(true, true) }, "does not exist"},
		{"agency not for Config", func(e *deliveryEnv) { e.trust.set(true, false) }, func(e *deliveryEnv) { e.trust.set(true, true) }, "not delegated"},
		{"topic deleted", func(e *deliveryEnv) { delete(e.svc.Topics.(fakeTopics), topicURN) },
			func(e *deliveryEnv) { e.svc.Topics.(fakeTopics)[topicURN] = [2]string{testRegion, testProject} }, "does not exist in a project"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newDeliveryEnv(t)
			e.enable(t)
			tc.breakIt(e)
			e.vpc.set(vpcRes("web", nil))
			e.capture(t)
			if got := e.pub.take(); len(got) != 0 {
				t.Fatalf("delivered while refused: %+v", got)
			}
			if e.sink.count() == 0 {
				t.Fatal("refusal not audited")
			}
			ev := e.sink.events[0]
			if ev.Op.Operation != "rms.notification.deliver" || ev.Decision.Outcome != audit.OutcomeRefused || !strings.Contains(ev.Decision.Detail, tc.want) {
				t.Fatalf("audit event: %+v", ev)
			}
			var h struct {
				Items []any `json:"items"`
			}
			e.get(t, "/resources/vpc-1/history", &h)
			if len(h.Items) == 0 {
				t.Fatal("recording stopped while delivery was refused")
			}
			tc.fix(e)
			e.capture(t)
			if got := e.pub.take(); len(got) != 1 {
				t.Fatalf("after the fix: %d messages, want the held change", len(got))
			}
		})
	}
}

// TestDeliveryProperties: properties appear as an object even when a
// type reports none, as Huawei's model has them.
func TestDeliveryProperties(t *testing.T) {
	e := newDeliveryEnv(t)
	e.enable(t)
	r := vpcRes("web", nil)
	r.State = inventory.Succeeded
	e.vpc.set(r)
	e.capture(t)
	msgs := e.pub.take()
	if len(msgs) != 1 {
		t.Fatalf("messages: %+v", msgs)
	}
	if _, ok := detail(t, msgs[0])["resource"].(map[string]any)["properties"].(map[string]any); !ok {
		t.Fatalf("properties is not an object: %v", msgs[0].body)
	}
}

// TestDeliveryConcurrentCapturesOnce: captures and tracker PUTs that
// overlap deliver each change exactly once, never moving the cursor back
// (C-042-1).
func TestDeliveryConcurrentCapturesOnce(t *testing.T) {
	e := newDeliveryEnv(t)
	e.enable(t)
	const rounds = 20
	var wg sync.WaitGroup
	for i := range rounds {
		e.vpc.set(vpcRes("web-"+string(rune('a'+i)), nil))
		wg.Add(3)
		go func() { defer wg.Done(); e.capture(t) }()
		go func() { defer wg.Done(); e.capture(t) }()
		go func() { defer wg.Done(); e.enable(t) }() // same target: no reset
		wg.Wait()
	}
	e.capture(t)
	seen := map[string]int{}
	for _, m := range e.pub.take() {
		d := detail(t, m)
		key := d["event_type"].(string) + "/" + d["resource"].(map[string]any)["name"].(string)
		seen[key]++
	}
	for k, n := range seen {
		if n != 1 {
			t.Errorf("%s delivered %d times", k, n)
		}
	}
	if len(seen) != rounds {
		t.Errorf("delivered %d distinct changes, want %d: %v", len(seen), rounds, seen)
	}
}
