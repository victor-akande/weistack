package vpc

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"testing"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/quota"
	"github.com/victor-akande/weistack/internal/core/store"
)

// auditSink keeps the server's audit events.
type auditSink struct {
	mu     sync.Mutex
	events []audit.Event
}

func (s *auditSink) Failed() bool { return false }

func (s *auditSink) Record(_ context.Context, e audit.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, e)
	return nil
}

func TestQuotaRefusalIsAudited(t *testing.T) {
	t.Parallel()
	limit := 1
	sink := &auditSink{}
	e := newAuditedEnv(t, store.NewMemory(), quota.For(map[quota.Key]int{quota.VPCVPC: limit}), sink)
	for i := range limit {
		e.mustCreateVPC(t, fmt.Sprintf("v%d", i+1), fmt.Sprintf("10.%d.0.0/16", i))
	}
	status, out := e.call(t, http.MethodPost, "/vpcs", fmt.Sprintf(`{"vpc": {"name": "v-extra", "cidr": "10.%d.0.0/16"}}`, limit))
	if status != http.StatusConflict {
		t.Fatalf("over the quota = %d %s", status, out)
	}

	sink.mu.Lock()
	defer sink.mu.Unlock()
	ev := sink.events[len(sink.events)-1]
	want := audit.Decision{Outcome: audit.OutcomeRefused, By: audit.ByQuota, Detail: string(quota.VPCVPC)}
	if ev.Decision != want || ev.Result.Code != "VPC.0114" || ev.Op.Service != "VPC" || ev.Op.Operation != "CreateVpc" {
		t.Errorf("event = %+v %+v %+v, want decision %+v", ev.Decision, ev.Result, ev.Op, want)
	}
	if first := sink.events[0]; first.Decision.Outcome != audit.OutcomeNotChecked || first.Decision.By != "" {
		t.Errorf("a create within the quota = %+v", first.Decision)
	}
}
