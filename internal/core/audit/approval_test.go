package audit

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// The approval fields are absent wherever there is none, so that an event
// written before them encodes, hashes and verifies as it was written.
func TestEventsWithoutAnApprovalAreUnchanged(t *testing.T) {
	t.Parallel()
	b, err := json.Marshal(Event{Kind: KindAPI, Decision: Decision{Outcome: OutcomeAllowed, By: ByPolicy}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "approval") {
		t.Errorf("an event without an approval has the field: %s", b)
	}
}

func TestApprovalEventsVerify(t *testing.T) {
	t.Parallel()
	opts := testOptions(t, newClock())
	l := open(t, opts)
	want := System("approval.used", "approval=ap-1")
	want.Approval = &ApprovalInfo{
		ID: "ap-1", State: "used", Digest: "d", Rules: []string{"r"}, Service: "rds", Method: "DELETE", Path: "/p",
		Targets: []ApprovalTarget{{Action: "rds:instance:deleteInstance", URN: "u", ID: "i", Name: "n"}, {For: "a", Of: "u", Effect: "deleted"}},
		Asker:   "ann", AskerSession: "s", AskerKeyID: "K1", RootKeyID: "K", How: "administrator", Reason: "why",
	}
	call := Event{Kind: KindAPI, Decision: Decision{Outcome: OutcomeAllowed, By: ByPolicy, Approval: "ap-1"}}
	for _, e := range []Event{want, call} {
		if err := l.Record(t.Context(), e); err != nil {
			t.Fatal(err)
		}
	}
	used := systemEvents(t, l, "approval.used")
	calls, _, err := l.Query(t.Context(), Filter{Kinds: []string{KindAPI}, Limit: MaxQueryLimit})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	verify(t, opts)
	found := 0
	for _, e := range append(used, calls...) {
		if e.Approval != nil {
			found++
			if !reflect.DeepEqual(e.Approval, want.Approval) {
				t.Errorf("read back %+v, want %+v", e.Approval, want.Approval)
			}
		}
		if e.Decision.Approval == "ap-1" {
			found++
		}
	}
	if found != 2 {
		t.Errorf("%d approvals read back, want 2", found)
	}
}
