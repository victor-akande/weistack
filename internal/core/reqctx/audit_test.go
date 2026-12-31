package reqctx

import (
	"testing"

	"github.com/victor-akande/weistack/internal/core/audit"
)

func TestDraftActorPrecedence(t *testing.T) {
	t.Parallel()
	var info Info
	info.SetActorIn("acct", audit.Actor{Type: audit.ActorUser, UserName: "claimed"})
	info.SetActorIn("acct2", audit.Actor{Type: audit.ActorUser, UserName: "verified", Verified: true})
	info.SetActorIn("acct3", audit.Actor{Type: audit.ActorUser, UserName: "claimed-later"})
	info.SetActor(audit.Actor{UserName: "claimed-again"})
	d := info.Draft()
	if d.Actor.UserName != "verified" || d.AccountID != "acct2" {
		t.Errorf("actor, account = %+v %q, want the verified one", d.Actor, d.AccountID)
	}
}

func TestDraftDecisionPrecedence(t *testing.T) {
	t.Parallel()
	allowed := audit.Decision{Outcome: audit.OutcomeAllowed, By: audit.ByPolicy}
	denied := audit.Decision{Outcome: audit.OutcomeDenied, By: audit.ByPolicy}
	refused := audit.Decision{Outcome: audit.OutcomeRefused, By: audit.ByQuota}

	var info Info
	info.SetDecision(audit.Decision{Outcome: audit.OutcomeNotChecked, By: audit.ByPublic})
	info.SetDecision(allowed)
	if got := info.Draft().Decision; got != allowed {
		t.Errorf("an allow after not_checked = %+v", got)
	}
	info.SetDecision(denied)
	info.SetDecision(allowed)
	info.SetDecision(refused)
	if got := info.Draft().Decision; got != denied {
		t.Errorf("after a denial = %+v, want the denial", got)
	}
}

func TestDraftActionsAndResource(t *testing.T) {
	t.Parallel()
	var info Info
	for _, a := range []string{"vpc:vpcs:get", "vpc:vpcs:list", "vpc:vpcs:get"} {
		info.AddAction(a)
	}
	info.SetResource("id-1", "name-1")
	info.SetResource("", "name-2")
	d := info.Draft()
	if len(d.Actions) != 2 || d.Actions[0] != "vpc:vpcs:get" || d.Actions[1] != "vpc:vpcs:list" {
		t.Errorf("actions = %v", d.Actions)
	}
	if d.ResourceID != "id-1" || d.ResourceName != "name-2" {
		t.Errorf("resource = %q %q", d.ResourceID, d.ResourceName)
	}
	// The copy is the caller's.
	d.Actions[0] = "changed"
	if info.Draft().Actions[0] != "vpc:vpcs:get" {
		t.Error("Draft shares its actions")
	}
}

// The approval a request used stays beside its decision, whichever is
// recorded first, and a refusal keeps the approval that it names.
func TestDraftKeepsTheApproval(t *testing.T) {
	t.Parallel()
	allowed := audit.Decision{Outcome: audit.OutcomeAllowed, By: audit.ByPolicy}
	want := allowed
	want.Approval = "ap-1"
	var before, after Info
	before.SetApproval("ap-1")
	before.SetDecision(allowed)
	after.SetDecision(allowed)
	after.SetApproval("ap-1")
	after.SetDecision(allowed) // a second check of the same request
	for name, info := range map[string]*Info{"before": &before, "after": &after} {
		if got := info.Draft().Decision; got != want {
			t.Errorf("SetApproval %s SetDecision: %+v, want %+v", name, got, want)
		}
	}
	refused := audit.Decision{Outcome: audit.OutcomeRefused, By: audit.ByApproval, Approval: "ap-2"}
	after.SetDecision(refused)
	if got := after.Draft().Decision; got != refused {
		t.Errorf("a refusal: %+v, want %+v", got, refused)
	}
}
