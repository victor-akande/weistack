package authz

import (
	"context"

	"github.com/victor-akande/weistack/internal/core/approval"
)

// Where is the place that a handler's call acts in, for the function that
// lists what goes along: its account is the one that the gate puts in
// URNs. Without a gate nothing is approved, and it is empty.
func Where(ctx context.Context, region, projectID string) approval.Where {
	w := approval.Where{Region: region, ProjectID: projectID}
	if g := GateFrom(ctx); g != nil {
		w.AccountID = g.account
	}
	return w
}
