package iam

import (
	"slices"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/actions"
	policydoc "github.com/victor-akande/weistack/internal/core/policy"
)

// An agent holds a role's statements as an IAM 5.0 policy, where a
// statement matches an action's 5.0 name only, never its classic alias
// (#176): each role must name every service's actions itself.
func TestRoleDocumentAsAgentsHoldIt(t *testing.T) {
	t.Parallel()
	docs := map[string]*policydoc.Policy{}
	for _, role := range []string{"readonly", "te_admin"} {
		raw, err := RoleDocument(role)
		if err != nil {
			t.Fatal(err)
		}
		p, err := policydoc.Parse([]byte(raw))
		if err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		docs[role] = p
	}
	allows := func(role string, a actions.Action) bool {
		// As a request is evaluated: with its aliases.
		req := policydoc.Request{Action: a.Name, Aliases: a.Aliases}
		return policydoc.Evaluate(req, []policydoc.Source{{Name: role, Policy: docs[role]}}).Allowed
	}
	for _, a := range actions.All() {
		svc, _, _ := strings.Cut(a.Name, ":")
		iam := svc == "iam"
		read := a.Level == actions.List || a.Level == actions.Read
		if got := allows("te_admin", a); got == iam {
			t.Errorf("Tenant Administrator, as 5.0, allows %s = %v", a.Name, got)
		}
		// STS's one action is a write, so Tenant Guest has none.
		if got := allows("readonly", a); got != (!iam && svc != "sts" && read) {
			t.Errorf("Tenant Guest, as 5.0, allows %s (%s) = %v", a.Name, a.Level, got)
		}
	}
}

// Every service with actions but IAM and STS is in tenantServices, so
// that a new service cannot be left out of Tenant Guest.
func TestTenantServicesCoverTheCatalogue(t *testing.T) {
	t.Parallel()
	for _, a := range actions.All() {
		svc, _, _ := strings.Cut(a.Name, ":")
		if svc != "iam" && svc != "sts" && !slices.Contains(tenantServices, svc) {
			t.Errorf("%s: service %q is not in tenantServices", a.Name, svc)
		}
	}
}
