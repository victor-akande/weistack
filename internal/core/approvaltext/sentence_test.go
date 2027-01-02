package approvaltext

import (
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/approval"
)

func TestWants(t *testing.T) {
	t.Parallel()
	const db, disk, port = "rds:instance:deleteInstance", "evs:volumes:delete", "vpc:securityGroupRules:create"
	for want, ts := range map[string][]approval.Target{
		"delete the database orders-db": {{Action: db, Name: "orders-db", ID: "1"}},
		"delete the database 1":         {{Action: db, ID: "1"}},
		"delete a resource: database":   {{Action: db}},
		"delete 2 databases":            {{Action: db, Name: "a"}, {Action: db, Name: "b"}},
		"delete 2 agencies":             {{Action: "iam:agencies:delete", Name: "a"}, {Action: "iam:agencies:delete", Name: "b"}},
		"delete 2 resources":            {{Action: db, Name: "a"}, {Action: disk, Name: "b"}},
		"do " + port + " on web-sg":     {{Action: port, Name: "web-sg"}},
		"do " + db + ", " + port:        {{Action: db, Name: "a"}, {Action: port, Name: "b"}},
		"make a call":                   {{Action: db, Name: "a", Refused: true}},
		// What goes with it, and what policy refuses, is not what it asks.
		"delete the database b":        {{Action: db, Name: "a", Refused: true}, {Action: db, Name: "b"}, {Action: disk, Name: "c", For: db}},
		`delete the database x\u202ey`: {{Action: db, Name: "x\u202ey"}},
	} {
		if got := Wants(ts); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

// TestDeletesAreDeletions: only a real action that deletes the resource
// itself is called one.
func TestDeletesAreDeletions(t *testing.T) {
	t.Parallel()
	for a, noun := range deletes {
		if _, ok := actions.Lookup(a); !ok || noun == "" || !strings.Contains(a, ":delete") || strings.Contains(strings.ToLower(a), "tag") {
			t.Errorf("%s: %q", a, noun)
		}
	}
	if Deletes("vpc:vpcs:deleteTags") != "" || OnlyDeletes(nil) || OnlyDeletes([]approval.Target{{Action: "vpc:vpcs:deleteTags"}}) {
		t.Error("something else is called a deletion")
	}
}
