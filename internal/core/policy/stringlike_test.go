package policy

import "testing"

// StringLike and StringNotLike are documented as case-insensitive
// substring tests without wildcards (usermanual-iam5 iam_01_1289,
// Table 1 String operators), not as StringMatch (#235).
func TestStringLikeIsCaseInsensitiveSubstring(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		op, val, user string
		allowed       bool
	}{
		{"StringLike", "ali", "xALIce", true},
		{"StringLike", "alice", "alice", true},
		{"StringLike", "bob", "alice", false},
		{"StringLike", "a*e", "alice", false}, // * is literal
		{"StringLike", "a*e", "xa*ex", true},
		{"StringLike", "a?c", "abc", false}, // ? is literal
		{"StringNotLike", "adm", "sysADMin", false},
		{"StringNotLike", "adm", "alice", true},
		{"StringNotLike", "a*", "alice", true},
		// StringMatch keeps its case-sensitive wildcards.
		{"StringMatch", "a*e", "alice", true},
		{"StringMatch", "A*", "alice", false},
		{"StringNotMatch", "a*e", "alice", false},
	} {
		doc := `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["iam:users:listUsersV5"],"Condition":{"` +
			tc.op + `":{"g:UserName":["` + tc.val + `"]}}}]}`
		req := Request{Action: "iam:users:listUsersV5", Keys: map[string][]string{"g:username": {tc.user}}}
		if d := Evaluate(req, sources(t, doc)); d.Allowed != tc.allowed {
			t.Errorf("%s %q vs %q: allowed %v, want %v", tc.op, tc.val, tc.user, d.Allowed, tc.allowed)
		}
	}
	// A negated operator matches an absent key, as documented.
	doc := `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["iam:users:listUsersV5"],"Condition":{"StringNotLike":{"g:UserName":["adm"]}}}]}`
	if d := Evaluate(Request{Action: "iam:users:listUsersV5"}, sources(t, doc)); !d.Allowed {
		t.Error("StringNotLike on an absent key denied")
	}
}
