package policy

import (
	"fmt"
	"sort"
	"testing"
)

// realIDs are IDs a default key could be given when it is made.
var realIDs = []string{
	"94257794-d7aa-462c-9eaa-9f32c05b9966",
	"a0000000-0000-4000-8000-00000000000a",
	"0d0466b0-0000-4000-8000-0123456789ab",
}

// keyConditions is every string operator, qualified, with IfExists and
// plain, over values that name a key, a pattern, or a part of an ID.
func keyConditions() []string {
	var names []string
	for name, op := range operators {
		if op.kind == opString {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	var out []string
	for _, name := range names {
		for _, qual := range []string{"", "ForAllValues:", "ForAnyValue:"} {
			for _, suffix := range []string{"", "IfExists"} {
				for _, vals := range []string{
					`"11111111-1111-4111-8111-111111111111"`, `"*"`, `"?"`, `"?*"`, `"**"`, `"*-*"`, `"a*"`, `"*a"`,
					`"????????-????-????-????-????????????"`, `"a"`, `"9"`, `"-"`, `""`, `"new"`,
					`"11111111-1111-4111-8111-111111111111","a*"`,
					`"${evs:KmsKeyId}"`, `"${evs:KmsKeyId, 'x'}"`,
				} {
					out = append(out, fmt.Sprintf(`{%q:{"evs:KmsKeyId":[%s]}}`, qual+name+suffix, vals))
				}
			}
		}
	}
	return out
}

// widened returns the policies that let a request through with the key
// presented as unknown (nil: absent), although they would refuse it for
// some real ID, and the number of policies compared. others are further
// values of the key.
func widened(t *testing.T, unknown []string, others ...string) (bad []string, n int) {
	t.Helper()
	allowed := func(srcs []Source, key []string) bool {
		req := Request{Action: "evs:volumes:create", Resources: []string{"evs:r:a:volume:*"}, Keys: map[string][]string{}}
		if vals := append(append([]string{}, others...), key...); len(vals) > 0 {
			req.Keys[EVSKmsKeyIDKey] = vals
		}
		return Evaluate(req, srcs).Allowed
	}
	const all = `{"Effect":"Allow","Action":["evs:*:*"]},`
	var stmts []string
	for _, c := range keyConditions() {
		stmts = append(stmts,
			`{"Effect":"Allow","Action":["evs:volumes:create"],"Condition":`+c+`}`,
			all+`{"Effect":"Deny","Action":["evs:volumes:create"],"Condition":`+c+`}`)
	}
	for _, r := range []string{`"Resource"`, `"NotResource"`} {
		stmts = append(stmts,
			`{"Effect":"Allow","Action":["evs:volumes:create"],`+r+`:["evs:*:*:volume:${evs:KmsKeyId}"]}`,
			all+`{"Effect":"Deny","Action":["evs:volumes:create"],`+r+`:["evs:*:*:volume:${evs:KmsKeyId}"]}`)
	}
	for _, s := range stmts {
		p, err := Parse([]byte(v5(s)))
		if err != nil {
			t.Fatalf("parse %s: %v", s, err)
		}
		srcs := []Source{{Name: "p", Policy: p}}
		n++
		if !allowed(srcs, unknown) {
			continue
		}
		for _, id := range realIDs {
			if !allowed(srcs, []string{id}) {
				bad = append(bad, s)
				break
			}
		}
	}
	return bad, n
}

// A default key that does not exist yet has no ID to compare (#195). No
// policy may let its request through that would refuse it for an ID the
// key could be given, whatever the operator, qualifier and effect.
func TestUnknownKeyIDFailsClosed(t *testing.T) {
	t.Parallel()
	const named = "11111111-1111-4111-8111-111111111111"
	for _, others := range [][]string{nil, {named}} {
		bad, n := widened(t, []string{UnknownValue}, others...)
		for _, s := range bad {
			t.Errorf("beside %v, passes for an unknown ID but not for a real one: %s", others, s)
		}
		t.Logf("%d policies compared beside %v", n, others)
	}
	// Why UnknownValue exists: a placeholder and an absent key both widen.
	for name, v := range map[string][]string{"*": {"*"}, "absent": nil} {
		bad, _ := widened(t, v)
		if len(bad) == 0 {
			t.Errorf("%s fails closed as well, so UnknownValue is not needed", name)
		}
		t.Logf("%s: %d policies pass that would refuse a real ID, such as %s", name, len(bad), bad[0])
	}
}

// An unknown ID is still decided where the answer is certain.
func TestUnknownKeyIDCertainAnswers(t *testing.T) {
	t.Parallel()
	const named = `"11111111-1111-4111-8111-111111111111"`
	for _, c := range []struct {
		cond        string
		allow, deny bool // the condition holds in an Allow, in a Deny
	}{
		{`{"StringEquals":{"evs:KmsKeyId":[` + named + `]}}`, false, false},
		{`{"StringNotEquals":{"evs:KmsKeyId":[` + named + `]}}`, true, true},
		{`{"StringMatch":{"evs:KmsKeyId":["*"]}}`, true, true},
		{`{"StringNotMatch":{"evs:KmsKeyId":["*"]}}`, false, false},
		{`{"Null":{"evs:KmsKeyId":["false"]}}`, true, true},
		{`{"StringMatch":{"evs:KmsKeyId":["a*"]}}`, false, true},
		{`{"StringNotMatch":{"evs:KmsKeyId":["a*"]}}`, false, true},
		{`{"StringStartWith":{"evs:KmsKeyId":["a"]}}`, false, true},
	} {
		req := Request{Action: "evs:volumes:create", Keys: map[string][]string{EVSKmsKeyIDKey: {UnknownValue}}}
		if got := Evaluate(req, sources(t, v5(`{"Effect":"Allow","Action":["evs:*:*"],"Condition":`+c.cond+`}`))).Allowed; got != c.allow {
			t.Errorf("Allow %s holds = %v, want %v", c.cond, got, c.allow)
		}
		if got := Evaluate(req, sources(t, v5(`{"Effect":"Deny","Action":["evs:*:*"],"Condition":`+c.cond+`}`))).Explicit; got != c.deny {
			t.Errorf("Deny %s holds = %v, want %v", c.cond, got, c.deny)
		}
	}
}
