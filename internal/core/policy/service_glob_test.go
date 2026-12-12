package policy

import (
	"errors"
	"testing"
)

// Huawei does not support wildcards in a resource URN's service segment
// (usermanual-iam5 iam_01_1289, "Resource"): such a pattern matches
// nothing, new documents with one are refused, and stored ones still
// load (#234).

const acct = "0123456789abcdef0123456789abcdef"

func TestServiceWildcardMatchesNothing(t *testing.T) {
	t.Parallel()
	vpc := "vpc:cn-north-4:" + acct + ":vpc:v1"
	req := Request{Action: "vpc:vpcs:delete", Resources: []string{vpc}}
	for _, res := range []string{`*:*:` + acct + `:vpc:*`, `v?c:*:*:vpc:*`, `*pc:*:*:*:*`} {
		allow := `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["vpc:*:*"],"Resource":["` + res + `"]}]}`
		if d := Evaluate(req, sources(t, allow)); d.Allowed {
			t.Errorf("Allow on %s allowed", res)
		}
		classic := `{"Version":"1.1","Statement":[{"Effect":"Allow","Action":["vpc:*:*"],"Resource":["` + res + `"]}]}`
		if d := Evaluate(req, sources(t, classic)); d.Allowed {
			t.Errorf("classic Allow on %s allowed", res)
		}
		deny := `{"Version":"5.0","Statement":[{"Effect":"Deny","Action":["vpc:*:*"],"Resource":["` + res + `"]},{"Effect":"Allow","Action":["vpc:*:*"]}]}`
		if d := Evaluate(req, sources(t, deny)); !d.Allowed {
			t.Errorf("Deny on %s applied: %+v", res, d)
		}
	}
	// The service segment is still matched without regard to case.
	ok := `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["vpc:*:*"],"Resource":["VPC:*:*:vpc:*"]}]}`
	if d := Evaluate(req, sources(t, ok)); !d.Allowed {
		t.Errorf("Allow on VPC:*:*:vpc:* denied: %+v", d)
	}
}

func TestServiceWildcardInNotResource(t *testing.T) {
	t.Parallel()
	req := Request{Action: "vpc:vpcs:delete", Resources: []string{"vpc:cn-north-4:" + acct + ":vpc:v1"}}
	// A pattern that matches nothing must not make an Allow's
	// NotResource cover everything; a Deny's still applies.
	allow := `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["vpc:*:*"],"NotResource":["*:*:*:vpc:*"]}]}`
	if d := Evaluate(req, sources(t, allow)); d.Allowed {
		t.Error("Allow with NotResource on an unsupported pattern allowed")
	}
	deny := `{"Version":"5.0","Statement":[{"Effect":"Deny","Action":["vpc:*:*"],"NotResource":["*:*:*:vpc:*"]},{"Effect":"Allow","Action":["vpc:*:*"]}]}`
	if d := Evaluate(req, sources(t, deny)); d.Allowed || !d.Explicit {
		t.Errorf("Deny with NotResource on an unsupported pattern: %+v", d)
	}
}

func TestParseNewRefusesServiceWildcard(t *testing.T) {
	t.Parallel()
	for _, doc := range []string{
		`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["vpc:*:*"],"Resource":["*:*:*:vpc:*"]}]}`,
		`{"Version":"1.1","Statement":[{"Effect":"Allow","Action":["vpc:*:*"],"Resource":["obs:*:*:bucket:*","v?c:*:*:vpc:*"]}]}`,
	} {
		if _, err := Parse([]byte(doc)); err != nil {
			t.Errorf("Parse refused a document stored ones may hold: %v", err)
		}
		_, err := ParseNew([]byte(doc))
		var pe *Error
		if !errors.As(err, &pe) || pe.Kind != ErrResource || pe.Item == "" {
			t.Errorf("ParseNew(%s) = %v, want ErrResource naming the resource", doc, err)
		}
	}
	for _, doc := range []string{
		`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["*:*:*"],"Resource":["*"]}]}`,
		`{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["vpc:*:*"],"Resource":["vpc:*:*:vpc:*"]}]}`,
		`{"Version":"1.1","Statement":[{"Effect":"Allow","Action":["iam:tokens:assume"],"Resource":{"uri":["/iam/agencies/*"]}}]}`,
	} {
		if _, err := ParseNew([]byte(doc)); err != nil {
			t.Errorf("ParseNew(%s): %v", doc, err)
		}
	}
}
