package approval

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strconv"
	"testing"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/policy"
)

// decodesInto reports whether encoding/json puts a value called name into
// a struct field called field. known is false for a name that no struct
// tag can hold.
func decodesInto(t *testing.T, field, name string) (same, known bool) {
	t.Helper()
	typ := reflect.StructOf([]reflect.StructField{{
		Name: "F", Type: reflect.TypeFor[int](), Tag: reflect.StructTag("json:" + strconv.Quote(field+",")),
	}})
	try := func(name string) bool {
		doc, err := json.Marshal(map[string]int{name: 1})
		if err != nil {
			t.Fatal(err)
		}
		v := reflect.New(typ)
		if err := json.Unmarshal(doc, v.Interface()); err != nil {
			t.Fatalf("%s: %v", doc, err)
		}
		return v.Elem().Field(0).Int() == 1
	}
	if field == "" || !try(field) {
		return false, false
	}
	return try(name), true
}

// FuzzDuplicateKeys holds DuplicateKeys against encoding/json: no
// document passes in which two names decode into one field.
func FuzzDuplicateKeys(f *testing.F) {
	for _, s := range [][3]string{
		{`{"a":1}`, "a", "A"}, {`{"a":1}}`, "k", "\u212a"}, {`{}]`, "s", "\u017f"}, {`[1e999,{"b":[{}]}]`, "ab", "a"},
		{`{"a":1} {"a":1}`, "", ""}, {`{"a":{"a":1},"A":[]}`, "\xff", "\ufffd"}, {``, "é", "É"}, {` null `, "ß", "ẞ"},
	} {
		f.Add([]byte(s[0]), s[1], s[2])
	}
	f.Fuzz(func(t *testing.T, doc []byte, a, b string) {
		docDup, ok := DuplicateKeys(doc)
		if ok != json.Valid(doc) {
			t.Fatalf("%q is one document: %v, and encoding/json disagrees", doc, ok)
		}
		names := make([]string, 2)
		for i, s := range []string{a, b} {
			enc, err := json.Marshal(s)
			if err != nil {
				t.Fatal(err)
			}
			names[i] = string(enc)
			if err := json.Unmarshal(enc, &s); err != nil { // as it is read
				t.Fatal(err)
			}
			if i == 0 {
				a = s
			} else {
				b = s
			}
		}
		pair := "{" + names[0] + ":[]," + names[1] + `:{"x":1}}`
		dup, ok := DuplicateKeys([]byte(pair))
		if !ok {
			t.Fatalf("%s is refused", pair)
		}
		if a == b && !dup {
			t.Fatalf("%s repeats a name, unseen", pair)
		}
		if same, known := decodesInto(t, a, b); known && same != dup {
			t.Fatalf("%s: repeated %v, and encoding/json says %v", pair, dup, same)
		}
		// Wherever it stands, and whatever stands beside it.
		if json.Valid(doc) {
			nested := `[{"p":` + string(doc) + `,"q":[0,` + pair + `]}]`
			if got, ok := DuplicateKeys([]byte(nested)); json.Valid([]byte(nested)) && (!ok || got != (dup || docDup)) {
				t.Fatalf("%s: %v %v, want %v", nested, got, ok, dup || docDup)
			}
		}
	})
}

// FuzzParseRules checks that no rules file crashes the parser or the
// matcher, and that what is accepted is accepted again, unchanged.
func FuzzParseRules(f *testing.F) {
	for _, s := range []string{
		`{"version":1,"rules":[]}`,
		`{"version":1,"rules":[{"id":"a","tier":"standard","actions":["rds:*","ecs:cloudServers:delete*"],"resources":["*","rds:*:*:instance:prod-?"],"principals":["agent:*","agency:ops","user:al*"]}]}`,
		`{"version":1,"rules":[{"id":"a","actions":["*"],"resources":null}]}`,
		`{"version":1,"rules":[{"id":"a","tier":"high","actions":["*"]}]}`,
		`{"version":1,"rules":[{"id":"a","actions":["*"]}]}]`,
	} {
		f.Add([]byte(s), "rds:r:acct:instance:prod-1")
	}
	action := actions.MustLookup(delAction)
	session := identity.Principal{Temporary: true, AgencyName: "ops", Via: &identity.Lineage{Links: []identity.Link{{AgencyName: "weistack-agent-dev"}}}}
	f.Fuzz(func(t *testing.T, in []byte, urn string) {
		rs, err := ParseRules(in)
		if err != nil {
			if rs != nil {
				t.Fatal("rules, and an error")
			}
			return
		}
		for _, p := range []identity.Principal{alice, session, {}} {
			if got := rs.Match(p, action, urn); policy.NamesNone(urn) && len(got) < len(rs.Match(p, action, "rds:r:acct:instance:prod-1")) {
				t.Fatalf("%q names no resource, and fewer rules hold", urn)
			}
		}
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(rs); err != nil {
			t.Fatal(err)
		}
		if b.Len() > MaxRulesBytes {
			return // written differently, it can be longer
		}
		again, err := ParseRules(b.Bytes())
		if err != nil || !reflect.DeepEqual(rs, again) {
			t.Fatalf("%s: read again: %+v, %v", b.Bytes(), again, err)
		}
	})
}
