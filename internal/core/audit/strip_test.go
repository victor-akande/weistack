package audit

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestStripHidesGlobalNamesAtAnyDepth(t *testing.T) {
	t.Parallel()
	in := `{"user":{"name":"alice","Password":"p1","nested":[{"ADMINPASS":"p2"},{"x":{"secret_string":"p3"}}]},` +
		`"private_key":{"pem":"p4"},"materials":["p5","p6"],"count":12345678901234567890.5000,"plain":"keep"}`
	got, ok := Strip([]byte(in), SideRequest, nil)
	if !ok {
		t.Fatal("Strip refused valid JSON")
	}
	want := `{"count":12345678901234567890.5000,"materials":"` + HiddenValue + `","plain":"keep","private_key":"` + HiddenValue +
		`","user":{"Password":"` + HiddenValue + `","name":"alice","nested":[{"ADMINPASS":"` + HiddenValue + `"},{"x":{"secret_string":"` + HiddenValue + `"}}]}}`
	if got != want {
		t.Fatalf("Strip =\n%s\nwant\n%s", got, want)
	}
}

func TestStripEveryGlobalName(t *testing.T) {
	t.Parallel()
	for _, name := range SecretNames() {
		for _, variant := range []string{name, strings.ToUpper(name)} {
			in := `{"` + variant + `":"canary","list":[{"` + variant + `":{"deep":"canary"}}]}`
			got, ok := Strip([]byte(in), SideResponse, nil)
			if !ok || strings.Contains(got, "canary") {
				t.Errorf("%s: Strip = %s, %v", variant, got, ok)
			}
		}
	}
	if IsSecretName("message") {
		t.Error(`"message" must not be global: it is secret only in KMS sign and MAC`)
	}
}

func TestStripPaths(t *testing.T) {
	t.Parallel()
	paths := []string{
		"request.server.metadata.admin_note",
		"request.message",
		"response.keypairs[].keypair.fingerprint",
		"response.grid[][].cell",
		"response.whole",
	}
	cases := []struct {
		name, side, in, want string
	}{
		{"request path", SideRequest,
			`{"server":{"metadata":{"admin_note":"x","other":"y"}},"message":"m"}`,
			`{"message":"` + HiddenValue + `","server":{"metadata":{"admin_note":"` + HiddenValue + `","other":"y"}}}`},
		{"paths are for their side only", SideResponse,
			`{"message":"m"}`, `{"message":"m"}`},
		{"arrays", SideResponse,
			`{"keypairs":[{"keypair":{"fingerprint":"f","name":"n"}},{"keypair":{"Fingerprint":"g"}}]}`,
			`{"keypairs":[{"keypair":{"fingerprint":"` + HiddenValue + `","name":"n"}},{"keypair":{"Fingerprint":"` + HiddenValue + `"}}]}`},
		{"nested arrays", SideResponse,
			`{"grid":[[{"cell":1}],[{"cell":2,"k":3}]]}`,
			`{"grid":[[{"cell":"` + HiddenValue + `"}],[{"cell":"` + HiddenValue + `","k":3}]]}`},
		{"top-level array", SideResponse,
			`[{"keypairs":[{"keypair":{"fingerprint":"f"}}]},{"password":"p"}]`,
			`[{"keypairs":[{"keypair":{"fingerprint":"` + HiddenValue + `"}}]},{"password":"` + HiddenValue + `"}]`},
		{"objects replaced whole", SideResponse,
			`{"whole":{"a":[1,2]}}`, `{"whole":"` + HiddenValue + `"}`},
		{"scalars untouched", SideRequest, `"password"`, `"password"`},
		{"no HTML escaping", SideRequest, `{"a":"<b>&"}`, `{"a":"<b>&"}`},
	}
	for _, c := range cases {
		got, ok := Strip([]byte(c.in), c.side, paths)
		if !ok || got != c.want {
			t.Errorf("%s: Strip = %s, %v; want %s", c.name, got, ok, c.want)
		}
	}
}

func TestStripRefusesWhatItCannotStrip(t *testing.T) {
	t.Parallel()
	for _, in := range []string{
		``, `{`, `{"password":"x"`, `{"a":1}{"password":"x"}`, `{"a":1} trailing`, `not json`, `<xml/>`,
	} {
		if got, ok := Strip([]byte(in), SideRequest, nil); ok {
			t.Errorf("Strip(%q) = %q, want refused", in, got)
		}
	}
	big := `{"a":"` + strings.Repeat("x", MaxBodyBytes) + `"}`
	if _, ok := Strip([]byte(big), SideRequest, nil); ok {
		t.Error("Strip kept a body over MaxBodyBytes")
	}
	// Whitespace around one value is not trailing data.
	if got, ok := Strip([]byte(" {\"a\": 1}\n\n"), SideRequest, nil); !ok || got != `{"a":1}` {
		t.Errorf("Strip with whitespace = %q, %v", got, ok)
	}
}

func BenchmarkStrip(b *testing.B) {
	body := []byte(wrap("benchmark-canary"))
	paths := []string{"request.message", "request.list[].token"}
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	for b.Loop() {
		if _, ok := Strip(body, SideRequest, paths); !ok {
			b.Fatal("refused")
		}
	}
}

// FuzzStrip: whatever the input, every value under a secret name or
// path comes out as HiddenValue, so no secret string survives, and what
// Strip keeps is valid JSON.
func FuzzStrip(f *testing.F) {
	f.Add(`{"password":"hunter2-canary","a":[{"Secret":"s3cr3t-canary"}]}`, "payload-canary")
	f.Add(`[{"user":{"admin_pass":{"x":"y-canary"}}},1,"z",null]`, "deep-canary")
	f.Add(`{"message":"m-canary","n":1e400,"list":[{"Token":["t"]}]}`, "sign-canary")
	f.Fuzz(func(t *testing.T, doc, secret string) {
		paths := []string{"request.message", "request.list[].token"}
		for _, in := range []string{doc, wrap(secret)} {
			got, ok := Strip([]byte(in), SideRequest, paths)
			if !ok {
				continue
			}
			dec := json.NewDecoder(strings.NewReader(got))
			dec.UseNumber()
			var v any
			if err := dec.Decode(&v); err != nil {
				t.Fatalf("Strip(%q) = %q, not valid JSON: %v", in, got, err)
			}
			if leak, found := unhidden(v, []string{SideRequest}, paths); found {
				t.Fatalf("Strip(%q) = %q keeps %s", in, got, leak)
			}
		}
	})
}

// wrap puts s under every secret name, at the top level, in an object
// and in an array, and under each path FuzzStrip uses.
func wrap(s string) string {
	q, _ := json.Marshal(s)
	var b strings.Builder
	b.WriteString(`{"message":` + string(q) + `,"list":[{"token":` + string(q) + `}]`)
	for _, n := range secretNames {
		b.WriteString(`,"` + n + `":` + string(q) + `,"o_` + n + `":{"` + strings.ToUpper(n) + `":` + string(q) + `}`)
		b.WriteString(`,"a_` + n + `":[{"` + n + `":[` + string(q) + `]}]`)
	}
	b.WriteString("}")
	return b.String()
}

// unhidden finds, independently of Strip, a value under a secret name
// or path that is not HiddenValue.
func unhidden(v any, path []string, paths []string) (string, bool) {
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			if leak, ok := unhidden(e, path, paths); ok {
				return leak, true
			}
		}
	case map[string]any:
		for k, e := range x {
			p := append(append([]string(nil), path...), strings.ToLower(k))
			if IsSecretName(k) || onPath(p, paths) {
				if e != HiddenValue {
					return strings.Join(p, ".") + " = " + fmt.Sprint(e), true
				}
				continue
			}
			if leak, ok := unhidden(e, p, paths); ok {
				return leak, true
			}
		}
	}
	return "", false
}

func onPath(p []string, paths []string) bool {
	joined := strings.Join(p, ".")
	for _, s := range paths {
		if strings.ToLower(strings.ReplaceAll(s, "[]", "")) == joined {
			return true
		}
	}
	return false
}

// encoding/json fills a field from every spelling of its name that differs
// only by Unicode's simple case folding, so each of them is hidden.
func TestStripHidesEverySpellingThatDecodes(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"adminPass", "ADMINPASS", "adminPaſs", "adminpaſſ"} {
		var v struct {
			AdminPass string `json:"adminPass"`
		}
		if err := json.Unmarshal([]byte(`{"`+name+`":"hunter2"}`), &v); err != nil || v.AdminPass != "hunter2" {
			t.Fatalf("%s does not decode: %v", name, err)
		}
		if out, ok := Strip([]byte(`{"s":{"`+name+`":"hunter2"}}`), SideRequest, nil); !ok || strings.Contains(out, "hunter2") {
			t.Errorf("%s: %s", name, out)
		}
	}
	for _, name := range []string{"message_key", "meſſage_\u212aey"} {
		if out, ok := Strip([]byte(`{"a":{"`+name+`":"hunter2"}}`), SideRequest, []string{"request.a.message_key"}); !ok || strings.Contains(out, "hunter2") {
			t.Errorf("by its path, %s: %s", name, out)
		}
	}
}

// A handler can take either of two fields of one name, or both, so each
// is kept, and each is hidden by the name that was sent.
func TestStripKeepsRepeatedKeys(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ in, want string }{
		{`{"p":"real","p":null}`, `{"p":"real","p (repeated 2)":null}`},
		{`{"u":{"email":"a"},"u":{},"u":1}`, `{"u":{"email":"a"},"u (repeated 2)":{},"u (repeated 3)":1}`},
		{`[{"a":{"b":1,"b":2}}]`, `[{"a":{"b":1,"b (repeated 2)":2}}]`},
		{`{"b (repeated 2)":0,"b":1,"b":2}`, `{"b":1,"b (repeated 2) (as sent)":0,"b (repeated 2)":2}`},
		{`{"b":1,"b":2,"b (repeated 2)":0}`, `{"b":1,"b (repeated 2)":2,"b (repeated 2) (as sent)":0}`},
		{`{"b":1,"b (Repeated 2) ":2,"b (as sent)":3}`, `{"b":1,"b (Repeated 2)  (as sent)":2,"b (as sent) (as sent)":3}`},
		{`{"email":1,"EMAIL":2}`, `{"email":1,"EMAIL (repeated 2)":2}`},
		{`{"EMAIL":2,"email":1}`, `{"EMAIL":2,"email (repeated 2)":1}`},
		{`{"password":"x","password":{"k":"x"}}`, `{"password":"` + HiddenValue + `","password (repeated 2)":"` + HiddenValue + `"}`},
		{`{"msg":{"key":"x"},"msg":{"key":["x"],"key":"x"}}`, `{"msg":{"key":"` + HiddenValue + `"},"msg (repeated 2)":{"key":"` + HiddenValue + `","key (repeated 2)":"` + HiddenValue + `"}}`},
	} {
		got, ok := Strip([]byte(c.in), SideRequest, []string{"request.msg.key"})
		var a, b any
		if !ok || json.Unmarshal([]byte(got), &a) != nil || json.Unmarshal([]byte(c.want), &b) != nil || !reflect.DeepEqual(a, b) {
			t.Errorf("Strip(%s) = %s, %v; want %s", c.in, got, ok, c.want)
		}
	}
}

func BenchmarkStripRepeatedKey(b *testing.B) {
	body := []byte(`{"":0` + strings.Repeat(`,"":0`, (MaxBodyBytes-8)/5) + `}`)
	b.ReportAllocs()
	for b.Loop() {
		if _, ok := Strip(body, SideRequest, nil); !ok {
			b.Fatal("not stripped")
		}
	}
}
