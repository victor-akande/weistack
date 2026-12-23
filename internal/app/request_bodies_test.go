package app

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/reqbody"
)

// noBody are the operations that write and take no request body. Any
// other POST, PUT or PATCH route must name the type of its body in its
// service's requestBodies.
var noBody = map[string]bool{
	"iam.AssociateAgencyWithAllProjectsPermission":    true,
	"iam.AssociateAgencyWithDomainPermission":         true,
	"iam.AssociateAgencyWithProjectPermission":        true,
	"iam.AssociateRoleToGroupOnEnterpriseProject":     true,
	"iam.AssociateRoleToUserOnEnterpriseProject":      true,
	"iam.CreateAccessKeyV5":                           true,
	"iam.KeystoneAddUserToGroup":                      true,
	"iam.KeystoneAssociateGroupWithDomainPermission":  true,
	"iam.KeystoneAssociateGroupWithProjectPermission": true,
	"iam.SetDefaultPolicyVersionV5":                   true,
	"iam.UpdateDomainGroupInheritRole":                true,
	"kms.DownloadSecretBlob":                          true,
	"kms.RestoreSecret":                               true,
	"vpc.DisassociatePublicips":                       true,
}

// readNoter notes whether a handler read the body.
type readNoter struct {
	io.Reader
	read bool
}

func (n *readNoter) Read(p []byte) (int, error) {
	n.read = true
	return n.Reader.Read(p)
}

// TestEveryBodyIsDescribed checks that a route whose handler reads a
// request body names the type it decodes it into, and that every field
// of that type can be described (#220).
func TestEveryBodyIsDescribed(t *testing.T) {
	t.Parallel()
	b := newRouteBench(t, allGrants{})
	seen := map[string]bool{}
	for _, mr := range b.routes {
		if catalogueGaps[mr.service] {
			continue
		}
		body := &readNoter{Reader: strings.NewReader("{}")}
		p := b.call(mr, paramRE.ReplaceAllString(mr.route, "p1"), body)
		// The operation the route names, before its body picks another.
		op := b.operation(mr)
		key := mr.service + "." + op
		seen[key] = true
		declared := p.info.DeclaredBody(op)
		none := noBody[key]
		writes := mr.method == http.MethodPost || mr.method == http.MethodPut || mr.method == http.MethodPatch
		switch {
		case declared == nil && (body.read || p.info.BodyType() != nil):
			t.Errorf("%s (%s %s) reads a body (%v) that requestBodies does not name", key, mr.method, mr.route, p.info.BodyType())
		case declared == nil && writes && !none:
			t.Errorf("%s (%s %s) is neither in its service's requestBodies nor in noBody", key, mr.method, mr.route)
		case declared != nil && none:
			t.Errorf("%s is in noBody but its body is a %v", key, declared)
		case declared != nil && p.info.BodyType() != nil && p.info.BodyType() != declared:
			t.Errorf("%s: requestBodies says %v, the handler decodes %v", key, declared, p.info.BodyType())
		}
		if declared == nil {
			continue
		}
		names := map[string]bool{}
		for _, f := range reqbody.Describe(declared) {
			if f.Name == "" || strings.Contains(f.Type, reqbody.Unknown) {
				t.Errorf("%s: field %q of %v has type %q: implement reqbody.Alternatives", key, f.Name, declared, f.Type)
			}
			if names[f.Name] {
				t.Errorf("%s: field %q is described twice", key, f.Name)
			}
			names[f.Name] = true
		}
	}
	for key := range noBody {
		if !seen[key] {
			t.Errorf("noBody names %s, which is not an operation", key)
		}
	}
}

// bodyBench sends the example requests of bodyExamples and measures, from
// what WeiStack accepts and refuses, which fields each operation needs.
type bodyBench struct {
	*routeBench
	t *testing.T
	// vars are the values of path parameters and of $names in bodies.
	vars map[string]string
	// query is added to every path, for the operations that need one.
	query    string
	byOp     map[string]benchRoute
	measured map[string][]exampleFields
}

// exampleFields is what one accepted request shows: the fields it has,
// each true when WeiStack refused the request without it.
type exampleFields map[string]bool

var varRE = regexp.MustCompile(`\$([a-z0-9_]+)`)

func (b *bodyBench) expand(s string) string {
	return varRE.ReplaceAllStringFunc(s, func(name string) string {
		v, ok := b.vars[name[1:]]
		if !ok {
			b.t.Errorf("no value for %s", name)
		}
		return v
	})
}

// send calls op with body, once nothing is pending.
func (b *bodyBench) send(op string, body []byte) probe {
	b.t.Helper()
	mr, ok := b.byOp[op]
	if !ok {
		b.t.Fatalf("no operation %s", op)
	}
	if err := b.engine.WaitIdle(b.t.Context()); err != nil {
		b.t.Fatal(err)
	}
	path := catalogueParamRE.ReplaceAllStringFunc(mr.route, func(p string) string {
		return b.expand("$" + catalogueParamRE.FindStringSubmatch(p)[1])
	})
	return b.call(mr, path+b.query, bytes.NewReader(body))
}

// must calls op, which has to succeed, to set up an example.
func (b *bodyBench) must(op, body string) map[string]any {
	b.t.Helper()
	p := b.send(op, []byte(b.expand(body)))
	if p.res.Code >= http.StatusMultipleChoices {
		b.t.Fatalf("%s %s = %d %s", op, b.expand(body), p.res.Code, p.res.Body)
	}
	var out map[string]any
	_ = json.Unmarshal(p.res.Body.Bytes(), &out)
	return out
}

// bucket creates an OBS bucket.
func (b *bodyBench) bucket(name string) {
	b.t.Helper()
	for _, mr := range b.routes {
		if mr.service == "obs" && mr.method == http.MethodPut {
			if p := b.call(mr, "/"+name, http.NoBody); p.res.Code != http.StatusOK {
				b.t.Fatalf("creating bucket %s = %d %s", name, p.res.Code, p.res.Body)
			}
			return
		}
	}
	b.t.Fatal("no route creates a bucket")
}

// example sends a request WeiStack must accept, after it has refused the
// same request without each of its fields in turn, but for the optional
// ones. It returns the response.
func (b *bodyBench) example(op, body string, optional ...string) map[string]any {
	b.t.Helper()
	body = b.expand(body)
	fields := exampleFields{}
	mr, ok := b.byOp[op]
	if !ok {
		b.t.Errorf("no operation %s", op)
		return nil
	}
	declared := b.declared(mr)
	if declared == nil {
		b.t.Errorf("%s takes no body", op)
		return nil
	}
	for _, f := range reqbody.Describe(declared) {
		var v any
		if err := json.Unmarshal([]byte(body), &v); err != nil {
			b.t.Fatalf("%s: %v in %s", op, err, body)
		}
		if !drop(v, strings.Split(f.Name, ".")) {
			continue
		}
		fields[f.Name] = !slices.Contains(optional, f.Name)
		if !fields[f.Name] {
			continue
		}
		without, err := json.Marshal(v)
		if err != nil {
			b.t.Fatal(err)
		}
		if p := b.send(op, without); !refused(p) {
			b.t.Errorf("%s without %s = %d %s: want it refused (or name the field as optional)", op, f.Name, p.res.Code, p.res.Body)
		}
	}
	for _, name := range optional {
		if _, ok := fields[name]; !ok {
			b.t.Errorf("%s: the example has no field %s", op, name)
		}
	}
	p := b.send(op, []byte(body))
	if p.res.Code >= http.StatusMultipleChoices || refused(p) {
		b.t.Errorf("%s with %s = %d %s: want it accepted", op, body, p.res.Code, p.res.Body)
		return nil
	}
	if p.info.BodyType() != declared {
		b.t.Errorf("%s: requestBodies says %v, the handler decodes %v", op, declared, p.info.BodyType())
	}
	b.measured[op] = append(b.measured[op], fields)
	var out map[string]any
	_ = json.Unmarshal(p.res.Body.Bytes(), &out)
	return out
}

// refused reports whether WeiStack refused the request, or an item of a
// batch, which the key pair operations report in a successful response.
func refused(p probe) bool {
	if p.res.Code >= http.StatusBadRequest && p.res.Code < http.StatusInternalServerError {
		return true
	}
	var batch struct {
		Failed []any `json:"failed_keypairs"`
		Tasks  []struct {
			Status string `json:"status"`
		} `json:"tasks"`
	}
	_ = json.Unmarshal(p.res.Body.Bytes(), &batch)
	for _, task := range batch.Tasks {
		if task.Status == "FAILED" {
			return true
		}
	}
	return len(batch.Failed) > 0
}

// keep stores the string at path in a response as a variable.
func (b *bodyBench) keep(name string, res map[string]any, path string) {
	b.t.Helper()
	var v any = res
	for part := range strings.SplitSeq(path, ".") {
		switch x := v.(type) {
		case map[string]any:
			v = x[part]
		case []any:
			if len(x) > 0 {
				v = x[0]
				if m, ok := v.(map[string]any); ok && part != "0" {
					v = m[part]
				}
			}
		}
	}
	s, ok := v.(string)
	if !ok || s == "" {
		b.t.Errorf("no %s in %v", path, res)
		s = "missing"
	}
	b.vars[name] = s
}

// drop removes the field at path from v and reports whether it was
// there. "x[]" steps into every item of the array x; a path that ends
// there names the items, which are the array's own field's.
func drop(v any, path []string) bool {
	name, isArray := strings.CutSuffix(path[0], "[]")
	if isArray && len(path) == 1 {
		return false
	}
	if isArray && name == "" {
		return dropEach(v, path[1:])
	}
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	child, ok := m[name]
	switch {
	case !ok:
		return false
	case len(path) == 1:
		delete(m, name)
		return true
	case isArray:
		return dropEach(child, path[1:])
	default:
		return drop(child, path[1:])
	}
}

func dropEach(v any, path []string) bool {
	items, _ := v.([]any)
	found := false
	for _, item := range items {
		found = drop(item, path) || found
	}
	return found
}

// parent returns the name of the object field that holds name, or "" for
// a field of the body itself.
func parent(name string) string {
	i := strings.LastIndex(name, ".")
	if i < 0 {
		return ""
	}
	return strings.TrimSuffix(name[:i], "[]")
}

// required decides each field from the examples whose request had the
// object the field belongs to: with none, it is not known.
func required(fields []reqbody.Field, examples []exampleFields) map[string]string {
	out := map[string]string{}
	for _, f := range fields {
		in, needed, all := 0, 0, 0
		for _, ex := range examples {
			if p := parent(f.Name); p != "" {
				if _, ok := ex[p]; !ok {
					continue
				}
			}
			all++
			if need, ok := ex[f.Name]; ok {
				in++
				if need {
					needed++
				}
			}
		}
		switch {
		case all == 0:
		case needed == all:
			out[f.Name] = reqbody.RequiredYes
		case needed > 0:
			out[f.Name] = reqbody.RequiredDepends
		default:
			out[f.Name] = reqbody.RequiredNo
		}
	}
	return out
}

// requiredFile is embedded in package reqbody.
var requiredFile = filepath.Join("..", "core", "reqbody", "required.json")

// TestRequiredBodyFields measures which fields of each operation's body
// WeiStack requires, and holds reqbody's required.json to it: run it with
// -update to write the file.
func TestRequiredBodyFields(t *testing.T) {
	t.Parallel()
	b := &bodyBench{
		routeBench: newRouteBench(t, allGrants{}), t: t,
		vars: map[string]string{"project_id": benchProject}, byOp: map[string]benchRoute{}, measured: map[string][]exampleFields{},
	}
	b.known = true
	go b.engine.Run(t.Context())
	for _, mr := range b.routes {
		if key := mr.service + "." + b.operation(mr); !catalogueGaps[mr.service] && b.byOp[key].router == nil {
			b.byOp[key] = mr
		}
	}
	bodyExamples(b)

	got := reqbody.Required{}
	for op, mr := range b.byOp {
		declared := b.declared(mr)
		if declared == nil {
			continue
		}
		if len(b.measured[op]) == 0 {
			t.Errorf("%s has no example request in bodyExamples", op)
			continue
		}
		got[op] = required(reqbody.Describe(declared), b.measured[op])
	}
	if t.Failed() {
		return
	}
	if *update {
		raw, err := json.MarshalIndent(got, "", " ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(requiredFile, append(raw, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want := reqbody.Measured()
	for _, op := range slices.Sorted(maps.Keys(want)) {
		if _, ok := got[op]; !ok {
			t.Errorf("required.json names %s, which takes no body", op)
		}
	}
	for _, op := range slices.Sorted(maps.Keys(got)) {
		if !maps.Equal(got[op], want[op]) {
			t.Errorf("%s: WeiStack requires %v, required.json says %v", op, got[op], want[op])
		}
	}
	if t.Failed() {
		t.Log("run go test ./internal/app -run TestRequiredBodyFields -update")
	}
}
