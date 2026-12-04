package actions

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// kindPattern is the shape of a lifecycle task kind: service, resource,
// verb.
var kindPattern = regexp.MustCompile(`^[a-z]+\.[a-z]+\.[a-z]+$`)

// scheduledKinds parses the services' source for the lifecycle task
// kinds they schedule. A kind is a string constant named task... or
// kind... shaped like a kind, or a string given as lifecycle.Task's Kind.
// It fails the test when a lifecycle.Task literal's Kind is a constant it
// did not collect, so a kind cannot hide behind another name. A Kind
// that is a variable or a field takes its value from such constants.
func scheduledKinds(t *testing.T) map[string]string {
	t.Helper()
	root := filepath.Join("..", "..", "services")
	fset := token.NewFileSet()
	kinds := map[string]string{} // kind -> where
	type use struct {
		pkg, name, where string
	}
	var uses []use
	consts := map[string]string{} // pkg.name -> value

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		pkg := filepath.Dir(path)
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.ValueSpec:
				for i, name := range n.Names {
					if i >= len(n.Values) {
						break
					}
					lit, ok := n.Values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						continue
					}
					v, _ := strconv.Unquote(lit.Value)
					consts[pkg+"."+name.Name] = v
					if (strings.HasPrefix(name.Name, "task") || strings.HasPrefix(name.Name, "kind")) && kindPattern.MatchString(v) {
						kinds[v] = fset.Position(lit.Pos()).String()
					}
				}
			case *ast.CompositeLit:
				sel, ok := n.Type.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Task" {
					return true
				}
				if x, ok := sel.X.(*ast.Ident); !ok || x.Name != "lifecycle" {
					return true
				}
				for _, el := range n.Elts {
					kv, ok := el.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					if k, ok := kv.Key.(*ast.Ident); !ok || k.Name != "Kind" {
						continue
					}
					where := fset.Position(kv.Pos()).String()
					switch v := kv.Value.(type) {
					case *ast.BasicLit:
						s, _ := strconv.Unquote(v.Value)
						kinds[s] = where
					case *ast.Ident:
						uses = append(uses, use{pkg, v.Name, where})
					case *ast.SelectorExpr:
						// A kind stored with the pending operation
						// (op.Kind); the constants it comes from are
						// collected above.
					default:
						t.Errorf("%s: lifecycle.Task Kind is %T, which this test cannot follow", where, v)
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range uses {
		v, ok := consts[u.pkg+"."+u.name]
		if !ok {
			continue // a variable (KPS picks one of two constants), not a constant
		}
		if _, ok := kinds[v]; !ok {
			t.Errorf("%s: kind %q (%s) is not named task... or kind..., or not shaped service.resource.verb", u.where, v, u.name)
		}
	}
	return kinds
}

func TestEveryTaskKindHasASystemTrace(t *testing.T) {
	kinds := scheduledKinds(t)
	// Every service with a lifecycle schedules something; a parse that
	// finds almost nothing is broken, not clean.
	if minKinds := len(systemServices); len(kinds) < minKinds {
		t.Fatalf("found %d task kinds, want at least %d: %v", len(kinds), minKinds, kinds)
	}
	t.Logf("%d task kinds", len(kinds))
	for kind, where := range kinds {
		prefix, _, _ := strings.Cut(kind, ".")
		tr, ok := LookupTrace(prefix, kind)
		if !ok {
			t.Errorf("%s: task kind %q has no trace in traces_system.go", where, kind)
			continue
		}
		if tr.Source != Derived {
			t.Errorf("%s: system trace %q is not Derived", kind, tr.Name)
		}
		if want := derivedName(kind); tr.Name != want {
			t.Errorf("%s: trace name %q, want %q (verb, then the resource, in lower camel case)", kind, tr.Name, want)
		}
	}
	// And no entry is left over from a kind that is gone.
	for _, tr := range Traces() {
		if !kindPattern.MatchString(tr.Operation) {
			continue
		}
		if _, ok := kinds[tr.Operation]; !ok {
			t.Errorf("system trace %s %s names a kind no service schedules", tr.Service, tr.Operation)
		}
	}
}

// systemServices are the services whose tasks the catalogue names.
var systemServices = []string{"ecs", "evs", "ims", "vpc", "eip", "nat", "rds", "kps", "csms", "smn"}

func TestSystemTracesCoverTheirServices(t *testing.T) {
	seen := map[string]bool{}
	for _, tr := range Traces() {
		if kindPattern.MatchString(tr.Operation) {
			seen[tr.Service] = true
		}
	}
	for _, s := range systemServices {
		if !seen[s] {
			t.Errorf("no system trace for %s", s)
		}
	}
}

// derivedName is the naming rule of docs/audit.md, written out again so
// the table in traces_system.go is checked, not trusted.
func derivedName(kind string) string {
	parts := strings.Split(kind, ".")
	res, verb := parts[1], parts[2]
	return verb + strings.ToUpper(res[:1]) + res[1:]
}

func TestDerivedName(t *testing.T) {
	for kind, want := range map[string]string{
		"ecs.server.build":  "buildServer",
		"evs.volume.extend": "extendVolume",
	} {
		if got := derivedName(kind); got != want {
			t.Errorf("derivedName(%q) = %q, want %q", kind, got, want)
		}
	}
}
