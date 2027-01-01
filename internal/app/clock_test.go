package app

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/lifecycle"
)

// A server goes by one clock (Env.clock), or a test that moves it misses
// what goes by another. Only what a command does by itself may ask the
// system for the time.
func TestServerNeverAsksTheSystemForTheTime(t *testing.T) {
	t.Parallel()
	commands := map[string]string{
		"admincmd.go":          "signs its own request",
		"agentcmd.go":          "signs its own request",
		"approvalscmd.go":      "signs its own requests, and stops waiting for an answer",
		"approvecmd.go":        "says that an approval has expired",
		"backupcmd.go":         "names an archive, and says when one was restored",
		"serviceexec_unix.go":  "waits for the service manager",
		"serviceexec_other.go": "waits for the service manager",
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	asks := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		pkg := "" // what the file calls the package time
		for _, imp := range f.Imports {
			if path, _ := strconv.Unquote(imp.Path.Value); path == "time" {
				if pkg = "time"; imp.Name != nil {
					pkg = imp.Name.Name
				}
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok || !slices.Contains([]string{"Now", "Since", "Until"}, sel.Sel.Name) {
				return true
			}
			if x, ok := sel.X.(*ast.Ident); !ok || x.Name != pkg {
				return true
			}
			asks[name] = true
			if commands[name] == "" {
				t.Errorf("%s: time.%s: use the server's clock, or list the command here", fset.Position(sel.Pos()), sel.Sel.Name)
			}
			return true
		})
	}
	for name := range commands {
		if !asks[name] {
			t.Errorf("%s does not ask for the time any more", name)
		}
	}
}

// What takes a clock and gets none goes by the system's, without a word. So
// each thing that the server makes is given its clock: a field Now or Clock, a
// parameter, or a call of SetClock.
func TestServerGivesItsClockToAll(t *testing.T) {
	t.Parallel()
	commands := []string{
		"approvalscmd.go", "approvalsrules.go", "passkeyscmd.go", "backupcmd.go", "serviceexec_unix.go", "serviceexec_other.go",
		"isolation.go", // looks at files, with a System that needs the time only to install
	}
	packages := map[string]clockTakers{}
	in := func(dir string) clockTakers {
		if _, ok := packages[dir]; !ok {
			packages[dir] = clockTakersIn(t, dir)
		}
		return packages[dir]
	}
	app := in(".")
	imports := map[string]string{} // by name, the folder
	for _, f := range app.files {
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if dir, ok := strings.CutPrefix(path, "github.com/victor-akande/weistack/"); ok {
				as := filepath.Base(dir)
				if imp.Name != nil {
					as = imp.Name.Name
				}
				imports[as] = filepath.Join("..", "..", dir)
			}
		}
	}
	// taker finds what a name stands for: here, or in an imported package.
	taker := func(from clockTakers, name string) (clockTakers, string) {
		if pkg, sel, ok := strings.Cut(strings.TrimPrefix(name, "*"), "."); ok {
			if imports[pkg] == "" {
				return clockTakers{}, ""
			}
			return in(imports[pkg]), sel
		}
		return from, name
	}
	given := 0
	for name, f := range app.files {
		if slices.Contains(commands, name) {
			continue
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			var returns []string // what its callers have to give a clock
			for _, typ := range resultsOf(fn) {
				if in, name := taker(app, types.ExprString(typ)); in.fields[name] != "" {
					returns = append(returns, name)
				}
			}
			set := map[string]bool{} // x.Now after x.Now = clock, or x.SetClock(clock)
			names := map[ast.Expr]string{}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.AssignStmt:
					for i, left := range n.Lhs {
						right := n.Rhs[min(i, len(n.Rhs)-1)]
						if sel, ok := left.(*ast.SelectorExpr); ok && isGiven(right) {
							set[types.ExprString(sel)] = true
						}
						if id, ok := left.(*ast.Ident); ok && i == 0 {
							names[right] = id.Name
						}
					}
				case *ast.CallExpr:
					if sel, ok := n.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "SetClock" && isGiven(n.Args[0]) {
						set[types.ExprString(sel)] = true
					}
				}
				return true
			})
			check := func(x ast.Expr, what, field string, ok bool) {
				if ok || set[names[x]+"."+field] {
					given++
					return
				}
				t.Errorf("%s: %s: %s has no clock: set %s to the server's", name, fn.Name.Name, what, field)
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.CompositeLit:
					if n.Type == nil {
						return true
					}
					in, typ := taker(app, types.ExprString(n.Type))
					field := in.fields[typ]
					if field == "" || slices.Contains(returns, typ) {
						return true
					}
					check(n, types.ExprString(n.Type), field, slices.ContainsFunc(n.Elts, func(e ast.Expr) bool {
						kv, ok := e.(*ast.KeyValueExpr)
						return ok && types.ExprString(kv.Key) == field && isGiven(kv.Value)
					}))
				case *ast.CallExpr:
					what := types.ExprString(n.Fun)
					in, name := taker(app, what)
					for _, i := range in.params[name] {
						check(n, what, "its parameter", isGiven(n.Args[i]))
					}
					for _, typ := range in.results[name] {
						in, typ := taker(in, typ)
						if in.setClock[typ] {
							check(n, what, "SetClock", false)
						}
						if field := in.fields[typ]; field != "" {
							check(n, what, field, false)
						}
					}
				}
				return true
			})
		}
	}
	if given < 20 {
		t.Errorf("only %d things take a clock: this test does not find them any more", given)
	}
}

// clockTakers is what can be given a clock in a package, by name.
type clockTakers struct {
	files    map[string]*ast.File
	fields   map[string]string // of a struct, the field
	params   map[string][]int  // of a function, which parameters
	results  map[string][]string
	setClock map[string]bool // the types with that method
}

func clockTakersIn(t *testing.T, dir string) clockTakers {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil || len(names) == 0 {
		t.Fatalf("no source in %s: %v", dir, err)
	}
	out := clockTakers{
		files: map[string]*ast.File{}, fields: map[string]string{}, params: map[string][]int{},
		results: map[string][]string{}, setClock: map[string]bool{},
	}
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		out.files[filepath.Base(name)] = f
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.TypeSpec:
				st, ok := n.Type.(*ast.StructType)
				if !ok {
					return true
				}
				for _, field := range st.Fields.List {
					for _, id := range field.Names {
						if isClock(field.Type) && (id.IsExported() || dir == ".") && slices.Contains([]string{"now", "clock"}, strings.ToLower(id.Name)) {
							out.fields[n.Name.Name] = id.Name
						}
					}
				}
			case *ast.FuncDecl:
				if n.Recv != nil {
					if n.Name.Name == "SetClock" {
						out.setClock[strings.TrimPrefix(types.ExprString(n.Recv.List[0].Type), "*")] = true
					}
					return true
				}
				at := 0
				for _, p := range n.Type.Params.List {
					for range max(len(p.Names), 1) {
						if isClock(p.Type) {
							out.params[n.Name.Name] = append(out.params[n.Name.Name], at)
						}
						at++
					}
				}
				for _, typ := range resultsOf(n) {
					name := strings.TrimPrefix(types.ExprString(typ), "*")
					out.results[n.Name.Name] = append(out.results[n.Name.Name], name)
				}
			}
			return true
		})
	}
	return out
}

func resultsOf(fn *ast.FuncDecl) (typs []ast.Expr) {
	if fn.Type.Results != nil {
		for _, field := range fn.Type.Results.List {
			typs = append(typs, field.Type)
		}
	}
	return typs
}

func isClock(typ ast.Expr) bool {
	return slices.Contains([]string{"func() time.Time", "lifecycle.Clock", "Clock"}, types.ExprString(typ))
}

// isGiven reports whether x can be the server's clock.
func isGiven(x ast.Expr) bool {
	return !slices.Contains([]string{"nil", "time.Now", "lifecycle.SystemClock{}"}, types.ExprString(x))
}

// Nothing that a server keeps or shows has today's date when its clock is
// far ahead.
func TestServerGoesByItsClock(t *testing.T) {
	t.Parallel()
	today := time.Now().UTC()
	clock := lifecycle.NewFakeClock(time.Date(2051, 3, 4, 5, 6, 7, 0, time.UTC))
	dir := t.TempDir()
	env := map[string]string{
		"WEISTACK_PORT": "0", "WEISTACK_LIFECYCLE_DELAY": "0", "WEISTACK_TLS_DIR": t.TempDir(),
		"WEISTACK_PERSIST": "1", "WEISTACK_DATA_DIR": dir,
	}
	inst := &instance{stdout: &safeBuffer{}, done: make(chan error, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	inst.cancel = cancel
	ready := make(chan net.Addr, 1)
	go func() {
		inst.done <- Run(ctx, Env{
			Getenv: func(k string) string { return env[k] }, Stdout: inst.stdout, Stderr: io.Discard,
			OnReady: func(a net.Addr) { ready <- a }, clock: clock, noRecorder: true,
		})
	}()
	t.Cleanup(func() { _ = inst.stop(t) })
	select {
	case a := <-ready:
		inst.addr = a.String()
	case err := <-inst.done:
		inst.done <- err
		t.Fatalf("it did not start: %v", err)
	}

	send := func(method, path, body string) string {
		t.Helper()
		req, err := http.NewRequest(method, "http://"+inst.addr+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		out, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode/100 != 2 {
			t.Fatalf("%s %s = %d %s, %v", method, path, res.StatusCode, out, err)
		}
		return string(out)
	}
	p := inst.projectID(t)
	send(http.MethodPost, "/vpc/v1/"+p+"/vpcs", `{"vpc":{"name":"n","cidr":"10.0.0.0/16"}}`)
	send(http.MethodPost, "/vpc/v3/"+p+"/vpc/security-groups", `{"security_group":{"name":"g"}}`)
	send(http.MethodPost, "/vpc/v1/"+p+"/publicips", `{"publicip":{"type":"5_bgp"},"bandwidth":{"name":"b","size":5,"share_type":"PER"}}`)
	send(http.MethodPost, "/evs/v2.1/"+p+"/cloudvolumes", `{"volume":{"name":"d","availability_zone":"ap-southeast-1a","volume_type":"SSD","size":10}}`)
	key := jsonField(t, send(http.MethodPost, "/kms/v1.0/"+p+"/kms/create-key", `{"key_alias":"k"}`), "key_info", "key_id")
	send(http.MethodPost, "/kms/v1/"+p+"/secrets", `{"name":"s","kms_key_id":"`+key+`","secret_string":"x"}`)
	send(http.MethodPost, "/kms/v3/"+p+"/keypairs", `{"keypair":{"name":"kp"}}`)
	send(http.MethodPost, "/smn/v2/"+p+"/notifications/topics", `{"name":"t"}`)
	send(http.MethodPost, "/iam/v3/users", `{"user":{"name":"ann"}}`)
	send(http.MethodPut, "/obs/bucket-of-the-future", "")
	send(http.MethodPut, "/obs/bucket-of-the-future/o", "hello")
	send(http.MethodPost, "/cts/v3/"+p+"/notifications", `{"notification_name":"n","operation_type":"complete"}`)

	kept := map[string]string{
		"the inventory": send(http.MethodGet, "/_weistack/inventory", ""),
		"the store":     send(http.MethodGet, "/_weistack/state", ""),
	}
	send(http.MethodPost, "/_weistack/reset", "")
	if err := inst.stop(t); err != nil {
		t.Fatal(err)
	}
	segments, err := filepath.Glob(filepath.Join(dir, auditDir, "*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range segments {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		kept["the audit log"] += string(b)
	}
	backups, err := filepath.Glob(filepath.Join(dir, backupsDir, "*"))
	if err != nil {
		t.Fatal(err)
	}
	kept["the names of the backups"] = strings.Join(backups, " ")

	system := realTimes(today)
	for what, text := range kept {
		if !strings.Contains(text, "2051") {
			t.Errorf("%s has no date of the server's clock", what)
		}
		for _, at := range system.FindAllStringIndex(text, 3) {
			t.Errorf("%s has the system's time: …%s…", what, text[max(at[0]-80, 0):min(at[1]+20, len(text))])
		}
	}
}

// realTimes finds a time of today or tomorrow, as a date or as seconds or
// milliseconds.
func realTimes(today time.Time) *regexp.Regexp {
	var forms []string
	for _, d := range []time.Time{today, today.AddDate(0, 0, 1)} {
		forms = append(forms, d.Format("2006-01-02"), d.Format("20060102"), `\b`+strconv.FormatInt(d.Unix()/100000, 10)+`\d{5}(\d{3})?\b`)
	}
	return regexp.MustCompile(strings.Join(forms, "|"))
}
