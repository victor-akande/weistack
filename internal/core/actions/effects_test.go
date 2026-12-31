package actions

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// starters are the calls that leave work for later, besides go statements.
var starters = []string{
	"Schedule", "ScheduleAfter", "AfterFunc", "NewTimer", "NewTimerAt", "NewTicker", "After",
	"enqueue", "Publish", // SMN's queue, and Config's, which feeds it
}

// Why a site needs no entry in the registry.
const (
	bySystem  = "system"    // follows no single request
	transport = "transport" // a timeout, a delay, or bytes on their way
	process   = "process"   // the start and stop of the program
)

// laterSites are the functions that start work and do not wait for it:
// the kinds of the registry they start, or why they need none.
var laterSites = map[string][]string{
	"services/vpc.Service.scheduleVPCActivation":      {"vpc.vpc.create"},
	"services/vpc.Service.scheduleSubnetActivation":   {"vpc.subnet.create"},
	"services/eip.Service.schedulePublicIPActivation": {"eip.publicip.create"},
	"services/nat.Service.scheduleGatewayActivation":  {"nat.gateway.create"},
	"services/nat.Service.scheduleSnatActivation":     {"nat.snat.create"},
	"services/nat.Service.scheduleDnatActivation":     {"nat.dnat.create"},
	"services/ims.Service.scheduleSave":               {"ims.image.save"},
	"services/ims.Service.scheduleActivate":           {"ims.image.activate"},
	"services/ecs.Service.scheduleBuild":              {"ecs.server.build"},
	"services/ecs.Service.scheduleDelete":             {"ecs.server.delete"},
	"services/ecs.Service.scheduleOp":                 {"ecs.server.start", "ecs.server.stop", "ecs.server.reboot", "ecs.server.resize"},
	"services/ecs.Service.scheduleAttach":             {"ecs.volume.attach"},
	"services/ecs.Service.scheduleDetach":             {"ecs.volume.detach"},
	"services/evs.Service.scheduleCreate":             {"evs.volume.create"},
	"services/evs.Service.scheduleDelete":             {"evs.volume.delete"},
	"services/evs.Service.scheduleExtend":             {"evs.volume.extend"},
	"services/evs.Service.resumeExtend":               {"evs.volume.extend"},
	"services/evs.Service.scheduleSnapshotCreate":     {"evs.snapshot.create"},
	"services/evs.Service.scheduleSnapshotRollback":   {"evs.snapshot.rollback"},
	"services/rds.Service.schedule": {
		"rds.instance.create", "rds.instance.restart", "rds.instance.resize", "rds.instance.enlarge", "rds.instance.backup", "rds.instance.delete",
	},
	"services/kps.Service.scheduleTask":        {"kps.keypair.associate", "kps.keypair.disassociate"},
	"services/csms.Service.scheduleDeleteTask": {"csms.secret.delete"},

	"services/smn.Service.enqueueConfirmation": {"smn.message.deliver"},
	"services/smn.Service.publish":             {"smn.message.deliver"},
	"services/smn.dispatcher.start":            {"smn.message.deliver"},
	"services/smn.dispatcher.runScheduler":     {"smn.message.deliver"},
	"services/smn.Service.deliverHTTP":         {transport},

	"services/rms.Service.chunkAccount":       {"rms.notification.deliver"},
	"services/rms.Service.deliverAccount":     {"rms.notification.deliver"},
	"services/rms.Service.snapshotAccount":    {"rms.notification.deliver"},
	"services/rms.Service.flushAnnouncements": {"rms.notification.deliver"},

	"server.Server.injectFault": {transport},
	"server.proxy.intercept":    {transport},
	"server.proxy.passthrough":  {transport},
	"server.relay":              {transport},

	"core/recorder.Recorder.Run":        {bySystem},
	"core/recorder.realClock.NewTicker": {bySystem},
	"core/recorder.realClock.NewTimer":  {bySystem},
	"server.Server.RetireAgents":        {bySystem},
	"server.Server.RunApprovals":        {bySystem},

	"app.waitForServerEpoch":                {process},
	"app.askYes":                            {process},
	"app.auditTail":                         {process},
	"app.bannerHooks.wait":                  {process},
	"app.serve":                             {process},
	"core/audit.Open":                       {process},
	"core/audit.writer.run":                 {process},
	"core/lifecycle.Engine.Run":             {process}, // it runs the tasks that the kinds name
	"core/lifecycle.Engine.Schedule":        {process},
	"core/lifecycle.SystemClock.NewTimerAt": {process},
}

// withoutSite are the entries that nothing starts: a later read acts on a
// date.
var withoutSite = map[string]bool{"kms.key.expire": true}

// sourceFile is a file of the services, or one that a test makes up.
type sourceFile struct {
	path string // from internal/
	src  any    // nil reads the file
}

// laterSources are the files where work could be started.
func laterSources(t *testing.T) (files []sourceFile) {
	t.Helper()
	for _, dir := range []string{"services", "server", "core", "app"} {
		root := filepath.Join("..", "..")
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			rel, err := filepath.Rel(root, path)
			files = append(files, sourceFile{path: filepath.ToSlash(rel)})
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return files
}

// sitesIn returns the functions that have a go statement, or call one of
// starters, and where.
func sitesIn(t *testing.T, files []sourceFile) map[string]string {
	t.Helper()
	fset, sites := token.NewFileSet(), map[string]string{}
	for _, file := range files {
		f, err := parser.ParseFile(fset, filepath.Join("..", "..", filepath.FromSlash(file.path)), file.src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		pkg := file.path[:strings.LastIndex(file.path, "/")]
		for _, decl := range f.Decls {
			name := "var"
			if fn, ok := decl.(*ast.FuncDecl); ok {
				name = fn.Name.Name
				if fn.Recv != nil {
					typ := fn.Recv.List[0].Type
					if star, ok := typ.(*ast.StarExpr); ok {
						typ = star.X
					}
					name = fmt.Sprint(typ) + "." + name
				}
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				starts := false
				switch n := n.(type) {
				case *ast.GoStmt:
					starts = true
				case *ast.CallExpr:
					switch fun := n.Fun.(type) {
					case *ast.Ident:
						starts = slices.Contains(starters, fun.Name)
					case *ast.SelectorExpr:
						starts = slices.Contains(starters, fun.Sel.Name)
						// time.Time has an After too, which compares.
						if fun.Sel.Name == "After" {
							x, ok := fun.X.(*ast.Ident)
							starts = ok && x.Name == "time"
						}
					}
				}
				if starts {
					sites[pkg+"."+name] = fset.Position(n.Pos()).String()
				}
				return true
			})
		}
	}
	return sites
}

// undeclared compares the source with the registry and the list of sites,
// both ways.
func undeclared(kinds, sites map[string]string, effects []Effect, declared map[string][]string) (out []string) {
	say := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	registered, started := map[string]bool{}, map[string]bool{}
	for _, e := range effects {
		registered[e.Kind] = true
		if e.Decision == 0 || len(e.StartedBy) == 0 {
			say("%s: say what starts it, and what is decided", e.Kind)
		}
		if e.Pins() != (e.Set != "") || e.Pins() != (e.Check != "") {
			say("%s is %s: Set and Check go with what is pinned or rechecked", e.Kind, e.Decision)
		}
	}
	for kind, where := range kinds {
		if !registered[kind] {
			say("%s: %s is scheduled, and is not in effects.go", where, kind)
		}
	}
	for site, where := range sites {
		if len(declared[site]) == 0 {
			say("%s: %s starts work for later: add it to laterSites", where, site)
		}
	}
	for site, whats := range declared {
		if sites[site] == "" {
			say("laterSites: %s starts nothing", site)
		}
		for _, what := range whats {
			switch what {
			case transport, bySystem, process:
			default:
				if started[what] = true; !registered[what] {
					say("laterSites: %s starts %s, which is not in effects.go", site, what)
				}
			}
		}
	}
	for kind := range registered {
		if started[kind] == withoutSite[kind] {
			say("%s: started somewhere: %t, in withoutSite: %t", kind, started[kind], withoutSite[kind])
		}
		if kinds[kind] == "" && !withoutSite[kind] {
			say("%s is in effects.go, and nothing schedules it", kind)
		}
	}
	slices.Sort(out)
	return out
}

// Work that a request leaves for later acts on what a person approved, or
// not at all. So each has a decision, in effects.go.
func TestEveryLaterEffectIsDeclared(t *testing.T) {
	t.Parallel()
	files := laterSources(t)
	kinds, sites := scheduledKinds(t), sitesIn(t, files)
	for _, problem := range undeclared(kinds, sites, effects, laterSites) {
		t.Error(problem)
	}
	operations := map[string]bool{}
	for _, tr := range Traces() {
		operations[tr.Operation] = true
	}
	who := map[[2]string]bool{}
	for _, e := range effects {
		for _, op := range e.StartedBy {
			if !operations[op] {
				t.Errorf("%s: no operation %s", e.Kind, op)
			}
			if k := [2]string{e.Kind, op}; who[k] {
				t.Errorf("%s has two decisions for %s", e.Kind, op)
			} else {
				who[k] = true
			}
		}
	}

	// It must see what is not declared.
	const head = "package ecs\nfunc (s *Service) later() { "
	for name, src := range map[string]string{
		"a goroutine": "go s.write()", "a task": "s.engine.Schedule(t)", "a timer": "time.AfterFunc(d, f)", "a channel": "<-time.After(d)",
		"SMN's queue": "s.enqueue(ctx, t)", "a second publisher": "s.topics.Publish(ctx)", "in a closure": "f = func() { go s.write() }",
	} {
		planted := sitesIn(t, append(slices.Clone(files), sourceFile{"services/ecs/planted.go", head + src + " }\n"}))
		if got := undeclared(kinds, planted, effects, laterSites); len(got) != 1 || !strings.Contains(got[0], "ecs.Service.later") {
			t.Errorf("%s was planted: %v", name, got)
		}
	}
	if got := sitesIn(t, []sourceFile{{"services/ecs/planted.go", head + "s.end.After(now) }\n"}}); len(got) != 0 {
		t.Errorf("comparing two times starts something: %v", got)
	}
	more := maps.Clone(kinds)
	more["ecs.server.vanish"] = "planted"
	if got := undeclared(more, sites, effects, laterSites); len(got) != 1 {
		t.Errorf("a kind was planted: %v", got)
	}
	for i, e := range effects {
		without := slices.Delete(slices.Clone(effects), i, i+1)
		if e.Kind != "smn.message.deliver" && len(undeclared(kinds, sites, without, laterSites)) == 0 && !withoutSite[e.Kind] {
			t.Errorf("without its entry, %s is not missed", e.Kind)
		}
		if !e.Pins() {
			continue
		}
		for _, change := range []func(*Effect){func(e *Effect) { e.Set = "" }, func(e *Effect) { e.Check = "" }} {
			less := slices.Clone(effects)
			change(&less[i])
			if len(undeclared(kinds, sites, less, laterSites)) != 1 {
				t.Errorf("%s: a Set or Check that is not there is not missed", e.Kind)
			}
		}
	}
}
