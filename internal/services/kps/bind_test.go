package kps

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/store"
)

func makeKeyPair(t *testing.T, e *env, name string) {
	t.Helper()
	if code, out := e.call(t, http.MethodPost, "/v3/{project}/keypairs", `{"keypair":{"name":"`+name+`"}}`); code != http.StatusOK {
		t.Fatalf("creating %s: %d %s", name, code, out)
	}
}

func deleteKeyPair(t *testing.T, e *env, name string) {
	t.Helper()
	if code, out := e.call(t, http.MethodDelete, "/v3/{project}/keypairs/"+name, ""); code != http.StatusNoContent {
		t.Fatalf("deleting %s: %d %s", name, code, out)
	}
}

// A bind puts on a server the key pair that was there when it was accepted,
// and never another one that has its name by the time it runs.
func TestAssociateBindsOnlyTheApprovedKey(t *testing.T) {
	t.Parallel()
	for path, wrap := range map[string]func(items []string) []string{
		"/v3/{project}/keypairs/associate": func(items []string) []string { return items },
		"/v3/{project}/keypairs/batch-associate": func(items []string) []string {
			return []string{`{"batch_keypairs":[` + strings.Join(items, ",") + `]}`}
		},
	} {
		e := newEnv(t)
		names := []string{"kept", "gone", "remade"}
		items := make([]string, len(names))
		for i, name := range names {
			makeKeyPair(t, e, name)
			e.servers.add("srv-"+name, name, "old")
			items[i] = `{"keypair_name":"` + name + `","server":{"id":"srv-` + name + `"}}`
		}
		for _, body := range wrap(items) {
			if code, out := e.call(t, http.MethodPost, path, body); code != http.StatusAccepted {
				t.Fatalf("%s: %d %s", path, code, out)
			}
		}
		before, err := e.svc.keypairs(testTenant).Get(t.Context(), "remade")
		if err != nil {
			t.Fatal(err)
		}
		deleteKeyPair(t, e, "gone")
		deleteKeyPair(t, e, "remade")
		makeKeyPair(t, e, "remade")
		// Even one that looks the same but for its key is another.
		if _, err := e.svc.keypairs(testTenant).Update(t.Context(), "remade", func(kp *Keypair) error {
			kp.ID, kp.CreatedAt = before.ID, before.CreatedAt
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		e.settle(t)

		for name, want := range map[string]string{"kept": "kept", "gone": "old", "remade": "old"} {
			if got := e.servers.keyName("srv-" + name); got != want {
				t.Errorf("%s: %s: the server has %q, want %q", path, name, got, want)
			}
		}
		failed, err := e.svc.failedTasks(testTenant).List(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range failed {
			if f.ErrorCode != errBindKeypairNotExist.Code {
				t.Errorf("%s: %s failed with %s", path, f.KeypairName, f.ErrorCode)
			}
			got = append(got, f.KeypairName)
		}
		slices.Sort(got)
		if !slices.Equal(got, []string{"gone", "remade"}) {
			t.Errorf("%s: these failed: %v", path, got)
		}
	}
}

// writeStore calls onWrite before a record is created or deleted.
type writeStore struct {
	store.Store
	onWrite func(kind string)
}

func (s *writeStore) Create(ctx context.Context, sc store.Scope, id string, data []byte) (store.Record, error) {
	s.onWrite(sc.Kind)
	return s.Store.Create(ctx, sc, id, data)
}

func (s *writeStore) Delete(ctx context.Context, sc store.Scope, id string) error {
	s.onWrite(sc.Kind)
	return s.Store.Delete(ctx, sc, id)
}

// Between a bind's look at the key pair and its write nobody can delete the
// key pair, and a delete lets no bind in either.
func TestKeyPairDeleteWaitsForABind(t *testing.T) {
	t.Parallel()
	var e *env
	seen := map[string]int{}
	held := func(what string) {
		if e.svc.mu.TryLock() {
			e.svc.mu.Unlock()
			t.Errorf("%s: written without the lock", what)
		}
		seen[what]++
	}
	st := &writeStore{Store: store.NewMemory(), onWrite: func(string) {}}
	e = newEnvOpts(t, st, nil)
	makeKeyPair(t, e, "web")
	e.servers.add("srv-1", "web-1", "")
	st.onWrite = func(kind string) {
		if kind == kindKeypair || kind == kindTask {
			held(kind)
		}
	}
	e.servers.onSet = func() { held("server") }

	if code, out := e.call(t, http.MethodPost, "/v3/{project}/keypairs/associate", `{"keypair_name":"web","server":{"id":"srv-1"}}`); code != http.StatusAccepted {
		t.Fatalf("%d %s", code, out)
	}
	e.settle(t)
	deleteKeyPair(t, e, "web")
	for _, what := range []string{kindTask, "server", kindKeypair} {
		if seen[what] == 0 {
			t.Errorf("%s: no write seen", what)
		}
	}
}

// A task that an older release has stored does not know its key pair's key.
// It still runs, as it did there.
func TestTaskFromV07StillBinds(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.servers.add("srv-1", "web-1", "")
	task := Task{ID: "t-1", Operation: taskOpReset, KeypairName: "web", ServerID: "srv-1", Status: taskStatusRunning, CreatedAt: testEpoch.UnixMilli()}
	if raw, err := json.Marshal(task); err != nil || strings.Contains(string(raw), "KeySHA256") {
		t.Fatalf("not as v0.7 stored it: %s %v", raw, err)
	}
	if err := e.svc.tasks(testTenant).Create(t.Context(), task.ID, task); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Resume(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.settle(t)
	if got := e.servers.keyName("srv-1"); got != "web" {
		t.Errorf("the server has %q", got)
	}
}

// Whatever tells two key pairs apart is in what a person approves, even if
// all but the key is the same. And what was not found vouches for nothing.
func TestListersTellKeyPairsApart(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	seedTaskKeypair(t, e, "web", "domain", "")
	seedTaskKeypair(t, e, "old", "domain", "")
	seedTaskKeypair(t, e, "theirs", "user", "somebody-else")
	e.servers.add("srv-1", "web-1", "old")
	w := approval.Where{Region: testRegion, ProjectID: testProject, AccountID: e.dir.Account().ID}
	list := func(action, name, server string) approval.Digest {
		t.Helper()
		r := approval.Request{Body: []byte(`{"keypair_name":"` + name + `","server":{"id":"` + server + `"}}`)}
		urn := KeyPairURN(w.Region, w.AccountID, name)
		found, err := e.svc.ApprovalListers()[action](t.Context(), w, r, approval.Target{Action: action, URN: urn})
		if err != nil || len(found) == 0 {
			t.Fatalf("%s %s: %v %v", action, name, found, err)
		}
		for _, x := range found {
			if known := name != "theirs" && server != "srv-2"; x.Of != urn || known && x.Hash == "" {
				t.Errorf("%s %s: %+v", action, name, x)
			}
		}
		if name == "theirs" && (len(found) != 1 || !reflect.DeepEqual(found[0], unread(urn))) {
			t.Errorf("%s of a key pair that the caller cannot see: %+v", action, found)
		}
		if server == "srv-2" && !reflect.DeepEqual(found[1], unread(urn)) {
			t.Errorf("%s to a server that does not exist: %+v", action, found)
		}
		return approval.SetHash(found)
	}
	newKey := func(name string) {
		t.Helper()
		if _, err := e.svc.keypairs(testTenant).Update(t.Context(), name, func(kp *Keypair) error { kp.PublicKey += "2"; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	list(actionBind, "web", "srv-2")
	list(actionBind, "theirs", "srv-1")

	bind, del, nova := list(actionBind, "web", "srv-1"), list(actionDelete, "web", ""), list(actionNovaDelete, "web", "")
	newKey("web")
	if list(actionBind, "web", "srv-1") == bind || list(actionDelete, "web", "") == del || list(actionNovaDelete, "web", "") == nova {
		t.Error("another key is the same key pair")
	}
	bind = list(actionBind, "web", "srv-1")
	newKey("old")
	if list(actionBind, "web", "srv-1") == bind {
		t.Error("the server's other key pair is the same")
	}
	deleteKeyPair(t, e, "old")
	bind = list(actionBind, "web", "srv-1")
	e.servers.add("srv-1", "web-1", "older")
	if list(actionBind, "web", "srv-1") == bind {
		t.Error("another key pair that is gone is the same")
	}
}

// A bind that is refused when the handler looks again leaves no task, which
// the next start would run.
func TestRefusedBindLeavesNoTask(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	seedTaskKeypair(t, e, "web", "domain", "")
	reqs := make([]associateKeypairRequest, 2)
	for i := range reqs {
		id := "srv-" + string(rune('1'+i))
		e.servers.add(id, id, "old")
		reqs[i] = associateKeypairRequest{KeypairName: "web", Server: &ecsServerInfoWire{ID: id}}
	}
	rules, err := approval.ParseRules([]byte(`{"version":1,"rules":[{"id":"r","actions":["` + actionBind + `"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	// The gate has seen nothing, so all of it is new.
	ctx := approval.With(t.Context(), approval.NewCall(approval.CallOptions{
		Store: approval.NewStore(e.clock.Now, approval.DefaultLimits, func(context.Context, string, approval.Approval, approval.Asker, bool) error { return nil }),
		Rules: rules, Request: approval.Request{Identity: approval.Identity{RootKey: "k"}},
		Describe: func(_ context.Context, ts []approval.Target) ([]approval.Target, error) { return ts, nil },
	}))
	if _, err := e.svc.acceptBinds(ctx, testTenant, reqs); err == nil || !strings.Contains(err.Error(), approval.CodeNeeded) {
		t.Fatalf("%v, want %s", err, approval.CodeNeeded)
	}
	if tasks, err := e.svc.tasks(testTenant).List(t.Context(), nil); err != nil || len(tasks) != 0 {
		t.Errorf("refused, and it left %+v %v", tasks, err)
	}
	if err := e.svc.Resume(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.settle(t)
	for _, r := range reqs {
		if got := e.servers.keyName(r.Server.ID); got != "old" {
			t.Errorf("after a start, %s has %q", r.Server.ID, got)
		}
	}
}

// readStore calls onRead, once, after a key pair was read.
type readStore struct {
	store.Store
	onRead func()
}

func (s *readStore) Get(ctx context.Context, sc store.Scope, id string) (store.Record, error) {
	rec, err := s.Store.Get(ctx, sc, id)
	if f := s.onRead; f != nil && sc.Kind == kindKeypair {
		s.onRead = nil
		f()
	}
	return rec, err
}

// A key pair that takes the name of the one that was checked keeps its own
// private key.
func TestPrivateKeyOfAnotherKeyPairIsLeftAlone(t *testing.T) {
	t.Parallel()
	pub, priv := mustGenTestRSA(t)
	protection := &keyProtectionWire{Encryption: &encryptionWire{Type: "default"}}
	imported := *protection
	imported.PrivateKey = priv
	for name, call := range map[string]struct{ method, path, body string }{
		"import": {http.MethodPost, "/v3/{project}/keypairs/private-key/import", mustJSON(t, importPrivateKeyRequest{
			Keypair: &importPrivateKeyAction{Name: "web", KeyProtection: &imported},
		})},
		"clear": {http.MethodDelete, "/v3/{project}/keypairs/web/private-key", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st := &readStore{Store: store.NewMemory()}
			e := newEnvOpts(t, st, nil)
			create := func(kp createKeypairAction) {
				t.Helper()
				kp.Name = "web"
				if code, out := e.call(t, http.MethodPost, "/v3/{project}/keypairs", mustJSON(t, createKeypairRequest{Keypair: &kp})); code != http.StatusOK {
					t.Fatalf("%d %s", code, out)
				}
			}
			create(createKeypairAction{PublicKey: pub})
			var other Keypair
			st.onRead = func() {
				deleteKeyPair(t, e, "web")
				create(createKeypairAction{KeyProtection: protection})
				var err error
				if other, err = e.svc.keypairs(testTenant).Get(t.Context(), "web"); err != nil {
					t.Fatal(err)
				}
			}
			code, out := e.call(t, call.method, call.path, call.body)
			if code != http.StatusNotFound || !strings.Contains(string(out), errNotFound.Code) {
				t.Errorf("%d %s, want 404 %s", code, out, errNotFound.Code)
			}
			if got, err := e.svc.keypairs(testTenant).Get(t.Context(), "web"); err != nil || len(other.SealedKey) == 0 || !reflect.DeepEqual(got, other) {
				t.Errorf("the other key pair was changed (%v)", err)
			}
		})
	}
}
