package obs

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/store"
)

const testAccount = "0123456789abcdef0123456789abcdee"

// accountBucket makes a bucket that belongs to testAccount.
func (e *env) accountBucket(t *testing.T, name string) Bucket {
	t.Helper()
	b, err := e.svc.CreateBucket(t.Context(), auth.AccountOwnerPrefix+testAccount, testRegion, name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// approver approves requests to a service, as its administrator does.
type approver struct {
	svc       *Service
	approvals *approval.Store
	rules     *approval.Rules
}

func newApprover(t *testing.T, svc *Service, requests int) approver {
	t.Helper()
	rules, err := approval.ParseRules([]byte(`{"version":1,"rules":[{"id":"r","actions":["obs:object:*"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	limits := approval.DefaultLimits
	limits.PerIdentity, limits.Total, limits.Ended, limits.EndedTotal = requests, requests, requests, requests
	record := func(context.Context, string, approval.Approval, approval.Asker, bool) error { return nil }
	return approver{svc, approval.NewStore(svc.now, limits, record), rules}
}

// call approves one request about key k of b, sends it again, and runs do
// as its handler, in the bucket. confirming runs while do is in Confirm.
func (a approver) call(ctx context.Context, b Bucket, id, action, method string, confirming func(), do func(context.Context) error) error {
	handling := false
	request := func() *approval.Call {
		return approval.NewCall(approval.CallOptions{
			Store: a.approvals, Rules: a.rules,
			Request: approval.Request{Identity: approval.Identity{RootKey: "K"}, Method: method, Path: "/" + b.Name + "/k", RawQuery: id},
			Describe: func(_ context.Context, ts []approval.Target) ([]approval.Target, error) {
				if handling {
					confirming()
				}
				return ts, nil
			},
			Dependents: approval.Dependents(approval.Where{AccountID: testAccount}, a.svc.ApprovalListers()),
		})
	}
	check := approval.Check{Action: actions.MustLookup(action), URNs: []string{ObjectURN(b.Name, "k")}}
	waits, err := request().Allow(ctx, check)
	waiting, ok := a.approvals.Get(waits)
	if !ok {
		return fmt.Errorf("nothing waits: %w", err)
	}
	if _, err := a.approvals.Decide(ctx, waits, waiting.Set, true, approval.HowAdministrator, approval.Asker{}); err != nil {
		return err
	}
	c := request()
	ctx = approval.With(ctx, c)
	if _, err := c.Allow(ctx, check); err != nil {
		return err
	}
	handling = true
	return a.svc.inBucket(ctx, b.Owner, b, func() error { return do(ctx) })
}

// confirmedKey is the context key of what a request's Confirm looked at.
type confirmedKey struct{}

// checkedStore calls check before each write and delete of the kind.
type checkedStore struct {
	store.Store
	kind  string
	check func(context.Context)
}

func (c checkedStore) Put(ctx context.Context, sc store.Scope, id string, data []byte) (store.Record, error) {
	if sc.Kind == c.kind {
		c.check(ctx)
	}
	return c.Store.Put(ctx, sc, id, data)
}

func (c checkedStore) Delete(ctx context.Context, sc store.Scope, id string) error {
	if sc.Kind == c.kind {
		c.check(ctx)
	}
	return c.Store.Delete(ctx, sc, id)
}

// A change of an object is made to what its approval was compared with:
// no other write or delete comes between.
func TestNothingComesBetweenConfirmAndWrite(t *testing.T) {
	t.Parallel()
	const callers, rounds = 50, 4
	e := newEnv(t)
	b := e.accountBucket(t, "shared")
	a := newApprover(t, e.svc, callers*rounds)
	under := func() string {
		o, err := e.svc.lookUp(context.Background(), b.Name, "k")
		if err != nil {
			t.Error(err)
		}
		return o.object.Blob
	}
	var writes, refusals atomic.Int32
	e.svc.store = checkedStore{e.store, objectScope(b.Name).Kind, func(ctx context.Context) {
		if want, ok := ctx.Value(confirmedKey{}).(*string); !ok || *want != under() {
			t.Error("what was there changed after it was confirmed")
		}
		writes.Add(1)
	}}
	var wg sync.WaitGroup
	for i := range callers {
		wg.Go(func() {
			for j := range rounds {
				confirmed := "never asked"
				ctx := context.WithValue(context.Background(), confirmedKey{}, &confirmed)
				confirming := func() {
					confirmed = under()
					for range 20 { // let others in, if they can
						runtime.Gosched()
					}
				}
				id := fmt.Sprintf("x=%d-%d", i, j)
				var err error
				if i%5 == 0 {
					err = a.call(ctx, b, id, actionDeleteObject, http.MethodDelete, confirming, func(ctx context.Context) error {
						_, err := e.svc.deleteObjects(ctx, b, []string{"k"})
						return err
					})
				} else {
					err = a.call(ctx, b, id, actionPutObject, http.MethodPut, confirming, func(ctx context.Context) error {
						return e.svc.putObject(ctx, b.Name, Object{Key: "k", Blob: storedBody(e.svc)}, confirmPut(ctx, b))
					})
				}
				var refused *apierr.Error
				if errors.As(err, &refused) {
					refusals.Add(1)
				} else if err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if writes.Load() == 0 || refusals.Load() == 0 {
		t.Errorf("%d writes and %d refusals: nothing raced", writes.Load(), refusals.Load())
	}
}

// While a delete or an upload is being confirmed, another upload of its key
// waits.
func TestRivalWaitsForConfirm(t *testing.T) {
	t.Parallel()
	const brief = 100 * time.Millisecond
	for method, tt := range map[string]struct {
		action string
		do     func(context.Context, *Service, Bucket) error
	}{
		http.MethodDelete: {actionDeleteObject, func(ctx context.Context, s *Service, b Bucket) error {
			_, err := s.deleteObjects(ctx, b, []string{"k"})
			return err
		}},
		http.MethodPut: {actionPutObject, func(ctx context.Context, s *Service, b Bucket) error {
			return s.putObject(ctx, b.Name, Object{Key: "k", Blob: storedBody(s)}, confirmPut(ctx, b))
		}},
	} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			b := e.accountBucket(t, "shared")
			put := func() error {
				return e.svc.putObject(context.Background(), b.Name, Object{Key: "k", Blob: storedBody(e.svc)}, nil)
			}
			if err := put(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			confirmed := false
			confirming := func() {
				confirmed = true
				go func() { done <- put() }()
				select {
				case err := <-done:
					t.Error("another upload came between")
					done <- err
				case <-time.After(brief):
				}
			}
			if err := newApprover(t, e.svc, 1).call(t.Context(), b, "", tt.action, method, confirming,
				func(ctx context.Context) error { return tt.do(ctx, e.svc, b) }); err != nil {
				t.Fatal(err)
			}
			if !confirmed {
				t.Fatal("it was not confirmed")
			}
			if err := <-done; err != nil {
				t.Error(err)
			}
		})
	}
}

// The approval of a call on another account's bucket would say what is in
// it. The call fails anyway, so it is not described.
func TestListersDescribeOnlyTheAccountsObjects(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.accountBucket(t, "theirs")
	if err := e.svc.putObject(t.Context(), b.Name, Object{Key: "k", Blob: storedBody(e.svc), Size: 7}, nil); err != nil {
		t.Fatal(err)
	}
	del := approval.Request{Method: http.MethodDelete, Path: "/theirs/k"}
	put := approval.Request{Method: http.MethodPut, Path: "/theirs/k"}
	cp := approval.Request{Method: http.MethodPut, Bucket: "mine", Path: "/k", Header: http.Header{"X-Obs-Copy-Source": {"theirs/k"}}}
	for account, shown := range map[string]bool{testAccount: true, "another": false, "": false} {
		for action, r := range map[string]approval.Request{actionDeleteObject: del, actionPutObject: put, actionGetObject: cp} {
			x := approval.Target{Action: action, URN: ObjectURN("theirs", "k")}
			got, err := e.svc.ApprovalListers()[action](t.Context(), approval.Where{AccountID: account}, r, x)
			if err != nil || len(got) != 1 || got[0].Of != x.URN {
				t.Fatalf("%s for %q: %+v, %v", action, account, got, err)
			}
			if (got[0].Hash != "") != shown || (got[0].Name != "") != shown {
				t.Errorf("%s for %q: %+v, want it described: %t", action, account, got[0], shown)
			}
		}
	}
}

// The gate passes the host as it was sent, and the handler takes the bucket
// in lower case.
func TestListersFindABucketInCapitals(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	b := e.accountBucket(t, "orders")
	x := approval.Target{Action: actionPutObject, URN: ObjectURN(b.Name, "k")}
	r := approval.Request{Method: http.MethodPut, Bucket: "Orders", Path: "/k"}
	got, err := e.svc.listPutObject(t.Context(), approval.Where{AccountID: testAccount}, r, x)
	if err != nil || len(got) != 1 || got[0].Hash == "" {
		t.Errorf("%+v, %v", got, err)
	}
}

// failingDelete fails the delete of one object.
type failingDelete struct {
	store.Store
	kind, id string
}

func (f failingDelete) Delete(ctx context.Context, sc store.Scope, id string) error {
	if sc.Kind == f.kind && id == f.id {
		return errors.New("the disk is broken")
	}
	return f.Store.Delete(ctx, sc, id)
}

// Of a batch, the key that failed is the one that is said to have.
func TestBatchTellsWhichKeyFailed(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.bucket(t, "data")
	for _, k := range []string{"a", "b", "c", "d"} {
		mustStatus(t, e.put(t, "/data/"+k, k, nil), http.StatusOK)
	}
	e.svc.store = failingDelete{e.store, objectScope("data").Kind, "b"}
	res := mustStatus(t, e.do(t, req{Method: http.MethodPost, Path: "/data?delete", Auth: alice,
		Body: `<Delete><Object><Key>a</Key></Object><Object><Key>b</Key></Object><Object><Key>c</Key></Object><Object><Key>d</Key></Object></Delete>`}), http.StatusOK)
	for _, want := range []string{"<Deleted><Key>a</Key></Deleted>", "<Error><Key>b</Key>", "<Deleted><Key>c</Key></Deleted>", "<Deleted><Key>d</Key></Deleted>"} {
		if !strings.Contains(res.Body, want) {
			t.Errorf("%s does not say %s", res.Body, want)
		}
	}
	for k, code := range map[string]int{"a": http.StatusNotFound, "b": http.StatusOK, "c": http.StatusNotFound, "d": http.StatusNotFound} {
		mustStatus(t, e.as(t, alice, http.MethodGet, "/data/"+k), code)
	}
}

// Each part of what makes an object, a part or an upload another one is in
// its hash. The bucket is too, as an upload can outlive it.
func TestHashesTellObjectsApart(t *testing.T) {
	t.Parallel()
	b := Bucket{Name: "b", ID: "1", Created: testEpoch}
	remade, old := b, b
	remade.ID, old.ID = "2", ""
	older := old
	older.Created = testEpoch.Add(1)
	o := Object{Key: "k", Blob: "1", ETag: "e", Size: 1, Modified: testEpoch}
	blob, etag, size, at := o, o, o, o
	blob.Blob, etag.ETag, size.Size, at.Modified = "2", "f", 2, testEpoch.Add(1)
	u := Upload{ID: "U", Key: "k", Initiated: testEpoch, Parts: map[int]Part{1: {Blob: "p"}}}
	other := u
	other.ID = "V"
	more, changed := u, u
	more.Parts = map[int]Part{1: {Blob: "p"}, 3: {Blob: "r"}}
	changed.Parts = map[int]Part{1: {Blob: "p"}, 3: {Blob: "s"}}
	first := []Part{{Blob: "p"}}
	found := func(o Object) lookedUp { return lookedUp{key: "k", object: o, found: true} }
	seen := map[string]string{}
	for name, x := range map[string]approval.Target{
		"an object":        deleteEntry(b, found(o)),
		"another body":     deleteEntry(b, found(blob)),
		"another ETag":     deleteEntry(b, found(etag)),
		"another size":     deleteEntry(b, found(size)),
		"another time":     deleteEntry(b, found(at)),
		"nothing":          deleteEntry(b, lookedUp{key: "k"}),
		"nothing at l":     deleteEntry(b, lookedUp{key: "l"}),
		"a remade bucket":  deleteEntry(remade, found(o)),
		"an end of all":    completeEntries(b, lookedUp{key: "k"}, u, first)[1],
		"with a part left": completeEntries(b, lookedUp{key: "k"}, more, first)[1],
		"with another":     completeEntries(b, lookedUp{key: "k"}, changed, first)[1],
		"an old bucket":    deleteEntry(old, found(o)),
		"an older one":     deleteEntry(older, found(o)),
		"a start":          startEntries(b, "k")[0],
		"a start in it":    startEntries(remade, "k")[0],
		"part 1":           partEntries(b, u, 1)[0],
		"part 2":           partEntries(b, u, 2)[0],
		"of another":       partEntries(b, other, 1)[0],
		"an end":           completeEntries(b, lookedUp{key: "k"}, u, []Part{{Blob: "p"}, {Blob: "q"}})[1],
		"in another order": completeEntries(b, lookedUp{key: "k"}, u, []Part{{Blob: "q"}, {Blob: "p"}})[1],
		"another end":      completeEntries(b, lookedUp{key: "k"}, other, []Part{{Blob: "p"}, {Blob: "q"}})[1],
		"the bucket":       bucketEntries(b)[0],
		"the remade one":   bucketEntries(remade)[0],
	} {
		if was, ok := seen[x.Hash]; ok || x.Hash == "" {
			t.Errorf("%s has the hash of %s", name, was)
		}
		seen[x.Hash] = name
	}
}
