package obs

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/cmk"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/policy"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

// resolvingKeys is fakeKeys with a pure Resolve, counting the data keys
// it makes (each of which, for a default key, would create the key).
type resolvingKeys struct {
	fakeKeys
	made atomic.Int32
}

func (k *resolvingKeys) NewDataKey(ctx context.Context, region, keyID, service string) (cmk.DataKey, error) {
	k.made.Add(1)
	return k.fakeKeys.NewDataKey(ctx, region, keyID, service)
}

func (k *resolvingKeys) Resolve(_ context.Context, region, keyID, _ string) (string, error) {
	if keyID == "" {
		keyID = "*"
	}
	if keyID == "missing" {
		return "", cmk.ErrNotFound
	}
	return "kms:" + region + ":acct:KeyId:" + keyID, nil
}

// R1-2 and C-1 (#178): OBS checks kms:cmk:createDataKey on the resolved
// key, with that key's tags from KMS's lookup, before it makes a data key;
// a refused upload makes none, so it creates no default key.
func TestSSEKMSKeyTagsAreCheckedBeforeTheDataKey(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, keyID, value string
		want               int
	}{
		{"matching key tag", "k1", "x", http.StatusOK},
		{"other key tag", "k1", "y", http.StatusForbidden},
		{"default key, not yet made", "", "x", http.StatusForbidden},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			doc := `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["obs:*:*"],"Resource":["*"]},` +
				`{"Effect":"Allow","Action":["kms:cmk:createDataKey"],"Resource":["*"],"Condition":{"StringEquals":{"g:ResourceTag/team":["` + c.value + `"]}}}]}`
			p, err := policy.Parse([]byte(doc))
			if err != nil {
				t.Fatal(err)
			}
			st := store.NewMemory()
			t.Cleanup(func() { _ = st.Close() })
			svc, err := New(Deps{Store: st, IDs: ids.NewSeeded(3), Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), DataDir: t.TempDir()})
			if err != nil {
				t.Fatal(err)
			}
			keys := &resolvingKeys{fakeKeys: fakeKeys{disabled: map[string]bool{}}}
			svc.keys = keys
			router := chi.NewRouter()
			svc.Routes(router)
			lookups := map[authz.TagSource]authz.TagLookup{
				{Service: "kms", Type: "keyid"}: func(_ context.Context, u authz.URN) ([]authz.Tag, bool, error) {
					if u.Path != "k1" {
						return nil, false, nil
					}
					return []authz.Tag{{Key: "team", Value: "x"}}, true, nil
				},
			}
			do := func(method, path string, headers ...string) int {
				body := ""
				if method == http.MethodPut && strings.Count(path, "/") > 1 {
					body = "body"
				}
				r := httptest.NewRequest(method, path, strings.NewReader(body))
				r.Host = testHost
				for i := 0; i+1 < len(headers); i += 2 {
					r.Header.Set(headers[i], headers[i+1])
				}
				g := authz.NewGate(authz.GateOptions{
					Principal: identity.Principal{AccountID: "acct", UserID: "u1", UserName: "dev"}, Account: "acct",
					Provider: policyProvider{[]policy.Source{{Name: "test", Policy: p}}}, ResourceTags: lookups,
				})
				ctx := reqctx.With(r.Context(), &reqctx.Info{RequestID: "r", Service: "obs", Region: testRegion})
				w := httptest.NewRecorder()
				router.ServeHTTP(w, r.WithContext(authz.WithGate(ctx, g)))
				return w.Code
			}
			if code := do(http.MethodPut, "/enc"); code != http.StatusOK {
				t.Fatalf("bucket = %d", code)
			}
			h := []string{"x-obs-server-side-encryption", "kms"}
			if c.keyID != "" {
				h = append(h, "x-obs-server-side-encryption-kms-key-id", c.keyID)
			}
			if code := do(http.MethodPut, "/enc/o", h...); code != c.want {
				t.Fatalf("upload = %d, want %d", code, c.want)
			}
			made := keys.made.Load()
			if c.want == http.StatusOK && made != 1 || c.want != http.StatusOK && made != 0 {
				t.Errorf("data keys made = %d", made)
			}
			if c.want != http.StatusOK {
				if code := do(http.MethodHead, "/enc/o"); code != http.StatusNotFound {
					t.Errorf("refused upload left an object: HEAD = %d", code)
				}
			}
		})
	}
}
