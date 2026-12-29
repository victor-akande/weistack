package obs

import (
	"crypto/md5" //nolint:gosec // Content-MD5
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/core/cmk"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/vault"
	"github.com/victor-akande/weistack/internal/services/kms"
)

// newKMSEnv is newEnv with a real KMS, which has no keys yet, and buckets
// src and dst.
func newKMSEnv(t *testing.T) (e *env, hasDefault func() bool) {
	t.Helper()
	e = newEnv(t)
	acct, err := identity.NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	cred, err := identity.NewCredentials()
	if err != nil {
		t.Fatal(err)
	}
	key, err := vault.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	vlt, err := vault.New(key)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := kms.New(kms.Deps{Store: e.store, Logger: e.svc.log, IDs: ids.NewSeeded(3), Vault: vlt,
		Directory: identity.NewDirectory(acct, cred), DefaultProjectID: testProject})
	if err != nil {
		t.Fatal(err)
	}
	e.svc.keys = keys
	mustStatus(t, e.as(t, alice, http.MethodPut, "/src"), http.StatusOK)
	mustStatus(t, e.as(t, alice, http.MethodPut, "/dst"), http.StatusOK)
	b, err := e.svc.buckets().Get(t.Context(), "dst")
	if err != nil {
		t.Fatal(err)
	}
	return e, func() bool {
		_, err := keys.ResolveAlias(t.Context(), b.Region, "obs/default")
		if err != nil && !errors.Is(err, cmk.ErrNotFound) {
			t.Fatal(err)
		}
		return err == nil
	}
}

// TestDefaultKeyIsMadeByAcceptedWritesOnly: obs/default is made by the
// first encrypted write that is accepted, not by one that is refused (#429),
// and opens what that write stored.
func TestDefaultKeyIsMadeByAcceptedWritesOnly(t *testing.T) {
	t.Parallel()
	const body = "the body of an encrypted object, over more than one block"
	sum := func(s string) string {
		m := md5.Sum([]byte(s)) //nolint:gosec // Content-MD5
		return base64.StdEncoding.EncodeToString(m[:])
	}
	for _, data := range []string{"AES256", "SM4"} {
		encrypted := func(more ...string) map[string]string {
			h := map[string]string{"x-obs-server-side-encryption": "kms", "x-obs-server-side-data-encryption": data}
			for i := 0; i < len(more); i += 2 {
				h[more[i]] = more[i+1]
			}
			return h
		}
		put := func(t *testing.T, e *env, path, body string, h map[string]string) resp {
			t.Helper()
			return e.do(t, req{Method: http.MethodPut, Path: path, Auth: alice, Body: body, Headers: h})
		}
		writes := map[string]func(t *testing.T, e *env) resp{
			"upload": func(t *testing.T, e *env) resp { return put(t, e, "/dst/a", body, encrypted("Content-MD5", sum(body))) },
			"copy": func(t *testing.T, e *env) resp {
				mustStatus(t, put(t, e, "/src/a", body, nil), http.StatusOK)
				return put(t, e, "/dst/a", "", encrypted("x-obs-copy-source", "/src/a"))
			},
			"multipart upload": func(t *testing.T, e *env) resp {
				id := e.initiate(t, "/dst/a", encrypted())
				part := mustStatus(t, e.do(t, req{Method: http.MethodPut, Path: "/dst/a?partNumber=1&uploadId=" + id, Auth: alice, Body: body}), http.StatusOK)
				return e.do(t, req{Method: http.MethodPost, Path: "/dst/a?uploadId=" + id, Auth: alice,
					Body: "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>" + part.Header.Get("ETag") + "</ETag></Part></CompleteMultipartUpload>"})
			},
		}
		for name, write := range writes {
			t.Run(name+" "+data, func(t *testing.T) {
				t.Parallel()
				e, hasDefault := newKMSEnv(t)
				wantError(t, put(t, e, "/dst/a", body, encrypted("Content-MD5", sum("another"))), http.StatusBadRequest, "BadDigest")
				if hasDefault() {
					t.Fatal("a refused upload made obs/default")
				}
				res := mustStatus(t, write(t, e), http.StatusOK)
				if !hasDefault() {
					t.Fatal("the accepted write made no obs/default")
				}
				if urn := res.Header.Get("x-obs-server-side-encryption-kms-key-id"); name != "multipart upload" && !strings.Contains(urn, ":key/") {
					t.Errorf("the response names the key %q", urn)
				}
				if got := mustStatus(t, e.as(t, alice, http.MethodGet, "/dst/a"), http.StatusOK); got.Body != body {
					t.Errorf("read back %q", got.Body)
				}
				o, err := e.svc.objects("dst").Get(t.Context(), "a")
				if err != nil || o.SSE == nil || o.SSE.KeyURN == "" || len(o.SSE.DataKey) == 0 {
					t.Fatalf("the stored encryption is %+v, %v", o.SSE, err)
				}
			})
		}
	}
}
