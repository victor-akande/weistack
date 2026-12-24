package app

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
)

// What a signature covers, checked against a whole instance with
// -iam=enforce.

const obsLocalHost = "obs.localhost"

// presignV4 pre-signs path as the AWS SDKs do: only the host is signed.
func presignV4(method, host, path string, c identity.Credentials) string {
	mac := func(key []byte, s string) []byte {
		m := hmac.New(sha256.New, key)
		m.Write([]byte(s))
		return m.Sum(nil)
	}
	now := time.Now().UTC()
	day, at := now.Format("20060102"), now.Format("20060102T150405Z")
	scope := day + "/ap-southeast-1/s3/aws4_request"
	q := "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=" + url.QueryEscape(c.AccessKey+"/"+scope) +
		"&X-Amz-Date=" + at + "&X-Amz-Expires=3600&X-Amz-SignedHeaders=host"
	canonical := sha256.Sum256([]byte(method + "\n" + path + "\n" + q + "\nhost:" + host + "\n\nhost\nUNSIGNED-PAYLOAD"))
	key := mac(mac(mac(mac([]byte("AWS4"+c.SecretKey), day), "ap-southeast-1"), "s3"), "aws4_request")
	sig := mac(key, "AWS4-HMAC-SHA256\n"+at+"\n"+scope+"\n"+hex.EncodeToString(canonical[:]))
	return path + "?" + q + "&X-Amz-Signature=" + hex.EncodeToString(sig)
}

// presignV2 pre-signs path; keyParam (AccessKeyId or AWSAccessKeyId)
// chooses the scheme.
func presignV2(method, keyParam, path string, c identity.Credentials) string {
	expires := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	return path + "?" + keyParam + "=" + c.AccessKey + "&Expires=" + expires +
		"&Signature=" + sigcheck.PresignV2(method, c.SecretKey, expires, path)
}

// send sends a request as it is, with headers given as name, value.
func (e agentEnv) send(t *testing.T, method, host, target, body string, headers ...string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+e.inst.addr+target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	return sendRequest(t, req)
}

func sendRequest(t *testing.T, req *http.Request) (int, string) {
	t.Helper()
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	out, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, string(out)
}

// obsAsAdmin sends an OBS request signed by the administrator, which must
// succeed, and returns its body.
func (e agentEnv) obsAsAdmin(t *testing.T, method, path, body string) string {
	t.Helper()
	code, out := e.send(t, method, obsLocalHost, presignV4(method, obsLocalHost, path, e.admin), body)
	if code != http.StatusOK {
		t.Fatalf("%s %s = %d %s", method, path, code, out)
	}
	return out
}

// TestUnsignedVendorHeaders: a pre-signed URL does what its signer meant,
// whatever OBS headers its holder adds, in either family.
func TestUnsignedVendorHeaders(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	e.obsAsAdmin(t, http.MethodPut, "/private", "")
	e.obsAsAdmin(t, http.MethodPut, "/drop", "")
	e.obsAsAdmin(t, http.MethodPut, "/private/report", "not shared")
	for name, target := range map[string]string{
		"v4":     presignV4(http.MethodPut, obsLocalHost, "/drop/upload", e.admin),
		"OBS v2": presignV2(http.MethodPut, "AccessKeyId", "/drop/upload", e.admin),
		"AWS v2": presignV2(http.MethodPut, "AWSAccessKeyId", "/drop/upload", e.admin),
	} {
		if code, out := e.send(t, http.MethodPut, obsLocalHost, target, "mine"); code != http.StatusOK {
			t.Fatalf("%s: the URL as signed = %d %s", name, code, out)
		}
		for _, family := range []string{"x-obs-", "x-amz-"} {
			for header, value := range map[string]string{"copy-source": "/private/report", "acl": "public-read", "meta-added": "yes"} {
				code, out := e.send(t, http.MethodPut, obsLocalHost, target, "", family+header, value)
				if code != http.StatusForbidden || !strings.Contains(out, "SignatureDoesNotMatch") {
					t.Errorf("%s with %s%s = %d %s", name, family, header, code, out)
				}
				// The refusals must not lock the key for the next case.
				if got := e.obsAsAdmin(t, http.MethodGet, "/drop/upload", ""); got != "mine" {
					t.Fatalf("%s with %s%s: the object is now %q", name, family, header, got)
				}
			}
		}
	}
}

// TestV2SignatureNamesItsBucket: a v2 signature is for one bucket, though
// it does not cover the host that names it.
func TestV2SignatureNamesItsBucket(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	for _, bucket := range []string{"/shared", "/other"} {
		e.obsAsAdmin(t, http.MethodPut, bucket, "")
	}
	e.obsAsAdmin(t, http.MethodPut, "/shared/key", "meant")
	e.obsAsAdmin(t, http.MethodPut, "/other/shared/key", "not meant")
	const other = "other." + obsLocalHost
	for _, keyParam := range []string{"AccessKeyId", "AWSAccessKeyId"} {
		get := presignV2(http.MethodGet, keyParam, "/shared/key", e.admin)
		if code, out := e.send(t, http.MethodGet, obsLocalHost, get, ""); code != http.StatusOK || out != "meant" {
			t.Fatalf("%s: the URL as signed = %d %s", keyParam, code, out)
		}
		// The same object, addressed by its bucket's host.
		if code, out := e.send(t, http.MethodGet, "shared."+obsLocalHost, strings.TrimPrefix(get, "/shared"), ""); code != http.StatusOK || out != "meant" {
			t.Errorf("%s: the URL, virtual-hosted = %d %s", keyParam, code, out)
		}
		for what, req := range map[string][2]string{
			"reading an object":  {http.MethodGet, get},
			"writing an object":  {http.MethodPut, presignV2(http.MethodPut, keyParam, "/shared/key", e.admin)},
			"listing the bucket": {http.MethodGet, presignV2(http.MethodGet, keyParam, "/", e.admin)},
		} {
			code, out := e.send(t, req[0], other, req[1], "")
			if code != http.StatusForbidden || !strings.Contains(out, "SignatureDoesNotMatch") {
				t.Errorf("%s: %s of another bucket = %d %s", keyParam, what, code, out)
			}
			// Keep the refusals from locking the key.
			e.obsAsAdmin(t, http.MethodGet, "/shared/key", "")
		}
	}
	if got := e.obsAsAdmin(t, http.MethodGet, "/other/shared/key", ""); got != "not meant" {
		t.Errorf("the other bucket's object is now %q", got)
	}
}

// TestSignedBody: outside OBS, the signature covers the body, whatever a
// header it does not cover says about it.
func TestSignedBody(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	const signed, changed = `{"user":{"name":"as-signed"}}`, `{"user":{"name":"changed"}}`
	sum := sha256.Sum256([]byte(signed))
	hash := hex.EncodeToString(sum[:])
	for name, tc := range map[string]struct {
		before, after, body string // X-Sdk-Content-Sha256 before and after signing
		want                int
	}{
		"added hash":                 {"", hash, changed, http.StatusUnauthorized},
		"added UNSIGNED-PAYLOAD":     {"", "UNSIGNED-PAYLOAD", changed, http.StatusUnauthorized},
		"signed hash, changed body":  {hash, "", changed, http.StatusUnauthorized},
		"signed hash, the same body": {hash, "", signed, http.StatusCreated},
	} {
		req, err := http.NewRequest(http.MethodPost, "http://"+e.inst.addr+"/iam/v3/users", strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if tc.before != "" {
			req.Header.Set("X-Sdk-Content-Sha256", tc.before)
		}
		sigcheck.SignSDKHMAC(req, e.admin.AccessKey, e.admin.SecretKey, req.URL.Path, []byte(signed), time.Now())
		if tc.after != "" {
			req.Header.Set("X-Sdk-Content-Sha256", tc.after)
		}
		if code, out := sendRequest(t, req); code != tc.want {
			t.Errorf("%s = %d %s, want %d", name, code, out, tc.want)
		}
	}
}

// TestRepeatedAuthorizationParameter: an Authorization header that names
// an access key, its headers or a signature twice proves nothing, and
// counts as no use of either key.
func TestRepeatedAuthorizationParameter(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	id, other := e.newUser(t, "other", false)
	lastUsed := func() string {
		return e.call(t, http.StatusOK, e.admin, http.MethodGet, "/iam/v5/users/"+id+"/access-keys/"+other.AccessKey+"/last-used", "")
	}
	before := lastUsed()
	for name, add := range map[string]string{
		"another key before":  "Access=" + other.AccessKey + ", Access=",
		"another signature":   "Signature=0, Access=",
		"other signed header": "SignedHeaders=host, Access=",
	} {
		req, err := http.NewRequest(http.MethodGet, "http://"+e.inst.addr+"/iam/v3/auth/domains", nil)
		if err != nil {
			t.Fatal(err)
		}
		sigcheck.SignSDKHMAC(req, e.admin.AccessKey, e.admin.SecretKey, req.URL.Path, nil, time.Now())
		req.Header.Set("Authorization", strings.Replace(req.Header.Get("Authorization"), "Access=", add, 1))
		if code, out := sendRequest(t, req); code != http.StatusUnauthorized || !strings.Contains(out, "APIGW.0301") {
			t.Errorf("%s = %d %s", name, code, out)
		}
	}
	if after := lastUsed(); after != before {
		t.Errorf("the other key's last use went from %s to %s", before, after)
	}
	// The same for a version 4 signature.
	for name, add := range map[string]string{
		"another credential":   "Credential=" + other.AccessKey + "/20260101/r/s3/aws4_request, Credential=",
		"another signature v4": "Signature=0, Credential=",
	} {
		req, err := http.NewRequest(http.MethodGet, "http://"+e.inst.addr+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = obsLocalHost
		sigcheck.SignV4(req, e.admin.AccessKey, e.admin.SecretKey, "ap-southeast-1", "/", "UNSIGNED-PAYLOAD", time.Now())
		if code, out := sendRequest(t, req.Clone(t.Context())); code != http.StatusOK {
			t.Fatalf("%s, control = %d %s", name, code, out)
		}
		req.Header.Set("Authorization", strings.Replace(req.Header.Get("Authorization"), "Credential=", add, 1))
		if code, out := sendRequest(t, req); code != http.StatusForbidden || !strings.Contains(out, "SignatureDoesNotMatch") {
			t.Errorf("%s = %d %s", name, code, out)
		}
	}
	if after := lastUsed(); after != before {
		t.Errorf("the other key's last use went from %s to %s", before, after)
	}
}

// TestOldRequestsLockNoKey: rightly signed requests with an old date are
// refused, but do not count as wrong signatures, which lock a key.
func TestOldRequestsLockNoKey(t *testing.T) {
	t.Parallel()
	e := newAgentEnv(t)
	_, c := e.newUser(t, "late", false)
	for range identity.MaxFailures + 1 {
		req, err := http.NewRequest(http.MethodGet, "http://"+e.inst.addr+"/iam/v3/auth/domains", nil)
		if err != nil {
			t.Fatal(err)
		}
		sigcheck.SignSDKHMAC(req, c.AccessKey, c.SecretKey, req.URL.Path, nil, time.Now().Add(-2*sigcheck.MaxSkew))
		if code, out := sendRequest(t, req); code != http.StatusUnauthorized {
			t.Fatalf("an old request = %d %s", code, out)
		}
	}
	e.call(t, http.StatusOK, c, http.MethodGet, "/iam/v3/auth/domains", "")
	// Wrong signatures still lock it.
	wrong := identity.Credentials{AccessKey: c.AccessKey, SecretKey: "wrong"}
	for range identity.MaxFailures + 1 {
		e.call(t, http.StatusUnauthorized, wrong, http.MethodGet, "/iam/v3/auth/domains", "")
	}
	e.call(t, http.StatusUnauthorized, c, http.MethodGet, "/iam/v3/auth/domains", "")
}
