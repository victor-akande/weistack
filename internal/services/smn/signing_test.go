package smn

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/core/vault"
)

func TestSigningStringToSign(t *testing.T) {
	t.Parallel()

	t.Run("notification example from docs", func(t *testing.T) {
		t.Parallel()
		fields := map[string]any{
			"type":              "Notification",
			"message_id":        "88c726942175432bac921eafd0036163",
			"topic_urn":         "urn:smn:regionId:74dc9e44d0cc4573adfce91cdfdd3ba9:xxxx",
			"subject":           "demo",
			"message":           "My test message",
			"timestamp":         "2016-08-15T07:29:16Z",
			"unsubscribe_url":   "https://example.com/unsub",
			"signing_cert_url":  "https://example.com/cert.pem",
			"signature_version": "v1",
		}
		// Exact example from docs/ug-http-signature-verification.txt.
		want := "message\nMy test message\n" +
			"message_id\n88c726942175432bac921eafd0036163\n" +
			"subject\ndemo\n" +
			"timestamp\n2016-08-15T07:29:16Z\n" +
			"topic_urn\nurn:smn:regionId:74dc9e44d0cc4573adfce91cdfdd3ba9:xxxx\n" +
			"type\nNotification\n"

		got, err := stringToSign(fields)
		if err != nil {
			t.Fatalf("stringToSign: %v", err)
		}
		if got != want {
			t.Fatalf("stringToSign mismatch:\ngot:\n%q\nwant:\n%q", got, want)
		}
	})

	t.Run("notification empty and absent subject omitted", func(t *testing.T) {
		t.Parallel()
		want := "message\nhello\n" +
			"message_id\nm1\n" +
			"timestamp\n2026-12-02T12:00:00Z\n" +
			"topic_urn\nurn:smn:ap-southeast-1:0123456789abcdef0123456789abcdef:t1\n" +
			"type\nNotification\n"

		for _, subjectPresent := range []bool{false, true} {
			fields := map[string]any{
				"type":       "Notification",
				"message_id": "m1",
				"topic_urn":  "urn:smn:ap-southeast-1:0123456789abcdef0123456789abcdef:t1",
				"message":    "hello",
				"timestamp":  "2026-12-02T12:00:00Z",
			}
			if subjectPresent {
				fields["subject"] = ""
			}
			got, err := stringToSign(fields)
			if err != nil {
				t.Fatalf("stringToSign(subjectPresent=%v): %v", subjectPresent, err)
			}
			if got != want {
				t.Fatalf("subjectPresent=%v:\ngot:  %q\nwant: %q", subjectPresent, got, want)
			}
		}
	})

	t.Run("subscription confirmation example from docs", func(t *testing.T) {
		t.Parallel()
		fields := map[string]any{
			"type":              "SubscriptionConfirmation",
			"message_id":        "def5c309cbff44d5a870787ed937edf8",
			"topic_urn":         "urn:smn:regionId:d91989905b8449b896f3a4f0ad57222d:demo",
			"message":           "You are invited to subscribe to topic: urn:smn:regionId:d91989905b8449b896f3a4f0ad57222d:demo. To confirm this subscription, please visit the following SubscribeURL in this message.",
			"subscribe_url":     "https://IP address/smn/subscription/confirm?Region ID&Token&Topic URN:demo",
			"timestamp":         "2016-08-15T07:29:16Z",
			"signing_cert_url":  "https://example.com/cert.pem",
			"signature_version": "v1",
		}
		// Exact example from docs/ug-http-signature-verification.txt.
		want := "message\nYou are invited to subscribe to topic: urn:smn:regionId:d91989905b8449b896f3a4f0ad57222d:demo. To confirm this subscription, please visit the following SubscribeURL in this message.\n" +
			"message_id\ndef5c309cbff44d5a870787ed937edf8\n" +
			"subscribe_url\nhttps://IP address/smn/subscription/confirm?Region ID&Token&Topic URN:demo\n" +
			"timestamp\n2016-08-15T07:29:16Z\n" +
			"topic_urn\nurn:smn:regionId:d91989905b8449b896f3a4f0ad57222d:demo\n" +
			"type\nSubscriptionConfirmation\n"

		got, err := stringToSign(fields)
		if err != nil {
			t.Fatalf("stringToSign: %v", err)
		}
		if got != want {
			t.Fatalf("stringToSign mismatch:\ngot:\n%q\nwant:\n%q", got, want)
		}
	})

	t.Run("unsubscribe confirmation", func(t *testing.T) {
		t.Parallel()
		fields := map[string]any{
			"type":          "UnsubscribeConfirmation",
			"message_id":    "m2",
			"topic_urn":     "urn:smn:ap-southeast-1:0123456789abcdef0123456789abcdef:t1",
			"message":       "unsubscribed",
			"subscribe_url": "http://127.0.0.1:8780/smn/rest/v2/notifications/subscription/confirm?token=abc",
			"timestamp":     "2026-12-02T12:00:00Z",
		}
		want := "message\nunsubscribed\n" +
			"message_id\nm2\n" +
			"subscribe_url\nhttp://127.0.0.1:8780/smn/rest/v2/notifications/subscription/confirm?token=abc\n" +
			"timestamp\n2026-12-02T12:00:00Z\n" +
			"topic_urn\nurn:smn:ap-southeast-1:0123456789abcdef0123456789abcdef:t1\n" +
			"type\nUnsubscribeConfirmation\n"

		got, err := stringToSign(fields)
		if err != nil {
			t.Fatalf("stringToSign: %v", err)
		}
		if got != want {
			t.Fatalf("stringToSign mismatch:\ngot:\n%q\nwant:\n%q", got, want)
		}
	})
}

func TestSignAndVerifyMessage(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	rec, priv, err := e.svc.ensureSigningKey(context.Background(), testRegion)
	if err != nil {
		t.Fatalf("ensureSigningKey: %v", err)
	}
	if region, ok := parseCertID(rec.ID); !ok || region != testRegion {
		t.Fatalf("unexpected cert ID %q (region=%q ok=%v)", rec.ID, region, ok)
	}
	if priv.N.BitLen() != signingKeyBits {
		t.Fatalf("key bits = %d, want %d", priv.N.BitLen(), signingKeyBits)
	}

	block, _ := pem.Decode([]byte(rec.CertPEM))
	if block == nil {
		t.Fatalf("CertPEM did not decode: %q", rec.CertPEM)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if cert.Subject.CommonName != "WeiStack SMN signing "+testRegion {
		t.Errorf("CN = %q, want %q", cert.Subject.CommonName, "WeiStack SMN signing "+testRegion)
	}
	if len(cert.Subject.Organization) != 1 || cert.Subject.Organization[0] != "WeiStack" {
		t.Errorf("O = %v, want [WeiStack]", cert.Subject.Organization)
	}
	if !cert.NotBefore.Equal(testEpoch) {
		t.Errorf("NotBefore = %v, want %v", cert.NotBefore, testEpoch)
	}
	if !cert.NotAfter.Equal(testEpoch.AddDate(10, 0, 0)) {
		t.Errorf("NotAfter = %v, want %v", cert.NotAfter, testEpoch.AddDate(10, 0, 0))
	}
	if cert.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Errorf("KeyUsage = %v, want %v", cert.KeyUsage, x509.KeyUsageDigitalSignature)
	}
	if cert.SignatureAlgorithm != x509.SHA256WithRSA {
		t.Errorf("SignatureAlgorithm = %v, want %v", cert.SignatureAlgorithm, x509.SHA256WithRSA)
	}
	if cert.SerialNumber.Sign() <= 0 || cert.SerialNumber.BitLen() > 128 {
		t.Errorf("SerialNumber invalid: %v (bits=%d)", cert.SerialNumber, cert.SerialNumber.BitLen())
	}

	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("cert public key is %T, want *rsa.PublicKey", cert.PublicKey)
	}

	cases := []map[string]any{
		{
			"type":       "Notification",
			"message_id": "m1",
			"topic_urn":  "urn:smn:ap-southeast-1:0123456789abcdef0123456789abcdef:t1",
			"subject":    "sub",
			"message":    "hello",
			"timestamp":  "2026-12-02T12:00:00Z",
		},
		{
			"type":       "Notification",
			"message_id": "m2",
			"topic_urn":  "urn:smn:ap-southeast-1:0123456789abcdef0123456789abcdef:t1",
			"subject":    "",
			"message":    "no subject",
			"timestamp":  "2026-12-02T12:00:00Z",
		},
		{
			"type":          "SubscriptionConfirmation",
			"message_id":    "m3",
			"topic_urn":     "urn:smn:ap-southeast-1:0123456789abcdef0123456789abcdef:t1",
			"message":       "confirm",
			"subscribe_url": "http://127.0.0.1:8780/smn/rest/v2/notifications/subscription/confirm?token=x",
			"timestamp":     "2026-12-02T12:00:00Z",
		},
	}

	for i, fields := range cases {
		sigB64, err := signSMNMessage(priv, fields)
		if err != nil {
			t.Fatalf("case %d signSMNMessage: %v", i, err)
		}
		sig, err := base64.StdEncoding.DecodeString(sigB64)
		if err != nil {
			t.Fatalf("case %d base64 decode: %v", i, err)
		}
		sts := buildStringToSign(fields)
		sum := sha256.Sum256([]byte(sts))
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
			t.Fatalf("case %d VerifyPKCS1v15: %v", i, err)
		}
	}
}

func TestSigningKeyConcurrency(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	const workers = 8
	type result struct {
		rec  SigningKey
		priv *rsa.PrivateKey
		err  error
	}
	results := make([]result, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			rec, priv, err := e.svc.ensureSigningKey(context.Background(), testRegion)
			results[idx] = result{rec: rec, priv: priv, err: err}
		}(i)
	}
	close(start)
	wg.Wait()

	first := results[0]
	if first.err != nil {
		t.Fatalf("worker 0 error: %v", first.err)
	}
	for i := 1; i < workers; i++ {
		if results[i].err != nil {
			t.Fatalf("worker %d error: %v", i, results[i].err)
		}
		if results[i].rec.ID != first.rec.ID {
			t.Errorf("worker %d ID = %q, want %q", i, results[i].rec.ID, first.rec.ID)
		}
		if results[i].rec.CertPEM != first.rec.CertPEM {
			t.Errorf("worker %d CertPEM differs", i)
		}
		if !results[i].priv.Equal(first.priv) {
			t.Errorf("worker %d private key differs", i)
		}
	}

	stored, err := e.svc.signingKeys(testRegion).List(context.Background(), nil)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(stored) != 1 {
		t.Fatalf("stored signing keys = %d, want 1", len(stored))
	}

	otherRec, otherPriv, err := e.svc.ensureSigningKey(context.Background(), "cn-north-4")
	if err != nil {
		t.Fatalf("ensureSigningKey(cn-north-4): %v", err)
	}
	if otherRec.ID == first.rec.ID || otherPriv.Equal(first.priv) {
		t.Fatalf("different regions should not share a signing key")
	}
}

func TestSigningKeyBoltPersistence(t *testing.T) {
	t.Parallel()

	dbPath := filepath.Join(t.TempDir(), "weistack.db")
	vkey, err := vault.NewKey()
	if err != nil {
		t.Fatalf("vault.NewKey: %v", err)
	}
	vlt, err := vault.New(vkey)
	if err != nil {
		t.Fatalf("vault.New: %v", err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	clock := lifecycle.NewFakeClock(testEpoch)

	st1, err := store.OpenBolt(dbPath)
	if err != nil {
		t.Fatalf("OpenBolt(1): %v", err)
	}
	svc1, err := New(Deps{
		Store: st1, IDs: ids.NewSeeded(7), Logger: log, Vault: vlt, Clock: clock,
	})
	if err != nil {
		t.Fatalf("smn.New(1): %v", err)
	}
	rec1, priv1, err := svc1.ensureSigningKey(context.Background(), testRegion)
	if err != nil {
		t.Fatalf("ensureSigningKey(1): %v", err)
	}
	if err := st1.Close(); err != nil {
		t.Fatalf("Close(1): %v", err)
	}

	// Verify the private key is sealed (never plaintext) in the raw Bolt file.
	rawDB, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", dbPath, err)
	}
	if !bytes.Contains(rawDB, []byte("BEGIN CERTIFICATE")) {
		t.Fatalf("expected certificate PEM in raw Bolt bytes")
	}
	if bytes.Contains(rawDB, []byte("PRIVATE KEY")) {
		t.Fatalf("private key PEM found in plaintext in raw Bolt bytes")
	}

	st2, err := store.OpenBolt(dbPath)
	if err != nil {
		t.Fatalf("OpenBolt(2): %v", err)
	}
	t.Cleanup(func() { _ = st2.Close() })

	svc2, err := New(Deps{
		Store: st2, IDs: ids.NewSeeded(99), Logger: log, Vault: vlt, Clock: clock,
	})
	if err != nil {
		t.Fatalf("smn.New(2): %v", err)
	}
	rec2, priv2, err := svc2.ensureSigningKey(context.Background(), testRegion)
	if err != nil {
		t.Fatalf("ensureSigningKey(2): %v", err)
	}
	if rec2.ID != rec1.ID {
		t.Errorf("ID after reopen = %q, want %q", rec2.ID, rec1.ID)
	}
	if rec2.CertPEM != rec1.CertPEM {
		t.Errorf("CertPEM changed after reopen")
	}
	if !priv2.Equal(priv1) {
		t.Errorf("private key changed after reopen")
	}
}

func TestCertDownloadRoutes(t *testing.T) {
	t.Parallel()
	// Run under IAMEnforce with no credentials to verify both cert routes are public.
	e := newEnvWith(t, envOptions{iam: config.IAMEnforce})

	rec, _, err := e.svc.ensureSigningKey(context.Background(), testRegion)
	if err != nil {
		t.Fatalf("ensureSigningKey: %v", err)
	}

	routes := []string{
		"/smn/" + rec.ID,
		"/v2/notifications/certifications/download/" + rec.ID,
	}
	for _, path := range routes {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host = testHost
		w := httptest.NewRecorder()
		e.handler.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200: %s", path, w.Code, w.Body.String())
		}
		if ct := w.Header().Get("Content-Type"); ct != "application/x-pem-file" {
			t.Errorf("GET %s Content-Type = %q, want application/x-pem-file", path, ct)
		}
		if w.Body.String() != rec.CertPEM {
			t.Errorf("GET %s body mismatch", path)
		}
	}

	badIDs := []string{
		"SMN_" + testRegion + "_00000000-0000-4000-8000-000000000000.pem", // unknown
		"not-a-cert",
		"SMN_" + testRegion + "_not-a-uuid.pem",
		"SMN__00000000-0000-4000-8000-000000000000.pem",
	}
	for _, prefix := range []string{"/smn/", "/v2/notifications/certifications/download/"} {
		for _, id := range badIDs {
			status, raw := e.call(t, http.MethodGet, prefix+id, "")
			if status != http.StatusNotFound {
				t.Fatalf("GET %s status = %d, want 404: %s", prefix+id, status, raw)
			}
			var errBody struct {
				RequestID string `json:"request_id"`
				Code      string `json:"code"`
				Message   string `json:"message"`
			}
			if err := json.Unmarshal(raw, &errBody); err != nil {
				t.Fatalf("GET %s decode error body: %v (%s)", prefix+id, err, raw)
			}
			if errBody.Code != "WeiStack.0404" {
				t.Errorf("GET %s code = %q, want WeiStack.0404", prefix+id, errBody.Code)
			}
		}
	}
}
