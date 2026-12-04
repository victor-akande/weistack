package smn

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
)

type receivedMsg struct {
	Headers http.Header
	Raw     []byte
	Fields  map[string]any
}

// testReceiver is a local HTTP/HTTPS receiver that records each SMN POST and
// verifies its signature using the downloaded signing_cert_url, matching
// Huawei Cloud's Go verification sample.
type testReceiver struct {
	srv     *httptest.Server
	handler http.Handler
	mu      sync.Mutex
	msgs    []receivedMsg
	certs   map[string]*rsa.PublicKey
	notify  chan struct{}
}

func newTestReceiver(t *testing.T, handler http.Handler) *testReceiver {
	t.Helper()
	rc := &testReceiver{
		handler: handler,
		certs:   make(map[string]*rsa.PublicKey),
		notify:  make(chan struct{}, 64),
	}
	rc.srv = httptest.NewServer(http.HandlerFunc(rc.serve))
	t.Cleanup(rc.srv.Close)
	return rc
}

func (rc *testReceiver) serve(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var fields map[string]any
	_ = json.Unmarshal(raw, &fields)

	rc.mu.Lock()
	rc.msgs = append(rc.msgs, receivedMsg{
		Headers: r.Header.Clone(),
		Raw:     raw,
		Fields:  fields,
	})
	rc.mu.Unlock()
	select {
	case rc.notify <- struct{}{}:
	default:
	}
	w.WriteHeader(http.StatusOK)
}

func (rc *testReceiver) messages() []receivedMsg {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	out := make([]receivedMsg, len(rc.msgs))
	copy(out, rc.msgs)
	return out
}

func (rc *testReceiver) verify(t *testing.T, msg receivedMsg) {
	t.Helper()
	certURL, _ := msg.Fields["signing_cert_url"].(string)
	if certURL == "" {
		t.Fatalf("missing signing_cert_url in %s", msg.Raw)
	}
	pub, err := rc.fetchPub(certURL)
	if err != nil {
		t.Fatalf("fetch cert %q: %v", certURL, err)
	}
	sigB64, _ := msg.Fields["signature"].(string)
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	sts := buildStringToSign(msg.Fields)
	sum := sha256.Sum256([]byte(sts))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
		t.Fatalf("signature verify failed: %v\nstring to sign:\n%s", err, sts)
	}
}

func (rc *testReceiver) fetchPub(certURL string) (*rsa.PublicKey, error) {
	rc.mu.Lock()
	pub := rc.certs[certURL]
	rc.mu.Unlock()
	if pub != nil {
		return pub, nil
	}
	req, err := http.NewRequest(http.MethodGet, certURL, nil)
	if err != nil {
		return nil, err
	}
	w := httptest.NewRecorder()
	rc.handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		return nil, fmt.Errorf("cert GET %s = %d %s", certURL, w.Code, w.Body.String())
	}
	block, _ := pem.Decode(w.Body.Bytes())
	if block == nil {
		return nil, fmt.Errorf("invalid PEM from %s", certURL)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	rsaPub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("cert key is %T, want *rsa.PublicKey", cert.PublicKey)
	}
	rc.mu.Lock()
	rc.certs[certURL] = rsaPub
	rc.mu.Unlock()
	return rsaPub, nil
}

func buildStringToSign(fields map[string]any) string {
	typ, _ := fields["type"].(string)
	var keys []string
	if typ == "Notification" {
		keys = []string{"message", "message_id", "subject", "timestamp", "topic_urn", "type"}
	} else {
		keys = []string{"message", "message_id", "subscribe_url", "timestamp", "topic_urn", "type"}
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		v, ok := fields[k].(string)
		if !ok || (k == "subject" && v == "") {
			continue
		}
		b.WriteString(k)
		b.WriteByte('\n')
		b.WriteString(v)
		b.WriteByte('\n')
	}
	return b.String()
}
