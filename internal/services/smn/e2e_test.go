package smn

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/audit"
)

func httpCallJSON(t *testing.T, client *http.Client, method, rawURL, body string) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, rawURL, rd)
	if err != nil {
		t.Fatalf("NewRequest(%s, %s): %v", method, rawURL, err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do(%s, %s): %v", method, rawURL, err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll(%s, %s): %v", method, rawURL, err)
	}
	return resp.StatusCode, out
}

func httpGetOK(t *testing.T, client *http.Client, rawURL string) {
	t.Helper()
	resp, err := client.Get(rawURL)
	if err != nil {
		t.Fatalf("GET %s: %v", rawURL, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s = %d %s, want 200", rawURL, resp.StatusCode, out)
	}
}

func waitForDeliverEvents(t *testing.T, sink *recordingAuditSink, want int) []audit.Event {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		var got []audit.Event
		for _, ev := range sink.list() {
			if ev.Kind == audit.KindSystem && ev.Op.Operation == taskDeliver {
				got = append(got, ev)
			}
		}
		if len(got) >= want {
			return got
		}
		select {
		case <-sink.ch:
		case <-deadline:
			t.Fatalf("timed out waiting for %d %s audit events (got %d)", want, taskDeliver, len(got))
			return nil
		}
	}
}

func TestE2EDeliveryLifecycle(t *testing.T) {
	t.Parallel()
	sink := newRecordingAuditSink()
	e := newEnvWith(t, envOptions{audit: sink})

	srv := httptest.NewServer(e.handler)
	t.Cleanup(srv.Close)

	ownAddr := netip.MustParseAddrPort(srv.Listener.Addr().String())
	baseURL := srv.URL + "/smn"
	stop := e.svc.Start(t.Context(), Runtime{
		BaseURL: baseURL,
		Own:     []netip.AddrPort{ownAddr},
		Audit:   sink,
	})
	t.Cleanup(stop)

	certHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r2 := r.Clone(r.Context())
		r2.URL.Scheme = ""
		r2.URL.Host = ""
		e.handler.ServeHTTP(w, r2)
	})
	rc := newTestReceiver(t, certHandler)
	client := srv.Client()

	// 1. Create topic through the real HTTP server.
	st, out := httpCallJSON(t, client, http.MethodPost,
		baseURL+"/v2/"+testProject+"/notifications/topics",
		`{"name":"e2e-topic","display_name":"E2E Topic"}`)
	if st != http.StatusCreated {
		t.Fatalf("CreateTopic = %d %s, want 201", st, out)
	}
	tpResp := decodeInto[struct {
		TopicURN string `json:"topic_urn"`
	}](t, out)
	if tpResp.TopicURN == "" {
		t.Fatalf("empty topic_urn in %s", out)
	}

	// 2. Public endpoint is refused without -smn-allow.
	st, out = httpCallJSON(t, client, http.MethodPost,
		baseURL+"/v2/"+testProject+"/notifications/topics/"+tpResp.TopicURN+"/subscriptions",
		`{"protocol":"http","endpoint":"http://198.51.100.10/hook"}`)
	if st != http.StatusForbidden {
		t.Fatalf("public AddSubscription = %d %s, want 403", st, out)
	}
	pubErr := decodeInto[struct {
		Code string `json:"code"`
	}](t, out)
	if pubErr.Code != "SMN.0069" {
		t.Fatalf("public AddSubscription code = %q, want SMN.0069", pubErr.Code)
	}

	// 2b. A disguised metadata endpoint (decimal form of 169.254.169.254)
	// is refused at subscribe, not only at delivery (GHSA-qr96).
	st, out = httpCallJSON(t, client, http.MethodPost,
		baseURL+"/v2/"+testProject+"/notifications/topics/"+tpResp.TopicURN+"/subscriptions",
		`{"protocol":"http","endpoint":"http://2852039166/latest/meta-data"}`)
	if st != http.StatusForbidden {
		t.Fatalf("decimal-metadata AddSubscription = %d %s, want 403", st, out)
	}
	if numErr := decodeInto[struct {
		Code string `json:"code"`
	}](t, out); numErr.Code != "SMN.0069" {
		t.Fatalf("decimal-metadata AddSubscription code = %q, want SMN.0069", numErr.Code)
	}

	// 3. WeiStack's own listen port is refused.
	st, out = httpCallJSON(t, client, http.MethodPost,
		baseURL+"/v2/"+testProject+"/notifications/topics/"+tpResp.TopicURN+"/subscriptions",
		`{"protocol":"http","endpoint":"`+srv.URL+`/hook"}`)
	if st != http.StatusForbidden {
		t.Fatalf("own-port AddSubscription = %d %s, want 403", st, out)
	}
	ownErr := decodeInto[struct {
		Code string `json:"code"`
	}](t, out)
	if ownErr.Code != "SMN.0069" {
		t.Fatalf("own-port AddSubscription code = %q, want SMN.0069", ownErr.Code)
	}

	// 4. Subscribe local testReceiver with client_secret and custom header.
	hookAuth := "Bearer " + e.svc.ids.Hex32()
	subBody := `{"protocol":"http","endpoint":"` + rc.srv.URL + `/hook","extension":{"client_secret":` + mustJSONString(t, "cs-"+e.svc.ids.Hex32()) + `,"header":{"X-Hook-Auth":` + mustJSONString(t, hookAuth) + `}}}`
	st, out = httpCallJSON(t, client, http.MethodPost,
		baseURL+"/v2/"+testProject+"/notifications/topics/"+tpResp.TopicURN+"/subscriptions",
		subBody)
	if st != http.StatusCreated {
		t.Fatalf("AddSubscription = %d %s, want 201", st, out)
	}
	subResp := decodeInto[subscriptionURNResponse](t, out)
	_, _, _, subID, ok := parseSubscriptionURN(subResp.SubscriptionURN)
	if !ok {
		t.Fatalf("invalid subscription_urn %q", subResp.SubscriptionURN)
	}

	// 5. Receive and verify SubscriptionConfirmation, then GET subscribe_url.
	msg0 := waitForReceiverMsg(t, rc, 0)
	rc.verify(t, msg0)
	if got := msg0.Fields["type"]; got != deliveryTypeConfirmation {
		t.Fatalf("msg0 type = %v, want %s", got, deliveryTypeConfirmation)
	}
	if got := msg0.Fields["topic_urn"]; got != tpResp.TopicURN {
		t.Fatalf("msg0 topic_urn = %v, want %s", got, tpResp.TopicURN)
	}
	if got := msg0.Headers.Get("X-Smn-Message-Type"); got != deliveryTypeConfirmation {
		t.Errorf("msg0 X-Smn-Message-Type = %q, want %s", got, deliveryTypeConfirmation)
	}
	if got := msg0.Headers.Get("X-Hook-Auth"); got != "" {
		t.Errorf("SubscriptionConfirmation unexpectedly carried custom header: %q", got)
	}
	subscribeURL, _ := msg0.Fields["subscribe_url"].(string)
	if !strings.HasPrefix(subscribeURL, baseURL+"/rest/v2/notifications/subscription/confirm?") {
		t.Fatalf("unexpected subscribe_url %q", subscribeURL)
	}
	httpGetOK(t, client, subscribeURL)

	// 6. PublishMessage and verify Notification arrives with custom header.
	st, out = httpCallJSON(t, client, http.MethodPost,
		baseURL+"/v2/"+testProject+"/notifications/topics/"+tpResp.TopicURN+"/publish",
		`{"subject":"e2e-subject","message":"hello from e2e"}`)
	if st != http.StatusOK {
		t.Fatalf("PublishMessage = %d %s, want 200", st, out)
	}
	pubResp := decodeInto[publishMessageResponse](t, out)
	if pubResp.MessageID == "" {
		t.Fatalf("empty message_id in %s", out)
	}

	msg1 := waitForReceiverMsg(t, rc, 1)
	rc.verify(t, msg1)
	if got := msg1.Fields["type"]; got != "Notification" {
		t.Fatalf("msg1 type = %v, want Notification", got)
	}
	if got := msg1.Fields["message_id"]; got != pubResp.MessageID {
		t.Errorf("msg1 message_id = %v, want %s", got, pubResp.MessageID)
	}
	if got := msg1.Fields["subject"]; got != "e2e-subject" {
		t.Errorf("msg1 subject = %v, want e2e-subject", got)
	}
	if got := msg1.Fields["message"]; got != "hello from e2e" {
		t.Errorf("msg1 message = %v, want hello from e2e", got)
	}
	if got := msg1.Headers.Get("X-Smn-Message-Type"); got != "Notification" {
		t.Errorf("msg1 X-Smn-Message-Type = %q, want Notification", got)
	}
	if got := msg1.Headers.Get("X-Hook-Auth"); got != hookAuth {
		t.Errorf("msg1 X-Hook-Auth = %q, want %q", got, hookAuth)
	}

	// 7. GET unsubscribe_url and verify UnsubscribeConfirmation arrives.
	unsubscribeURL, _ := msg1.Fields["unsubscribe_url"].(string)
	if !strings.HasPrefix(unsubscribeURL, baseURL+"/rest/v2/notifications/subscription/unsubscribe?") {
		t.Fatalf("unexpected unsubscribe_url %q", unsubscribeURL)
	}
	httpGetOK(t, client, unsubscribeURL)

	msg2 := waitForReceiverMsg(t, rc, 2)
	rc.verify(t, msg2)
	if got := msg2.Fields["type"]; got != deliveryTypeUnsubscribed {
		t.Fatalf("msg2 type = %v, want %s", got, deliveryTypeUnsubscribed)
	}
	if got := msg2.Headers.Get("X-Hook-Auth"); got != "" {
		t.Errorf("UnsubscribeConfirmation unexpectedly carried custom header: %q", got)
	}

	sub, err := e.svc.subscriptions(testTenant).Get(t.Context(), subID)
	if err != nil {
		t.Fatalf("get subscription: %v", err)
	}
	if sub.Status != subStatusCancelled {
		t.Errorf("subscription status = %d, want %d", sub.Status, subStatusCancelled)
	}
}

func TestE2ENoSecretsInLogsOrEvents(t *testing.T) {
	t.Parallel()
	sink := newRecordingAuditSink()
	e := newEnvWith(t, envOptions{audit: sink})

	srv := httptest.NewServer(e.handler)
	t.Cleanup(srv.Close)

	ownAddr := netip.MustParseAddrPort(srv.Listener.Addr().String())
	baseURL := srv.URL + "/smn"
	stop := e.svc.Start(t.Context(), Runtime{
		BaseURL: baseURL,
		Own:     []netip.AddrPort{ownAddr},
		Audit:   sink,
	})
	t.Cleanup(stop)

	certHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r2 := r.Clone(r.Context())
		r2.URL.Scheme = ""
		r2.URL.Host = ""
		e.handler.ServeHTTP(w, r2)
	})
	rc := newTestReceiver(t, certHandler)
	client := srv.Client()

	clientSecret := "cs-" + e.svc.ids.Hex32()
	headerValue := "Bearer " + e.svc.ids.Hex32()
	secretPath := "/webhook-" + e.svc.ids.Hex32()
	queryToken := "qt-" + e.svc.ids.Hex32()
	secretQuery := "token=" + queryToken
	endpoint := rc.srv.URL + secretPath + "?" + secretQuery

	// Create topic.
	st, out := httpCallJSON(t, client, http.MethodPost,
		baseURL+"/v2/"+testProject+"/notifications/topics",
		`{"name":"secrets-topic"}`)
	if st != http.StatusCreated {
		t.Fatalf("CreateTopic = %d %s, want 201", st, out)
	}
	tpResp := decodeInto[struct {
		TopicURN string `json:"topic_urn"`
	}](t, out)

	// Subscribe with client_secret, custom header, and endpoint path + query.
	subBody := `{"protocol":"http","endpoint":` + mustJSONString(t, endpoint) +
		`,"extension":{"client_secret":` + mustJSONString(t, clientSecret) +
		`,"header":{"X-Webhook-Secret":` + mustJSONString(t, headerValue) + `}}}`
	st, out = httpCallJSON(t, client, http.MethodPost,
		baseURL+"/v2/"+testProject+"/notifications/topics/"+tpResp.TopicURN+"/subscriptions",
		subBody)
	if st != http.StatusCreated {
		t.Fatalf("AddSubscription = %d %s, want 201", st, out)
	}

	// Wait for SubscriptionConfirmation, extract confirmation token, and confirm.
	msg0 := waitForReceiverMsg(t, rc, 0)
	subscribeURL, _ := msg0.Fields["subscribe_url"].(string)
	parsedSubURL, err := url.Parse(subscribeURL)
	if err != nil {
		t.Fatalf("parse subscribe_url %q: %v", subscribeURL, err)
	}
	confirmToken := parsedSubURL.Query().Get("token")
	if confirmToken == "" {
		t.Fatalf("missing token in subscribe_url %q", subscribeURL)
	}
	httpGetOK(t, client, subscribeURL)

	// Publish and wait for Notification delivery + its audit event.
	st, out = httpCallJSON(t, client, http.MethodPost,
		baseURL+"/v2/"+testProject+"/notifications/topics/"+tpResp.TopicURN+"/publish",
		`{"message":"secret-check-payload"}`)
	if st != http.StatusOK {
		t.Fatalf("PublishMessage = %d %s, want 200", st, out)
	}
	_ = waitForReceiverMsg(t, rc, 1)
	deliverEvents := waitForDeliverEvents(t, sink, 2)
	if len(deliverEvents) < 2 {
		t.Fatalf("expected at least 2 deliver events, got %d", len(deliverEvents))
	}

	secrets := []struct {
		name  string
		value string
	}{
		{"confirm_token", confirmToken},
		{"client_secret", clientSecret},
		{"header_value", headerValue},
	}
	deliverySecrets := []struct {
		name  string
		value string
	}{
		{"endpoint_path", secretPath},
		{"endpoint_query", secretQuery},
		{"query_token", queryToken},
	}

	logs := e.logs.String()
	if logs == "" {
		t.Fatal("expected non-empty debug logs")
	}
	for _, s := range append(append([]struct{ name, value string }{}, secrets...), deliverySecrets...) {
		if strings.Contains(logs, s.value) {
			t.Errorf("debug logs leaked %s (%q)", s.name, s.value)
		}
	}

	events := sink.list()
	if len(events) == 0 {
		t.Fatal("expected non-empty audit events")
	}
	for i, ev := range events {
		raw, err := json.Marshal(ev)
		if err != nil {
			t.Fatalf("marshal event %d: %v", i, err)
		}
		for _, s := range secrets {
			if bytes.Contains(raw, []byte(s.value)) {
				t.Errorf("audit event %d (%s) leaked %s (%q): %s", i, ev.Op.Operation, s.name, s.value, raw)
			}
		}
		if ev.Kind == audit.KindSystem {
			for _, s := range deliverySecrets {
				if bytes.Contains(raw, []byte(s.value)) {
					t.Errorf("system audit event %d (%s) leaked %s (%q): %s", i, ev.Op.Operation, s.name, s.value, raw)
				}
			}
		}
	}
}

func mustJSONString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("json.Marshal(%q): %v", s, err)
	}
	return string(b)
}
