package smn

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/hostpattern"
)

func addTestTopic(t *testing.T, e *env, name string) string {
	t.Helper()
	status, out := e.call(t, http.MethodPost, "/v2/{project}/notifications/topics", fmt.Sprintf(`{"name":%q}`, name))
	if status != http.StatusCreated && status != http.StatusOK {
		t.Fatalf("CreateTopic(%q) = %d %s", name, status, out)
	}
	var resp struct {
		TopicURN string `json:"topic_urn"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatalf("decode CreateTopic: %v", err)
	}
	return resp.TopicURN
}

func addTestSubscription(t *testing.T, e *env, tpURN, protocol, endpoint string, extra string) (int, string) {
	t.Helper()
	body := fmt.Sprintf(`{"protocol":%q,"endpoint":%q`, protocol, endpoint)
	if extra != "" {
		body += "," + extra
	}
	body += "}"
	status, out := e.call(t, http.MethodPost, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions", body)
	var resp subscriptionURNResponse
	_ = json.Unmarshal(out, &resp)
	return status, resp.SubscriptionURN
}

func listDeliveries(t *testing.T, e *env) []Delivery {
	t.Helper()
	ds, err := e.svc.deliveries(testTenant).List(t.Context(), nil)
	if err != nil {
		t.Fatalf("list deliveries: %v", err)
	}
	return ds
}

func extractConfirmPathAndQuery(t *testing.T, rawURL, baseURL string) string {
	t.Helper()
	prefix := strings.TrimRight(baseURL, "/")
	if !strings.HasPrefix(rawURL, prefix+"/") {
		t.Fatalf("subscribe_url %q does not start with %q", rawURL, prefix+"/")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse subscribe_url %q: %v", rawURL, err)
	}
	baseParsed, err := url.Parse(prefix)
	if err != nil {
		t.Fatalf("parse baseURL %q: %v", prefix, err)
	}
	relPath := strings.TrimPrefix(u.Path, strings.TrimRight(baseParsed.Path, "/"))
	return relPath + "?" + u.RawQuery
}

func setTestBaseURL(e *env, baseURL string) {
	e.svc.rtMu.Lock()
	e.svc.rt = Runtime{BaseURL: baseURL}
	e.svc.rtMu.Unlock()
}

func TestConfirmationAddSubscriptionHTTP(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	baseURL := "http://127.0.0.1:8780/smn"
	setTestBaseURL(e, baseURL)

	tpURN := addTestTopic(t, e, "confirm-topic")
	status, subURN := addTestSubscription(t, e, tpURN, "http", "http://example.com/hook", `"extension":{"header":{"X-Custom":"val"}}`)
	if status != http.StatusCreated {
		t.Fatalf("AddSubscription = %d, want 201", status)
	}

	_, _, _, subID, ok := parseSubscriptionURN(subURN)
	if !ok {
		t.Fatalf("invalid subscription URN %q", subURN)
	}

	ds := listDeliveries(t, e)
	if len(ds) != 1 {
		t.Fatalf("deliveries len = %d, want 1", len(ds))
	}
	d := ds[0]

	if d.Type != deliveryTypeConfirmation {
		t.Errorf("Type = %q, want %q", d.Type, deliveryTypeConfirmation)
	}
	if d.SubscriptionID != subID {
		t.Errorf("SubscriptionID = %q, want %q", d.SubscriptionID, subID)
	}
	if d.TopicName != "confirm-topic" {
		t.Errorf("TopicName = %q, want %q", d.TopicName, "confirm-topic")
	}
	if !hex32RE.MatchString(d.ID) || !hex32RE.MatchString(d.MessageID) {
		t.Errorf("ID=%q MessageID=%q should be hex32", d.ID, d.MessageID)
	}
	if d.ID == d.MessageID {
		t.Errorf("ID and MessageID should be distinct, both %q", d.ID)
	}
	wantMsg := fmt.Sprintf(
		"You are invited to subscribe to topic: %s. To confirm this subscription, please visit the subscribe_url included in this message. The subscribe_url is valid only within 48 hours.",
		tpURN,
	)
	if d.Message != wantMsg {
		t.Errorf("Message = %q, want %q", d.Message, wantMsg)
	}
	if d.Subject != "" {
		t.Errorf("Subject = %q, want empty", d.Subject)
	}
	now := e.svc.nowMillis()
	if d.Timestamp != formatTime(now) {
		t.Errorf("Timestamp = %q, want %q", d.Timestamp, formatTime(now))
	}
	if d.NextAt != now {
		t.Errorf("NextAt = %d, want %d", d.NextAt, now)
	}
	wantExpires := now + int64(confirmTokenTTL/time.Millisecond)
	if d.ExpiresAt != wantExpires {
		t.Errorf("ExpiresAt = %d, want %d", d.ExpiresAt, wantExpires)
	}
	if d.OriginRequest == "" {
		t.Errorf("OriginRequest is empty")
	}
	if d.OriginTrace == "" {
		t.Errorf("OriginTrace is empty")
	}

	subscribeURL, err := e.vault.Open(d.SealedLink, vaultLabelLink)
	if err != nil {
		t.Fatalf("vault.Open SealedLink: %v", err)
	}
	if !strings.HasPrefix(subscribeURL, baseURL+"/rest/v2/notifications/subscription/confirm?") {
		t.Fatalf("unexpected subscribe_url %q", subscribeURL)
	}
	u, err := url.Parse(subscribeURL)
	if err != nil {
		t.Fatalf("parse subscribe_url: %v", err)
	}
	if got := u.Query().Get("topic_urn"); got != tpURN {
		t.Errorf("query topic_urn = %q, want %q", got, tpURN)
	}
	if u.Query().Get("token") == "" {
		t.Errorf("query token is empty")
	}

	// GETting subscribe_url confirms the subscription.
	confirmPath := extractConfirmPathAndQuery(t, subscribeURL, baseURL)
	confirmStatus, confirmBody := e.call(t, http.MethodGet, confirmPath, "")
	if confirmStatus != http.StatusOK {
		t.Fatalf("ConfirmSubscription = %d %s", confirmStatus, confirmBody)
	}
	sub, err := e.svc.subscriptions(testTenant).Get(t.Context(), subID)
	if err != nil {
		t.Fatalf("get subscription: %v", err)
	}
	if sub.Status != subStatusConfirmed {
		t.Errorf("subscription status = %d, want %d", sub.Status, subStatusConfirmed)
	}
}

func TestConfirmationUnsubscribeReconfirms(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	baseURL := "http://127.0.0.1:8780/smn/"
	setTestBaseURL(e, baseURL)

	tpURN := addTestTopic(t, e, "unsub-topic")
	seedLinkTopic(t, e, testTenant, "unsub-topic-seeded")
	sub, _ := seedLinkSub(t, e, testTenant, Subscription{
		TopicName: "unsub-topic-seeded",
		Protocol:  "https",
		Endpoint:  "https://example.com/hook",
		Status:    subStatusConfirmed,
	}, false)
	seededTopicURN := topicURN(testTenant, "unsub-topic-seeded")
	subURN := subscriptionURN(testTenant, "unsub-topic-seeded", sub.ID)
	_ = tpURN

	unsubStatus, unsubBody := e.call(t, http.MethodGet, "/rest/v2/notifications/subscription/unsubscribe?subscription_urn="+url.QueryEscape(subURN), "")
	if unsubStatus != http.StatusOK {
		t.Fatalf("UnsubscribeSubscription = %d %s", unsubStatus, unsubBody)
	}

	gotSub, err := e.svc.subscriptions(testTenant).Get(t.Context(), sub.ID)
	if err != nil {
		t.Fatalf("get subscription: %v", err)
	}
	if gotSub.Status != subStatusCancelled {
		t.Fatalf("status after unsubscribe = %d, want %d", gotSub.Status, subStatusCancelled)
	}

	ds := listDeliveries(t, e)
	if len(ds) != 1 {
		t.Fatalf("deliveries len = %d, want 1", len(ds))
	}
	d := ds[0]

	if d.Type != deliveryTypeUnsubscribed {
		t.Errorf("Type = %q, want %q", d.Type, deliveryTypeUnsubscribed)
	}
	wantMsg := fmt.Sprintf(
		"You are unsubscribed from topic: %s. To subscribe to this topic again, please visit the subscribe_url included in this message. The subscribe_url is valid only within 48 hours.",
		seededTopicURN,
	)
	if d.Message != wantMsg {
		t.Errorf("Message = %q, want %q", d.Message, wantMsg)
	}

	subscribeURL, err := e.vault.Open(d.SealedLink, vaultLabelLink)
	if err != nil {
		t.Fatalf("vault.Open SealedLink: %v", err)
	}
	if strings.Contains(subscribeURL, "//rest/") {
		t.Errorf("subscribe_url has double slash: %q", subscribeURL)
	}

	// GETting the UnsubscribeConfirmation's subscribe_url re-confirms the subscription.
	confirmPath := extractConfirmPathAndQuery(t, subscribeURL, baseURL)
	confirmStatus, confirmBody := e.call(t, http.MethodGet, confirmPath, "")
	if confirmStatus != http.StatusOK {
		t.Fatalf("ConfirmSubscription = %d %s", confirmStatus, confirmBody)
	}
	gotSub, err = e.svc.subscriptions(testTenant).Get(t.Context(), sub.ID)
	if err != nil {
		t.Fatalf("get subscription: %v", err)
	}
	if gotSub.Status != subStatusConfirmed {
		t.Errorf("status after re-confirm = %d, want %d", gotSub.Status, subStatusConfirmed)
	}
}

func TestConfirmationNonHTTPProtocolsGetNothing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	setTestBaseURL(e, "http://127.0.0.1:8780/smn")

	tpURN := addTestTopic(t, e, "non-http-topic")
	for _, tc := range []struct {
		protocol string
		endpoint string
	}{
		{"email", "ops@example.com"},
		{"sms", "+15551234567"},
	} {
		status, _ := addTestSubscription(t, e, tpURN, tc.protocol, tc.endpoint, "")
		if status != http.StatusCreated {
			t.Fatalf("AddSubscription(%s) = %d, want 201", tc.protocol, status)
		}
	}

	if ds := listDeliveries(t, e); len(ds) != 0 {
		t.Fatalf("deliveries len = %d, want 0 for non-http protocols", len(ds))
	}
}

func TestConfirmationNoBaseURLSkipsEnqueue(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	tpURN := addTestTopic(t, e, "no-base-url-topic")
	status, _ := addTestSubscription(t, e, tpURN, "http", "http://example.com/hook", "")
	if status != http.StatusCreated {
		t.Fatalf("AddSubscription = %d, want 201", status)
	}

	if ds := listDeliveries(t, e); len(ds) != 0 {
		t.Fatalf("deliveries len = %d, want 0 when BaseURL is empty", len(ds))
	}
}

func TestConfirmationEnqueueFailureLogsWithoutSecrets(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	setTestBaseURL(e, "http://127.0.0.1:8780/smn")

	// Closing the store forces s.enqueue to fail.
	if err := e.store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	secretToken := "super-secret-confirm-token-12345"
	sub := Subscription{
		ID:        e.svc.ids.Hex32(),
		TopicName: "broken-store-topic",
		Protocol:  "http",
		Endpoint:  "http://example.com/hook",
	}
	e.svc.sendConfirmation(t.Context(), testTenant, sub, secretToken)

	logs := e.logs.String()
	if !strings.Contains(logs, "smn confirmation enqueue failed") {
		t.Errorf("expected enqueue failure warning in logs, got:\n%s", logs)
	}
	if strings.Contains(logs, secretToken) {
		t.Errorf("logs leaked confirmation token")
	}
	if strings.Contains(logs, "/rest/v2/notifications/subscription/confirm") {
		t.Errorf("logs leaked subscribe_url")
	}
}

func waitForReceiverMsg(t *testing.T, rc *testReceiver, idx int) receivedMsg {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		msgs := rc.messages()
		if len(msgs) > idx {
			return msgs[idx]
		}
		select {
		case <-rc.notify:
		case <-deadline:
			t.Fatalf("timed out waiting for receiver message %d (got %d)", idx, len(rc.messages()))
		}
	}
}

func TestConfirmationEndToEndDelivery(t *testing.T) {
	t.Parallel()
	e := newEnvWith(t, envOptions{
		allow: []*hostpattern.Pattern{mustCompilePattern(t, "127.0.0.1")},
	})
	certHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req := httptest.NewRequest(r.Method, r.URL.RequestURI(), nil)
		req.Host = testHost
		e.handler.ServeHTTP(w, req)
	})
	rc := newTestReceiver(t, certHandler)
	baseURL := "http://" + testHost
	stop := e.svc.Start(t.Context(), Runtime{BaseURL: baseURL})
	defer stop()

	tpURN := addTestTopic(t, e, "e2e-confirm-topic")
	status, subURN := addTestSubscription(t, e, tpURN, "http", rc.srv.URL+"/hook", `"extension":{"header":{"X-Custom":"val123"}}`)
	if status != http.StatusCreated {
		t.Fatalf("AddSubscription = %d, want 201", status)
	}
	_, _, _, subID, ok := parseSubscriptionURN(subURN)
	if !ok {
		t.Fatalf("invalid subscription URN %q", subURN)
	}

	// 1. SubscriptionConfirmation arrives, verifies, and has no custom headers.
	msg0 := waitForReceiverMsg(t, rc, 0)
	rc.verify(t, msg0)
	if got := msg0.Fields["type"]; got != deliveryTypeConfirmation {
		t.Fatalf("msg0 type = %v, want %s", got, deliveryTypeConfirmation)
	}
	if got := msg0.Headers.Get("X-Custom"); got != "" {
		t.Errorf("SubscriptionConfirmation unexpectedly carried custom header X-Custom=%q", got)
	}
	subURL0, _ := msg0.Fields["subscribe_url"].(string)
	if subURL0 == "" {
		t.Fatalf("missing subscribe_url in %s", msg0.Raw)
	}

	// 2. GETting subscribe_url confirms the subscription.
	confirmPath0 := extractConfirmPathAndQuery(t, subURL0, baseURL)
	if st, body := e.call(t, http.MethodGet, confirmPath0, ""); st != http.StatusOK {
		t.Fatalf("ConfirmSubscription = %d %s", st, body)
	}
	sub, err := e.svc.subscriptions(testTenant).Get(t.Context(), subID)
	if err != nil {
		t.Fatalf("get subscription: %v", err)
	}
	if sub.Status != subStatusConfirmed {
		t.Fatalf("status after confirm = %d, want %d", sub.Status, subStatusConfirmed)
	}

	// 3. Notification carries custom headers and verifies.
	now := e.svc.nowMillis()
	if err := e.svc.enqueue(t.Context(), testTenant, Delivery{
		ID:             e.svc.ids.Hex32(),
		SubscriptionID: subID,
		TopicName:      "e2e-confirm-topic",
		Type:           "Notification",
		MessageID:      e.svc.ids.Hex32(),
		Message:        "hello confirmed subscriber",
		Timestamp:      formatTime(now),
		NextAt:         now,
		ExpiresAt:      now + 60_000,
	}); err != nil {
		t.Fatalf("enqueue Notification: %v", err)
	}
	msg1 := waitForReceiverMsg(t, rc, 1)
	rc.verify(t, msg1)
	if got := msg1.Fields["type"]; got != "Notification" {
		t.Fatalf("msg1 type = %v, want Notification", got)
	}
	if got := msg1.Headers.Get("X-Custom"); got != "val123" {
		t.Errorf("Notification X-Custom = %q, want %q", got, "val123")
	}

	// 4. Unsubscribe link sends UnsubscribeConfirmation without custom headers.
	if st, body := e.call(t, http.MethodGet, "/rest/v2/notifications/subscription/unsubscribe?subscription_urn="+url.QueryEscape(subURN), ""); st != http.StatusOK {
		t.Fatalf("UnsubscribeSubscription = %d %s", st, body)
	}
	msg2 := waitForReceiverMsg(t, rc, 2)
	rc.verify(t, msg2)
	if got := msg2.Fields["type"]; got != deliveryTypeUnsubscribed {
		t.Fatalf("msg2 type = %v, want %s", got, deliveryTypeUnsubscribed)
	}
	if got := msg2.Headers.Get("X-Custom"); got != "" {
		t.Errorf("UnsubscribeConfirmation unexpectedly carried custom header X-Custom=%q", got)
	}
	subURL2, _ := msg2.Fields["subscribe_url"].(string)
	if subURL2 == "" {
		t.Fatalf("missing subscribe_url in %s", msg2.Raw)
	}

	// 5. GETting UnsubscribeConfirmation's subscribe_url re-confirms the subscription.
	confirmPath2 := extractConfirmPathAndQuery(t, subURL2, baseURL)
	if st, body := e.call(t, http.MethodGet, confirmPath2, ""); st != http.StatusOK {
		t.Fatalf("re-confirm = %d %s", st, body)
	}
	sub, err = e.svc.subscriptions(testTenant).Get(t.Context(), subID)
	if err != nil {
		t.Fatalf("get subscription: %v", err)
	}
	if sub.Status != subStatusConfirmed {
		t.Fatalf("status after re-confirm = %d, want %d", sub.Status, subStatusConfirmed)
	}
}
