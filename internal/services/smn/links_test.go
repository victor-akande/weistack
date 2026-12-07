package smn

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/config"
)

type linkAuditCapture struct {
	mu     sync.Mutex
	events []audit.Event
}

func (c *linkAuditCapture) Failed() bool { return false }

func (c *linkAuditCapture) Record(_ context.Context, ev audit.Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, ev)
	return nil
}

func (c *linkAuditCapture) last(t *testing.T) audit.Event {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.events) == 0 {
		t.Fatal("no audit events recorded")
	}
	return c.events[len(c.events)-1]
}

func (c *linkAuditCapture) all() []audit.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]audit.Event, len(c.events))
	copy(out, c.events)
	return out
}

func seedLinkTopic(t *testing.T, e *env, tenant Tenant, name string) Topic {
	t.Helper()
	now := e.svc.nowMillis()
	tp := Topic{
		ID:                  e.svc.ids.Hex32(),
		Name:                name,
		EnterpriseProjectID: "0",
		CreatedAt:           now,
		UpdatedAt:           now,
	}
	if err := e.svc.topics(tenant).Create(t.Context(), name, tp); err != nil {
		t.Fatalf("seed topic %q: %v", name, err)
	}
	return tp
}

func seedLinkSub(t *testing.T, e *env, tenant Tenant, sub Subscription, issueToken bool) (Subscription, string) {
	t.Helper()
	now := e.svc.nowMillis()
	if sub.ID == "" {
		sub.ID = e.svc.ids.Hex32()
	}
	if sub.CreatedAt == 0 {
		sub.CreatedAt = now
	}
	if sub.UpdatedAt == 0 {
		sub.UpdatedAt = now
	}
	var token string
	if issueToken {
		var err error
		token, err = e.svc.issueConfirmToken(&sub)
		if err != nil {
			t.Fatalf("issueConfirmToken: %v", err)
		}
	}
	if err := e.svc.subscriptions(tenant).Put(t.Context(), sub.ID, sub); err != nil {
		t.Fatalf("seed subscription %q: %v", sub.ID, err)
	}
	return sub, token
}

func confirmPath(token, rawTopicURN, endpoint string) string {
	q := url.Values{}
	if token != "" {
		q.Set("token", token)
	}
	if rawTopicURN != "" {
		q.Set("topic_urn", rawTopicURN)
	}
	if endpoint != "" {
		q.Set("endpoint", endpoint)
	}
	encoded := q.Encode()
	if encoded == "" {
		return "/rest/v2/notifications/subscription/confirm"
	}
	return "/rest/v2/notifications/subscription/confirm?" + encoded
}

func unsubscribePath(rawSubURN string) string {
	if rawSubURN == "" {
		return "/rest/v2/notifications/subscription/unsubscribe"
	}
	q := url.Values{}
	q.Set("subscription_urn", rawSubURN)
	return "/rest/v2/notifications/subscription/unsubscribe?" + q.Encode()
}

func TestLinkGolden(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	const fixedSubID = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
	seedLinkTopic(t, e, testTenant, "link-topic")
	tURN := topicURN(testTenant, "link-topic")
	sub, token := seedLinkSub(t, e, testTenant, Subscription{
		ID:        fixedSubID,
		TopicName: "link-topic",
		Protocol:  "http",
		Endpoint:  "http://127.0.0.1:9000/hook",
		Status:    subStatusUnconfirmed,
	}, true)
	subURN := subscriptionURN(testTenant, sub.TopicName, sub.ID)

	// Confirm errors before confirming.
	e.expect(t, "link_error_0022", http.MethodGet, confirmPath("", tURN, ""), "")
	e.expect(t, "link_error_0022", http.MethodGet, confirmPath(token, "", ""), "")
	e.expect(t, "link_error_0022", http.MethodGet, confirmPath("wrong-token", tURN, ""), "")
	e.expect(t, "link_error_0005", http.MethodGet, confirmPath(token, "not-a-topic-urn", ""), "")
	e.expect(t, "link_error_0006", http.MethodGet, confirmPath(token, topicURN(testTenant, "no-such-topic"), ""), "")
	e.expect(t, "link_error_0006", http.MethodGet, confirmPath(token, "urn:smn:cn-north-4:"+testProject+":link-topic", ""), "")

	// Confirm success -> 200 {"request_id", "subscription_urn"}.
	e.expect(t, "link_confirm", http.MethodGet, confirmPath(token, tURN, ""), "")

	// Reusing the same token after confirm -> 403 SMN.0022.
	e.expect(t, "link_error_0022", http.MethodGet, confirmPath(token, tURN, ""), "")

	// Unsubscribe errors.
	e.expect(t, "link_error_0014", http.MethodGet, unsubscribePath(""), "")
	e.expect(t, "link_error_0014", http.MethodGet, unsubscribePath("not-a-subscription-urn"), "")
	e.expect(t, "link_error_0013", http.MethodGet, unsubscribePath(subscriptionURN(testTenant, "link-topic", "ffffffffffffffffffffffffffffffff")), "")
	e.expect(t, "link_error_0013", http.MethodGet, unsubscribePath("urn:smn:cn-north-4:"+testProject+":link-topic:"+fixedSubID), "")
	e.expect(t, "link_error_0013", http.MethodGet, unsubscribePath(subscriptionURN(testTenant, "other-topic", fixedSubID)), "")

	// Unsubscribe success -> 200 {"message": "..."} (no request_id).
	e.expect(t, "link_unsubscribe", http.MethodGet, unsubscribePath(subURN), "")
}

func TestLinkTokenGenerationAndSecretsAtRest(t *testing.T) {
	t.Parallel()
	aud := &linkAuditCapture{}
	e := newEnvWith(t, envOptions{audit: aud})

	seedLinkTopic(t, e, testTenant, "secret-topic")
	tURN := topicURN(testTenant, "secret-topic")

	sub1, tok1 := seedLinkSub(t, e, testTenant, Subscription{
		TopicName: "secret-topic",
		Protocol:  "http",
		Endpoint:  "http://127.0.0.1:9001/hook",
		Status:    subStatusUnconfirmed,
	}, true)
	_, tok2 := seedLinkSub(t, e, testTenant, Subscription{
		TopicName: "secret-topic",
		Protocol:  "http",
		Endpoint:  "http://127.0.0.1:9002/hook",
		Status:    subStatusUnconfirmed,
	}, true)

	wantLen := 2 * confirmTokenBytes
	for name, tok := range map[string]string{"tok1": tok1, "tok2": tok2} {
		if len(tok) != wantLen {
			t.Errorf("%s len = %d, want %d", name, len(tok), wantLen)
		}
		for i := range len(tok) {
			c := tok[i]
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				t.Errorf("%s has non-lowercase-hex char %q at index %d", name, c, i)
				break
			}
		}
	}
	if tok1 == tok2 {
		t.Fatal("two issued confirmation tokens were identical")
	}

	wantHash := hashToken(tok1)
	if sub1.TokenHash != wantHash {
		t.Errorf("sub1.TokenHash = %q, want %q", sub1.TokenHash, wantHash)
	}
	wantExp := testEpoch.Add(confirmTokenTTL).UnixMilli()
	if sub1.TokenExpiresAt != wantExp {
		t.Errorf("sub1.TokenExpiresAt = %d, want %d", sub1.TokenExpiresAt, wantExp)
	}

	// Verify plaintext token is NEVER stored in raw store bytes, while SHA-256 hash IS.
	dump, err := e.store.Dump(t.Context())
	if err != nil {
		t.Fatalf("store.Dump: %v", err)
	}
	foundHash := false
	for scopeKey, recs := range dump {
		for _, rec := range recs {
			if bytes.Contains(rec.Data, []byte(tok1)) {
				t.Fatalf("plaintext tok1 leaked into store scope %s record %s", scopeKey, rec.ID)
			}
			if bytes.Contains(rec.Data, []byte(tok2)) {
				t.Fatalf("plaintext tok2 leaked into store scope %s record %s", scopeKey, rec.ID)
			}
			if bytes.Contains(rec.Data, []byte(wantHash)) {
				foundHash = true
			}
		}
	}
	if !foundHash {
		t.Fatal("expected SHA-256 token hash in store dump, not found")
	}

	// Drive confirm -> unsubscribe (fresh token) -> re-confirm and verify no plaintext token leaks
	// into debug logs, store bytes, or audit events.
	var unsubTok string
	e.svc.onConfirmToken = func(_, tok string) {
		unsubTok = tok
	}

	status, body := e.call(t, http.MethodGet, confirmPath(tok1, tURN, ""), "")
	if status != http.StatusOK {
		t.Fatalf("confirm = %d %s, want 200", status, body)
	}

	subURN := subscriptionURN(testTenant, sub1.TopicName, sub1.ID)
	status, body = e.call(t, http.MethodGet, unsubscribePath(subURN), "")
	if status != http.StatusOK {
		t.Fatalf("unsubscribe = %d %s, want 200", status, body)
	}
	if len(unsubTok) != wantLen {
		t.Fatalf("unsubscribe token len = %d, want %d", len(unsubTok), wantLen)
	}

	dumpAfterUnsub, err := e.store.Dump(t.Context())
	if err != nil {
		t.Fatalf("store.Dump after unsubscribe: %v", err)
	}
	for scopeKey, recs := range dumpAfterUnsub {
		for _, rec := range recs {
			if bytes.Contains(rec.Data, []byte(unsubTok)) {
				t.Fatalf("plaintext unsubscribe token leaked into store scope %s record %s", scopeKey, rec.ID)
			}
		}
	}

	status, body = e.call(t, http.MethodGet, confirmPath(unsubTok, tURN, ""), "")
	if status != http.StatusOK {
		t.Fatalf("re-confirm = %d %s, want 200", status, body)
	}

	logText := e.logs.String()
	for name, tok := range map[string]string{"tok1": tok1, "tok2": tok2, "unsubTok": unsubTok} {
		if strings.Contains(logText, tok) {
			t.Errorf("plaintext %s leaked into debug logs", name)
		}
	}

	for i, ev := range aud.all() {
		raw, err := json.Marshal(ev)
		if err != nil {
			t.Fatalf("marshal audit event %d: %v", i, err)
		}
		for name, tok := range map[string]string{"tok1": tok1, "tok2": tok2, "unsubTok": unsubTok} {
			if bytes.Contains(raw, []byte(tok)) {
				t.Errorf("plaintext %s leaked into audit event %d: %s", name, i, raw)
			}
		}
	}
}

func TestLinkConfirmFlowsAndAudit(t *testing.T) {
	t.Parallel()
	aud := &linkAuditCapture{}
	e := newEnvWith(t, envOptions{audit: aud})

	seedLinkTopic(t, e, testTenant, "orders")
	tURN := topicURN(testTenant, "orders")

	// 1. Confirm with matching endpoint and verify status, cleared token, updated_at, and audit event.
	sub1, tok1 := seedLinkSub(t, e, testTenant, Subscription{
		TopicName: "orders",
		Protocol:  "http",
		Endpoint:  "http://127.0.0.1:9100/orders",
		Status:    subStatusUnconfirmed,
	}, true)
	sub1URN := subscriptionURN(testTenant, sub1.TopicName, sub1.ID)

	// Mismatched endpoint with valid token must fail with 403 SMN.0022 and keep status 0.
	status, _ := e.call(t, http.MethodGet, confirmPath(tok1, tURN, "http://127.0.0.1:9100/other"), "")
	if status != http.StatusForbidden {
		t.Fatalf("mismatched endpoint status = %d, want 403", status)
	}
	if ev := aud.last(t); ev.Result.Code != "SMN.0022" {
		t.Errorf("audit error code = %q, want SMN.0022", ev.Result.Code)
	}

	e.clock.Advance(10 * time.Second)
	status, raw := e.call(t, http.MethodGet, confirmPath(tok1, tURN, sub1.Endpoint), "")
	if status != http.StatusOK {
		t.Fatalf("confirm = %d %s, want 200", status, raw)
	}
	resp := decodeInto[confirmSubscriptionResponse](t, raw)
	if resp.SubscriptionURN != sub1URN {
		t.Errorf("subscription_urn = %q, want %q", resp.SubscriptionURN, sub1URN)
	}
	if resp.RequestID == "" {
		t.Error("request_id is empty")
	}

	stored, err := e.svc.subscriptions(testTenant).Get(t.Context(), sub1.ID)
	if err != nil {
		t.Fatalf("get sub1: %v", err)
	}
	if stored.Status != subStatusConfirmed {
		t.Errorf("status = %d, want %d", stored.Status, subStatusConfirmed)
	}
	if stored.TokenHash != "" || stored.TokenExpiresAt != 0 {
		t.Errorf("token not cleared: hash=%q exp=%d", stored.TokenHash, stored.TokenExpiresAt)
	}
	if stored.UpdatedAt != e.svc.nowMillis() {
		t.Errorf("updated_at = %d, want %d", stored.UpdatedAt, e.svc.nowMillis())
	}

	ev := aud.last(t)
	if ev.Op.Operation != "ConfirmSubscription" || ev.Op.TraceName != "confirmSubscription" || !ev.Op.Derived {
		t.Errorf("audit op = %+v, want ConfirmSubscription/confirmSubscription/derived", ev.Op)
	}
	if ev.Op.ResourceID != sub1URN || ev.Op.ResourceName != "orders" {
		t.Errorf("audit resource = (%q, %q), want (%q, %q)", ev.Op.ResourceID, ev.Op.ResourceName, sub1URN, "orders")
	}
	if ev.Result.Status != http.StatusOK || ev.Result.Code != "" {
		t.Errorf("audit result = %+v, want 200 with empty code", ev.Result)
	}

	// 2. Reused token after confirm -> 403 SMN.0022 on audit event.
	status, _ = e.call(t, http.MethodGet, confirmPath(tok1, tURN, ""), "")
	if status != http.StatusForbidden {
		t.Fatalf("reused token status = %d, want 403", status)
	}
	if ev := aud.last(t); ev.Result.Code != "SMN.0022" || ev.Result.Status != http.StatusForbidden {
		t.Errorf("reused token audit = (%d, %q), want (403, SMN.0022)", ev.Result.Status, ev.Result.Code)
	}

	// 3. Email subscription has no token and can never be confirmed.
	emailSub, _ := seedLinkSub(t, e, testTenant, Subscription{
		TopicName: "orders",
		Protocol:  "email",
		Endpoint:  "alerts@example.com",
		Status:    subStatusUnconfirmed,
	}, false)
	for _, path := range []string{
		confirmPath("any-token", tURN, emailSub.Endpoint),
		confirmPath("any-token", "", emailSub.Endpoint),
		confirmPath("", tURN, emailSub.Endpoint),
	} {
		status, _ = e.call(t, http.MethodGet, path, "")
		if status != http.StatusForbidden {
			t.Errorf("email confirm %s: status = %d, want 403", path, status)
		}
		if ev := aud.last(t); ev.Result.Code != "SMN.0022" {
			t.Errorf("email confirm %s: audit code = %q, want SMN.0022", path, ev.Result.Code)
		}
	}
	emailStored, err := e.svc.subscriptions(testTenant).Get(t.Context(), emailSub.ID)
	if err != nil {
		t.Fatalf("get email sub: %v", err)
	}
	if emailStored.Status != subStatusUnconfirmed {
		t.Errorf("email sub status = %d, want %d", emailStored.Status, subStatusUnconfirmed)
	}

	// 4. Token expiry boundaries using fake clock.
	subJustBefore, tokJustBefore := seedLinkSub(t, e, testTenant, Subscription{
		TopicName: "orders",
		Protocol:  "https",
		Endpoint:  "https://127.0.0.1:9443/before",
		Status:    subStatusUnconfirmed,
	}, true)
	subAtExact, tokAtExact := seedLinkSub(t, e, testTenant, Subscription{
		TopicName: "orders",
		Protocol:  "https",
		Endpoint:  "https://127.0.0.1:9443/exact",
		Status:    subStatusUnconfirmed,
	}, true)
	subPast, tokPast := seedLinkSub(t, e, testTenant, Subscription{
		TopicName: "orders",
		Protocol:  "https",
		Endpoint:  "https://127.0.0.1:9443/past",
		Status:    subStatusUnconfirmed,
	}, true)

	// 1ms before TTL -> still valid.
	e.clock.Advance(confirmTokenTTL - time.Millisecond)
	status, raw = e.call(t, http.MethodGet, confirmPath(tokJustBefore, tURN, ""), "")
	if status != http.StatusOK {
		t.Fatalf("confirm 1ms before TTL = %d %s, want 200", status, raw)
	}
	gotBefore, err := e.svc.subscriptions(testTenant).Get(t.Context(), subJustBefore.ID)
	if err != nil {
		t.Fatalf("get subJustBefore: %v", err)
	}
	if gotBefore.Status != subStatusConfirmed {
		t.Errorf("subJustBefore status = %d, want %d", gotBefore.Status, subStatusConfirmed)
	}

	// Exactly at TTL -> expired (TokenExpiresAt <= now).
	e.clock.Advance(time.Millisecond)
	status, _ = e.call(t, http.MethodGet, confirmPath(tokAtExact, tURN, ""), "")
	if status != http.StatusForbidden {
		t.Fatalf("confirm at exact TTL = %d, want 403", status)
	}
	if ev := aud.last(t); ev.Result.Code != "SMN.0022" {
		t.Errorf("exact TTL audit code = %q, want SMN.0022", ev.Result.Code)
	}
	gotExact, err := e.svc.subscriptions(testTenant).Get(t.Context(), subAtExact.ID)
	if err != nil {
		t.Fatalf("get subAtExact: %v", err)
	}
	if gotExact.Status != subStatusUnconfirmed {
		t.Errorf("subAtExact status = %d, want %d", gotExact.Status, subStatusUnconfirmed)
	}

	// Past TTL -> expired.
	e.clock.Advance(time.Hour)
	status, _ = e.call(t, http.MethodGet, confirmPath(tokPast, tURN, ""), "")
	if status != http.StatusForbidden {
		t.Fatalf("confirm past TTL = %d, want 403", status)
	}
	if ev := aud.last(t); ev.Result.Code != "SMN.0022" {
		t.Errorf("past TTL audit code = %q, want SMN.0022", ev.Result.Code)
	}
	gotPast, err := e.svc.subscriptions(testTenant).Get(t.Context(), subPast.ID)
	if err != nil {
		t.Fatalf("get subPast: %v", err)
	}
	if gotPast.Status != subStatusUnconfirmed {
		t.Errorf("subPast status = %d, want %d", gotPast.Status, subStatusUnconfirmed)
	}

	// 5. Missing topic, wrong region, and malformed topic URN record right error codes on audit event.
	status, _ = e.call(t, http.MethodGet, confirmPath("tok", topicURN(testTenant, "missing"), ""), "")
	if status != http.StatusNotFound || aud.last(t).Result.Code != "SMN.0006" {
		t.Errorf("missing topic: status=%d code=%q, want 404/SMN.0006", status, aud.last(t).Result.Code)
	}
	status, _ = e.call(t, http.MethodGet, confirmPath("tok", "urn:smn:eu-west-101:"+testProject+":orders", ""), "")
	if status != http.StatusNotFound || aud.last(t).Result.Code != "SMN.0006" {
		t.Errorf("wrong region: status=%d code=%q, want 404/SMN.0006", status, aud.last(t).Result.Code)
	}
	status, _ = e.call(t, http.MethodGet, confirmPath("tok", "bad-urn", ""), "")
	if status != http.StatusBadRequest || aud.last(t).Result.Code != "SMN.0005" {
		t.Errorf("malformed topic_urn: status=%d code=%q, want 400/SMN.0005", status, aud.last(t).Result.Code)
	}

	// 6. Another project ID in the same region works because project comes from the URN.
	otherTenant := Tenant{Region: testRegion, ProjectID: "fedcba9876543210fedcba9876543210"}
	seedLinkTopic(t, e, otherTenant, "other-proj-topic")
	otherSub, otherTok := seedLinkSub(t, e, otherTenant, Subscription{
		TopicName: "other-proj-topic",
		Protocol:  "http",
		Endpoint:  "http://127.0.0.1:9101/hook",
		Status:    subStatusUnconfirmed,
	}, true)
	status, raw = e.call(t, http.MethodGet, confirmPath(otherTok, topicURN(otherTenant, "other-proj-topic"), ""), "")
	if status != http.StatusOK {
		t.Fatalf("other project confirm = %d %s, want 200", status, raw)
	}
	gotOther, err := e.svc.subscriptions(otherTenant).Get(t.Context(), otherSub.ID)
	if err != nil {
		t.Fatalf("get otherSub: %v", err)
	}
	if gotOther.Status != subStatusConfirmed {
		t.Errorf("other project sub status = %d, want %d", gotOther.Status, subStatusConfirmed)
	}
}

func TestLinkUnsubscribeAndReconfirm(t *testing.T) {
	t.Parallel()
	aud := &linkAuditCapture{}
	e := newEnvWith(t, envOptions{audit: aud})

	seedLinkTopic(t, e, testTenant, "alerts")
	tURN := topicURN(testTenant, "alerts")

	for _, proto := range []string{"http", "https"} {
		t.Run(proto, func(t *testing.T) {
			endpoint := proto + "://127.0.0.1:9200/" + proto
			sub, initialTok := seedLinkSub(t, e, testTenant, Subscription{
				TopicName: "alerts",
				Protocol:  proto,
				Endpoint:  endpoint,
				Status:    subStatusUnconfirmed,
			}, true)
			subURN := subscriptionURN(testTenant, sub.TopicName, sub.ID)

			var gotHookURN, freshTok string
			e.svc.onConfirmToken = func(u, tok string) {
				gotHookURN = u
				freshTok = tok
			}

			e.clock.Advance(time.Minute)
			status, raw := e.call(t, http.MethodGet, unsubscribePath(subURN), "")
			if status != http.StatusOK {
				t.Fatalf("unsubscribe = %d %s, want 200", status, raw)
			}

			// Verify response has only "message" and no "request_id".
			var bodyMap map[string]any
			if err := json.Unmarshal(raw, &bodyMap); err != nil {
				t.Fatalf("unmarshal unsubscribe body: %v", err)
			}
			if _, hasReqID := bodyMap["request_id"]; hasReqID {
				t.Errorf("unsubscribe response unexpectedly contained request_id: %s", raw)
			}
			if bodyMap["message"] != "You have successfully canceled your subscription." {
				t.Errorf("message = %v, want exact cancel message", bodyMap["message"])
			}

			// Record stays in store with status 3 and fresh token hash.
			stored, err := e.svc.subscriptions(testTenant).Get(t.Context(), sub.ID)
			if err != nil {
				t.Fatalf("get unsubscribed record: %v", err)
			}
			if stored.Status != subStatusCancelled {
				t.Errorf("status = %d, want %d", stored.Status, subStatusCancelled)
			}
			if stored.UpdatedAt != e.svc.nowMillis() {
				t.Errorf("updated_at = %d, want %d", stored.UpdatedAt, e.svc.nowMillis())
			}
			if gotHookURN != subURN {
				t.Errorf("onConfirmToken urn = %q, want %q", gotHookURN, subURN)
			}
			if len(freshTok) != 2*confirmTokenBytes {
				t.Fatalf("freshTok len = %d, want %d", len(freshTok), 2*confirmTokenBytes)
			}
			if stored.TokenHash != hashToken(freshTok) {
				t.Errorf("stored TokenHash = %q, want hash of freshTok", stored.TokenHash)
			}

			// Audit event checks.
			ev := aud.last(t)
			if ev.Op.Operation != "UnsubscribeSubscription" || ev.Op.TraceName != "unsubscribeSubscription" || !ev.Op.Derived {
				t.Errorf("audit op = %+v", ev.Op)
			}
			if ev.Op.ResourceID != subURN || ev.Op.ResourceName != "alerts" {
				t.Errorf("audit resource = (%q, %q), want (%q, %q)", ev.Op.ResourceID, ev.Op.ResourceName, subURN, "alerts")
			}

			// Initial token was replaced and must now fail.
			status, _ = e.call(t, http.MethodGet, confirmPath(initialTok, tURN, ""), "")
			if status != http.StatusForbidden {
				t.Fatalf("old token after unsubscribe = %d, want 403", status)
			}

			// Re-confirming with freshTok restores status 1 and clears the token.
			status, raw = e.call(t, http.MethodGet, confirmPath(freshTok, tURN, ""), "")
			if status != http.StatusOK {
				t.Fatalf("re-confirm with freshTok = %d %s, want 200", status, raw)
			}
			reconfirmed, err := e.svc.subscriptions(testTenant).Get(t.Context(), sub.ID)
			if err != nil {
				t.Fatalf("get reconfirmed sub: %v", err)
			}
			if reconfirmed.Status != subStatusConfirmed {
				t.Errorf("reconfirmed status = %d, want %d", reconfirmed.Status, subStatusConfirmed)
			}
			if reconfirmed.TokenHash != "" || reconfirmed.TokenExpiresAt != 0 {
				t.Errorf("reconfirmed token not cleared: hash=%q exp=%d", reconfirmed.TokenHash, reconfirmed.TokenExpiresAt)
			}
		})
	}

	// Non-http/https subscription: status becomes 3, no token issued, hook not called.
	emailSub, _ := seedLinkSub(t, e, testTenant, Subscription{
		TopicName: "alerts",
		Protocol:  "email",
		Endpoint:  "ops@example.com",
		Status:    subStatusConfirmed,
	}, false)
	hookCalled := false
	e.svc.onConfirmToken = func(_, _ string) { hookCalled = true }

	status, raw := e.call(t, http.MethodGet, unsubscribePath(subscriptionURN(testTenant, emailSub.TopicName, emailSub.ID)), "")
	if status != http.StatusOK {
		t.Fatalf("email unsubscribe = %d %s, want 200", status, raw)
	}
	if hookCalled {
		t.Error("onConfirmToken called for email subscription")
	}
	gotEmail, err := e.svc.subscriptions(testTenant).Get(t.Context(), emailSub.ID)
	if err != nil {
		t.Fatalf("get email sub: %v", err)
	}
	if gotEmail.Status != subStatusCancelled || gotEmail.TokenHash != "" || gotEmail.TokenExpiresAt != 0 {
		t.Errorf("email sub after unsubscribe = %+v, want status 3 and empty token", gotEmail)
	}

	// Unsubscribe error audit codes: SMN.0014 and SMN.0013.
	status, _ = e.call(t, http.MethodGet, unsubscribePath("bad"), "")
	if status != http.StatusBadRequest || aud.last(t).Result.Code != "SMN.0014" {
		t.Errorf("malformed URN: status=%d code=%q, want 400/SMN.0014", status, aud.last(t).Result.Code)
	}
	status, _ = e.call(t, http.MethodGet, unsubscribePath(subscriptionURN(testTenant, "alerts", "deadbeefdeadbeefdeadbeefdeadbeef")), "")
	if status != http.StatusNotFound || aud.last(t).Result.Code != "SMN.0013" {
		t.Errorf("unknown URN: status=%d code=%q, want 404/SMN.0013", status, aud.last(t).Result.Code)
	}
}

func TestLinkCredentialFreeAcceptAndEnforce(t *testing.T) {
	t.Parallel()

	for _, mode := range []string{config.IAMAccept, config.IAMEnforce} {
		t.Run("iam="+mode, func(t *testing.T) {
			t.Parallel()
			e := newEnvWith(t, envOptions{iam: mode})

			seedLinkTopic(t, e, testTenant, "public-links")
			tURN := topicURN(testTenant, "public-links")
			sub, tok := seedLinkSub(t, e, testTenant, Subscription{
				TopicName: "public-links",
				Protocol:  "http",
				Endpoint:  "http://127.0.0.1:9300/hook",
				Status:    subStatusUnconfirmed,
			}, true)
			subURN := subscriptionURN(testTenant, sub.TopicName, sub.ID)

			callUnsigned := func(path string) (int, []byte) {
				t.Helper()
				r := httptest.NewRequest(http.MethodGet, path, nil)
				r.Host = testHost
				// Explicitly no Authorization and no X-Auth-Token header.
				w := httptest.NewRecorder()
				e.handler.ServeHTTP(w, r)
				res := w.Result()
				defer res.Body.Close()
				var buf bytes.Buffer
				if _, err := buf.ReadFrom(res.Body); err != nil {
					t.Fatalf("read response: %v", err)
				}
				return res.StatusCode, buf.Bytes()
			}

			// Confirm with no credentials -> 200.
			status, body := callUnsigned(confirmPath(tok, tURN, ""))
			if status != http.StatusOK {
				t.Fatalf("unsigned confirm (%s) = %d %s, want 200", mode, status, body)
			}
			got, err := e.svc.subscriptions(testTenant).Get(t.Context(), sub.ID)
			if err != nil {
				t.Fatalf("get sub after confirm: %v", err)
			}
			if got.Status != subStatusConfirmed {
				t.Errorf("status after confirm = %d, want %d", got.Status, subStatusConfirmed)
			}

			// Unsubscribe with no credentials -> 200.
			status, body = callUnsigned(unsubscribePath(subURN))
			if status != http.StatusOK {
				t.Fatalf("unsigned unsubscribe (%s) = %d %s, want 200", mode, status, body)
			}
			got, err = e.svc.subscriptions(testTenant).Get(t.Context(), sub.ID)
			if err != nil {
				t.Fatalf("get sub after unsubscribe: %v", err)
			}
			if got.Status != subStatusCancelled {
				t.Errorf("status after unsubscribe = %d, want %d", got.Status, subStatusCancelled)
			}

			// Sanity check: in enforce mode, a protected SMN route still requires credentials.
			if mode == config.IAMEnforce {
				status, _ = callUnsigned("/v2/" + testProject + "/notifications/topics")
				if status != http.StatusUnauthorized {
					t.Errorf("unsigned ListTopics in enforce mode = %d, want 401", status)
				}
			}
		})
	}
}
