package smn

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/ids"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/sigcheck"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/core/vault"
	"github.com/victor-akande/weistack/internal/server"
	"github.com/victor-akande/weistack/internal/services/iam"
	"github.com/victor-akande/weistack/internal/services/sts"
)

func TestPersistenceBoltReopen(t *testing.T) {
	t.Parallel()

	dbPath := filepath.Join(t.TempDir(), "weistack.db")
	st1, err := store.OpenBolt(dbPath)
	if err != nil {
		t.Fatalf("OpenBolt(1): %v", err)
	}
	e1 := newEnvWith(t, envOptions{store: st1})

	// 1. Create a topic with display_name.
	const topicName = "persist-topic"
	const displayName = "Persisted Display Name"
	status, raw := e1.call(t, http.MethodPost, "/v2/{project}/notifications/topics",
		`{"name":"`+topicName+`","display_name":"`+displayName+`"}`)
	if status != http.StatusCreated {
		t.Fatalf("CreateTopic status = %d, want 201: %s", status, raw)
	}
	createdTopic := decodeInto[createTopicResponse](t, raw)

	status, raw = e1.call(t, http.MethodGet, "/v2/{project}/notifications/topics/"+createdTopic.TopicURN, "")
	if status != http.StatusOK {
		t.Fatalf("ListTopicDetails(before) status = %d: %s", status, raw)
	}
	beforeDetails := decodeInto[listTopicDetailsResponse](t, raw)
	topicID := beforeDetails.TopicID
	if topicID == "" {
		t.Fatalf("topic_id is empty in %+v", beforeDetails)
	}

	// 2. Set both access_policy (with intentional non-canonical whitespace & key order)
	// and introduction attributes.
	e1.clock.Advance(10 * time.Second)
	rawPolicy := "{\n  \"Statement\" : [ { \"Sid\": \"persist-1\",  \"Effect\": \"Allow\" } ],\n  \"Version\": \"2016-09-07\"\n}"
	const intro = "Persisted topic introduction"

	policyBody, err := json.Marshal(updateTopicAttributeRequest{Value: rawPolicy})
	if err != nil {
		t.Fatalf("marshal policy body: %v", err)
	}
	status, raw = e1.call(t, http.MethodPut, "/v2/{project}/notifications/topics/"+createdTopic.TopicURN+"/attributes/access_policy", string(policyBody))
	if status != http.StatusOK {
		t.Fatalf("UpdateTopicAttribute(access_policy) status = %d: %s", status, raw)
	}

	introBody, err := json.Marshal(updateTopicAttributeRequest{Value: intro})
	if err != nil {
		t.Fatalf("marshal intro body: %v", err)
	}
	status, raw = e1.call(t, http.MethodPut, "/v2/{project}/notifications/topics/"+createdTopic.TopicURN+"/attributes/introduction", string(introBody))
	if status != http.StatusOK {
		t.Fatalf("UpdateTopicAttribute(introduction) status = %d: %s", status, raw)
	}

	status, raw = e1.call(t, http.MethodGet, "/v2/{project}/notifications/topics/"+createdTopic.TopicURN+"/attributes", "")
	if status != http.StatusOK {
		t.Fatalf("ListTopicAttributes(before) status = %d: %s", status, raw)
	}
	beforeAttrs := decodeInto[listTopicAttributesResponse](t, raw)

	// 3. Attach tags using both single create (by name header) and batch create (by topic_id).
	status, raw = e1.callHeaders(t, http.MethodPost, "/v2/{project}/smn_topic/"+topicName+"/tags",
		`{"tag":{"key":"env","value":"prod"}}`,
		map[string]string{"X-SMN-RESOURCEID-TYPE": "name"})
	if status != http.StatusNoContent {
		t.Fatalf("CreateResourceTag status = %d: %s", status, raw)
	}
	status, raw = e1.call(t, http.MethodPost, "/v2/{project}/smn_topic/"+topicID+"/tags/action",
		`{"action":"create","tags":[{"key":"team","value":"platform"},{"key":"tier","value":"core"}]}`)
	if status != http.StatusNoContent {
		t.Fatalf("BatchCreateOrDeleteResourceTags status = %d: %s", status, raw)
	}

	// 4. Create a message template with {placeholders}.
	const tmplName = "persist-template"
	const tmplProto = "http"
	const tmplContent = "Alert {service} in {region}: {service} transitioned to {state}"
	status, raw = e1.call(t, http.MethodPost, "/v2/{project}/notifications/message_template",
		`{"message_template_name":"`+tmplName+`","protocol":"`+tmplProto+`","content":"`+tmplContent+`"}`)
	if status != http.StatusCreated {
		t.Fatalf("CreateMessageTemplate status = %d: %s", status, raw)
	}
	createdTmpl := decodeInto[createMessageTemplateResponse](t, raw)

	status, raw = e1.call(t, http.MethodGet, "/v2/{project}/notifications/message_template/"+createdTmpl.MessageTemplateID, "")
	if status != http.StatusOK {
		t.Fatalf("ListMessageTemplateDetails(before) status = %d: %s", status, raw)
	}
	beforeTmpl := decodeInto[listMessageTemplateDetailsResponse](t, raw)

	// 5. Add an HTTP subscription (with remark, custom header, and client_secret)
	// and an email subscription, capturing the confirmation token before reopen.
	const (
		httpSubEndpoint = "http://127.0.0.1:9/hook"
		httpSubRemark   = "Persisted HTTP webhook"
		httpHeaderKey   = "X-Persist-Auth"
		httpHeaderVal   = "Bearer persist-header-secret-value"
		httpClientSec   = "persist-client-secret-value"
		emailSubAddr    = "persist-alerts@example.com"
		emailSubRemark  = "Persisted email alerts"
	)
	var capturedSubURN, capturedToken string
	e1.svc.onConfirmToken = func(subURN, tok string) {
		capturedSubURN = subURN
		capturedToken = tok
	}

	e1.clock.Advance(1 * time.Second)
	addHTTPBody, err := json.Marshal(addSubscriptionRequestBody{
		Protocol: "http",
		Endpoint: httpSubEndpoint,
		Remark:   httpSubRemark,
		Extension: &subscriptionExtensionBody{
			ClientSecret: ptrStr(httpClientSec),
			Header:       map[string]string{httpHeaderKey: httpHeaderVal},
		},
	})
	if err != nil {
		t.Fatalf("marshal addHTTPBody: %v", err)
	}
	status, raw = e1.call(t, http.MethodPost, "/v2/{project}/notifications/topics/"+createdTopic.TopicURN+"/subscriptions", string(addHTTPBody))
	if status != http.StatusCreated {
		t.Fatalf("AddSubscription(http) status = %d, want 201: %s", status, raw)
	}
	httpSub := decodeInto[subscriptionURNResponse](t, raw)
	if capturedSubURN != httpSub.SubscriptionURN || len(capturedToken) != 2*confirmTokenBytes {
		t.Fatalf("captured token = (%q, len=%d), want (%q, len=%d)", capturedSubURN, len(capturedToken), httpSub.SubscriptionURN, 2*confirmTokenBytes)
	}

	e1.clock.Advance(1 * time.Second)
	status, raw = e1.call(t, http.MethodPost, "/v2/{project}/notifications/topics/"+createdTopic.TopicURN+"/subscriptions",
		`{"protocol":"email","endpoint":"`+emailSubAddr+`","remark":"`+emailSubRemark+`"}`)
	if status != http.StatusCreated {
		t.Fatalf("AddSubscription(email) status = %d, want 201: %s", status, raw)
	}
	emailSub := decodeInto[subscriptionURNResponse](t, raw)

	status, raw = e1.call(t, http.MethodGet, "/v2/{project}/notifications/subscriptions", "")
	if status != http.StatusOK {
		t.Fatalf("ListSubscriptions(before) status = %d: %s", status, raw)
	}
	beforeSubs := decodeInto[listSubscriptionsResponse](t, raw)
	if beforeSubs.SubscriptionCount != 2 || len(beforeSubs.Subscriptions) != 2 {
		t.Fatalf("ListSubscriptions(before) = %+v, want 2 subscriptions", beforeSubs)
	}

	// 6. Close Bolt store, inspect raw Bolt bytes for secrets, and reopen with a fresh SMN service.
	if err := st1.Close(); err != nil {
		t.Fatalf("st1.Close: %v", err)
	}

	rawBolt, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", dbPath, err)
	}
	if bytes.Contains(rawBolt, []byte(capturedToken)) {
		t.Fatal("plaintext confirmation token found in raw Bolt DB bytes")
	}
	if bytes.Contains(rawBolt, []byte(httpClientSec)) {
		t.Fatal("plaintext extension.client_secret found in raw Bolt DB bytes")
	}

	st2, err := store.OpenBolt(dbPath)
	if err != nil {
		t.Fatalf("OpenBolt(2): %v", err)
	}
	t.Cleanup(func() { _ = st2.Close() })
	e2 := newEnvWith(t, envOptions{store: st2})

	// 6. Verify topic details and list.
	status, raw = e2.call(t, http.MethodGet, "/v2/{project}/notifications/topics/"+createdTopic.TopicURN, "")
	if status != http.StatusOK {
		t.Fatalf("ListTopicDetails(after) status = %d: %s", status, raw)
	}
	afterDetails := decodeInto[listTopicDetailsResponse](t, raw)
	if afterDetails.TopicURN != beforeDetails.TopicURN ||
		afterDetails.TopicID != beforeDetails.TopicID ||
		afterDetails.Name != beforeDetails.Name ||
		afterDetails.DisplayName != beforeDetails.DisplayName ||
		afterDetails.EnterpriseProjectID != beforeDetails.EnterpriseProjectID ||
		afterDetails.PushPolicy != beforeDetails.PushPolicy ||
		afterDetails.CreateTime != beforeDetails.CreateTime ||
		afterDetails.UpdateTime != beforeDetails.UpdateTime {
		t.Fatalf("topic details mismatch after reopen:\ngot  %+v\nwant %+v", afterDetails, beforeDetails)
	}

	status, raw = e2.call(t, http.MethodGet, "/v2/{project}/notifications/topics", "")
	if status != http.StatusOK {
		t.Fatalf("ListTopics(after) status = %d: %s", status, raw)
	}
	afterList := decodeInto[listTopicsResponse](t, raw)
	if afterList.TopicCount != 1 || len(afterList.Topics) != 1 {
		t.Fatalf("ListTopics(after) = %+v, want 1 topic", afterList)
	}
	gotItem := afterList.Topics[0]
	if gotItem.TopicURN != beforeDetails.TopicURN ||
		gotItem.TopicID != beforeDetails.TopicID ||
		gotItem.Name != beforeDetails.Name ||
		gotItem.DisplayName != beforeDetails.DisplayName ||
		gotItem.CreateTime != beforeDetails.CreateTime ||
		gotItem.UpdateTime != beforeDetails.UpdateTime {
		t.Fatalf("ListTopics item mismatch after reopen: got %+v, want matching %+v", gotItem, beforeDetails)
	}

	// 7. Verify attributes byte-for-byte (all + by name).
	status, raw = e2.call(t, http.MethodGet, "/v2/{project}/notifications/topics/"+createdTopic.TopicURN+"/attributes", "")
	if status != http.StatusOK {
		t.Fatalf("ListTopicAttributes(after) status = %d: %s", status, raw)
	}
	afterAttrs := decodeInto[listTopicAttributesResponse](t, raw)
	if afterAttrs.Attributes.AccessPolicy == nil || *afterAttrs.Attributes.AccessPolicy != rawPolicy {
		t.Fatalf("access_policy after reopen = %v, want exact %q", afterAttrs.Attributes.AccessPolicy, rawPolicy)
	}
	if afterAttrs.Attributes.Introduction == nil || *afterAttrs.Attributes.Introduction != intro {
		t.Fatalf("introduction after reopen = %v, want exact %q", afterAttrs.Attributes.Introduction, intro)
	}
	if afterAttrs.Attributes.CreateTime != beforeAttrs.Attributes.CreateTime ||
		afterAttrs.Attributes.UpdateTime != beforeAttrs.Attributes.UpdateTime {
		t.Fatalf("attribute timestamps mismatch: got (%s, %s), want (%s, %s)",
			afterAttrs.Attributes.CreateTime, afterAttrs.Attributes.UpdateTime,
			beforeAttrs.Attributes.CreateTime, beforeAttrs.Attributes.UpdateTime)
	}

	status, raw = e2.call(t, http.MethodGet, "/v2/{project}/notifications/topics/"+createdTopic.TopicURN+"/attributes?name=access_policy", "")
	if status != http.StatusOK {
		t.Fatalf("ListTopicAttributes(after, access_policy) status = %d: %s", status, raw)
	}
	onlyPolicy := decodeInto[listTopicAttributesResponse](t, raw)
	if onlyPolicy.Attributes.AccessPolicy == nil || *onlyPolicy.Attributes.AccessPolicy != rawPolicy || onlyPolicy.Attributes.Introduction != nil {
		t.Fatalf("ListTopicAttributes(access_policy) = %+v", onlyPolicy.Attributes)
	}

	// 8. Verify resource tags (both by name header and by topic_id) and project tags.
	wantTags := []resourceTagView{
		{Key: "env", Value: "prod"},
		{Key: "team", Value: "platform"},
		{Key: "tier", Value: "core"},
	}

	status, raw = e2.callHeaders(t, http.MethodGet, "/v2/{project}/smn_topic/"+topicName+"/tags", "",
		map[string]string{"X-SMN-RESOURCEID-TYPE": "name"})
	if status != http.StatusOK {
		t.Fatalf("ListResourceTags(by name) status = %d: %s", status, raw)
	}
	tagsByName := decodeInto[listResourceTagsResponse](t, raw)
	if !slices.Equal(tagsByName.Tags, wantTags) {
		t.Fatalf("ListResourceTags(by name) = %+v, want %+v", tagsByName.Tags, wantTags)
	}

	status, raw = e2.call(t, http.MethodGet, "/v2/{project}/smn_topic/"+topicID+"/tags", "")
	if status != http.StatusOK {
		t.Fatalf("ListResourceTags(by topic_id) status = %d: %s", status, raw)
	}
	tagsByID := decodeInto[listResourceTagsResponse](t, raw)
	if !slices.Equal(tagsByID.Tags, wantTags) {
		t.Fatalf("ListResourceTags(by topic_id) = %+v, want %+v", tagsByID.Tags, wantTags)
	}

	status, raw = e2.call(t, http.MethodGet, "/v2/{project}/smn_topic/tags", "")
	if status != http.StatusOK {
		t.Fatalf("ListProjectTags(after) status = %d: %s", status, raw)
	}
	projTags := decodeInto[listProjectTagsResponse](t, raw)
	wantProj := []projectTagView{
		{Key: "env", Values: []string{"prod"}},
		{Key: "team", Values: []string{"platform"}},
		{Key: "tier", Values: []string{"core"}},
	}
	if len(projTags.Tags) != len(wantProj) {
		t.Fatalf("ListProjectTags(after) = %+v, want %+v", projTags.Tags, wantProj)
	}
	for i := range wantProj {
		if projTags.Tags[i].Key != wantProj[i].Key || !slices.Equal(projTags.Tags[i].Values, wantProj[i].Values) {
			t.Fatalf("ListProjectTags(after)[%d] = %+v, want %+v", i, projTags.Tags[i], wantProj[i])
		}
	}

	// 9. Verify message template list and details.
	wantTagNames := []string{"service", "region", "state"}
	status, raw = e2.call(t, http.MethodGet, "/v2/{project}/notifications/message_template", "")
	if status != http.StatusOK {
		t.Fatalf("ListMessageTemplates(after) status = %d: %s", status, raw)
	}
	afterTmpls := decodeInto[listMessageTemplatesResponse](t, raw)
	if afterTmpls.MessageTemplateCount != 1 || len(afterTmpls.MessageTemplates) != 1 {
		t.Fatalf("ListMessageTemplates(after) = %+v, want 1 template", afterTmpls)
	}
	gotTmplItem := afterTmpls.MessageTemplates[0]
	if gotTmplItem.MessageTemplateID != beforeTmpl.MessageTemplateID ||
		gotTmplItem.MessageTemplateName != beforeTmpl.MessageTemplateName ||
		gotTmplItem.Protocol != beforeTmpl.Protocol ||
		!slices.Equal(gotTmplItem.TagNames, wantTagNames) ||
		gotTmplItem.CreateTime != beforeTmpl.CreateTime ||
		gotTmplItem.UpdateTime != beforeTmpl.UpdateTime {
		t.Fatalf("ListMessageTemplates item mismatch after reopen: got %+v, want matching %+v", gotTmplItem, beforeTmpl)
	}

	status, raw = e2.call(t, http.MethodGet, "/v2/{project}/notifications/message_template/"+createdTmpl.MessageTemplateID, "")
	if status != http.StatusOK {
		t.Fatalf("ListMessageTemplateDetails(after) status = %d: %s", status, raw)
	}
	afterTmpl := decodeInto[listMessageTemplateDetailsResponse](t, raw)
	if afterTmpl.MessageTemplateID != beforeTmpl.MessageTemplateID ||
		afterTmpl.MessageTemplateName != beforeTmpl.MessageTemplateName ||
		afterTmpl.Protocol != beforeTmpl.Protocol ||
		afterTmpl.Content != beforeTmpl.Content ||
		!slices.Equal(afterTmpl.TagNames, wantTagNames) ||
		afterTmpl.CreateTime != beforeTmpl.CreateTime ||
		afterTmpl.UpdateTime != beforeTmpl.UpdateTime {
		t.Fatalf("ListMessageTemplateDetails mismatch after reopen:\ngot  %+v\nwant %+v", afterTmpl, beforeTmpl)
	}

	// 10. Verify ListSubscriptions and ListSubscriptionsByTopic return both
	// subscriptions unchanged after reopen without exposing secrets or headers.
	checkSubItems := func(label string, rawResp []byte) listSubscriptionsResponse {
		t.Helper()
		for _, secret := range []string{httpClientSec, httpHeaderKey, strings.ToLower(httpHeaderKey), httpHeaderVal, capturedToken} {
			if bytes.Contains(rawResp, []byte(secret)) {
				t.Errorf("%s leaked %q in response: %s", label, secret, rawResp)
			}
		}
		got := decodeInto[listSubscriptionsResponse](t, rawResp)
		if got.SubscriptionCount != 2 || len(got.Subscriptions) != 2 {
			t.Fatalf("%s = %+v, want 2 subscriptions", label, got)
		}
		for i := range beforeSubs.Subscriptions {
			w := beforeSubs.Subscriptions[i]
			g := got.Subscriptions[i]
			if g.TopicURN != w.TopicURN ||
				g.Protocol != w.Protocol ||
				g.SubscriptionURN != w.SubscriptionURN ||
				g.Owner != w.Owner ||
				g.Endpoint != w.Endpoint ||
				g.Remark != w.Remark ||
				g.Status != w.Status ||
				len(g.FilterPolices) != 0 ||
				g.Extension.VerificationCodeEnabled {
				t.Fatalf("%s[%d] mismatch after reopen:\ngot  %+v\nwant %+v", label, i, g, w)
			}
		}
		return got
	}

	status, raw = e2.call(t, http.MethodGet, "/v2/{project}/notifications/subscriptions", "")
	if status != http.StatusOK {
		t.Fatalf("ListSubscriptions(after) status = %d: %s", status, raw)
	}
	checkSubItems("ListSubscriptions(after)", raw)

	status, raw = e2.call(t, http.MethodGet, "/v2/{project}/notifications/topics/"+createdTopic.TopicURN+"/subscriptions", "")
	if status != http.StatusOK {
		t.Fatalf("ListSubscriptionsByTopic(after) status = %d: %s", status, raw)
	}
	checkSubItems("ListSubscriptionsByTopic(after)", raw)

	// 11. Confirm the HTTP subscription using the token issued before reopen;
	// verify status transitions to 1 while email stays 0.
	q := url.Values{}
	q.Set("token", capturedToken)
	q.Set("topic_urn", createdTopic.TopicURN)
	status, raw = e2.call(t, http.MethodGet, "/rest/v2/notifications/subscription/confirm?"+q.Encode(), "")
	if status != http.StatusOK {
		t.Fatalf("ConfirmSubscription(after reopen) status = %d, want 200: %s", status, raw)
	}
	confirmed := decodeInto[confirmSubscriptionResponse](t, raw)
	if confirmed.RequestID == "" || confirmed.SubscriptionURN != httpSub.SubscriptionURN {
		t.Fatalf("ConfirmSubscription(after reopen) = %+v, want subscription_urn %q", confirmed, httpSub.SubscriptionURN)
	}

	status, raw = e2.call(t, http.MethodGet, "/v2/{project}/notifications/topics/"+createdTopic.TopicURN+"/subscriptions", "")
	if status != http.StatusOK {
		t.Fatalf("ListSubscriptionsByTopic(after confirm) status = %d: %s", status, raw)
	}
	afterConfirm := decodeInto[listSubscriptionsResponse](t, raw)
	if afterConfirm.SubscriptionCount != 2 || len(afterConfirm.Subscriptions) != 2 {
		t.Fatalf("ListSubscriptionsByTopic(after confirm) = %+v, want 2", afterConfirm)
	}
	for _, item := range afterConfirm.Subscriptions {
		switch item.SubscriptionURN {
		case httpSub.SubscriptionURN:
			if item.Status != subStatusConfirmed {
				t.Errorf("http subscription status after confirm = %d, want %d", item.Status, subStatusConfirmed)
			}
		case emailSub.SubscriptionURN:
			if item.Status != subStatusUnconfirmed {
				t.Errorf("email subscription status after confirm = %d, want %d", item.Status, subStatusUnconfirmed)
			}
		default:
			t.Errorf("unexpected subscription_urn %q", item.SubscriptionURN)
		}
	}
}

func ptrStr(s string) *string { return &s }

type memoryAuditSink struct {
	mu     sync.Mutex
	events []audit.Event
}

func (s *memoryAuditSink) Failed() bool { return false }

func (s *memoryAuditSink) Record(_ context.Context, e audit.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, e)
	return nil
}

func (s *memoryAuditSink) last(t *testing.T) audit.Event {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.events) == 0 {
		t.Fatal("no audit event recorded")
	}
	return s.events[len(s.events)-1]
}

func TestAuditTraces(t *testing.T) {
	t.Parallel()

	st := store.NewMemory()
	logs := &syncBuffer{}
	log := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	clock := lifecycle.NewFakeClock(testEpoch)
	engine := lifecycle.New(lifecycle.Options{Clock: clock, Logger: log})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); engine.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		_ = st.Close()
	})

	gen := ids.NewSeeded(99)
	acct, err := identity.NewAccount()
	if err != nil {
		t.Fatalf("NewAccount: %v", err)
	}
	adm, err := identity.NewCredentials()
	if err != nil {
		t.Fatalf("NewCredentials: %v", err)
	}
	dir := identity.NewDirectory(acct, adm)
	vkey, err := vault.NewKey()
	if err != nil {
		t.Fatalf("vault.NewKey: %v", err)
	}
	vlt, err := vault.New(vkey)
	if err != nil {
		t.Fatalf("vault.New: %v", err)
	}

	svc, err := New(Deps{
		Store: st, IDs: gen, Logger: log, Vault: vlt,
		Directory: dir, Clock: clock,
	})
	if err != nil {
		t.Fatalf("smn.New: %v", err)
	}
	iamSvc, err := iam.New(iam.Deps{
		IDs: gen, Vault: vlt, Store: st, Logger: log,
		Directory: dir, DefaultRegion: testRegion, DefaultProjectID: testProject,
	})
	if err != nil {
		t.Fatalf("iam.New: %v", err)
	}
	if err := iamSvc.Resume(ctx); err != nil {
		t.Fatalf("iam.Resume: %v", err)
	}
	stsSvc, err := sts.New(log, dir, vlt, iamSvc)
	if err != nil {
		t.Fatalf("sts.New: %v", err)
	}

	cfg, err := config.Load(nil, func(string) string { return "" }, io.Discard)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	cfg.IAM = config.IAMEnforce

	sink := &memoryAuditSink{}
	srv, err := server.New(server.Options{
		Config: cfg, ProjectID: testProject, Logger: log, Store: st, Engine: engine, IDs: gen,
		Directory: dir, Tokens: iamSvc, Permissions: iamSvc, Accounts: iamSvc, Temporary: iamSvc,
		Sealer:   vlt,
		Audit:    sink,
		Now:      clock.Now,
		Services: []server.Service{svc, iamSvc, stsSvc},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	handler := srv.Handler()

	callSigned := func(host, method, path, body string, headers map[string]string, creds identity.Credentials) (int, []byte, audit.Event) {
		t.Helper()
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		target := strings.ReplaceAll(path, "{project}", testProject)
		r := httptest.NewRequest(method, target, rd)
		r.Host = host
		r.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		sigcheck.SignSDKHMAC(r, creds.AccessKey, creds.SecretKey, r.URL.Path, []byte(body), clock.Now())
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		res := w.Result()
		defer res.Body.Close()
		out, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatalf("reading response: %v", err)
		}
		return res.StatusCode, out, sink.last(t)
	}

	callUnsigned := func(host, method, path string) (int, []byte, audit.Event) {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		r.Host = host
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		res := w.Result()
		defer res.Body.Close()
		out, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatalf("reading response: %v", err)
		}
		return res.StatusCode, out, sink.last(t)
	}

	assertTrace := func(label string, ev audit.Event, wantOp, wantTrace, wantType, wantResID, wantResName string, wantStatus int, wantOutcome, wantCode string) {
		t.Helper()
		if ev.Kind != audit.KindAPI {
			t.Errorf("%s: kind = %q, want %q", label, ev.Kind, audit.KindAPI)
		}
		if ev.Op.Service != "SMN" {
			t.Errorf("%s: service = %q, want SMN", label, ev.Op.Service)
		}
		if ev.Op.Operation != wantOp || ev.Op.TraceName != wantTrace || ev.Op.ResourceType != wantType ||
			ev.Op.ResourceID != wantResID || ev.Op.ResourceName != wantResName {
			t.Errorf("%s: op = (%q, trace=%q, type=%q, id=%q, name=%q), want (%q, trace=%q, type=%q, id=%q, name=%q)",
				label,
				ev.Op.Operation, ev.Op.TraceName, ev.Op.ResourceType, ev.Op.ResourceID, ev.Op.ResourceName,
				wantOp, wantTrace, wantType, wantResID, wantResName)
		}
		if ev.Result.Status != wantStatus || ev.Result.Code != wantCode {
			t.Errorf("%s: result = (%d, %q), want (%d, %q)", label, ev.Result.Status, ev.Result.Code, wantStatus, wantCode)
		}
		if ev.Decision.Outcome != wantOutcome {
			t.Errorf("%s: outcome = %q, want %q", label, ev.Decision.Outcome, wantOutcome)
		}
	}

	// Create an unprivileged IAM user in enforce mode for denied trace checks.
	const iamHost = "iam.myhuaweicloud.com"
	status, raw, _ := callSigned(iamHost, http.MethodPost, "/v5/users", `{"name":"smn-audit-nobody"}`, nil, adm)
	if status != http.StatusCreated {
		t.Fatalf("CreateUserV5 status = %d: %s", status, raw)
	}
	userResp := decodeInto[struct {
		User struct {
			UserID string `json:"user_id"`
		} `json:"user"`
	}](t, raw)

	status, raw, _ = callSigned(iamHost, http.MethodPost, "/v5/users/"+userResp.User.UserID+"/access-keys", "", nil, adm)
	if status != http.StatusCreated {
		t.Fatalf("CreateAccessKeyV5 status = %d: %s", status, raw)
	}
	keyResp := decodeInto[struct {
		AccessKey struct {
			AccessKeyID     string `json:"access_key_id"`
			SecretAccessKey string `json:"secret_access_key"`
		} `json:"access_key"`
	}](t, raw)
	nobody := identity.Credentials{
		AccessKey: keyResp.AccessKey.AccessKeyID,
		SecretKey: keyResp.AccessKey.SecretAccessKey,
	}

	// 1. CreateTopic -> createTopic.
	const topicName = "audit-topic"
	status, raw, ev := callSigned(testHost, http.MethodPost, "/v2/{project}/notifications/topics",
		`{"name":"`+topicName+`","display_name":"Audit Topic"}`, nil, adm)
	if status != http.StatusCreated {
		t.Fatalf("CreateTopic status = %d: %s", status, raw)
	}
	urn := decodeInto[createTopicResponse](t, raw).TopicURN
	assertTrace("CreateTopic", ev, "CreateTopic", "createTopic", "topic", urn, topicName, http.StatusCreated, audit.OutcomeAllowed, "")

	// Fetch topic_id for tag-by-id batch call.
	status, raw, _ = callSigned(testHost, http.MethodGet, "/v2/{project}/notifications/topics/"+urn, "", nil, adm)
	if status != http.StatusOK {
		t.Fatalf("ListTopicDetails status = %d: %s", status, raw)
	}
	topicID := decodeInto[listTopicDetailsResponse](t, raw).TopicID

	// 2. UpdateTopic -> updateTopic.
	status, raw, ev = callSigned(testHost, http.MethodPut, "/v2/{project}/notifications/topics/"+urn,
		`{"display_name":"Audit Topic Updated"}`, nil, adm)
	if status != http.StatusOK {
		t.Fatalf("UpdateTopic status = %d: %s", status, raw)
	}
	assertTrace("UpdateTopic", ev, "UpdateTopic", "updateTopic", "topic", urn, topicName, http.StatusOK, audit.OutcomeAllowed, "")

	// 3. UpdateTopicAttribute -> updateTopicAttribute.
	status, raw, ev = callSigned(testHost, http.MethodPut, "/v2/{project}/notifications/topics/"+urn+"/attributes/introduction",
		`{"value":"audited intro"}`, nil, adm)
	if status != http.StatusOK {
		t.Fatalf("UpdateTopicAttribute status = %d: %s", status, raw)
	}
	assertTrace("UpdateTopicAttribute", ev, "UpdateTopicAttribute", "updateTopicAttribute", "topic", urn, topicName, http.StatusOK, audit.OutcomeAllowed, "")

	// 4. Batch tag create (by topic_id) -> batchCreateTag.
	status, raw, ev = callSigned(testHost, http.MethodPost, "/v2/{project}/smn_topic/"+topicID+"/tags/action",
		`{"action":"create","tags":[{"key":"env","value":"test"}]}`, nil, adm)
	if status != http.StatusNoContent {
		t.Fatalf("BatchCreateResourceTags status = %d: %s", status, raw)
	}
	assertTrace("BatchCreateResourceTags", ev, "BatchCreateResourceTags", "batchCreateTag", "tag", urn, topicName, http.StatusNoContent, audit.OutcomeAllowed, "")

	// 5. Batch tag delete (by name header) -> batchDeleteTag.
	status, raw, ev = callSigned(testHost, http.MethodPost, "/v2/{project}/smn_topic/"+topicName+"/tags/action",
		`{"action":"delete","tags":[{"key":"env"}]}`,
		map[string]string{"X-SMN-RESOURCEID-TYPE": "name"}, adm)
	if status != http.StatusNoContent {
		t.Fatalf("BatchDeleteResourceTags status = %d: %s", status, raw)
	}
	assertTrace("BatchDeleteResourceTags", ev, "BatchDeleteResourceTags", "batchDeleteTag", "tag", urn, topicName, http.StatusNoContent, audit.OutcomeAllowed, "")

	// 6. Template create, update, delete -> createMessageTemplate, updateMessageTemplate, deleteMessageTemplate.
	const tmplName = "audit-template"
	status, raw, ev = callSigned(testHost, http.MethodPost, "/v2/{project}/notifications/message_template",
		`{"message_template_name":"`+tmplName+`","content":"Hello {user}"}`, nil, adm)
	if status != http.StatusCreated {
		t.Fatalf("CreateMessageTemplate status = %d: %s", status, raw)
	}
	tmplID := decodeInto[createMessageTemplateResponse](t, raw).MessageTemplateID
	assertTrace("CreateMessageTemplate", ev, "CreateMessageTemplate", "createMessageTemplate", "message_template", tmplID, tmplName, http.StatusCreated, audit.OutcomeAllowed, "")

	status, raw, ev = callSigned(testHost, http.MethodPut, "/v2/{project}/notifications/message_template/"+tmplID,
		`{"content":"Updated {user}"}`, nil, adm)
	if status != http.StatusOK {
		t.Fatalf("UpdateMessageTemplate status = %d: %s", status, raw)
	}
	assertTrace("UpdateMessageTemplate", ev, "UpdateMessageTemplate", "updateMessageTemplate", "message_template", tmplID, tmplName, http.StatusOK, audit.OutcomeAllowed, "")

	status, raw, ev = callSigned(testHost, http.MethodDelete, "/v2/{project}/notifications/message_template/"+tmplID, "", nil, adm)
	if status != http.StatusOK {
		t.Fatalf("DeleteMessageTemplate status = %d: %s", status, raw)
	}
	assertTrace("DeleteMessageTemplate", ev, "DeleteMessageTemplate", "deleteMessageTemplate", "message_template", tmplID, tmplName, http.StatusOK, audit.OutcomeAllowed, "")

	// 7. Subscriptions: AddSubscription (with secrets stripped from audit + slog),
	// ListSubscriptions, ListSubscriptionsByTopic, UpdateSubscription,
	// ConfirmSubscription (Derived, unsigned in enforce), UnsubscribeSubscription
	// (Derived, unsigned in enforce), refused public endpoint (403 SMN.0069,
	// audit.ByEndpointGuard), DeleteSubscriptionsByTopic, and CancelSubscription.
	const (
		auditClientSecret = "audit-client-secret-111"
		auditSignSecret   = "audit-sign-secret-222"
		auditAppSecret    = "audit-app-secret-333"
		auditHeaderVal1   = "Bearer audit-header-secret-444"
		auditHeaderVal2   = "audit-api-key-secret-555"
	)
	var latestConfirmToken string
	svc.onConfirmToken = func(_, tok string) {
		latestConfirmToken = tok
	}

	addSubBody, err := json.Marshal(addSubscriptionRequestBody{
		Protocol: "http",
		Endpoint: "http://127.0.0.1:9/audit-hook",
		Remark:   "audit sub",
		Extension: &subscriptionExtensionBody{
			ClientSecret: ptrStr(auditClientSecret),
			SignSecret:   ptrStr(auditSignSecret),
			AppSecret:    ptrStr(auditAppSecret),
			Header: map[string]string{
				"Authorization": auditHeaderVal1,
				"X-Api-Key":     auditHeaderVal2,
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal addSubBody: %v", err)
	}
	status, raw, ev = callSigned(testHost, http.MethodPost, "/v2/{project}/notifications/topics/"+urn+"/subscriptions",
		string(addSubBody), nil, adm)
	if status != http.StatusCreated {
		t.Fatalf("AddSubscription(http) status = %d: %s", status, raw)
	}
	httpSubURN := decodeInto[subscriptionURNResponse](t, raw).SubscriptionURN
	assertTrace("AddSubscription", ev, "AddSubscription", "subscribe", "subscription", httpSubURN, topicName, http.StatusCreated, audit.OutcomeAllowed, "")
	if ev.Op.ReadOnly || ev.Op.Derived {
		t.Errorf("AddSubscription flags = (read_only=%v, derived=%v), want (false, false)", ev.Op.ReadOnly, ev.Op.Derived)
	}
	if !strings.Contains(ev.Request, audit.HiddenValue) {
		t.Errorf("AddSubscription audit request should contain %q, got %s", audit.HiddenValue, ev.Request)
	}
	confirmToken := latestConfirmToken
	if confirmToken == "" {
		t.Fatal("AddSubscription(http) did not emit a confirmation token")
	}
	evJSON, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal AddSubscription audit event: %v", err)
	}
	auditSecrets := []string{auditClientSecret, auditSignSecret, auditAppSecret, auditHeaderVal1, auditHeaderVal2, confirmToken}
	for _, sec := range auditSecrets {
		if bytes.Contains(evJSON, []byte(sec)) {
			t.Errorf("AddSubscription audit event leaked secret %q: %s", sec, evJSON)
		}
	}

	// Add an email subscription as well so both DeleteSubscriptionsByTopic and CancelSubscription are traced.
	status, raw, _ = callSigned(testHost, http.MethodPost, "/v2/{project}/notifications/topics/"+urn+"/subscriptions",
		`{"protocol":"email","endpoint":"audit@example.com","remark":"audit email"}`, nil, adm)
	if status != http.StatusCreated {
		t.Fatalf("AddSubscription(email) status = %d: %s", status, raw)
	}
	emailSubURN := decodeInto[subscriptionURNResponse](t, raw).SubscriptionURN

	// ListSubscriptions -> listSubscriptions (ReadOnly).
	status, raw, ev = callSigned(testHost, http.MethodGet, "/v2/{project}/notifications/subscriptions", "", nil, adm)
	if status != http.StatusOK {
		t.Fatalf("ListSubscriptions status = %d: %s", status, raw)
	}
	assertTrace("ListSubscriptions", ev, "ListSubscriptions", "listSubscriptions", "subscription", "", "", http.StatusOK, audit.OutcomeAllowed, "")
	if !ev.Op.ReadOnly || ev.Op.Derived {
		t.Errorf("ListSubscriptions flags = (read_only=%v, derived=%v), want (true, false)", ev.Op.ReadOnly, ev.Op.Derived)
	}

	// ListSubscriptionsByTopic -> listSubscriptionsByTopic (ReadOnly).
	status, raw, ev = callSigned(testHost, http.MethodGet, "/v2/{project}/notifications/topics/"+urn+"/subscriptions", "", nil, adm)
	if status != http.StatusOK {
		t.Fatalf("ListSubscriptionsByTopic status = %d: %s", status, raw)
	}
	assertTrace("ListSubscriptionsByTopic", ev, "ListSubscriptionsByTopic", "listSubscriptionsByTopic", "subscription", urn, topicName, http.StatusOK, audit.OutcomeAllowed, "")
	if !ev.Op.ReadOnly || ev.Op.Derived {
		t.Errorf("ListSubscriptionsByTopic flags = (read_only=%v, derived=%v), want (true, false)", ev.Op.ReadOnly, ev.Op.Derived)
	}

	// UpdateSubscription -> updateSubscriberRemark.
	status, raw, ev = callSigned(testHost, http.MethodPut, "/v2/{project}/notifications/topics/"+urn+"/subscriptions/"+httpSubURN,
		`{"remark":"audit sub updated"}`, nil, adm)
	if status != http.StatusOK {
		t.Fatalf("UpdateSubscription status = %d: %s", status, raw)
	}
	assertTrace("UpdateSubscription", ev, "UpdateSubscription", "updateSubscriberRemark", "subscription", httpSubURN, topicName, http.StatusOK, audit.OutcomeAllowed, "")

	// ConfirmSubscription (Derived, unsigned in enforce mode) -> confirmSubscription.
	confirmQ := url.Values{}
	confirmQ.Set("token", confirmToken)
	confirmQ.Set("topic_urn", urn)
	status, raw, ev = callUnsigned(testHost, http.MethodGet, "/rest/v2/notifications/subscription/confirm?"+confirmQ.Encode())
	if status != http.StatusOK {
		t.Fatalf("ConfirmSubscription (unsigned in enforce) status = %d: %s", status, raw)
	}
	assertTrace("ConfirmSubscription", ev, "ConfirmSubscription", "confirmSubscription", "subscription", httpSubURN, topicName, http.StatusOK, audit.OutcomeNotChecked, "")
	if !ev.Op.Derived || ev.Op.ReadOnly {
		t.Errorf("ConfirmSubscription flags = (read_only=%v, derived=%v), want (false, true)", ev.Op.ReadOnly, ev.Op.Derived)
	}
	if ev.Decision.By != audit.ByPublic {
		t.Errorf("ConfirmSubscription decision.by = %q, want %q", ev.Decision.By, audit.ByPublic)
	}
	if evRaw, err := json.Marshal(ev); err == nil && bytes.Contains(evRaw, []byte(confirmToken)) {
		t.Errorf("ConfirmSubscription audit event leaked confirmation token: %s", evRaw)
	}

	// UnsubscribeSubscription (Derived, unsigned in enforce mode) -> unsubscribeSubscription.
	latestConfirmToken = ""
	unsubQ := url.Values{}
	unsubQ.Set("subscription_urn", httpSubURN)
	status, raw, ev = callUnsigned(testHost, http.MethodGet, "/rest/v2/notifications/subscription/unsubscribe?"+unsubQ.Encode())
	if status != http.StatusOK {
		t.Fatalf("UnsubscribeSubscription (unsigned in enforce) status = %d: %s", status, raw)
	}
	assertTrace("UnsubscribeSubscription", ev, "UnsubscribeSubscription", "unsubscribeSubscription", "subscription", httpSubURN, topicName, http.StatusOK, audit.OutcomeNotChecked, "")
	if !ev.Op.Derived || ev.Op.ReadOnly {
		t.Errorf("UnsubscribeSubscription flags = (read_only=%v, derived=%v), want (false, true)", ev.Op.ReadOnly, ev.Op.Derived)
	}
	if ev.Decision.By != audit.ByPublic {
		t.Errorf("UnsubscribeSubscription decision.by = %q, want %q", ev.Decision.By, audit.ByPublic)
	}
	unsubToken := latestConfirmToken
	if unsubToken != "" {
		auditSecrets = append(auditSecrets, unsubToken)
		if evRaw, err := json.Marshal(ev); err == nil && bytes.Contains(evRaw, []byte(unsubToken)) {
			t.Errorf("UnsubscribeSubscription audit event leaked re-issued token: %s", evRaw)
		}
	}

	// Refused public endpoint -> 403 SMN.0069, Decision.By == audit.ByEndpointGuard.
	status, raw, ev = callSigned(testHost, http.MethodPost, "/v2/{project}/notifications/topics/"+urn+"/subscriptions",
		`{"protocol":"http","endpoint":"http://203.0.113.10/hook"}`, nil, adm)
	if status != http.StatusForbidden {
		t.Fatalf("refused public AddSubscription status = %d, want 403: %s", status, raw)
	}
	assertTrace("refused public AddSubscription", ev, "AddSubscription", "subscribe", "subscription", urn, topicName, http.StatusForbidden, audit.OutcomeRefused, "SMN.0069")
	if ev.Decision.By != audit.ByEndpointGuard {
		t.Errorf("refused public AddSubscription decision.by = %q, want %q", ev.Decision.By, audit.ByEndpointGuard)
	}
	if !strings.HasPrefix(ev.Decision.Detail, "smn endpoint: ") || strings.Contains(ev.Decision.Detail, "/hook") {
		t.Errorf("refused public AddSubscription decision.detail = %q, want smn endpoint rule without URL path", ev.Decision.Detail)
	}

	// DeleteSubscriptionsByTopic -> delsubscribe.
	status, raw, ev = callSigned(testHost, http.MethodDelete, "/v2/{project}/notifications/topics/"+urn+"/subscriptions/"+httpSubURN, "", nil, adm)
	if status != http.StatusOK {
		t.Fatalf("DeleteSubscriptionsByTopic status = %d: %s", status, raw)
	}
	assertTrace("DeleteSubscriptionsByTopic", ev, "DeleteSubscriptionsByTopic", "delsubscribe", "subscription", httpSubURN, topicName, http.StatusOK, audit.OutcomeAllowed, "")

	// CancelSubscription -> delsubscribe.
	status, raw, ev = callSigned(testHost, http.MethodDelete, "/v2/{project}/notifications/subscriptions/"+emailSubURN, "", nil, adm)
	if status != http.StatusOK {
		t.Fatalf("CancelSubscription status = %d: %s", status, raw)
	}
	assertTrace("CancelSubscription", ev, "CancelSubscription", "delsubscribe", "subscription", emailSubURN, topicName, http.StatusOK, audit.OutcomeAllowed, "")

	// 8. Denied requests in enforce mode (unprivileged user) -> 403 SMN.0001, OutcomeDenied.
	status, raw, ev = callSigned(testHost, http.MethodPost, "/v2/{project}/notifications/topics",
		`{"name":"denied-topic"}`, nil, nobody)
	if status != http.StatusForbidden {
		t.Fatalf("denied CreateTopic status = %d, want 403: %s", status, raw)
	}
	assertTrace("denied CreateTopic", ev, "CreateTopic", "createTopic", "topic", "", "denied-topic", http.StatusForbidden, audit.OutcomeDenied, "SMN.0001")

	status, raw, ev = callSigned(testHost, http.MethodPut, "/v2/{project}/notifications/topics/"+urn,
		`{"display_name":"nope"}`, nil, nobody)
	if status != http.StatusForbidden {
		t.Fatalf("denied UpdateTopic status = %d, want 403: %s", status, raw)
	}
	assertTrace("denied UpdateTopic", ev, "UpdateTopic", "updateTopic", "topic", urn, topicName, http.StatusForbidden, audit.OutcomeDenied, "SMN.0001")

	status, raw, ev = callSigned(testHost, http.MethodDelete, "/v2/{project}/notifications/topics/"+urn, "", nil, nobody)
	if status != http.StatusForbidden {
		t.Fatalf("denied DeleteTopic status = %d, want 403: %s", status, raw)
	}
	assertTrace("denied DeleteTopic", ev, "DeleteTopic", "deleteTopic", "topic", urn, topicName, http.StatusForbidden, audit.OutcomeDenied, "SMN.0001")

	// 9. DeleteTopic as admin -> deleteTopic.
	status, raw, ev = callSigned(testHost, http.MethodDelete, "/v2/{project}/notifications/topics/"+urn, "", nil, adm)
	if status != http.StatusOK {
		t.Fatalf("DeleteTopic status = %d: %s", status, raw)
	}
	assertTrace("DeleteTopic", ev, "DeleteTopic", "deleteTopic", "topic", urn, topicName, http.StatusOK, audit.OutcomeAllowed, "")

	// 10. Verify slog debug logs contain no unexpected errors and no leaked secrets.
	logText := logs.String()
	if strings.Contains(logText, "level=ERROR") {
		t.Errorf("unexpected ERROR in slog output:\n%s", logText)
	}
	for _, sec := range auditSecrets {
		if strings.Contains(logText, sec) {
			t.Errorf("secret %q leaked into debug slog output", sec)
		}
	}
}
