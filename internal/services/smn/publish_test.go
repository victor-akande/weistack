package smn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/victor-akande/weistack/internal/testutil/golden"
)

func seedConfirmedSub(t *testing.T, e *env, topicName, id, proto, endpoint string, status int) {
	t.Helper()
	now := e.svc.nowMillis()
	sub := Subscription{
		ID:        id,
		TopicName: topicName,
		Protocol:  proto,
		Endpoint:  endpoint,
		Status:    status,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := e.svc.subscriptions(testTenant).Create(context.Background(), id, sub); err != nil {
		t.Fatalf("seed subscription %s: %v", id, err)
	}
}

func TestPublishGolden(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	// Create a topic for publish tests.
	createRaw := e.expect(t, "topic_create", http.MethodPost, "/v2/{project}/notifications/topics",
		`{"name":"demo-topic","display_name":"Demo Display"}`)
	created := decodeInto[createTopicResponse](t, createRaw)
	pubPath := "/v2/{project}/notifications/topics/" + created.TopicURN + "/publish"

	// Malformed topic URN -> 400 SMN.0005.
	e.expect(t, "publish_error_0005", http.MethodPost, "/v2/{project}/notifications/topics/not-a-urn/publish", `{"message":"hi"}`)

	// Missing topic / wrong region / wrong project -> 404 SMN.0006.
	missingURN := topicURN(testTenant, "missing-topic")
	wrongRegionURN := "urn:smn:cn-north-4:" + testProject + ":demo-topic"
	wrongProjectURN := "urn:smn:" + testRegion + ":fedcba9876543210fedcba9876543210:demo-topic"
	for _, urn := range []string{missingURN, wrongRegionURN, wrongProjectURN} {
		e.expect(t, "publish_error_0006", http.MethodPost, "/v2/{project}/notifications/topics/"+urn+"/publish", `{"message":"hi"}`)
	}

	// Invalid JSON body -> 400 WeiStack.0400.
	for _, badJSON := range []string{"", "{bad", `{"message":"a"}{"extra":1}`} {
		e.expect(t, "publish_error_0400_json", http.MethodPost, pubPath, badJSON)
	}

	// No message form present -> 403 SMN.0009.
	e.expect(t, "publish_error_0009", http.MethodPost, pubPath, `{}`)

	// Subject over maxSubjectBytes -> 403 SMN.0008.
	tooLongSubject, _ := json.Marshal(map[string]string{
		"subject": strings.Repeat("s", maxSubjectBytes+1),
		"message": "ok",
	})
	e.expect(t, "publish_error_0008", http.MethodPost, pubPath, string(tooLongSubject))

	// Message over maxMessageBytes -> 403 SMN.0009.
	tooLongMessage, _ := json.Marshal(map[string]string{
		"message": strings.Repeat("m", maxMessageBytes+1),
	})
	e.expect(t, "publish_error_0009", http.MethodPost, pubPath, string(tooLongMessage))

	// Invalid message_structure -> 400 SMN.0021.
	tooLongStruct, _ := json.Marshal(map[string]string{
		"message_structure": fmt.Sprintf(`{"default":%q}`, strings.Repeat("x", maxMessageBytes)),
	})
	for _, badStruct := range []string{
		`{"message_structure":"{not-json"}`,
		`{"message_structure":"null"}`,
		`{"message_structure":"[]"}`,
		`{"message_structure":"{\"http\":\"only\"}"}`,
		`{"message_structure":"{\"default\":\"\"}"}`,
		`{"message_structure":"{\"default\":\"ok\",\"http\":123}"}`,
		`{"message_structure":"{\"default\":\"ok\",\"http\":null}"}`,
		string(tooLongStruct),
	} {
		e.expect(t, "publish_error_0021", http.MethodPost, pubPath, badStruct)
	}

	// Invalid message_template_name or tags -> 400 SMN.0042.
	longTagKey := strings.Repeat("k", maxTemplateTagKeyLen+1)
	longTagVal := strings.Repeat("v", maxTemplateTagValueBytes+1)
	for _, badTpl := range []string{
		`{"message_template_name":"-bad","tags":{"a":"1"}}`,
		`{"message_template_name":"` + strings.Repeat("t", maxTemplateNameLen+1) + `","tags":{"a":"1"}}`,
		`{"message_template_name":"valid_tpl"}`,
		`{"message_template_name":"valid_tpl","tags":{}}`,
		fmt.Sprintf(`{"message_template_name":"valid_tpl","tags":{%q:"1"}}`, longTagKey),
		`{"message_template_name":"valid_tpl","tags":{"":"1"}}`,
		`{"message_template_name":"valid_tpl","tags":{"a":""}}`,
		`{"message_template_name":"valid_tpl","tags":{"a":"   "}}`,
		fmt.Sprintf(`{"message_template_name":"valid_tpl","tags":{"a":%q}}`, longTagVal),
	} {
		e.expect(t, "publish_error_0042", http.MethodPost, pubPath, badTpl)
	}

	// Valid template name and tags, but template does not exist -> 404 SMN.0027.
	e.expect(t, "publish_error_0027", http.MethodPost, pubPath,
		`{"message_template_name":"missing_tpl","tags":{"user":"alice"}}`)

	// Invalid time_to_live -> 400 WeiStack.0400.
	for _, badTTL := range []string{"0", "-1", "+60", "abc", " 60", strconv.Itoa(maxTTL + 1)} {
		e.expect(t, "publish_error_0400", http.MethodPost, pubPath,
			fmt.Sprintf(`{"message":"hi","time_to_live":%q}`, badTTL))
	}

	// Invalid message_attributes -> 400 WeiStack.0400.
	longAttrName := strings.Repeat("a", maxAttributeNameLen+1)
	for _, badAttr := range []string{
		`{"message":"hi","message_attributes":[{"name":"","type":"STRING","value":"v"}]}`,
		fmt.Sprintf(`{"message":"hi","message_attributes":[{"name":%q,"type":"STRING","value":"v"}]}`, longAttrName),
		`{"message":"hi","message_attributes":[{"name":"BadName","type":"STRING","value":"v"}]}`,
		`{"message":"hi","message_attributes":[{"name":"attr","type":"INT","value":"1"}]}`,
		`{"message":"hi","message_attributes":[{"name":"attr","type":"STRING"}]}`,
		`{"message":"hi","message_attributes":[{"name":"attr","type":"STRING","values":["a"]}]}`,
		`{"message":"hi","message_attributes":[{"name":"attr","type":"STRING_ARRAY"}]}`,
		`{"message":"hi","message_attributes":[{"name":"attr","type":"STRING_ARRAY","values":[]}]}`,
		`{"message":"hi","message_attributes":[{"name":"attr","type":"STRING_ARRAY","value":"a","values":["a"]}]}`,
		`{"message":"hi","message_attributes":[{"name":"smn_protocol","type":"PROTOCOL","value":""}]}`,
		`{"message":"hi","message_attributes":[{"name":"smn_protocol","type":"PROTOCOL","values":["http",""]}]}`,
	} {
		e.expect(t, "publish_error_0400", http.MethodPost, pubPath, badAttr)
	}

	// Valid publish with no confirmed subscribers -> 200.
	e.expect(t, "publish_success", http.MethodPost, pubPath, `{"message":"hello world","subject":"greet"}`)
}

func TestPublishFormsAndPrecedence(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	createRaw := e.expect(t, "topic_create", http.MethodPost, "/v2/{project}/notifications/topics",
		`{"name":"demo-topic"}`)
	topicURN := decodeInto[createTopicResponse](t, createRaw).TopicURN
	pubPath := "/v2/{project}/notifications/topics/" + topicURN + "/publish"

	// Seed subscriptions: two confirmed (http, https), one unconfirmed, one cancelled, one email.
	subHTTP := "11111111111111111111111111111111"
	subHTTPS := "22222222222222222222222222222222"
	seedConfirmedSub(t, e, "demo-topic", subHTTP, "http", "http://127.0.0.1:8080/a", subStatusConfirmed)
	seedConfirmedSub(t, e, "demo-topic", subHTTPS, "https", "https://127.0.0.1:8443/b", subStatusConfirmed)
	seedConfirmedSub(t, e, "demo-topic", "33333333333333333333333333333333", "http", "http://127.0.0.1:8080/c", subStatusUnconfirmed)
	seedConfirmedSub(t, e, "demo-topic", "44444444444444444444444444444444", "http", "http://127.0.0.1:8080/d", subStatusCancelled)
	seedConfirmedSub(t, e, "demo-topic", "55555555555555555555555555555555", "email", "a@example.com", subStatusConfirmed)

	// Create templates: tpl_both has default + http; tpl_http_only has http only.
	for _, body := range []string{
		`{"message_template_name":"tpl_both","protocol":"default","content":"Default {name} {missing}"}`,
		`{"message_template_name":"tpl_both","protocol":"http","content":"HTTP {name} {name}"}`,
		`{"message_template_name":"tpl_http_only","protocol":"http","content":"OnlyHTTP {name}"}`,
	} {
		status, raw := e.call(t, http.MethodPost, "/v2/{project}/notifications/message_template", body)
		if status != http.StatusCreated {
			t.Fatalf("create template status = %d, body = %s", status, raw)
		}
	}

	ctx := context.Background()
	clearDeliveries := func() {
		all, err := e.svc.deliveries(testTenant).List(ctx, nil)
		if err != nil {
			t.Fatalf("list deliveries: %v", err)
		}
		for _, d := range all {
			if err := e.svc.deliveries(testTenant).Delete(ctx, d.ID); err != nil {
				t.Fatalf("delete delivery %s: %v", d.ID, err)
			}
		}
	}

	bySub := func() map[string]Delivery {
		all, err := e.svc.deliveries(testTenant).List(ctx, nil)
		if err != nil {
			t.Fatalf("list deliveries: %v", err)
		}
		m := make(map[string]Delivery, len(all))
		for _, d := range all {
			m[d.SubscriptionID] = d
		}
		return m
	}

	// 1. Plain message form.
	raw := e.expect(t, "publish_success", http.MethodPost, pubPath, `{"subject":"S1","message":"plain body"}`)
	resp := decodeInto[publishMessageResponse](t, raw)
	got := bySub()
	if len(got) != 2 {
		t.Fatalf("got %d deliveries, want 2: %+v", len(got), got)
	}
	now := e.svc.nowMillis()
	for _, subID := range []string{subHTTP, subHTTPS} {
		d, ok := got[subID]
		if !ok {
			t.Fatalf("missing delivery for %s", subID)
		}
		if d.MessageID != resp.MessageID {
			t.Errorf("delivery %s message_id = %q, want %q", subID, d.MessageID, resp.MessageID)
		}
		if d.Type != "Notification" || d.TopicName != "demo-topic" || d.Subject != "S1" || d.Message != "plain body" {
			t.Errorf("unexpected delivery %s: %+v", subID, d)
		}
		if d.Timestamp != formatTime(now) || d.NextAt != now || d.ExpiresAt != now+int64(defaultTTL)*1000 {
			t.Errorf("unexpected timing for %s: %+v", subID, d)
		}
	}
	clearDeliveries()

	// 2. message_structure takes precedence over message_template_name and message.
	structBody := `{"message_structure":"{\"default\":\"def-msg\",\"http\":\"http-msg\"}","message_template_name":"nonexistent","message":"ignored"}`
	e.expect(t, "publish_success", http.MethodPost, pubPath, structBody)
	got = bySub()
	if got[subHTTP].Message != "http-msg" || got[subHTTPS].Message != "def-msg" {
		t.Errorf("message_structure mismatch: http=%q https=%q", got[subHTTP].Message, got[subHTTPS].Message)
	}
	clearDeliveries()

	// 3. message_template_name takes precedence over message; per-protocol fallback to default.
	tplBody := `{"message_template_name":"tpl_both","tags":{"name":"Alice"},"message":"ignored"}`
	e.expect(t, "publish_success", http.MethodPost, pubPath, tplBody)
	got = bySub()
	if got[subHTTP].Message != "HTTP Alice Alice" || got[subHTTPS].Message != "Default Alice {missing}" {
		t.Errorf("template mismatch: http=%q https=%q", got[subHTTP].Message, got[subHTTPS].Message)
	}
	clearDeliveries()

	// 4. Template without default skips non-matching protocol subscriber.
	e.expect(t, "publish_success", http.MethodPost, pubPath,
		`{"message_template_name":"tpl_http_only","tags":{"name":"Bob"}}`)
	got = bySub()
	if len(got) != 1 || got[subHTTP].Message != "OnlyHTTP Bob" {
		t.Errorf("tpl_http_only deliveries = %+v, want only %s", got, subHTTP)
	}
}

func TestPublishTTLAndAttributes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	createRaw := e.expect(t, "topic_create", http.MethodPost, "/v2/{project}/notifications/topics",
		`{"name":"demo-topic"}`)
	topicURN := decodeInto[createTopicResponse](t, createRaw).TopicURN
	pubPath := "/v2/{project}/notifications/topics/" + topicURN + "/publish"

	subHTTP := "11111111111111111111111111111111"
	subHTTPS := "22222222222222222222222222222222"
	seedConfirmedSub(t, e, "demo-topic", subHTTP, "http", "http://127.0.0.1:8080/a", subStatusConfirmed)
	seedConfirmedSub(t, e, "demo-topic", subHTTPS, "https", "https://127.0.0.1:8443/b", subStatusConfirmed)

	ctx := context.Background()
	clearDeliveries := func() {
		all, err := e.svc.deliveries(testTenant).List(ctx, nil)
		if err != nil {
			t.Fatalf("list deliveries: %v", err)
		}
		for _, d := range all {
			_ = e.svc.deliveries(testTenant).Delete(ctx, d.ID)
		}
	}

	// TTL bounds (1 and maxTTL), locale ignored, STRING_ARRAY with values/value, and smn_protocol filter.
	for _, tc := range []struct {
		name     string
		body     string
		wantTTL  int
		wantSubs []string
	}{
		{
			name:     "min_ttl_and_https_filter_values",
			body:     `{"message":"m1","time_to_live":"1","locale":"zh-cn","message_attributes":[{"name":"tag","type":"STRING","value":"v"},{"name":"arr","type":"STRING_ARRAY","values":["x","y"]},{"name":"smn_protocol","type":"PROTOCOL","values":["https"]}]}`,
			wantTTL:  1,
			wantSubs: []string{subHTTPS},
		},
		{
			name:     "max_ttl_and_http_filter_value",
			body:     fmt.Sprintf(`{"message":"m2","time_to_live":%q,"message_attributes":[{"name":"arr_str","type":"STRING_ARRAY","value":"single"},{"name":"smn_protocol","type":"PROTOCOL","value":"http"}]}`, strconv.Itoa(maxTTL)),
			wantTTL:  maxTTL,
			wantSubs: []string{subHTTP},
		},
		{
			name:     "protocol_filter_excludes_all",
			body:     `{"message":"m3","message_attributes":[{"name":"smn_protocol","type":"PROTOCOL","values":["email"]}]}`,
			wantTTL:  defaultTTL,
			wantSubs: nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearDeliveries()
			e.expect(t, "publish_success", http.MethodPost, pubPath, tc.body)
			all, err := e.svc.deliveries(testTenant).List(ctx, nil)
			if err != nil {
				t.Fatalf("list deliveries: %v", err)
			}
			if len(all) != len(tc.wantSubs) {
				t.Fatalf("got %d deliveries, want %d", len(all), len(tc.wantSubs))
			}
			now := e.svc.nowMillis()
			for _, d := range all {
				if d.ExpiresAt != now+int64(tc.wantTTL)*1000 {
					t.Errorf("expires_at = %d, want %d", d.ExpiresAt, now+int64(tc.wantTTL)*1000)
				}
			}
			if len(tc.wantSubs) == 1 && all[0].SubscriptionID != tc.wantSubs[0] {
				t.Errorf("subscription_id = %q, want %q", all[0].SubscriptionID, tc.wantSubs[0])
			}
		})
	}
}

func TestPublishQueueFull(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	createRaw := e.expect(t, "topic_create", http.MethodPost, "/v2/{project}/notifications/topics",
		`{"name":"demo-topic"}`)
	topicURN := decodeInto[createTopicResponse](t, createRaw).TopicURN
	pubPath := "/v2/{project}/notifications/topics/" + topicURN + "/publish"

	seedConfirmedSub(t, e, "demo-topic", "11111111111111111111111111111111", "http", "http://127.0.0.1:8080/a", subStatusConfirmed)

	// Fill the queue to maxPendingDeliveries.
	ctx := context.Background()
	ds := make([]Delivery, maxPendingDeliveries)
	for i := range ds {
		ds[i] = Delivery{
			ID:             e.svc.ids.Hex32(),
			SubscriptionID: "00000000000000000000000000000000",
			TopicName:      "other",
			Type:           "Notification",
			MessageID:      e.svc.ids.Hex32(),
			Message:        "fill",
			Timestamp:      formatTime(e.svc.nowMillis()),
			NextAt:         e.svc.nowMillis(),
			ExpiresAt:      e.svc.nowMillis() + 60000,
		}
	}
	if err := e.svc.enqueue(ctx, testTenant, ds...); err != nil {
		t.Fatalf("prefill enqueue: %v", err)
	}

	status, raw := e.call(t, http.MethodPost, pubPath, `{"message":"overflow"}`)
	golden.Assert(t, filepath.Join("testdata", "golden", "publish_error_00359.json"), status, raw)

	all, err := e.svc.deliveries(testTenant).List(ctx, nil)
	if err != nil {
		t.Fatalf("list deliveries: %v", err)
	}
	if len(all) != maxPendingDeliveries {
		t.Fatalf("deliveries count = %d, want %d (nothing enqueued on 429)", len(all), maxPendingDeliveries)
	}
}

func TestPublishInvalidUTF8Helpers(t *testing.T) {
	t.Parallel()
	if _, err := parseMessageStructure("{\"default\":\"\xff\"}"); !errors.Is(err, errMessageStructureInvalid) {
		t.Errorf("parseMessageStructure invalid UTF-8 = %v, want errMessageStructureInvalid", err)
	}
	if err := validateTemplateTags(map[string]string{"\xff": "ok"}); !errors.Is(err, errPublishTemplateName) {
		t.Errorf("validateTemplateTags invalid UTF-8 key = %v, want errPublishTemplateName", err)
	}
	if err := validateTemplateTags(map[string]string{"k": "bad\xff"}); !errors.Is(err, errPublishTemplateName) {
		t.Errorf("validateTemplateTags invalid UTF-8 val = %v, want errPublishTemplateName", err)
	}
	badVal := "bad\xff"
	if _, err := validateMessageAttributes([]publishMessageAttrBody{{Name: "attr", Type: "STRING", Value: &badVal}}); err == nil {
		t.Error("validateMessageAttributes invalid UTF-8 = nil, want error")
	}
}
