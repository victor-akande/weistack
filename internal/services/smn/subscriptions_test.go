package smn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/quota"
)

type captureAuditSink struct {
	mu     sync.Mutex
	events []audit.Event
}

func (c *captureAuditSink) Failed() bool { return false }

func (c *captureAuditSink) Record(_ context.Context, e audit.Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, e)
	return nil
}

func (c *captureAuditSink) snapshot() []audit.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]audit.Event(nil), c.events...)
}

func mustCreateTopic(t *testing.T, e *env, name string) string {
	t.Helper()
	status, raw := e.call(t, http.MethodPost, "/v2/{project}/notifications/topics", fmt.Sprintf(`{"name":%q}`, name))
	if status != http.StatusCreated && status != http.StatusOK {
		t.Fatalf("create topic %s: status = %d, body = %s", name, status, raw)
	}
	return decodeInto[createTopicResponse](t, raw).TopicURN
}

func mustAddSub(t *testing.T, e *env, tpURN, body string) string {
	t.Helper()
	status, raw := e.call(t, http.MethodPost, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions", body)
	if status != http.StatusCreated {
		t.Fatalf("add subscription: status = %d, body = %s", status, raw)
	}
	return decodeInto[subscriptionURNResponse](t, raw).SubscriptionURN
}

func TestSubCRUDGolden(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	missingTopicURN := topicURN(testTenant, "missing-topic")
	badTopicURN := "not-a-topic-urn"
	badSubURN := "not-a-sub-urn"
	missingSubURN := subscriptionURN(testTenant, "sub-topic", "0123456789abcdef0123456789abcdef")
	wrongRegionSubURN := "urn:smn:cn-north-4:" + testProject + ":sub-topic:0123456789abcdef0123456789abcdef"
	wrongProjectSubURN := "urn:smn:" + testRegion + ":fedcba9876543210fedcba9876543210:sub-topic:0123456789abcdef0123456789abcdef"

	// Empty account-wide list.
	e.expect(t, "sub_list_empty", http.MethodGet, "/v2/{project}/notifications/subscriptions", "")

	// Missing / malformed topic URN errors.
	e.expect(t, "sub_error_0005", http.MethodPost, "/v2/{project}/notifications/topics/"+badTopicURN+"/subscriptions",
		`{"protocol":"http","endpoint":"http://127.0.0.1:9/hook"}`)
	e.expect(t, "sub_error_0006", http.MethodPost, "/v2/{project}/notifications/topics/"+missingTopicURN+"/subscriptions",
		`{"protocol":"http","endpoint":"http://127.0.0.1:9/hook"}`)
	e.expect(t, "sub_error_0005", http.MethodGet, "/v2/{project}/notifications/topics/"+badTopicURN+"/subscriptions", "")
	e.expect(t, "sub_error_0006", http.MethodGet, "/v2/{project}/notifications/topics/"+missingTopicURN+"/subscriptions", "")
	e.expect(t, "sub_error_0005", http.MethodPut, "/v2/{project}/notifications/topics/"+badTopicURN+"/subscriptions/"+missingSubURN, `{"remark":"x"}`)
	e.expect(t, "sub_error_0006", http.MethodPut, "/v2/{project}/notifications/topics/"+missingTopicURN+"/subscriptions/"+missingSubURN, `{"remark":"x"}`)
	e.expect(t, "sub_error_0005", http.MethodDelete, "/v2/{project}/notifications/topics/"+badTopicURN+"/subscriptions/"+missingSubURN, "")
	e.expect(t, "sub_error_0006", http.MethodDelete, "/v2/{project}/notifications/topics/"+missingTopicURN+"/subscriptions/"+missingSubURN, "")

	// Create two topics.
	tpURN := mustCreateTopic(t, e, "sub-topic")
	otherTopicURN := mustCreateTopic(t, e, "other-topic")

	// Empty per-topic list.
	e.expect(t, "sub_list_by_topic_empty", http.MethodGet, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions", "")

	// Malformed and missing subscription URNs.
	e.expect(t, "sub_error_0014", http.MethodPut, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions/"+badSubURN, `{"remark":"x"}`)
	e.expect(t, "sub_error_0013", http.MethodPut, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions/"+missingSubURN, `{"remark":"x"}`)
	e.expect(t, "sub_error_0013", http.MethodPut, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions/"+wrongRegionSubURN, `{"remark":"x"}`)
	e.expect(t, "sub_error_0013", http.MethodPut, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions/"+wrongProjectSubURN, `{"remark":"x"}`)

	e.expect(t, "sub_error_0014", http.MethodDelete, "/v2/{project}/notifications/subscriptions/"+badSubURN, "")
	e.expect(t, "sub_error_0013", http.MethodDelete, "/v2/{project}/notifications/subscriptions/"+missingSubURN, "")
	e.expect(t, "sub_error_0013", http.MethodDelete, "/v2/{project}/notifications/subscriptions/"+wrongRegionSubURN, "")
	e.expect(t, "sub_error_0013", http.MethodDelete, "/v2/{project}/notifications/subscriptions/"+wrongProjectSubURN, "")

	e.expect(t, "sub_error_0014", http.MethodDelete, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions/"+badSubURN, "")
	e.expect(t, "sub_error_0013", http.MethodDelete, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions/"+missingSubURN, "")

	// Add subscription -> 201.
	addBody := `{"protocol":"http","endpoint":"http://127.0.0.1:9/hook","remark":"initial remark"}`
	addRaw := e.expect(t, "sub_add", http.MethodPost, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions", addBody)
	added := decodeInto[subscriptionURNResponse](t, addRaw)
	region, proj, tpName, subID, ok := parseSubscriptionURN(added.SubscriptionURN)
	if !ok || region != testRegion || proj != testProject || tpName != "sub-topic" || !hex32RE.MatchString(subID) {
		t.Fatalf("unexpected subscription_urn %q", added.SubscriptionURN)
	}

	// Duplicate add -> 200 with the same URN.
	dupRaw := e.expect(t, "sub_add_idempotent", http.MethodPost, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions",
		`{"protocol":"http","endpoint":"http://127.0.0.1:9/hook","remark":"ignored remark"}`)
	dup := decodeInto[subscriptionURNResponse](t, dupRaw)
	if dup.SubscriptionURN != added.SubscriptionURN {
		t.Fatalf("duplicate subscription_urn = %q, want %q", dup.SubscriptionURN, added.SubscriptionURN)
	}

	// ListSubscriptions and ListSubscriptionsByTopic match goldens.
	e.expect(t, "sub_list", http.MethodGet, "/v2/{project}/notifications/subscriptions", "")
	e.expect(t, "sub_list_by_topic", http.MethodGet, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions", "")

	// UpdateSubscription with wrong topic URN -> 404 SMN.0013.
	e.expect(t, "sub_error_0013", http.MethodPut, "/v2/{project}/notifications/topics/"+otherTopicURN+"/subscriptions/"+added.SubscriptionURN, `{"remark":"nope"}`)
	// DeleteSubscriptionsByTopic with wrong topic URN -> 404 SMN.0013.
	e.expect(t, "sub_error_0013", http.MethodDelete, "/v2/{project}/notifications/topics/"+otherTopicURN+"/subscriptions/"+added.SubscriptionURN, "")

	// UpdateSubscription -> 200, updates remark; verification_code is accepted and ignored.
	e.clock.Advance(5 * time.Second)
	updRaw := e.expect(t, "sub_update", http.MethodPut, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions/"+added.SubscriptionURN,
		`{"remark":"updated remark","verification_code":"123456"}`)
	if got := decodeInto[subscriptionURNResponse](t, updRaw).SubscriptionURN; got != added.SubscriptionURN {
		t.Errorf("update subscription_urn = %q, want %q", got, added.SubscriptionURN)
	}

	status, listRaw := e.call(t, http.MethodGet, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions", "")
	if status != http.StatusOK {
		t.Fatalf("list after update: status = %d, body = %s", status, listRaw)
	}
	listed := decodeInto[listSubscriptionsResponse](t, listRaw)
	if len(listed.Subscriptions) != 1 || listed.Subscriptions[0].Remark != "updated remark" {
		t.Fatalf("remark after update = %+v, want updated remark", listed.Subscriptions)
	}

	// UpdateSubscription with only verification_code leaves remark untouched.
	status, out := e.call(t, http.MethodPut, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions/"+added.SubscriptionURN,
		`{"verification_code":"654321"}`)
	if status != http.StatusOK {
		t.Fatalf("update verification_code only: status = %d, body = %s", status, out)
	}
	_, listRaw = e.call(t, http.MethodGet, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions", "")
	if got := decodeInto[listSubscriptionsResponse](t, listRaw).Subscriptions[0].Remark; got != "updated remark" {
		t.Errorf("remark changed when omitted: got %q, want %q", got, "updated remark")
	}

	// UpdateSubscription with explicit empty remark clears it.
	status, out = e.call(t, http.MethodPut, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions/"+added.SubscriptionURN,
		`{"remark":""}`)
	if status != http.StatusOK {
		t.Fatalf("update empty remark: status = %d, body = %s", status, out)
	}
	_, listRaw = e.call(t, http.MethodGet, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions", "")
	if got := decodeInto[listSubscriptionsResponse](t, listRaw).Subscriptions[0].Remark; got != "" {
		t.Errorf("remark after clearing = %q, want empty", got)
	}

	// DeleteSubscriptionsByTopic -> 200, then 404.
	e.expect(t, "sub_delete_by_topic", http.MethodDelete, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions/"+added.SubscriptionURN, "")
	e.expect(t, "sub_error_0013", http.MethodDelete, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions/"+added.SubscriptionURN, "")
	e.expect(t, "sub_list_empty", http.MethodGet, "/v2/{project}/notifications/subscriptions", "")

	// Add another subscription and remove via CancelSubscription -> 200, then 404.
	subURN2 := mustAddSub(t, e, tpURN, `{"protocol":"email","endpoint":"user@example.com"}`)
	e.expect(t, "sub_cancel", http.MethodDelete, "/v2/{project}/notifications/subscriptions/"+subURN2, "")
	e.expect(t, "sub_error_0013", http.MethodDelete, "/v2/{project}/notifications/subscriptions/"+subURN2, "")
}

func TestSubDuplicateCancelledResetsToUnconfirmed(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpURN := mustCreateTopic(t, e, "resub-topic")

	subURN := mustAddSub(t, e, tpURN, `{"protocol":"http","endpoint":"http://127.0.0.1:9/resub"}`)
	_, _, _, subID, ok := parseSubscriptionURN(subURN)
	if !ok {
		t.Fatalf("bad subURN %q", subURN)
	}

	// Mark subscription as cancelled (status 3) in the store.
	stored, err := e.svc.subscriptions(testTenant).Get(t.Context(), subID)
	if err != nil {
		t.Fatalf("store Get: %v", err)
	}
	stored.Status = subStatusCancelled
	if err := e.svc.subscriptions(testTenant).Put(t.Context(), subID, stored); err != nil {
		t.Fatalf("store Put cancelled: %v", err)
	}

	// Re-adding the cancelled subscription returns 200 with the same URN and resets status to 0.
	e.clock.Advance(10 * time.Second)
	raw := e.expect(t, "sub_add_idempotent", http.MethodPost, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions",
		`{"protocol":"http","endpoint":"http://127.0.0.1:9/resub"}`)
	if got := decodeInto[subscriptionURNResponse](t, raw).SubscriptionURN; got != subURN {
		t.Fatalf("re-added URN = %q, want %q", got, subURN)
	}

	reloaded, err := e.svc.subscriptions(testTenant).Get(t.Context(), subID)
	if err != nil {
		t.Fatalf("store Get after re-add: %v", err)
	}
	if reloaded.Status != subStatusUnconfirmed {
		t.Errorf("status after re-adding cancelled sub = %d, want %d", reloaded.Status, subStatusUnconfirmed)
	}
	if reloaded.UpdatedAt <= stored.UpdatedAt {
		t.Errorf("updated_at did not advance: got %d, prev %d", reloaded.UpdatedAt, stored.UpdatedAt)
	}

	// A confirmed (status 1) duplicate re-add returns 200 and stays confirmed.
	reloaded.Status = subStatusConfirmed
	if err := e.svc.subscriptions(testTenant).Put(t.Context(), subID, reloaded); err != nil {
		t.Fatalf("store Put confirmed: %v", err)
	}
	status, raw := e.call(t, http.MethodPost, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions",
		`{"protocol":"http","endpoint":"http://127.0.0.1:9/resub"}`)
	if status != http.StatusOK {
		t.Fatalf("re-add confirmed: status = %d, body = %s", status, raw)
	}
	afterConfirmed, err := e.svc.subscriptions(testTenant).Get(t.Context(), subID)
	if err != nil {
		t.Fatalf("store Get confirmed: %v", err)
	}
	if afterConfirmed.Status != subStatusConfirmed {
		t.Errorf("confirmed sub status changed on duplicate add: got %d, want %d", afterConfirmed.Status, subStatusConfirmed)
	}
}

func TestSubValidationGolden(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpURN := mustCreateTopic(t, e, "val-topic")
	addPath := "/v2/{project}/notifications/topics/" + tpURN + "/subscriptions"

	// Invalid JSON -> 400 WeiStack.0400.
	for _, body := range []string{"", "{not-json", `{"protocol":"email"}{"extra":1}`} {
		e.expect(t, "sub_error_0400_json", http.MethodPost, addPath, body)
	}

	// Batch subscriptions -> 501 WeiStack.0501.
	e.expect(t, "sub_error_0501", http.MethodPost, addPath,
		`{"subscriptions":[{"protocol":"email","endpoint":"a@example.com"}]}`)

	// Explicit null subscriptions is ignored and normal single add succeeds.
	status, raw := e.call(t, http.MethodPost, addPath,
		`{"protocol":"email","endpoint":"null-batch@example.com","subscriptions":null}`)
	if status != http.StatusCreated {
		t.Fatalf("single add with subscriptions:null: status = %d, body = %s", status, raw)
	}

	// All 12 documented protocols are accepted.
	protocolEndpoints := map[string]string{
		"email":         "alice@example.com",
		"sms":           "+12025550100",
		"functionstage": "urn:fss:ap-southeast-1:0123456789abcdef0123456789abcdef:function:default:fn:latest",
		"functiongraph": "urn:fgs:ap-southeast-1:0123456789abcdef0123456789abcdef:workflow:wf1",
		"http":          "http://127.0.0.1:9/proto-http",
		"https":         "https://127.0.0.1:9/proto-https",
		"callnotify":    "+12025550101",
		"wechat":        "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=demo",
		"dingding":      "cid123456",
		"feishu":        "https://open.feishu.cn/open-apis/bot/v2/hook/demo",
		"welink":        "welink-group-1",
		"dingTalkBot":   "user-123",
	}
	for proto, ep := range protocolEndpoints {
		status, out := e.call(t, http.MethodPost, addPath, fmt.Sprintf(`{"protocol":%q,"endpoint":%q}`, proto, ep))
		if status != http.StatusCreated {
			t.Fatalf("add protocol %q: status = %d, body = %s", proto, status, out)
		}
	}

	// Invalid protocols -> 400 SMN.0011.
	for _, proto := range []string{"", "default", "ftp", "HTTP", "dingtalkbot", "unknown"} {
		t.Run("bad_protocol/"+proto, func(t *testing.T) {
			e.expect(t, "sub_error_0011", http.MethodPost, addPath,
				fmt.Sprintf(`{"protocol":%q,"endpoint":"http://127.0.0.1:9/x"}`, proto))
		})
	}

	// Invalid endpoints -> 400 SMN.0012.
	httpPrefix := "http://127.0.0.1:9/"
	overHTTPEndpoint := httpPrefix + strings.Repeat("a", maxEndpointLen-len(httpPrefix)+1)
	overEmailEndpoint := strings.Repeat("a", maxEndpointLen+1)
	badEndpoints := []struct {
		name     string
		protocol string
		endpoint string
	}{
		{"empty_http", "http", ""},
		{"empty_email", "email", ""},
		{"over_max_http", "http", overHTTPEndpoint},
		{"over_max_email", "email", overEmailEndpoint},
		{"scheme_mismatch_https_for_http", "http", "https://127.0.0.1:9/hook"},
		{"scheme_mismatch_http_for_https", "https", "http://127.0.0.1:9/hook"},
		{"scheme_ftp", "http", "ftp://127.0.0.1:9/hook"},
		{"relative_url", "http", "/hook"},
		{"no_host", "http", "http:///hook"},
		{"empty_hostname_with_port", "http", "http://:8080/hook"},
		{"userinfo", "http", "http://user:pass@127.0.0.1:9/hook"},
		{"bad_port", "http", "http://127.0.0.1:notaport/hook"},
		{"control_char", "http", "http://127.0.0.1:9/\n"},
	}
	for _, tc := range badEndpoints {
		t.Run("bad_endpoint/"+tc.name, func(t *testing.T) {
			body, _ := json.Marshal(map[string]string{"protocol": tc.protocol, "endpoint": tc.endpoint})
			e.expect(t, "sub_error_0012", http.MethodPost, addPath, string(body))
		})
	}

	// Exact maxEndpointLen succeeds.
	exactHTTPEndpoint := httpPrefix + strings.Repeat("a", maxEndpointLen-len(httpPrefix))
	status, out := e.call(t, http.MethodPost, addPath, fmt.Sprintf(`{"protocol":"http","endpoint":%q}`, exactHTTPEndpoint))
	if status != http.StatusCreated {
		t.Fatalf("exact maxEndpointLen: status = %d, body = %s", status, out)
	}

	// Remark too long (> maxRemarkBytes) -> 400 SMN.0082 (ASCII and multi-byte UTF-8).
	overRemarkASCII := strings.Repeat("r", maxRemarkBytes+1)
	overRemarkUTF8 := strings.Repeat("中", (maxRemarkBytes/3)+1)
	for _, rm := range []string{overRemarkASCII, overRemarkUTF8} {
		e.expect(t, "sub_error_0082", http.MethodPost, addPath,
			fmt.Sprintf(`{"protocol":"email","endpoint":"rm-bad@example.com","remark":%q}`, rm))
	}

	// Exact maxRemarkBytes succeeds.
	exactRemarkASCII := strings.Repeat("r", maxRemarkBytes)
	subURN := mustAddSub(t, e, tpURN, fmt.Sprintf(`{"protocol":"email","endpoint":"rm-ok@example.com","remark":%q}`, exactRemarkASCII))

	// UpdateSubscription validation: bad JSON -> WeiStack.0400, remark too long -> SMN.0082.
	updPath := "/v2/{project}/notifications/topics/" + tpURN + "/subscriptions/" + subURN
	e.expect(t, "sub_error_0400_json", http.MethodPut, updPath, "{bad-json")
	e.expect(t, "sub_error_0082", http.MethodPut, updPath, fmt.Sprintf(`{"remark":%q}`, overRemarkASCII))

	// validateRemark directly rejects invalid UTF-8 with SMN.0017.
	if err := validateRemark("bad\xffutf8"); !errors.Is(err, errRemarkInvalid) {
		t.Errorf("validateRemark invalid UTF-8 = %v, want %v", err, errRemarkInvalid)
	}

	// Invalid paging on both list endpoints -> 400 SMN.0015.
	badPaging := []string{
		"offset=-1",
		"offset=abc",
		"limit=0",
		"limit=-2",
		fmt.Sprintf("limit=%d", maxPageLimit+1),
		"limit=xyz",
	}
	for _, q := range badPaging {
		e.expect(t, "sub_error_0015", http.MethodGet, "/v2/{project}/notifications/subscriptions?"+q, "")
		e.expect(t, "sub_error_0015", http.MethodGet, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions?"+q, "")
	}

	// Invalid status filter on ListSubscriptions -> 400 WeiStack.0400.
	for _, q := range []string{"status=-1", "status=5", "status=abc"} {
		e.expect(t, "sub_error_0400_status", http.MethodGet, "/v2/{project}/notifications/subscriptions?"+q, "")
	}

	// Invalid fuzzy_remark (over maxRemarkBytes or invalid UTF-8) -> 400 SMN.0017.
	for _, q := range []string{"fuzzy_remark=" + overRemarkASCII, "fuzzy_remark=%ff"} {
		e.expect(t, "sub_error_0017", http.MethodGet, "/v2/{project}/notifications/subscriptions?"+q, "")
		e.expect(t, "sub_error_0017", http.MethodGet, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions?"+q, "")
	}
}

func TestSubHeaderValidation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpURN := mustCreateTopic(t, e, "hdr-topic")
	addPath := "/v2/{project}/notifications/topics/" + tpURN + "/subscriptions"

	postWithHeaders := func(endpoint string, hdrs map[string]string) string {
		body, err := json.Marshal(map[string]any{
			"protocol": "http",
			"endpoint": endpoint,
			"extension": map[string]any{
				"header": hdrs,
			},
		})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return string(body)
	}

	// Valid headers at exact maxHeaderPairs and printable ASCII with spaces.
	maxPairs := make(map[string]string, maxHeaderPairs)
	for i := range maxHeaderPairs {
		maxPairs[fmt.Sprintf("X-Custom-%d", i)] = fmt.Sprintf("val %d ~!", i)
	}
	subURN := mustAddSub(t, e, tpURN, postWithHeaders("http://127.0.0.1:9/hdr-ok", maxPairs))
	_, _, _, subID, _ := parseSubscriptionURN(subURN)
	stored, err := e.svc.subscriptions(testTenant).Get(t.Context(), subID)
	if err != nil {
		t.Fatalf("store Get: %v", err)
	}
	if len(stored.Header) != maxHeaderPairs {
		t.Fatalf("stored header count = %d, want %d", len(stored.Header), maxHeaderPairs)
	}
	if got := stored.Header["x-custom-0"]; got != "val 0 ~!" {
		t.Errorf("stored lower-cased header x-custom-0 = %q, want %q", got, "val 0 ~!")
	}

	// Valid headers at exact maxHeaderTotal.
	const exactKey = "X-Total"
	exactTotal := map[string]string{exactKey: strings.Repeat("v", maxHeaderTotal-len(exactKey))}
	status, out := e.call(t, http.MethodPost, addPath, postWithHeaders("http://127.0.0.1:9/hdr-total-ok", exactTotal))
	if status != http.StatusCreated {
		t.Fatalf("exact maxHeaderTotal: status = %d, body = %s", status, out)
	}

	// Over maxHeaderPairs -> 400 SMN.0043.
	tooMany := make(map[string]string, maxHeaderPairs+1)
	for i := range maxHeaderPairs + 1 {
		tooMany[fmt.Sprintf("X-Key-%d", i)] = "v"
	}
	e.expect(t, "sub_error_0043", http.MethodPost, addPath, postWithHeaders("http://127.0.0.1:9/hdr-bad", tooMany))

	// Over maxHeaderTotal -> 400 SMN.0043.
	overTotal := map[string]string{exactKey: strings.Repeat("v", maxHeaderTotal-len(exactKey)+1)}
	e.expect(t, "sub_error_0043", http.MethodPost, addPath, postWithHeaders("http://127.0.0.1:9/hdr-bad", overTotal))

	// Every key and value refusal rule -> 400 SMN.0043.
	badCases := []struct {
		name string
		hdrs map[string]string
	}{
		{"empty_key", map[string]string{"": "v"}},
		{"starts_with_digit", map[string]string{"1-Key": "v"}},
		{"leading_dash", map[string]string{"-Key": "v"}},
		{"trailing_dash", map[string]string{"Key-": "v"}},
		{"doubled_dash", map[string]string{"X--Key": "v"}},
		{"underscore_char", map[string]string{"X_Key": "v"}},
		{"space_in_key", map[string]string{"X Key": "v"}},
		{"dot_in_key", map[string]string{"X.Key": "v"}},
		{"x_smn_exact", map[string]string{"x-smn": "v"}},
		{"x_smn_prefix_upper", map[string]string{"X-SMN-Custom": "v"}},
		{"x_smn_prefix_mixed", map[string]string{"X-Smn-Foo": "v"}},
		{"case_insensitive_dup", map[string]string{"X-Dup": "a", "x-dup": "b"}},
		{"forbidden_host", map[string]string{"Host": "evil.example"}},
		{"forbidden_content_length", map[string]string{"Content-Length": "10"}},
		{"forbidden_content_type", map[string]string{"Content-Type": "text/plain"}},
		{"forbidden_transfer_encoding", map[string]string{"Transfer-Encoding": "chunked"}},
		{"forbidden_connection", map[string]string{"Connection": "close"}},
		{"value_tab", map[string]string{"X-Val": "a\tb"}},
		{"value_newline", map[string]string{"X-Val": "a\nb"}},
		{"value_cr", map[string]string{"X-Val": "a\rb"}},
		{"value_del", map[string]string{"X-Val": "a\x7fb"}},
		{"value_unicode", map[string]string{"X-Val": "中文"}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			e.expect(t, "sub_error_0043", http.MethodPost, addPath, postWithHeaders("http://127.0.0.1:9/hdr-bad", tc.hdrs))
		})
	}
}

func TestSubExtensionSecretsSealedAndNeverLeaked(t *testing.T) {
	t.Parallel()
	sink := &captureAuditSink{}
	e := newEnvWith(t, envOptions{audit: sink})
	tpURN := mustCreateTopic(t, e, "secret-topic")

	const (
		clientIDVal     = "ext-client-id-sentinel"
		clientSecretVal = "ext-client-secret-sentinel"
		keywordVal      = "ext-keyword-sentinel"
		signSecretVal   = "ext-sign-secret-sentinel"
		appKeyVal       = "ext-app-key-sentinel"
		appSecretVal    = "ext-app-secret-sentinel"
		robotCodeVal    = "ext-robot-code-sentinel"
		headerSecretVal = "Bearer header-secret-sentinel"
	)

	addBody := fmt.Sprintf(`{
		"protocol": "http",
		"endpoint": "http://127.0.0.1:9/secret-hook",
		"remark": "secret-sub",
		"extension": {
			"client_id": %q,
			"client_secret": %q,
			"keyword": %q,
			"sign_secret": %q,
			"app_key": %q,
			"app_secret": %q,
			"robot_code": %q,
			"verification_code_enabled": true,
			"header": {
				"Authorization": %q
			}
		}
	}`, clientIDVal, clientSecretVal, keywordVal, signSecretVal, appKeyVal, appSecretVal, robotCodeVal, headerSecretVal)

	status, addRaw := e.call(t, http.MethodPost, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions", addBody)
	if status != http.StatusCreated {
		t.Fatalf("add sub with secrets: status = %d, body = %s", status, addRaw)
	}
	subURN := decodeInto[subscriptionURNResponse](t, addRaw).SubscriptionURN

	_, listAllRaw := e.call(t, http.MethodGet, "/v2/{project}/notifications/subscriptions", "")
	_, listTopicRaw := e.call(t, http.MethodGet, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions", "")

	allSecrets := []string{
		clientIDVal, clientSecretVal, keywordVal, signSecretVal,
		appKeyVal, appSecretVal, robotCodeVal, headerSecretVal,
	}
	for _, resp := range []struct {
		name string
		body []byte
	}{
		{"AddSubscription", addRaw},
		{"ListSubscriptions", listAllRaw},
		{"ListSubscriptionsByTopic", listTopicRaw},
	} {
		for _, sec := range allSecrets {
			if bytes.Contains(resp.body, []byte(sec)) {
				t.Errorf("%s response leaked secret %q: %s", resp.name, sec, resp.body)
			}
		}
	}

	// Extension secrets must be sealed in raw store.Dump bytes (never in clear).
	dumped, err := e.store.Dump(t.Context())
	if err != nil {
		t.Fatalf("store.Dump: %v", err)
	}
	var rawStore bytes.Buffer
	for _, recs := range dumped {
		for _, rec := range recs {
			rawStore.Write(rec.Data)
		}
	}
	sealedSecrets := []string{
		clientIDVal, clientSecretVal, keywordVal, signSecretVal,
		appKeyVal, appSecretVal, robotCodeVal,
	}
	for _, sec := range sealedSecrets {
		if bytes.Contains(rawStore.Bytes(), []byte(sec)) {
			t.Errorf("raw store.Dump bytes contain extension secret %q in clear", sec)
		}
	}

	// Confirm the sealed extension actually opens via the vault and holds the fields.
	_, _, _, subID, _ := parseSubscriptionURN(subURN)
	sub, err := e.svc.subscriptions(testTenant).Get(t.Context(), subID)
	if err != nil {
		t.Fatalf("store Get: %v", err)
	}
	if len(sub.SealedExtension) == 0 {
		t.Fatalf("SealedExtension is empty")
	}
	opened, err := e.vault.Open(sub.SealedExtension, vaultLabelExtension)
	if err != nil {
		t.Fatalf("vault.Open: %v", err)
	}
	var ext sealedSubscriptionExtension
	if err := json.Unmarshal([]byte(opened), &ext); err != nil {
		t.Fatalf("unmarshal opened extension: %v", err)
	}
	if ext.ClientSecret == nil || *ext.ClientSecret != clientSecretVal ||
		ext.SignSecret == nil || *ext.SignSecret != signSecretVal ||
		ext.AppSecret == nil || *ext.AppSecret != appSecretVal {
		t.Errorf("opened sealed extension mismatch: %+v", ext)
	}
	if sub.Header["authorization"] != headerSecretVal {
		t.Errorf("stored header authorization = %q, want %q", sub.Header["authorization"], headerSecretVal)
	}

	// Debug slog output must never contain any extension secret or header value.
	logOut := e.logs.String()
	for _, sec := range allSecrets {
		if strings.Contains(logOut, sec) {
			t.Errorf("debug slog output leaked %q", sec)
		}
	}

	// Audit events must hide client_secret, sign_secret, app_secret, and header.
	auditJSON, err := json.Marshal(sink.snapshot())
	if err != nil {
		t.Fatalf("marshal audit events: %v", err)
	}
	for _, sec := range []string{clientSecretVal, signSecretVal, appSecretVal, headerSecretVal} {
		if bytes.Contains(auditJSON, []byte(sec)) {
			t.Errorf("audit event leaked %q", sec)
		}
	}
}

func TestSubQuotaPerTopic(t *testing.T) {
	t.Parallel()
	limit, extra := 3, 2

	limits := quota.For(map[quota.Key]int{quota.SMNSubscription: limit})
	e := newEnvQuotas(t, limits)

	tpA := mustCreateTopic(t, e, "quota-topic-a")
	tpB := mustCreateTopic(t, e, "quota-topic-b")

	// Fill topic A to limit, then verify extra attempts get 403 SMN.0007.
	var firstSubURN string
	for i := range limit + extra {
		body := fmt.Sprintf(`{"protocol":"email","endpoint":"a-%d@example.com"}`, i)
		if i < limit {
			urn := mustAddSub(t, e, tpA, body)
			if i == 0 {
				firstSubURN = urn
			}
		} else {
			e.expect(t, "sub_error_0007", http.MethodPost, "/v2/{project}/notifications/topics/"+tpA+"/subscriptions", body)
		}
	}

	// Duplicate of an existing subscription on topic A still returns 200 at quota.
	status, out := e.call(t, http.MethodPost, "/v2/{project}/notifications/topics/"+tpA+"/subscriptions",
		`{"protocol":"email","endpoint":"a-0@example.com"}`)
	if status != http.StatusOK {
		t.Fatalf("duplicate add at quota: status = %d, body = %s", status, out)
	}

	// Topic B has its own independent quota of limit subscriptions.
	for i := range limit + 1 {
		body := fmt.Sprintf(`{"protocol":"email","endpoint":"b-%d@example.com"}`, i)
		if i < limit {
			mustAddSub(t, e, tpB, body)
		} else {
			e.expect(t, "sub_error_0007", http.MethodPost, "/v2/{project}/notifications/topics/"+tpB+"/subscriptions", body)
		}
	}

	// Cancelling one subscription on topic A frees a quota slot on topic A.
	e.expect(t, "sub_cancel", http.MethodDelete, "/v2/{project}/notifications/subscriptions/"+firstSubURN, "")
	mustAddSub(t, e, tpA, `{"protocol":"email","endpoint":"a-replacement@example.com"}`)
	e.expect(t, "sub_error_0007", http.MethodPost, "/v2/{project}/notifications/topics/"+tpA+"/subscriptions",
		`{"protocol":"email","endpoint":"a-over-again@example.com"}`)
}

func TestSubListOrderAndFilters(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	tpA := mustCreateTopic(t, e, "list-topic-a")
	tpB := mustCreateTopic(t, e, "list-topic-b")

	specs := []struct {
		topicURN string
		protocol string
		endpoint string
		remark   string
		status   int
		advance  time.Duration
	}{
		{tpA, "http", "http://127.0.0.1:9/first", "alpha-alert", subStatusUnconfirmed, 0},
		{tpA, "email", "second@example.com", "beta-notice", subStatusConfirmed, 10 * time.Second},
		{tpB, "http", "http://127.0.0.1:9/third", "gamma-alert", subStatusCancelled, 10 * time.Second},
		{tpA, "sms", "+12025550199", "delta-alert", subStatusConfirmed, 10 * time.Second},
	}

	wantOrder := make([]string, len(specs))
	for i, sp := range specs {
		if sp.advance > 0 {
			e.clock.Advance(sp.advance)
		}
		urn := mustAddSub(t, e, sp.topicURN,
			fmt.Sprintf(`{"protocol":%q,"endpoint":%q,"remark":%q}`, sp.protocol, sp.endpoint, sp.remark))
		wantOrder[i] = urn
		if sp.status != subStatusUnconfirmed {
			_, _, _, subID, _ := parseSubscriptionURN(urn)
			sub, err := e.svc.subscriptions(testTenant).Get(t.Context(), subID)
			if err != nil {
				t.Fatalf("store Get: %v", err)
			}
			sub.Status = sp.status
			if err := e.svc.subscriptions(testTenant).Put(t.Context(), subID, sub); err != nil {
				t.Fatalf("store Put: %v", err)
			}
		}
	}

	listURNs := func(path string) (int, []string) {
		t.Helper()
		status, raw := e.call(t, http.MethodGet, path, "")
		if status != http.StatusOK {
			t.Fatalf("GET %s: status = %d, body = %s", path, status, raw)
		}
		resp := decodeInto[listSubscriptionsResponse](t, raw)
		urns := make([]string, len(resp.Subscriptions))
		for i, item := range resp.Subscriptions {
			if item.Owner != testProject {
				t.Errorf("owner = %q, want %q", item.Owner, testProject)
			}
			if item.FilterPolices == nil || len(item.FilterPolices) != 0 {
				t.Errorf("filter_polices = %#v, want empty non-nil slice", item.FilterPolices)
			}
			urns[i] = item.SubscriptionURN
		}
		return resp.SubscriptionCount, urns
	}

	// Default order: oldest first.
	count, got := listURNs("/v2/{project}/notifications/subscriptions")
	if count != len(wantOrder) || strings.Join(got, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("default list = (count=%d, %v), want (%d, %v)", count, got, len(wantOrder), wantOrder)
	}

	// Paging: subscription_count is total before paging.
	count, got = listURNs("/v2/{project}/notifications/subscriptions?offset=1&limit=2")
	if count != 4 || strings.Join(got, ",") != strings.Join(wantOrder[1:3], ",") {
		t.Errorf("paged list = (count=%d, %v), want (4, %v)", count, got, wantOrder[1:3])
	}

	// Filter: protocol.
	count, got = listURNs("/v2/{project}/notifications/subscriptions?protocol=http")
	if count != 2 || strings.Join(got, ",") != wantOrder[0]+","+wantOrder[2] {
		t.Errorf("protocol=http = (count=%d, %v), want 2 [%s %s]", count, got, wantOrder[0], wantOrder[2])
	}

	// Filter: status.
	count, got = listURNs("/v2/{project}/notifications/subscriptions?status=1")
	if count != 2 || strings.Join(got, ",") != wantOrder[1]+","+wantOrder[3] {
		t.Errorf("status=1 = (count=%d, %v), want 2 [%s %s]", count, got, wantOrder[1], wantOrder[3])
	}
	count, got = listURNs("/v2/{project}/notifications/subscriptions?status=3")
	if count != 1 || strings.Join(got, ",") != wantOrder[2] {
		t.Errorf("status=3 = (count=%d, %v), want 1 [%s]", count, got, wantOrder[2])
	}

	// Filter: exact endpoint.
	count, got = listURNs("/v2/{project}/notifications/subscriptions?endpoint=second@example.com")
	if count != 1 || strings.Join(got, ",") != wantOrder[1] {
		t.Errorf("endpoint filter = (count=%d, %v), want 1 [%s]", count, got, wantOrder[1])
	}

	// Filter: fuzzy_remark (substring).
	count, got = listURNs("/v2/{project}/notifications/subscriptions?fuzzy_remark=alert")
	if count != 3 || strings.Join(got, ",") != strings.Join([]string{wantOrder[0], wantOrder[2], wantOrder[3]}, ",") {
		t.Errorf("fuzzy_remark=alert = (count=%d, %v), want 3", count, got)
	}

	// ListSubscriptionsByTopic: oldest first, scoped to topic, supports fuzzy_remark + paging.
	count, got = listURNs("/v2/{project}/notifications/topics/" + tpA + "/subscriptions")
	wantA := []string{wantOrder[0], wantOrder[1], wantOrder[3]}
	if count != 3 || strings.Join(got, ",") != strings.Join(wantA, ",") {
		t.Errorf("byTopic A = (count=%d, %v), want (3, %v)", count, got, wantA)
	}
	count, got = listURNs("/v2/{project}/notifications/topics/" + tpA + "/subscriptions?fuzzy_remark=alert&offset=1&limit=1")
	if count != 2 || strings.Join(got, ",") != wantOrder[3] {
		t.Errorf("byTopic A filtered+paged = (count=%d, %v), want (2, [%s])", count, got, wantOrder[3])
	}

	// ListSubscriptionsByTopic for missing topic -> 404 SMN.0006.
	e.expect(t, "sub_error_0006", http.MethodGet, "/v2/{project}/notifications/topics/"+topicURN(testTenant, "no-such-topic")+"/subscriptions", "")
}

func TestTrap10CancelSubscriptionReturns200(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpURN := mustCreateTopic(t, e, "trap10-topic")
	subURN := mustAddSub(t, e, tpURN, `{"protocol":"http","endpoint":"http://127.0.0.1:9/trap10"}`)

	// Terraform accepts ONLY 200 (not 204) with {"request_id": "..."}.
	e.expect(t, "sub_cancel", http.MethodDelete, "/v2/{project}/notifications/subscriptions/"+subURN, "")
	// Subsequent cancel returns 404 SMN.0013.
	e.expect(t, "sub_error_0013", http.MethodDelete, "/v2/{project}/notifications/subscriptions/"+subURN, "")
}

func TestTrap13ListSubscriptionsByTopicPagingPastEndAndNoExtension(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpURN := mustCreateTopic(t, e, "trap13-topic")

	mustAddSub(t, e, tpURN, `{"protocol":"http","endpoint":"http://127.0.0.1:9/p1","extension":{"client_secret":"s1","header":{"X-Tok":"h1"}}}`)
	mustAddSub(t, e, tpURN, `{"protocol":"http","endpoint":"http://127.0.0.1:9/p2"}`)

	// First request with no offset/limit returns all items and never returns secrets/headers.
	status, raw := e.call(t, http.MethodGet, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions", "")
	if status != http.StatusOK {
		t.Fatalf("first page: status = %d, body = %s", status, raw)
	}
	if bytes.Contains(raw, []byte("s1")) || bytes.Contains(raw, []byte("h1")) {
		t.Fatalf("extension secret/header leaked in list response: %s", raw)
	}
	if !bytes.Contains(raw, []byte(`"filter_polices":[]`)) {
		t.Errorf("expected \"filter_polices\":[] in %s", raw)
	}
	first := decodeInto[listSubscriptionsResponse](t, raw)
	if first.SubscriptionCount != 2 || len(first.Subscriptions) != 2 {
		t.Fatalf("first page = (count=%d, len=%d), want (2, 2)", first.SubscriptionCount, len(first.Subscriptions))
	}

	// Offset at or past the end returns 200 with subscription_count=2 and non-null empty array "subscriptions":[].
	for _, path := range []string{
		"/v2/{project}/notifications/topics/" + tpURN + "/subscriptions?offset=2&limit=2",
		"/v2/{project}/notifications/topics/" + tpURN + "/subscriptions?offset=100&limit=10",
		"/v2/{project}/notifications/subscriptions?offset=2&limit=2",
	} {
		status, raw := e.call(t, http.MethodGet, path, "")
		if status != http.StatusOK {
			t.Fatalf("GET %s: status = %d, body = %s", path, status, raw)
		}
		if !bytes.Contains(raw, []byte(`"subscriptions":[]`)) {
			t.Errorf("GET %s: expected non-null empty array \"subscriptions\":[], got %s", path, raw)
		}
		resp := decodeInto[listSubscriptionsResponse](t, raw)
		if resp.SubscriptionCount != 2 || len(resp.Subscriptions) != 0 {
			t.Errorf("GET %s = (count=%d, len=%d), want (2, 0)", path, resp.SubscriptionCount, len(resp.Subscriptions))
		}
	}
}

func TestSubTopicDeleteCascades(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	tpA := mustCreateTopic(t, e, "cascade-a")
	tpB := mustCreateTopic(t, e, "cascade-b")

	mustAddSub(t, e, tpA, `{"protocol":"http","endpoint":"http://127.0.0.1:9/a1"}`)
	mustAddSub(t, e, tpA, `{"protocol":"email","endpoint":"a2@example.com"}`)
	subB := mustAddSub(t, e, tpB, `{"protocol":"email","endpoint":"b1@example.com"}`)

	// Delete topic A -> cascades and removes its two subscriptions.
	status, out := e.call(t, http.MethodDelete, "/v2/{project}/notifications/topics/"+tpA, "")
	if status != http.StatusOK {
		t.Fatalf("delete topic A: status = %d, body = %s", status, out)
	}

	// Only topic B's subscription remains.
	status, raw := e.call(t, http.MethodGet, "/v2/{project}/notifications/subscriptions", "")
	if status != http.StatusOK {
		t.Fatalf("list after cascade: status = %d, body = %s", status, raw)
	}
	resp := decodeInto[listSubscriptionsResponse](t, raw)
	if resp.SubscriptionCount != 1 || len(resp.Subscriptions) != 1 || resp.Subscriptions[0].SubscriptionURN != subB {
		t.Fatalf("remaining subscriptions = %+v, want only %s", resp.Subscriptions, subB)
	}

	stored, err := e.svc.subscriptions(testTenant).List(t.Context(), nil)
	if err != nil {
		t.Fatalf("store List: %v", err)
	}
	if len(stored) != 1 || stored[0].TopicName != "cascade-b" {
		t.Fatalf("store leftover subscriptions = %+v, want only cascade-b", stored)
	}
}

func TestSubAddConcurrency(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tpURN := mustCreateTopic(t, e, "race-sub-topic")

	const workers = 8
	type result struct {
		status int
		urn    string
		body   string
	}
	results := make([]result, workers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := range workers {
		go func(idx int) {
			defer wg.Done()
			<-start
			status, body := e.call(t, http.MethodPost, "/v2/{project}/notifications/topics/"+tpURN+"/subscriptions",
				fmt.Sprintf(`{"protocol":"http","endpoint":"http://127.0.0.1:9/race","remark":"w-%d"}`, idx))
			var resp subscriptionURNResponse
			_ = json.Unmarshal(body, &resp)
			results[idx] = result{status: status, urn: resp.SubscriptionURN, body: string(body)}
		}(i)
	}
	close(start)
	wg.Wait()

	var wantURN string
	var createdCount, idempotentCount int
	for _, r := range results {
		if wantURN == "" {
			wantURN = r.urn
		}
		if r.urn == "" || r.urn != wantURN {
			t.Errorf("subscription_urn = %q, want %q (body: %s)", r.urn, wantURN, r.body)
		}
		switch r.status {
		case http.StatusCreated:
			createdCount++
		case http.StatusOK:
			idempotentCount++
		default:
			t.Errorf("unexpected status = %d (body: %s)", r.status, r.body)
		}
	}
	if createdCount != 1 || idempotentCount != workers-1 {
		t.Fatalf("created=%d idempotent=%d, want created=1 idempotent=%d", createdCount, idempotentCount, workers-1)
	}

	stored, err := e.svc.subscriptions(testTenant).List(t.Context(), nil)
	if err != nil {
		t.Fatalf("store List: %v", err)
	}
	if len(stored) != 1 {
		t.Fatalf("stored subscriptions = %d, want 1", len(stored))
	}
}
