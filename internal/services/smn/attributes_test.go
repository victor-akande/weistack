package smn

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func seedAttrTopic(t *testing.T, e *env, name string) string {
	t.Helper()
	now := e.svc.nowMillis()
	tp := Topic{
		ID:                  e.svc.ids.Hex32(),
		Name:                name,
		EnterpriseProjectID: "0",
		CreatedAt:           now,
		UpdatedAt:           now,
	}
	if err := e.svc.topics(testTenant).Create(t.Context(), name, tp); err != nil {
		t.Fatalf("seeding topic %q: %v", name, err)
	}
	return topicURN(testTenant, name)
}

func attrEncodeValueBody(t *testing.T, val string) string {
	t.Helper()
	raw, err := json.Marshal(updateTopicAttributeRequest{Value: val})
	if err != nil {
		t.Fatalf("marshalling value body: %v", err)
	}
	return string(raw)
}

func attrDecodeListMap(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var resp struct {
		RequestID  string         `json:"request_id"`
		Attributes map[string]any `json:"attributes"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("decoding list response %s: %v", raw, err)
	}
	if resp.RequestID == "" {
		t.Fatalf("missing request_id in %s", raw)
	}
	return resp.Attributes
}

func TestTrap03TopicAttributesReadOnNewTopic(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	urn := seedAttrTopic(t, e, "trap03-topic")
	base := "/v2/{project}/notifications/topics/" + urn + "/attributes"

	// Reading all attributes on a brand new topic returns all four keys with "" values.
	raw := e.expect(t, "attr_list_empty", http.MethodGet, base, "")
	attrs := attrDecodeListMap(t, raw)
	if len(attrs) != 4 {
		t.Fatalf("attributes key count = %d, want 4 (%v)", len(attrs), attrs)
	}
	if attrs["access_policy"] != "" {
		t.Errorf("access_policy = %q, want empty string", attrs["access_policy"])
	}
	if attrs["introduction"] != "" {
		t.Errorf("introduction = %q, want empty string", attrs["introduction"])
	}
	wantTime := formatTime(testEpoch.UnixMilli())
	if attrs["create_time"] != wantTime || attrs["update_time"] != wantTime {
		t.Errorf("times = (%v, %v), want both %s", attrs["create_time"], attrs["update_time"], wantTime)
	}

	// Reading each individual attribute on a new topic also succeeds with "" value.
	for _, name := range []string{attrAccessPolicy, attrIntroduction} {
		status, body := e.call(t, http.MethodGet, base+"?name="+name, "")
		if status != http.StatusOK {
			t.Fatalf("GET ?name=%s status = %d, want 200: %s", name, status, body)
		}
		got := attrDecodeListMap(t, body)
		if len(got) != 3 {
			t.Errorf("GET ?name=%s keys = %v, want 3 keys", name, got)
		}
		if v, ok := got[name]; !ok || v != "" {
			t.Errorf("GET ?name=%s [%s] = (%v, %v), want (\"\", true)", name, name, v, ok)
		}
	}

	// Refusing non-JSON access_policy protects Terraform's read from breaking.
	e.expect(t, "attr_error_0048", http.MethodPut, base+"/access_policy", attrEncodeValueBody(t, "not-json"))
	after := attrDecodeListMap(t, e.expect(t, "attr_list_empty", http.MethodGet, base, ""))
	if after["access_policy"] != "" {
		t.Errorf("access_policy changed after rejected write: %q", after["access_policy"])
	}
}

func TestTrap04AttributeEmptyValueUnsets(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	urn := seedAttrTopic(t, e, "trap04-topic")
	base := "/v2/{project}/notifications/topics/" + urn + "/attributes"

	policy := `{"Version":"2016-09-07"}`
	intro := "initial intro"

	e.expect(t, "attr_update", http.MethodPut, base+"/access_policy", attrEncodeValueBody(t, policy))
	e.expect(t, "attr_update", http.MethodPut, base+"/introduction", attrEncodeValueBody(t, intro))

	e.clock.Advance(30 * time.Second)
	e.expect(t, "attr_update", http.MethodPut, base+"/access_policy", `{"value":""}`)

	status, raw := e.call(t, http.MethodGet, base, "")
	if status != http.StatusOK {
		t.Fatalf("GET attributes status = %d: %s", status, raw)
	}
	got := attrDecodeListMap(t, raw)
	if got["access_policy"] != "" {
		t.Errorf("access_policy = %q, want empty string", got["access_policy"])
	}
	if got["introduction"] != intro {
		t.Errorf("introduction = %q, want %q", got["introduction"], intro)
	}
	wantUpdate1 := formatTime(testEpoch.Add(30 * time.Second).UnixMilli())
	if got["update_time"] != wantUpdate1 {
		t.Errorf("update_time = %v, want %s", got["update_time"], wantUpdate1)
	}

	e.clock.Advance(30 * time.Second)
	e.expect(t, "attr_update", http.MethodPut, base+"/introduction", `{"value":""}`)

	raw = e.expect(t, "attr_list_empty", http.MethodGet, base, "")
	got = attrDecodeListMap(t, raw)
	wantUpdate2 := formatTime(testEpoch.Add(60 * time.Second).UnixMilli())
	if got["update_time"] != wantUpdate2 {
		t.Errorf("update_time = %v, want %s", got["update_time"], wantUpdate2)
	}
}

func TestTrap05AttributeValueByteForByte(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	urn := seedAttrTopic(t, e, "trap05-topic")
	base := "/v2/{project}/notifications/topics/" + urn + "/attributes"

	// Out-of-order keys, odd spacing, tabs, newlines, leading/trailing spaces.
	rawPolicy := "  {  \"Statement\" : [ { \"Effect\" : \"Allow\" , \"Sid\" : \"s1\" } ] ,\n\t\"Version\" : \"2016-09-07\" , \"Id\" : \"__custom\" }  "
	rawIntro := "  topic   with\todd  spacing  "

	e.expect(t, "attr_update", http.MethodPut, base+"/access_policy", attrEncodeValueBody(t, rawPolicy))
	e.expect(t, "attr_update", http.MethodPut, base+"/introduction", attrEncodeValueBody(t, rawIntro))

	for _, query := range []string{"", "?name=access_policy"} {
		status, raw := e.call(t, http.MethodGet, base+query, "")
		if status != http.StatusOK {
			t.Fatalf("GET %s status = %d: %s", query, status, raw)
		}
		got := attrDecodeListMap(t, raw)
		if got["access_policy"] != rawPolicy {
			t.Errorf("GET %s access_policy = %q, want exact %q", query, got["access_policy"], rawPolicy)
		}
	}

	for _, query := range []string{"", "?name=introduction"} {
		status, raw := e.call(t, http.MethodGet, base+query, "")
		if status != http.StatusOK {
			t.Fatalf("GET %s status = %d: %s", query, status, raw)
		}
		got := attrDecodeListMap(t, raw)
		if got["introduction"] != rawIntro {
			t.Errorf("GET %s introduction = %q, want exact %q", query, got["introduction"], rawIntro)
		}
	}
}

func TestAttributeListShapesAndGoldens(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	urn := seedAttrTopic(t, e, "list-shapes-topic")
	base := "/v2/{project}/notifications/topics/" + urn + "/attributes"

	policy := `{"Version":"2016-09-07","Id":"__default_policy_ID"}`
	intro := "alerts topic"

	e.clock.Advance(2 * time.Minute)
	e.expect(t, "attr_update", http.MethodPut, base+"/access_policy", attrEncodeValueBody(t, policy))
	e.expect(t, "attr_update", http.MethodPut, base+"/introduction", attrEncodeValueBody(t, intro))

	rawAll := e.expect(t, "attr_list_all", http.MethodGet, base, "")
	allAttrs := attrDecodeListMap(t, rawAll)
	wantCreate := formatTime(testEpoch.UnixMilli())
	wantUpdate := formatTime(testEpoch.Add(2 * time.Minute).UnixMilli())
	if allAttrs["create_time"] != wantCreate || allAttrs["update_time"] != wantUpdate {
		t.Errorf("times = (%v, %v), want (%s, %s)", allAttrs["create_time"], allAttrs["update_time"], wantCreate, wantUpdate)
	}

	e.expect(t, "attr_list_access_policy", http.MethodGet, base+"?name=access_policy", "")
	e.expect(t, "attr_list_introduction", http.MethodGet, base+"?name=introduction", "")
	e.expect(t, "attr_error_0046", http.MethodGet, base+"?name=foo", "")
}

func TestAttributeUpdateValidation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	urn := seedAttrTopic(t, e, "validation-topic")
	base := "/v2/{project}/notifications/topics/" + urn + "/attributes"

	// Invalid attribute name.
	e.expect(t, "attr_error_0046", http.MethodPut, base+"/unknown", attrEncodeValueBody(t, "x"))

	// Malformed JSON request body.
	status, body := e.call(t, http.MethodPut, base+"/introduction", "{bad")
	if status != http.StatusBadRequest {
		t.Fatalf("malformed body status = %d, want 400: %s", status, body)
	}
	errBody := decodeInto[struct {
		RequestID string `json:"request_id"`
		Code      string `json:"code"`
		Message   string `json:"message"`
	}](t, body)
	if errBody.Code != "WeiStack.0400" {
		t.Errorf("malformed body code = %q, want WeiStack.0400", errBody.Code)
	}

	// Non-object access_policy values must all fail with 400 SMN.0048.
	badPolicies := []struct {
		name string
		val  string
	}{
		{"plain_text", "not json"},
		{"whitespace_only", "   "},
		{"empty_array", "[]"},
		{"non_empty_array", "[1,2,3]"},
		{"null", "null"},
		{"number", "123"},
		{"boolean", "true"},
		{"string", `"hello"`},
		{"two_objects", "{}{}"},
		{"truncated_object", `{"a":1`},
	}
	for _, tc := range badPolicies {
		t.Run(tc.name, func(t *testing.T) {
			e.expect(t, "attr_error_0048", http.MethodPut, base+"/access_policy", attrEncodeValueBody(t, tc.val))
		})
	}

	// Empty JSON object is valid.
	e.expect(t, "attr_update", http.MethodPut, base+"/access_policy", attrEncodeValueBody(t, "{}"))
}

func TestAttributeLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	urn := seedAttrTopic(t, e, "limits-topic")
	base := "/v2/{project}/notifications/topics/" + urn + "/attributes"

	// access_policy at maxAccessPolicyBytes accepted, +1 refused with 403 SMN.0047.
	prefix := `{"k":"`
	suffix := `"}`
	padLen := maxAccessPolicyBytes - len(prefix) - len(suffix)
	policyAtLimit := prefix + strings.Repeat("a", padLen) + suffix
	if len(policyAtLimit) != maxAccessPolicyBytes {
		t.Fatalf("policyAtLimit len = %d, want %d", len(policyAtLimit), maxAccessPolicyBytes)
	}
	e.expect(t, "attr_update", http.MethodPut, base+"/access_policy", attrEncodeValueBody(t, policyAtLimit))

	status, raw := e.call(t, http.MethodGet, base+"?name=access_policy", "")
	if status != http.StatusOK {
		t.Fatalf("GET access_policy status = %d: %s", status, raw)
	}
	if got, ok := attrDecodeListMap(t, raw)["access_policy"].(string); !ok || got != policyAtLimit {
		t.Errorf("stored policyAtLimit ok=%v length=%d, want %d", ok, len(got), len(policyAtLimit))
	}

	policyOverLimit := prefix + strings.Repeat("a", padLen+1) + suffix
	if len(policyOverLimit) != maxAccessPolicyBytes+1 {
		t.Fatalf("policyOverLimit len = %d, want %d", len(policyOverLimit), maxAccessPolicyBytes+1)
	}
	e.expect(t, "attr_error_0047", http.MethodPut, base+"/access_policy", attrEncodeValueBody(t, policyOverLimit))

	// introduction at maxIntroductionBytes accepted, +1 refused with 403 SMN.0047.
	introAtLimit := strings.Repeat("b", maxIntroductionBytes)
	e.expect(t, "attr_update", http.MethodPut, base+"/introduction", attrEncodeValueBody(t, introAtLimit))

	status, raw = e.call(t, http.MethodGet, base+"?name=introduction", "")
	if status != http.StatusOK {
		t.Fatalf("GET introduction status = %d: %s", status, raw)
	}
	if got := attrDecodeListMap(t, raw)["introduction"]; got != introAtLimit {
		t.Errorf("stored introAtLimit = %q, want %q", got, introAtLimit)
	}

	introOverLimit := strings.Repeat("b", maxIntroductionBytes+1)
	e.expect(t, "attr_error_0047", http.MethodPut, base+"/introduction", attrEncodeValueBody(t, introOverLimit))

	// Multi-byte UTF-8 characters count by byte length against maxIntroductionBytes.
	utf8AtLimit := strings.Repeat("é", maxIntroductionBytes/2) + strings.Repeat("x", maxIntroductionBytes%2)
	if len(utf8AtLimit) != maxIntroductionBytes {
		t.Fatalf("utf8AtLimit len = %d, want %d", len(utf8AtLimit), maxIntroductionBytes)
	}
	e.expect(t, "attr_update", http.MethodPut, base+"/introduction", attrEncodeValueBody(t, utf8AtLimit))
	e.expect(t, "attr_error_0047", http.MethodPut, base+"/introduction", attrEncodeValueBody(t, utf8AtLimit+"x"))
}

func TestAttributeDeleteByNameAndAll(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	urn := seedAttrTopic(t, e, "delete-attr-topic")
	base := "/v2/{project}/notifications/topics/" + urn + "/attributes"

	policy := `{"Version":"2016-09-07","Id":"__default_policy_ID"}`
	intro := "alerts topic"
	e.expect(t, "attr_update", http.MethodPut, base+"/access_policy", attrEncodeValueBody(t, policy))
	e.expect(t, "attr_update", http.MethodPut, base+"/introduction", attrEncodeValueBody(t, intro))

	// Delete access_policy by name; introduction remains.
	e.clock.Advance(10 * time.Second)
	e.expect(t, "attr_delete_by_name", http.MethodDelete, base+"/access_policy", "")

	status, raw := e.call(t, http.MethodGet, base, "")
	if status != http.StatusOK {
		t.Fatalf("GET after delete by name status = %d: %s", status, raw)
	}
	got := attrDecodeListMap(t, raw)
	if got["access_policy"] != "" {
		t.Errorf("access_policy = %q, want empty", got["access_policy"])
	}
	if got["introduction"] != intro {
		t.Errorf("introduction = %q, want %q", got["introduction"], intro)
	}
	wantT1 := formatTime(testEpoch.Add(10 * time.Second).UnixMilli())
	if got["update_time"] != wantT1 {
		t.Errorf("update_time = %v, want %s", got["update_time"], wantT1)
	}

	// Deleting an already-unset attribute succeeds with 200.
	e.clock.Advance(10 * time.Second)
	e.expect(t, "attr_delete_by_name", http.MethodDelete, base+"/access_policy", "")

	// Invalid attribute name on delete returns 400 SMN.0046.
	e.expect(t, "attr_error_0046", http.MethodDelete, base+"/bogus", "")

	// Re-populate access_policy and delete all attributes.
	e.expect(t, "attr_update", http.MethodPut, base+"/access_policy", attrEncodeValueBody(t, policy))
	e.clock.Advance(10 * time.Second)
	e.expect(t, "attr_delete_all", http.MethodDelete, base, "")

	raw = e.expect(t, "attr_list_empty", http.MethodGet, base, "")
	got = attrDecodeListMap(t, raw)
	wantT2 := formatTime(testEpoch.Add(30 * time.Second).UnixMilli())
	if got["update_time"] != wantT2 {
		t.Errorf("update_time after delete all = %v, want %s", got["update_time"], wantT2)
	}
}

func TestAttributeTopicURNErrors(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	malformedURN := "not-a-valid-urn"
	missingURN := topicURN(testTenant, "does-not-exist")
	wrongRegionURN := topicURN(Tenant{Region: "cn-north-4", ProjectID: testProject}, "some-topic")
	wrongProjectURN := topicURN(Tenant{Region: testRegion, ProjectID: "fedcba9876543210fedcba9876543210"}, "some-topic")

	ops := []struct {
		name   string
		method string
		suffix string
		body   string
	}{
		{"list", http.MethodGet, "/attributes", ""},
		{"update", http.MethodPut, "/attributes/introduction", attrEncodeValueBody(t, "hi")},
		{"delete_by_name", http.MethodDelete, "/attributes/introduction", ""},
		{"delete_all", http.MethodDelete, "/attributes", ""},
	}

	for _, op := range ops {
		t.Run(op.name+"/malformed_urn", func(t *testing.T) {
			e.expect(t, "attr_error_0005", op.method, "/v2/{project}/notifications/topics/"+malformedURN+op.suffix, op.body)
		})
		t.Run(op.name+"/missing_topic", func(t *testing.T) {
			e.expect(t, "attr_error_0006", op.method, "/v2/{project}/notifications/topics/"+missingURN+op.suffix, op.body)
		})
		t.Run(op.name+"/wrong_region", func(t *testing.T) {
			e.expect(t, "attr_error_0006", op.method, "/v2/{project}/notifications/topics/"+wrongRegionURN+op.suffix, op.body)
		})
		t.Run(op.name+"/wrong_project", func(t *testing.T) {
			e.expect(t, "attr_error_0006", op.method, "/v2/{project}/notifications/topics/"+wrongProjectURN+op.suffix, op.body)
		})
	}
}
