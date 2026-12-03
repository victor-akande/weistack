package smn

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/quota"
)

const testMissingTemplateID = "00000000000000000000000000000000"

func TestTrap11CreateMessageTemplateReturns201(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	// Unknown fields such as locale are ignored; omitted protocol defaults to "default".
	body := `{"message_template_name":"welcome_tpl","content":"Hello {user}!","locale":"en-us"}`
	status, raw := e.call(t, http.MethodPost, "/v2/{project}/notifications/message_template", body)
	if status != http.StatusCreated {
		t.Fatalf("CreateMessageTemplate status = %d, want %d; body = %s", status, http.StatusCreated, raw)
	}
	created := decodeInto[createMessageTemplateResponse](t, raw)
	if !templateIDRE.MatchString(created.MessageTemplateID) {
		t.Fatalf("message_template_id = %q, want 32 lowercase hex", created.MessageTemplateID)
	}

	status, detailsRaw := e.call(t, http.MethodGet, "/v2/{project}/notifications/message_template/"+created.MessageTemplateID, "")
	if status != http.StatusOK {
		t.Fatalf("ListMessageTemplateDetails status = %d, body = %s", status, detailsRaw)
	}
	details := decodeInto[listMessageTemplateDetailsResponse](t, detailsRaw)
	if details.Protocol != "default" {
		t.Fatalf("protocol = %q, want %q", details.Protocol, "default")
	}
	if !slices.Equal(details.TagNames, []string{"user"}) {
		t.Fatalf("tag_names = %v, want [user]", details.TagNames)
	}
}

func TestTemplateCRUDGolden(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	// Empty list.
	e.expect(t, "template_list_empty", http.MethodGet, "/v2/{project}/notifications/message_template", "")

	// Malformed IDs -> 400 SMN.0031 across details, update, delete.
	for _, badID := range []string{"not-a-hex32", "ABCDEF0123456789ABCDEF0123456789", "0123456789abcdef"} {
		e.expect(t, "template_error_0031", http.MethodGet, "/v2/{project}/notifications/message_template/"+badID, "")
		e.expect(t, "template_error_0031", http.MethodPut, "/v2/{project}/notifications/message_template/"+badID, `{"content":"ok"}`)
		e.expect(t, "template_error_0031", http.MethodDelete, "/v2/{project}/notifications/message_template/"+badID, "")
	}

	// Well-formed but missing ID -> 404 SMN.0027 across details, update, delete.
	e.expect(t, "template_error_0027", http.MethodGet, "/v2/{project}/notifications/message_template/"+testMissingTemplateID, "")
	e.expect(t, "template_error_0027", http.MethodPut, "/v2/{project}/notifications/message_template/"+testMissingTemplateID, `{"content":"ok"}`)
	e.expect(t, "template_error_0027", http.MethodDelete, "/v2/{project}/notifications/message_template/"+testMissingTemplateID, "")

	// Create template -> 201 Created.
	createBody := `{
		"message_template_name": "confirm_message",
		"protocol": "https",
		"content": "Hello {topic_id} and {user_name} ({topic_id})"
	}`
	createdRaw := e.expect(t, "template_create", http.MethodPost, "/v2/{project}/notifications/message_template", createBody)
	created := decodeInto[createMessageTemplateResponse](t, createdRaw)

	// Duplicate (name, protocol) -> 400 SMN.0025.
	e.expect(t, "template_error_0025", http.MethodPost, "/v2/{project}/notifications/message_template", createBody)

	// List and details match golden responses.
	e.expect(t, "template_list", http.MethodGet, "/v2/{project}/notifications/message_template", "")
	detailsRaw := e.expect(t, "template_details", http.MethodGet, "/v2/{project}/notifications/message_template/"+created.MessageTemplateID, "")
	initialDetails := decodeInto[listMessageTemplateDetailsResponse](t, detailsRaw)

	// Advance clock and update content: recomputes tag_names and updates update_time.
	e.clock.Advance(45 * time.Second)
	e.expect(t, "template_update", http.MethodPut, "/v2/{project}/notifications/message_template/"+created.MessageTemplateID,
		`{"content":"Updated {second_tag} then {first_tag} and {second_tag}"}`)

	status, updatedRaw := e.call(t, http.MethodGet, "/v2/{project}/notifications/message_template/"+created.MessageTemplateID, "")
	if status != http.StatusOK {
		t.Fatalf("details after update: status = %d, body = %s", status, updatedRaw)
	}
	updated := decodeInto[listMessageTemplateDetailsResponse](t, updatedRaw)
	if updated.Content != "Updated {second_tag} then {first_tag} and {second_tag}" {
		t.Fatalf("content = %q, want updated content", updated.Content)
	}
	if !slices.Equal(updated.TagNames, []string{"second_tag", "first_tag"}) {
		t.Fatalf("tag_names = %v, want [second_tag first_tag]", updated.TagNames)
	}
	if updated.CreateTime != initialDetails.CreateTime {
		t.Fatalf("create_time changed: got %q, want %q", updated.CreateTime, initialDetails.CreateTime)
	}
	wantUpdateTime := testEpoch.Add(45 * time.Second).Format(timeFormat)
	if updated.UpdateTime != wantUpdateTime {
		t.Fatalf("update_time = %q, want %q", updated.UpdateTime, wantUpdateTime)
	}

	// Update to plain text with no placeholders -> tag_names is [] (not null).
	e.expect(t, "template_update", http.MethodPut, "/v2/{project}/notifications/message_template/"+created.MessageTemplateID,
		`{"content":"plain text only"}`)
	status, plainRaw := e.call(t, http.MethodGet, "/v2/{project}/notifications/message_template/"+created.MessageTemplateID, "")
	if status != http.StatusOK {
		t.Fatalf("details after plain update: status = %d, body = %s", status, plainRaw)
	}
	if !strings.Contains(string(plainRaw), `"tag_names":[]`) {
		t.Fatalf("expected non-null empty tag_names array, got %s", plainRaw)
	}

	// Delete template -> 200; subsequent get/put/delete -> 404 SMN.0027.
	e.expect(t, "template_delete", http.MethodDelete, "/v2/{project}/notifications/message_template/"+created.MessageTemplateID, "")
	e.expect(t, "template_error_0027", http.MethodGet, "/v2/{project}/notifications/message_template/"+created.MessageTemplateID, "")
	e.expect(t, "template_error_0027", http.MethodPut, "/v2/{project}/notifications/message_template/"+created.MessageTemplateID, `{"content":"x"}`)
	e.expect(t, "template_error_0027", http.MethodDelete, "/v2/{project}/notifications/message_template/"+created.MessageTemplateID, "")
	e.expect(t, "template_list_empty", http.MethodGet, "/v2/{project}/notifications/message_template", "")
}

func TestTemplateExtractTagNames(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		content string
		want    []string
	}{
		{
			name:    "no placeholders",
			content: "plain message without braces",
			want:    []string{},
		},
		{
			name:    "distinct in order of first use",
			content: "{second} {first} {second} {third_1-2} {first}",
			want:    []string{"second", "first", "third_1-2"},
		},
		{
			name:    "ignores invalid placeholders",
			content: "{} {has space} {dot.name} {valid-Name_0}",
			want:    []string{"valid-Name_0"},
		},
		{
			name:    "nested braces extract inner valid tag",
			content: "{{nested_tag}} and {outer}",
			want:    []string{"nested_tag", "outer"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := extractTagNames(tc.content)
			if got == nil {
				t.Fatalf("extractTagNames(%q) returned nil, want non-nil slice", tc.content)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("extractTagNames(%q) = %v, want %v", tc.content, got, tc.want)
			}
		})
	}

	// Non-UTF-8 content is refused by validateTemplateContent.
	if err := validateTemplateContent(string([]byte{0xff, 0xfe})); !errors.Is(err, errTemplateContentInvalid) {
		t.Fatalf("validateTemplateContent(invalid UTF-8) = %v, want %v", err, errTemplateContentInvalid)
	}
}

func TestTemplateProtocolsAndUniqueness(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	// Same message_template_name is allowed across all six supported protocols.
	allowed := []string{"default", "email", "sms", "functionstage", "http", "https"}
	for _, proto := range allowed {
		body := fmt.Sprintf(`{"message_template_name":"shared_name","protocol":%q,"content":"msg for %s"}`, proto, proto)
		e.expect(t, "template_create", http.MethodPost, "/v2/{project}/notifications/message_template", body)
	}

	// Omitted protocol defaults to "default" and conflicts with existing ("shared_name", "default").
	e.expect(t, "template_error_0025", http.MethodPost, "/v2/{project}/notifications/message_template",
		`{"message_template_name":"shared_name","content":"dup default"}`)

	// Explicit duplicate (name, protocol) returns 400 SMN.0025.
	e.expect(t, "template_error_0025", http.MethodPost, "/v2/{project}/notifications/message_template",
		`{"message_template_name":"shared_name","protocol":"email","content":"dup email"}`)

	// Unsupported protocols return 400 SMN.0011.
	for _, bad := range []string{"functiongraph", "dingding", "HTTPS", "webhook"} {
		body := fmt.Sprintf(`{"message_template_name":"bad_proto","protocol":%q,"content":"hello"}`, bad)
		e.expect(t, "template_error_0011", http.MethodPost, "/v2/{project}/notifications/message_template", body)
	}
}

func TestTemplateValidationLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	// Invalid names -> 400 SMN.0032.
	badNames := []string{
		"",
		"-leading-dash",
		"_leading_under",
		"has space",
		"bad.dot",
		strings.Repeat("a", maxTemplateNameLen+1),
	}
	for _, name := range badNames {
		body := fmt.Sprintf(`{"message_template_name":%q,"content":"ok"}`, name)
		e.expect(t, "template_error_0032", http.MethodPost, "/v2/{project}/notifications/message_template", body)
	}

	// Exact maxTemplateNameLen succeeds (201).
	maxName := strings.Repeat("a", maxTemplateNameLen)
	createdRaw := e.expect(t, "template_create", http.MethodPost, "/v2/{project}/notifications/message_template",
		fmt.Sprintf(`{"message_template_name":%q,"content":"ok"}`, maxName))
	created := decodeInto[createMessageTemplateResponse](t, createdRaw)

	// Empty and over-limit content on create -> 400 SMN.0024.
	e.expect(t, "template_error_0024", http.MethodPost, "/v2/{project}/notifications/message_template",
		`{"message_template_name":"empty_content","content":""}`)
	tooBigCreate, err := json.Marshal(createMessageTemplateRequestBody{
		MessageTemplateName: "too_big",
		Content:             strings.Repeat("x", maxTemplateContentBytes+1),
	})
	if err != nil {
		t.Fatalf("marshal tooBigCreate: %v", err)
	}
	e.expect(t, "template_error_0024", http.MethodPost, "/v2/{project}/notifications/message_template", string(tooBigCreate))

	// Exact maxTemplateContentBytes on create succeeds (201).
	exactCreate, err := json.Marshal(createMessageTemplateRequestBody{
		MessageTemplateName: "exact_size",
		Content:             strings.Repeat("x", maxTemplateContentBytes),
	})
	if err != nil {
		t.Fatalf("marshal exactCreate: %v", err)
	}
	e.expect(t, "template_create", http.MethodPost, "/v2/{project}/notifications/message_template", string(exactCreate))

	// Empty and over-limit content on update -> 400 SMN.0024.
	e.expect(t, "template_error_0024", http.MethodPut, "/v2/{project}/notifications/message_template/"+created.MessageTemplateID,
		`{"content":""}`)
	tooBigUpdate, err := json.Marshal(updateMessageTemplateRequestBody{
		Content: strings.Repeat("y", maxTemplateContentBytes+1),
	})
	if err != nil {
		t.Fatalf("marshal tooBigUpdate: %v", err)
	}
	e.expect(t, "template_error_0024", http.MethodPut, "/v2/{project}/notifications/message_template/"+created.MessageTemplateID, string(tooBigUpdate))

	// Exact maxTemplateContentBytes on update succeeds (200).
	exactUpdate, err := json.Marshal(updateMessageTemplateRequestBody{
		Content: strings.Repeat("y", maxTemplateContentBytes),
	})
	if err != nil {
		t.Fatalf("marshal exactUpdate: %v", err)
	}
	e.expect(t, "template_update", http.MethodPut, "/v2/{project}/notifications/message_template/"+created.MessageTemplateID, string(exactUpdate))

	// Invalid JSON body -> 400 WeiStack.0400.
	status, raw := e.call(t, http.MethodPost, "/v2/{project}/notifications/message_template", "{not-json")
	if status != http.StatusBadRequest || !strings.Contains(string(raw), `"WeiStack.0400"`) {
		t.Fatalf("malformed JSON create: status = %d, body = %s", status, raw)
	}
	status, raw = e.call(t, http.MethodPut, "/v2/{project}/notifications/message_template/"+created.MessageTemplateID, "{not-json")
	if status != http.StatusBadRequest || !strings.Contains(string(raw), `"WeiStack.0400"`) {
		t.Fatalf("malformed JSON update: status = %d, body = %s", status, raw)
	}
}

func TestTemplateListOrderFiltersPaging(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	type spec struct {
		name     string
		protocol string
		advance  time.Duration
	}
	specs := []spec{
		{name: "alpha", protocol: "sms", advance: 0},
		{name: "alpha", protocol: "email", advance: 2 * time.Second},
		{name: "beta", protocol: "https", advance: 2 * time.Second},
		{name: "alpha", protocol: "https", advance: 2 * time.Second},
		{name: "gamma", protocol: "default", advance: 2 * time.Second},
	}

	var wantIDs []string
	for _, sp := range specs {
		if sp.advance > 0 {
			e.clock.Advance(sp.advance)
		}
		body := fmt.Sprintf(`{"message_template_name":%q,"protocol":%q,"content":"body {k}"}`, sp.name, sp.protocol)
		status, raw := e.call(t, http.MethodPost, "/v2/{project}/notifications/message_template", body)
		if status != http.StatusCreated {
			t.Fatalf("create %s/%s: status = %d, body = %s", sp.name, sp.protocol, status, raw)
		}
		wantIDs = append(wantIDs, decodeInto[createMessageTemplateResponse](t, raw).MessageTemplateID)
	}

	// Default list is sorted oldest first.
	status, allRaw := e.call(t, http.MethodGet, "/v2/{project}/notifications/message_template", "")
	if status != http.StatusOK {
		t.Fatalf("list all: status = %d, body = %s", status, allRaw)
	}
	allResp := decodeInto[listMessageTemplatesResponse](t, allRaw)
	if allResp.MessageTemplateCount != len(wantIDs) {
		t.Fatalf("message_template_count = %d, want %d", allResp.MessageTemplateCount, len(wantIDs))
	}
	var gotIDs []string
	for _, item := range allResp.MessageTemplates {
		gotIDs = append(gotIDs, item.MessageTemplateID)
	}
	if !slices.Equal(gotIDs, wantIDs) {
		t.Fatalf("oldest-first IDs = %v, want %v", gotIDs, wantIDs)
	}

	// Filter by message_template_name (exact).
	status, byNameRaw := e.call(t, http.MethodGet, "/v2/{project}/notifications/message_template?message_template_name=alpha", "")
	if status != http.StatusOK {
		t.Fatalf("filter by name: status = %d, body = %s", status, byNameRaw)
	}
	byName := decodeInto[listMessageTemplatesResponse](t, byNameRaw)
	if byName.MessageTemplateCount != 3 || len(byName.MessageTemplates) != 3 {
		t.Fatalf("filter by name: count=%d len=%d, want 3/3", byName.MessageTemplateCount, len(byName.MessageTemplates))
	}

	// Filter by protocol (exact).
	status, byProtoRaw := e.call(t, http.MethodGet, "/v2/{project}/notifications/message_template?protocol=https", "")
	if status != http.StatusOK {
		t.Fatalf("filter by protocol: status = %d, body = %s", status, byProtoRaw)
	}
	byProto := decodeInto[listMessageTemplatesResponse](t, byProtoRaw)
	if byProto.MessageTemplateCount != 2 || len(byProto.MessageTemplates) != 2 {
		t.Fatalf("filter by protocol: count=%d len=%d, want 2/2", byProto.MessageTemplateCount, len(byProto.MessageTemplates))
	}

	// Combined filter.
	status, combinedRaw := e.call(t, http.MethodGet, "/v2/{project}/notifications/message_template?message_template_name=alpha&protocol=https", "")
	if status != http.StatusOK {
		t.Fatalf("combined filter: status = %d, body = %s", status, combinedRaw)
	}
	combined := decodeInto[listMessageTemplatesResponse](t, combinedRaw)
	if combined.MessageTemplateCount != 1 || len(combined.MessageTemplates) != 1 || combined.MessageTemplates[0].MessageTemplateID != wantIDs[3] {
		t.Fatalf("combined filter: got %+v, want single ID %s", combined, wantIDs[3])
	}

	// Paging: message_template_count is total matched BEFORE paging.
	status, page1Raw := e.call(t, http.MethodGet, "/v2/{project}/notifications/message_template?offset=1&limit=2", "")
	if status != http.StatusOK {
		t.Fatalf("page1: status = %d, body = %s", status, page1Raw)
	}
	page1 := decodeInto[listMessageTemplatesResponse](t, page1Raw)
	if page1.MessageTemplateCount != len(wantIDs) {
		t.Fatalf("page1 count = %d, want %d", page1.MessageTemplateCount, len(wantIDs))
	}
	if len(page1.MessageTemplates) != 2 || page1.MessageTemplates[0].MessageTemplateID != wantIDs[1] || page1.MessageTemplates[1].MessageTemplateID != wantIDs[2] {
		t.Fatalf("page1 items = %+v, want IDs %v", page1.MessageTemplates, wantIDs[1:3])
	}

	// Offset past end returns empty array (never error, never null) and keeps total count.
	status, pastEndRaw := e.call(t, http.MethodGet, "/v2/{project}/notifications/message_template?offset=50&limit=10", "")
	if status != http.StatusOK {
		t.Fatalf("past end: status = %d, body = %s", status, pastEndRaw)
	}
	if !strings.Contains(string(pastEndRaw), `"message_templates":[]`) {
		t.Fatalf("expected non-null empty message_templates array, got %s", pastEndRaw)
	}
	pastEnd := decodeInto[listMessageTemplatesResponse](t, pastEndRaw)
	if pastEnd.MessageTemplateCount != len(wantIDs) || len(pastEnd.MessageTemplates) != 0 {
		t.Fatalf("past end: count=%d len=%d, want %d/0", pastEnd.MessageTemplateCount, len(pastEnd.MessageTemplates), len(wantIDs))
	}

	// Invalid paging -> 400 SMN.0015.
	badQueries := []string{
		"offset=-1",
		"offset=abc",
		"limit=0",
		"limit=-5",
		fmt.Sprintf("limit=%d", maxPageLimit+1),
		"limit=abc",
	}
	for _, q := range badQueries {
		e.expect(t, "template_error_0015", http.MethodGet, "/v2/{project}/notifications/message_template?"+q, "")
	}
}

func TestTemplateQuota(t *testing.T) {
	t.Parallel()
	limit := 3
	extra := 2
	e := newEnvQuotas(t, quota.For(map[quota.Key]int{quota.SMNMessageTemplate: limit}))

	var ids []string
	for i := range limit {
		body := fmt.Sprintf(`{"message_template_name":"tpl_%d","content":"hello %d"}`, i, i)
		raw := e.expect(t, "template_create", http.MethodPost, "/v2/{project}/notifications/message_template", body)
		ids = append(ids, decodeInto[createMessageTemplateResponse](t, raw).MessageTemplateID)
	}

	// Extra creates beyond limit are refused with 400 SMN.0044.
	for i := range extra {
		body := fmt.Sprintf(`{"message_template_name":"over_%d","content":"over %d"}`, i, i)
		e.expect(t, "template_error_0044", http.MethodPost, "/v2/{project}/notifications/message_template", body)
	}

	// Deleting one frees a slot; the next create succeeds and the one after fails.
	e.expect(t, "template_delete", http.MethodDelete, "/v2/{project}/notifications/message_template/"+ids[0], "")
	e.expect(t, "template_create", http.MethodPost, "/v2/{project}/notifications/message_template",
		`{"message_template_name":"after_delete","content":"ok"}`)
	e.expect(t, "template_error_0044", http.MethodPost, "/v2/{project}/notifications/message_template",
		`{"message_template_name":"over_again","content":"nope"}`)
}

func TestTemplateConcurrentCreateSameNameProtocol(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	const workers = 8
	results := make(chan int, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, _ := e.call(t, http.MethodPost, "/v2/{project}/notifications/message_template",
				`{"message_template_name":"race_tpl","protocol":"http","content":"hi {a}"}`)
			results <- status
		}()
	}
	wg.Wait()
	close(results)

	var created, rejected int
	for st := range results {
		switch st {
		case http.StatusCreated:
			created++
		case http.StatusBadRequest:
			rejected++
		default:
			t.Errorf("unexpected status %d", st)
		}
	}
	if created != 1 || rejected != workers-1 {
		t.Fatalf("concurrent create: created=%d rejected=%d, want 1 and %d", created, rejected, workers-1)
	}
}
