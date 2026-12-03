package smn

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/quota"
)

func TestTopicCRUDGolden(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	missingURN := topicURN(testTenant, "missing-topic")
	wrongRegionURN := "urn:smn:cn-north-4:" + testProject + ":demo-topic"
	wrongProjectURN := "urn:smn:" + testRegion + ":fedcba9876543210fedcba9876543210:demo-topic"
	badURN := "not-a-valid-urn"

	// Empty list, 404 on missing topic, 400 on malformed URN.
	e.expect(t, "topic_list_empty", http.MethodGet, "/v2/{project}/notifications/topics", "")
	e.expect(t, "topic_error_0006", http.MethodGet, "/v2/{project}/notifications/topics/"+missingURN, "")
	e.expect(t, "topic_error_0006", http.MethodPut, "/v2/{project}/notifications/topics/"+missingURN, `{"display_name":"x"}`)
	e.expect(t, "topic_error_0006", http.MethodDelete, "/v2/{project}/notifications/topics/"+missingURN, "")

	e.expect(t, "topic_error_0005", http.MethodGet, "/v2/{project}/notifications/topics/"+badURN, "")
	e.expect(t, "topic_error_0005", http.MethodPut, "/v2/{project}/notifications/topics/"+badURN, `{"display_name":"x"}`)
	e.expect(t, "topic_error_0005", http.MethodDelete, "/v2/{project}/notifications/topics/"+badURN, "")

	// Create topic -> 201.
	createRaw := e.expect(t, "topic_create", http.MethodPost, "/v2/{project}/notifications/topics",
		`{"name":"demo-topic","display_name":"Demo Display"}`)
	created := decodeInto[createTopicResponse](t, createRaw)

	// Well-formed URN for another region or project -> 404 SMN.0006.
	e.expect(t, "topic_error_0006", http.MethodGet, "/v2/{project}/notifications/topics/"+wrongRegionURN, "")
	e.expect(t, "topic_error_0006", http.MethodGet, "/v2/{project}/notifications/topics/"+wrongProjectURN, "")

	// Idempotent create with same name -> 200, same URN, original display_name unchanged.
	dupRaw := e.expect(t, "topic_create_idempotent", http.MethodPost, "/v2/{project}/notifications/topics",
		`{"name":"demo-topic","display_name":"Ignored Display"}`)
	dup := decodeInto[createTopicResponse](t, dupRaw)
	if dup.TopicURN != created.TopicURN {
		t.Fatalf("idempotent create topic_urn = %q, want %q", dup.TopicURN, created.TopicURN)
	}

	// Details and list match golden responses (original display_name preserved).
	detailsRaw := e.expect(t, "topic_details", http.MethodGet, "/v2/{project}/notifications/topics/"+created.TopicURN, "")
	details := decodeInto[listTopicDetailsResponse](t, detailsRaw)
	e.expect(t, "topic_list", http.MethodGet, "/v2/{project}/notifications/topics", "")

	// Advance clock and update display_name -> 200; update_time advances, create_time and topic_id stay unchanged.
	e.clock.Advance(5 * time.Second)
	e.expect(t, "topic_update", http.MethodPut, "/v2/{project}/notifications/topics/"+created.TopicURN,
		`{"display_name":"Updated Display"}`)

	status, updatedRaw := e.call(t, http.MethodGet, "/v2/{project}/notifications/topics/"+created.TopicURN, "")
	if status != http.StatusOK {
		t.Fatalf("get updated topic: status = %d, body = %s", status, updatedRaw)
	}
	updated := decodeInto[listTopicDetailsResponse](t, updatedRaw)
	if updated.DisplayName != "Updated Display" {
		t.Errorf("display_name = %q, want %q", updated.DisplayName, "Updated Display")
	}
	if updated.TopicID != details.TopicID {
		t.Errorf("topic_id changed: got %q, want %q", updated.TopicID, details.TopicID)
	}
	if updated.CreateTime != details.CreateTime {
		t.Errorf("create_time changed: got %q, want %q", updated.CreateTime, details.CreateTime)
	}
	wantUpdatedTime := formatTime(e.clock.Now().UTC().UnixMilli())
	if updated.UpdateTime != wantUpdatedTime {
		t.Errorf("update_time = %q, want %q", updated.UpdateTime, wantUpdatedTime)
	}

	// Delete topic -> 200, then 404 and empty list.
	e.expect(t, "topic_delete", http.MethodDelete, "/v2/{project}/notifications/topics/"+created.TopicURN, "")
	e.expect(t, "topic_error_0006", http.MethodGet, "/v2/{project}/notifications/topics/"+created.TopicURN, "")
	e.expect(t, "topic_error_0006", http.MethodDelete, "/v2/{project}/notifications/topics/"+created.TopicURN, "")
	e.expect(t, "topic_list_empty", http.MethodGet, "/v2/{project}/notifications/topics", "")
}

func TestTopicValidationGolden(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	// Invalid JSON bodies -> 400 WeiStack.0400.
	for _, body := range []string{"", "{not-json", `{"name":"a"}{"extra":1}`} {
		e.expect(t, "topic_error_0400_json", http.MethodPost, "/v2/{project}/notifications/topics", body)
	}

	// Invalid topic names -> 400 SMN.0002.
	badNames := []string{
		"",
		"-starts-with-dash",
		"_starts-with-underscore",
		"has space",
		"has.dot",
		strings.Repeat("a", maxTopicNameLen+1),
	}
	for _, name := range badNames {
		t.Run("bad_name/"+name, func(t *testing.T) {
			e.expect(t, "topic_error_0002", http.MethodPost, "/v2/{project}/notifications/topics",
				fmt.Sprintf(`{"name":%q}`, name))
		})
	}

	// Boundary valid names: 1 char and maxTopicNameLen chars.
	for _, name := range []string{"a", strings.Repeat("b", maxTopicNameLen)} {
		status, out := e.call(t, http.MethodPost, "/v2/{project}/notifications/topics", fmt.Sprintf(`{"name":%q}`, name))
		if status != http.StatusCreated {
			t.Fatalf("create boundary name len=%d: status = %d, body = %s", len(name), status, out)
		}
	}

	// Invalid display_name -> 400 SMN.0003.
	overASCII := strings.Repeat("d", maxDisplayNameBytes+1)
	// 3-byte UTF-8 rune repeated to exceed maxDisplayNameBytes.
	overUTF8 := strings.Repeat("中", (maxDisplayNameBytes/3)+1)
	for _, dn := range []string{overASCII, overUTF8} {
		e.expect(t, "topic_error_0003", http.MethodPost, "/v2/{project}/notifications/topics",
			fmt.Sprintf(`{"name":"dn-bad","display_name":%q}`, dn))
	}

	// Exact boundary display_name (ASCII and 3-byte UTF-8) succeeds.
	exactASCII := strings.Repeat("d", maxDisplayNameBytes)
	exactUTF8 := strings.Repeat("中", maxDisplayNameBytes/3)
	for i, dn := range []string{exactASCII, exactUTF8} {
		status, out := e.call(t, http.MethodPost, "/v2/{project}/notifications/topics",
			fmt.Sprintf(`{"name":"dn-ok-%d","display_name":%q}`, i, dn))
		if status != http.StatusCreated {
			t.Fatalf("create exact display_name #%d (bytes=%d): status = %d, body = %s", i, len(dn), status, out)
		}
	}

	// UpdateTopic validation: bad JSON and over-length display_name.
	validURN := topicURN(testTenant, "dn-ok-0")
	e.expect(t, "topic_error_0400_json", http.MethodPut, "/v2/{project}/notifications/topics/"+validURN, "{not-json")
	e.expect(t, "topic_error_0003", http.MethodPut, "/v2/{project}/notifications/topics/"+validURN,
		fmt.Sprintf(`{"display_name":%q}`, overASCII))

	// Invalid enterprise_project_id -> 400 WeiStack.0400.
	for _, ep := range []string{"not-a-uuid", "1", "GGGGGGGG-1111-2222-3333-444444444444"} {
		e.expect(t, "topic_error_0400_ep", http.MethodPost, "/v2/{project}/notifications/topics",
			fmt.Sprintf(`{"name":"ep-bad","enterprise_project_id":%q}`, ep))
	}

	// Valid custom enterprise_project_id UUID succeeds and is returned.
	const customEP = "11111111-2222-3333-4444-555555555555"
	status, raw := e.call(t, http.MethodPost, "/v2/{project}/notifications/topics",
		fmt.Sprintf(`{"name":"ep-ok","enterprise_project_id":%q}`, customEP))
	if status != http.StatusCreated {
		t.Fatalf("create custom EP: status = %d, body = %s", status, raw)
	}
	epURN := decodeInto[createTopicResponse](t, raw).TopicURN
	status, detRaw := e.call(t, http.MethodGet, "/v2/{project}/notifications/topics/"+epURN, "")
	if status != http.StatusOK {
		t.Fatalf("get custom EP topic: status = %d, body = %s", status, detRaw)
	}
	if got := decodeInto[listTopicDetailsResponse](t, detRaw).EnterpriseProjectID; got != customEP {
		t.Errorf("enterprise_project_id = %q, want %q", got, customEP)
	}

	// Invalid paging parameters -> 400 SMN.0015.
	badPaging := []string{
		"offset=-1",
		"offset=abc",
		"limit=0",
		"limit=-5",
		fmt.Sprintf("limit=%d", maxPageLimit+1),
		"limit=xyz",
	}
	for _, q := range badPaging {
		t.Run("bad_paging/"+q, func(t *testing.T) {
			e.expect(t, "topic_error_0015", http.MethodGet, "/v2/{project}/notifications/topics?"+q, "")
		})
	}

	// Invalid fuzzy_display_name -> 400 SMN.0003 (over maxDisplayNameBytes or invalid UTF-8).
	e.expect(t, "topic_error_0003", http.MethodGet, "/v2/{project}/notifications/topics?fuzzy_display_name="+overASCII, "")
	e.expect(t, "topic_error_0003", http.MethodGet, "/v2/{project}/notifications/topics?fuzzy_display_name=%ff", "")
}

func TestTopicListOrderFiltersAndPaging(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	const epA = "aaaaaaaa-1111-2222-3333-444444444444"
	const epB = "bbbbbbbb-1111-2222-3333-444444444444"

	specs := []struct {
		name    string
		display string
		ep      string
		advance time.Duration
	}{
		{"alpha-alerts", "Alpha Alerts", epA, 0},
		{"Beta-Events", "Beta System", epB, 10 * time.Second},
		{"gamma-alerts", "Gamma Alerts", epA, 10 * time.Second},
		// Same timestamp as gamma-alerts to verify deterministic Name-asc tie-breaker.
		{"delta-alerts", "Delta Display", epA, 0},
		{"epsilon-topic", "Epsilon Notice", "", 10 * time.Second},
	}

	idsByName := make(map[string]string, len(specs))
	for _, sp := range specs {
		if sp.advance > 0 {
			e.clock.Advance(sp.advance)
		}
		body := fmt.Sprintf(`{"name":%q,"display_name":%q,"enterprise_project_id":%q}`, sp.name, sp.display, sp.ep)
		status, out := e.call(t, http.MethodPost, "/v2/{project}/notifications/topics", body)
		if status != http.StatusCreated {
			t.Fatalf("create %s: status = %d, body = %s", sp.name, status, out)
		}
		urn := decodeInto[createTopicResponse](t, out).TopicURN
		status, detRaw := e.call(t, http.MethodGet, "/v2/{project}/notifications/topics/"+urn, "")
		if status != http.StatusOK {
			t.Fatalf("details %s: status = %d, body = %s", sp.name, status, detRaw)
		}
		idsByName[sp.name] = decodeInto[listTopicDetailsResponse](t, detRaw).TopicID
	}

	listNames := func(query string) (int, []string) {
		t.Helper()
		path := "/v2/{project}/notifications/topics"
		if query != "" {
			path += "?" + query
		}
		status, raw := e.call(t, http.MethodGet, path, "")
		if status != http.StatusOK {
			t.Fatalf("list (%s): status = %d, body = %s", query, status, raw)
		}
		resp := decodeInto[listTopicsResponse](t, raw)
		names := make([]string, len(resp.Topics))
		for i, tp := range resp.Topics {
			names[i] = tp.Name
		}
		return resp.TopicCount, names
	}

	// Default order: newest first; same CreatedAt tie-breaks by Name ascending.
	wantAll := []string{"epsilon-topic", "delta-alerts", "gamma-alerts", "Beta-Events", "alpha-alerts"}
	count, got := listNames("")
	if count != len(wantAll) || strings.Join(got, ",") != strings.Join(wantAll, ",") {
		t.Fatalf("default list = (count=%d, %v), want (count=%d, %v)", count, got, len(wantAll), wantAll)
	}

	// Paging: topic_count is total matched BEFORE paging.
	count, got = listNames("offset=1&limit=2")
	if count != len(wantAll) || strings.Join(got, ",") != "delta-alerts,gamma-alerts" {
		t.Errorf("paged list = (count=%d, %v), want (count=%d, [delta-alerts gamma-alerts])", count, got, len(wantAll))
	}

	// Filter: enterprise_project_id.
	count, got = listNames("enterprise_project_id=" + epA)
	if count != 3 || strings.Join(got, ",") != "delta-alerts,gamma-alerts,alpha-alerts" {
		t.Errorf("filter epA = (count=%d, %v), want 3 [delta-alerts gamma-alerts alpha-alerts]", count, got)
	}
	count, got = listNames("enterprise_project_id=0")
	if count != 1 || strings.Join(got, ",") != "epsilon-topic" {
		t.Errorf("filter ep=0 = (count=%d, %v), want 1 [epsilon-topic]", count, got)
	}

	// Filter: exact name.
	count, got = listNames("name=gamma-alerts")
	if count != 1 || strings.Join(got, ",") != "gamma-alerts" {
		t.Errorf("filter name = (count=%d, %v), want 1 [gamma-alerts]", count, got)
	}

	// Filter: fuzzy_name (case-sensitive substring).
	count, got = listNames("fuzzy_name=Beta")
	if count != 1 || strings.Join(got, ",") != "Beta-Events" {
		t.Errorf("filter fuzzy_name=Beta = (count=%d, %v), want 1 [Beta-Events]", count, got)
	}
	count, got = listNames("fuzzy_name=beta")
	if count != 0 || len(got) != 0 {
		t.Errorf("filter fuzzy_name=beta (wrong case) = (count=%d, %v), want 0 []", count, got)
	}

	// Filter: topic_id (exact).
	count, got = listNames("topic_id=" + idsByName["Beta-Events"])
	if count != 1 || strings.Join(got, ",") != "Beta-Events" {
		t.Errorf("filter topic_id = (count=%d, %v), want 1 [Beta-Events]", count, got)
	}

	// Filter: fuzzy_display_name.
	count, got = listNames("fuzzy_display_name=Alerts")
	if count != 2 || strings.Join(got, ",") != "gamma-alerts,alpha-alerts" {
		t.Errorf("filter fuzzy_display_name=Alerts = (count=%d, %v), want 2 [gamma-alerts alpha-alerts]", count, got)
	}

	// Combined filter + paging.
	count, got = listNames("enterprise_project_id=" + epA + "&fuzzy_name=alerts&offset=1&limit=1")
	if count != 3 || strings.Join(got, ",") != "gamma-alerts" {
		t.Errorf("combined filter+paging = (count=%d, %v), want (count=3, [gamma-alerts])", count, got)
	}
}

func TestTrap01CreateTopicWithoutDisplayName(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	status, raw := e.call(t, http.MethodPost, "/v2/{project}/notifications/topics", `{"name":"tf-no-display"}`)
	if status != http.StatusCreated {
		t.Fatalf("create without display_name: status = %d, body = %s", status, raw)
	}
	urn := decodeInto[createTopicResponse](t, raw).TopicURN

	status, detRaw := e.call(t, http.MethodGet, "/v2/{project}/notifications/topics/"+urn, "")
	if status != http.StatusOK {
		t.Fatalf("details: status = %d, body = %s", status, detRaw)
	}
	det := decodeInto[listTopicDetailsResponse](t, detRaw)
	if det.DisplayName != "" || det.EnterpriseProjectID != "0" || det.PushPolicy != 0 {
		t.Errorf("details = %+v, want empty display_name, enterprise_project_id=0, push_policy=0", det)
	}
}

func TestTrap02DeleteTopicImmediate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	status, raw := e.call(t, http.MethodPost, "/v2/{project}/notifications/topics",
		`{"name":"tf-delete-me","display_name":"To Delete"}`)
	if status != http.StatusCreated {
		t.Fatalf("create: status = %d, body = %s", status, raw)
	}
	urn := decodeInto[createTopicResponse](t, raw).TopicURN

	// Attach tags directly on the topic record so we verify deleting the topic removes its tags too.
	tp, err := e.svc.topics(testTenant).Get(t.Context(), "tf-delete-me")
	if err != nil {
		t.Fatalf("store Get: %v", err)
	}
	tp.Tags = []Tag{{Key: "env", Value: "test"}, {Key: "owner", Value: "team"}}
	if err := e.svc.topics(testTenant).Put(t.Context(), tp.Name, tp); err != nil {
		t.Fatalf("store Put with tags: %v", err)
	}

	// Delete must return 200 (not 204) with request_id.
	e.expect(t, "topic_delete", http.MethodDelete, "/v2/{project}/notifications/topics/"+urn, "")

	// Immediate ListTopicDetails returns 404 SMN.0006.
	e.expect(t, "topic_error_0006", http.MethodGet, "/v2/{project}/notifications/topics/"+urn, "")

	// No topic (and therefore no tags on it) remains in the store.
	remaining, err := e.svc.topics(testTenant).List(t.Context(), nil)
	if err != nil {
		t.Fatalf("store List: %v", err)
	}
	if len(remaining) != 0 {
		t.Fatalf("leftover topics after DeleteTopic: %d", len(remaining))
	}
}

func TestTrap08ListTopicsPagingPastEnd(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	for _, name := range []string{"page-t1", "page-t2"} {
		status, out := e.call(t, http.MethodPost, "/v2/{project}/notifications/topics", fmt.Sprintf(`{"name":%q}`, name))
		if status != http.StatusCreated {
			t.Fatalf("create %s: status = %d, body = %s", name, status, out)
		}
	}

	// First request with no offset/limit returns all items.
	status, raw := e.call(t, http.MethodGet, "/v2/{project}/notifications/topics", "")
	if status != http.StatusOK {
		t.Fatalf("list without paging: status = %d, body = %s", status, raw)
	}
	first := decodeInto[listTopicsResponse](t, raw)
	if first.TopicCount != 2 || len(first.Topics) != 2 {
		t.Fatalf("first page = (count=%d, len=%d), want (2, 2)", first.TopicCount, len(first.Topics))
	}

	// Offset at or past the end returns 200 with topic_count=2 and an empty JSON array "topics":[] (never null or error).
	for _, q := range []string{"offset=2&limit=2", "offset=100&limit=10"} {
		status, raw := e.call(t, http.MethodGet, "/v2/{project}/notifications/topics?"+q, "")
		if status != http.StatusOK {
			t.Fatalf("list (%s): status = %d, body = %s", q, status, raw)
		}
		if !bytes.Contains(raw, []byte(`"topics":[]`)) {
			t.Errorf("list (%s): expected non-null empty array \"topics\":[], got %s", q, raw)
		}
		resp := decodeInto[listTopicsResponse](t, raw)
		if resp.TopicCount != 2 || len(resp.Topics) != 0 {
			t.Errorf("list (%s) = (count=%d, len=%d), want (2, 0)", q, resp.TopicCount, len(resp.Topics))
		}
	}
}

func TestTrap09UpdateTopicClearsDisplayName(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	status, raw := e.call(t, http.MethodPost, "/v2/{project}/notifications/topics",
		`{"name":"tf-clear-display","display_name":"Initial Name"}`)
	if status != http.StatusCreated {
		t.Fatalf("create: status = %d, body = %s", status, raw)
	}
	urn := decodeInto[createTopicResponse](t, raw).TopicURN

	// Terraform sends {} to clear display_name.
	e.expect(t, "topic_update", http.MethodPut, "/v2/{project}/notifications/topics/"+urn, `{}`)

	status, detRaw := e.call(t, http.MethodGet, "/v2/{project}/notifications/topics/"+urn, "")
	if status != http.StatusOK {
		t.Fatalf("details: status = %d, body = %s", status, detRaw)
	}
	if got := decodeInto[listTopicDetailsResponse](t, detRaw).DisplayName; got != "" {
		t.Errorf("display_name after PUT {} = %q, want empty string", got)
	}
}

func TestTopicQuota(t *testing.T) {
	t.Parallel()
	limit, extra := 3, 2

	// Verify both quota.Format + quota.Parse and quota.For produce the same limit.
	formatted := quota.Format(map[quota.Key]int{quota.SMNTopic: limit})
	parsed, err := quota.Parse(quota.Limits{}, formatted, nil)
	if err != nil {
		t.Fatalf("quota.Parse(%q): %v", formatted, err)
	}
	if parsed.Get(quota.SMNTopic) != limit || quota.For(map[quota.Key]int{quota.SMNTopic: limit}).Get(quota.SMNTopic) != limit {
		t.Fatalf("SMNTopic quota = %d, want %d", parsed.Get(quota.SMNTopic), limit)
	}

	e := newEnvQuotas(t, parsed)

	for i := range limit + extra {
		body := fmt.Sprintf(`{"name":"quota-topic-%d"}`, i)
		if i < limit {
			status, out := e.call(t, http.MethodPost, "/v2/{project}/notifications/topics", body)
			if status != http.StatusCreated {
				t.Fatalf("create %d (< limit %d): status = %d, body = %s", i, limit, status, out)
			}
		} else {
			e.expect(t, "topic_error_0004", http.MethodPost, "/v2/{project}/notifications/topics", body)
		}
	}

	// Idempotent create of an existing topic still succeeds (200) even at quota.
	status, out := e.call(t, http.MethodPost, "/v2/{project}/notifications/topics", `{"name":"quota-topic-0"}`)
	if status != http.StatusOK {
		t.Fatalf("idempotent create at quota: status = %d, body = %s", status, out)
	}

	// Deleting one topic frees a quota slot.
	e.expect(t, "topic_delete", http.MethodDelete, "/v2/{project}/notifications/topics/"+topicURN(testTenant, "quota-topic-0"), "")
	status, out = e.call(t, http.MethodPost, "/v2/{project}/notifications/topics", `{"name":"quota-topic-replacement"}`)
	if status != http.StatusCreated {
		t.Fatalf("create after delete: status = %d, body = %s", status, out)
	}
	e.expect(t, "topic_error_0004", http.MethodPost, "/v2/{project}/notifications/topics", `{"name":"quota-topic-over-again"}`)
}

func TestTopicCreateConcurrency(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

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
			status, body := e.call(t, http.MethodPost, "/v2/{project}/notifications/topics",
				fmt.Sprintf(`{"name":"race-topic","display_name":"worker-%d"}`, idx))
			var resp createTopicResponse
			_ = json.Unmarshal(body, &resp)
			results[idx] = result{status: status, urn: resp.TopicURN, body: string(body)}
		}(i)
	}
	close(start)
	wg.Wait()

	wantURN := topicURN(testTenant, "race-topic")
	var createdCount, idempotentCount int
	for _, r := range results {
		if r.urn != wantURN {
			t.Errorf("topic_urn = %q, want %q (body: %s)", r.urn, wantURN, r.body)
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

	stored, err := e.svc.topics(testTenant).List(t.Context(), nil)
	if err != nil {
		t.Fatalf("store List: %v", err)
	}
	if len(stored) != 1 {
		t.Fatalf("stored topics = %d, want 1", len(stored))
	}
}
