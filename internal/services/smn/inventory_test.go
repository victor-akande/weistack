package smn

import (
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/store"
)

func TestInventoryReportResources(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	const (
		customEP        = "11111111-2222-3333-4444-555555555555"
		otherProject    = "fedcba9876543210fedcba9876543210"
		policySecret    = `{"Version":"2016-09-07","Id":"private-policy-never-reported"}`
		introSecret     = "private-introduction-never-reported"
		displaySecret   = "private-display-name-never-reported"
		templateName    = "template-never-reported"
		templateContent = "template-content-never-reported-{name}"
	)

	// Topic 1 in testProject with custom EP, updated timestamp, tags, and attributes.
	created1 := e.clock.Now()
	status, raw := e.call(t, http.MethodPost, "/v2/{project}/notifications/topics",
		fmt.Sprintf(`{"name":"alerts-topic","display_name":%q,"enterprise_project_id":%q}`, displaySecret, customEP))
	if status != http.StatusCreated {
		t.Fatalf("create alerts-topic: %d %s", status, raw)
	}
	urn1 := decodeInto[createTopicResponse](t, raw).TopicURN

	e.clock.Advance(7 * time.Second)
	updated1 := e.clock.Now()
	status, raw = e.call(t, http.MethodPut, "/v2/{project}/notifications/topics/"+urn1,
		fmt.Sprintf(`{"display_name":%q}`, displaySecret))
	if status != http.StatusOK {
		t.Fatalf("update alerts-topic: %d %s", status, raw)
	}

	// Populate tags, access_policy, and introduction directly on the stored topic record.
	tp1, err := e.svc.topics(testTenant).Get(t.Context(), "alerts-topic")
	if err != nil {
		t.Fatalf("store Get alerts-topic: %v", err)
	}
	tp1.Tags = []Tag{{Key: "tier", Value: "prod"}, {Key: "team", Value: "platform"}}
	tp1.AccessPolicy = policySecret
	tp1.Introduction = introSecret
	if err := e.svc.topics(testTenant).Put(t.Context(), tp1.Name, tp1); err != nil {
		t.Fatalf("store Put alerts-topic: %v", err)
	}

	// Topic 2 in testProject with default EP and no tags.
	e.clock.Advance(4 * time.Second)
	created2 := e.clock.Now()
	status, raw = e.call(t, http.MethodPost, "/v2/{project}/notifications/topics", `{"name":"plain-topic"}`)
	if status != http.StatusCreated {
		t.Fatalf("create plain-topic: %d %s", status, raw)
	}
	tp2, err := e.svc.topics(testTenant).Get(t.Context(), "plain-topic")
	if err != nil {
		t.Fatalf("store Get plain-topic: %v", err)
	}

	// Topic 3 in a second project.
	e.clock.Advance(5 * time.Second)
	created3 := e.clock.Now()
	status, raw = e.call(t, http.MethodPost, "/v2/"+otherProject+"/notifications/topics", `{"name":"other-project-topic"}`)
	if status != http.StatusCreated {
		t.Fatalf("create other-project-topic: %d %s", status, raw)
	}
	otherTenant := Tenant{Region: testRegion, ProjectID: otherProject}
	tp3, err := e.svc.topics(otherTenant).Get(t.Context(), "other-project-topic")
	if err != nil {
		t.Fatalf("store Get other-project-topic: %v", err)
	}

	// Also store a message template to confirm templates are never reported by inventory.
	tmpl := Template{
		ID:        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Name:      templateName,
		Protocol:  "default",
		Content:   templateContent,
		TagNames:  []string{"name"},
		CreatedAt: e.clock.Now().UTC().UnixMilli(),
		UpdatedAt: e.clock.Now().UTC().UnixMilli(),
	}
	if err := e.svc.templates(testTenant).Create(t.Context(), tmpl.ID, tmpl); err != nil {
		t.Fatalf("store Create template: %v", err)
	}

	snap, err := inventory.New(inventory.Options{Reporters: []inventory.Reporter{e.svc}}).Collect(t.Context())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}

	got := make(map[string]inventory.Resource, len(snap.Resources))
	for _, r := range snap.Resources {
		got[r.Type.String()+"/"+r.ProjectID+"/"+r.ID] = r
	}
	at := func(project, id string) inventory.Resource {
		t.Helper()
		r, ok := got[inventory.SMNTopics.String()+"/"+project+"/"+id]
		if !ok {
			t.Fatalf("%s %s in %s is not reported; got %+v", inventory.SMNTopics, id, project, snap.Resources)
		}
		return r
	}

	wantTags := map[string]string{"tier": "prod", "team": "platform"}
	if r := at(testProject, tp1.ID); r.ID != tp1.ID || r.Name != "alerts-topic" ||
		r.RegionID != testRegion || r.ProjectID != testProject || r.AccountID != "" ||
		r.EnterpriseProjectID != customEP ||
		!r.Created.Equal(created1) || !r.Updated.Equal(updated1) ||
		r.State != inventory.Succeeded || !reflect.DeepEqual(r.Tags, wantTags) || len(r.Relations) != 0 {
		t.Errorf("alerts-topic = %+v", r)
	}

	if r := at(testProject, tp2.ID); r.ID != tp2.ID || r.Name != "plain-topic" ||
		r.RegionID != testRegion || r.ProjectID != testProject || r.AccountID != "" ||
		r.EnterpriseProjectID != inventory.DefaultEnterpriseProject ||
		!r.Created.Equal(created2) || !r.Updated.Equal(created2) ||
		r.State != inventory.Succeeded || len(r.Tags) != 0 || len(r.Relations) != 0 {
		t.Errorf("plain-topic = %+v", r)
	}

	if r := at(otherProject, tp3.ID); r.ID != tp3.ID || r.Name != "other-project-topic" ||
		r.RegionID != testRegion || r.ProjectID != otherProject || r.AccountID != "" ||
		r.EnterpriseProjectID != inventory.DefaultEnterpriseProject ||
		!r.Created.Equal(created3) || !r.Updated.Equal(created3) ||
		r.State != inventory.Succeeded || len(r.Tags) != 0 || len(r.Relations) != 0 {
		t.Errorf("other-project-topic = %+v", r)
	}

	count := make(map[inventory.Type]int)
	for _, r := range snap.Resources {
		count[r.Type]++
	}
	want := map[inventory.Type]int{
		inventory.SMNTopics: 3,
	}
	if !reflect.DeepEqual(count, want) {
		t.Errorf("reported %v, want %v", count, want)
	}

	// Verify attributes (access_policy, introduction), display_name, and templates never leak into inventory.
	dump := fmt.Sprintf("%+v", snap)
	for _, tc := range []struct {
		label string
		text  string
	}{
		{"access_policy", policySecret},
		{"introduction", introSecret},
		{"display_name", displaySecret},
		{"template ID", tmpl.ID},
		{"template name", templateName},
		{"template content", templateContent},
	} {
		if strings.Contains(dump, tc.text) {
			t.Errorf("inventory snapshot leaked %s", tc.label)
		}
	}
}

func TestInventoryResourceOfZeroTimesAndEmptyTags(t *testing.T) {
	t.Parallel()
	sc := store.Scope{Region: testRegion, ProjectID: testProject, Kind: kindTopic}
	res := resourceOf(sc, Topic{
		ID:                  "0123456789abcdef0123456789abcdef",
		Name:                "zero-topic",
		EnterpriseProjectID: "0",
		AccessPolicy:        `{"Version":"2016-09-07"}`,
		Introduction:        "hidden",
	})
	if res.Type != inventory.SMNTopics || res.State != inventory.Succeeded {
		t.Errorf("type/state = (%v, %v), want (%v, %v)", res.Type, res.State, inventory.SMNTopics, inventory.Succeeded)
	}
	if !res.Created.IsZero() || !res.Updated.IsZero() {
		t.Errorf("zero timestamps = (%v, %v), want zero", res.Created, res.Updated)
	}
	if res.Tags != nil {
		t.Errorf("empty tags = %v, want nil", res.Tags)
	}
}
