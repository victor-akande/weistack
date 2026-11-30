package cts

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/victor-akande/weistack/internal/core/actions"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/store"
)

// ListOperations, ListUserResources and ListTraceResources: what the
// console's trace filters offer.

// operationView mirrors the SDK model ListOperation.
type operationView struct {
	ServiceType   string   `json:"service_type"`
	ResourceType  string   `json:"resource_type"`
	OperationList []string `json:"operation_list"`
}

// eipResources are the resource types of EIP's traces. EIP's routes are
// served under VPC's authz name (their URNs and classic grants are
// VPC's), so the catalogue files their traces under "vpc"; these
// resource types, which VPC's own traces never use, say they are EIP's.
var eipResources = map[string]bool{"eip": true, "publicip": true, "bandwidth": true}

// serviceTypeOf is the CTS service_type of a catalogue entry.
func serviceTypeOf(t actions.Trace) string {
	st := audit.ServiceType(t.Service)
	if st == "VPC" && eipResources[t.Resource] {
		return audit.ServiceType("eip")
	}
	return st
}

// operations returns the trace catalogue as CTS's operation lists, by
// service type then resource type, each list's names sorted and unique.
func operations() []operationView {
	type key struct{ service, resource string }
	names := map[key][]string{}
	for _, t := range actions.Traces() {
		k := key{serviceTypeOf(t), t.Resource}
		if !slices.Contains(names[k], t.Name) {
			names[k] = append(names[k], t.Name)
		}
	}
	out := make([]operationView, 0, len(names))
	for k, list := range names {
		slices.Sort(list)
		out = append(out, operationView{ServiceType: k.service, ResourceType: k.resource, OperationList: list})
	}
	slices.SortFunc(out, func(a, b operationView) int {
		if c := strings.Compare(a.ServiceType, b.ServiceType); c != 0 {
			return c
		}
		return strings.Compare(a.ResourceType, b.ResourceType)
	})
	return out
}

// handleListOperations is GET /v3/{project_id}/operations: the trace
// names CTS records, from WeiStack's trace catalogue, filtered by
// service_type and resource_type (which needs service_type).
func (s *Service) handleListOperations(w http.ResponseWriter, r *http.Request, _ tenant) error {
	q := r.URL.Query()
	service, resource := q.Get("service_type"), q.Get("resource_type")
	if resource != "" && service == "" {
		return invalid("resource_type needs service_type")
	}
	all := operations()
	out := make([]operationView, 0, len(all))
	for _, o := range all {
		if (service == "" || o.ServiceType == service) && (resource == "" || o.ResourceType == resource) {
			out = append(out, o)
		}
	}
	return httpx.WriteJSON(w, http.StatusOK, struct {
		Operations []operationView `json:"operations"`
	}{out})
}

// userResourceWindow is how far back ListUserResources looks: 30 days,
// though the trace list reaches 7.
const userResourceWindow = 30 * 24 * time.Hour

type userResource struct {
	Name string `json:"name"`
}

// handleListUserResources is GET /v3/{project_id}/user-resources: the
// names of the users whose operations the trace list shows from the last
// 30 days, sorted.
func (s *Service) handleListUserResources(w http.ResponseWriter, r *http.Request, t tenant) error {
	ctx := r.Context()
	names, err := s.userNames(ctx, t)
	if err != nil {
		return err
	}
	out := make([]userResource, 0, len(names))
	for _, n := range names {
		out = append(out, userResource{Name: n})
	}
	return httpx.WriteJSON(w, http.StatusOK, struct {
		Users []userResource `json:"users"`
	}{out})
}

func (s *Service) userNames(ctx context.Context, t tenant) ([]string, error) {
	sc, err := s.scopeOf(ctx, t)
	if err != nil {
		return nil, readFailed(err)
	}
	seen := map[string]bool{}
	f := audit.Filter{Kinds: []string{audit.KindAPI}, Since: s.now().Add(-userResourceWindow)}
	// keep collects the names and keeps no event, so the whole window is
	// read whatever the limit.
	if _, _, err := s.trail.Select(ctx, f, func(e *audit.Event) bool {
		if sc.shows(e) {
			if n := userName(e); n != "" {
				seen[n] = true
			}
		}
		return false
	}); err != nil {
		return nil, readFailed(err)
	}
	names := make([]string, 0, len(seen))
	for n := range seen {
		names = append(names, n)
	}
	slices.Sort(names)
	return names, nil
}

// traceResourceView mirrors the SDK model TraceResource.
type traceResourceView struct {
	ServiceType string   `json:"service_type"`
	Resource    []string `json:"resource"`
}

// handleListTraceResources is GET /v3/{domain_id}/resources: CTS's own
// resource types, as Huawei's example answers.
func (s *Service) handleListTraceResources(w http.ResponseWriter, _ *http.Request, _ tenant) error {
	return httpx.WriteJSON(w, http.StatusOK, struct {
		Resources []traceResourceView `json:"resources"`
	}{[]traceResourceView{{ServiceType: "CTS", Resource: []string{"trace", "notification", "tracker"}}}})
}

// ReportResources implements inventory.Reporter: trackers (the system
// tracker once it is in the store, which the first use of the project's
// trackers does) and key event notifications. The configuration is a
// setting, not a resource.
func (s *Service) ReportResources(ctx context.Context, emit func(inventory.Resource) error) error {
	err := inventory.Each(ctx, s.store, kindTracker, func(_ store.Scope, k tracker) error {
		return emit(inventory.Resource{
			Type: inventory.CTSTrackers, ID: k.ID, Name: k.Name, AccountID: k.DomainID,
			RegionID: k.Region, ProjectID: k.ProjectID, Created: k.Created, State: inventory.Succeeded,
			Tags: tagMap(k.Tags),
		})
	})
	if err != nil {
		return err
	}
	return inventory.Each(ctx, s.store, kindNotification, func(_ store.Scope, n notification) error {
		return emit(inventory.Resource{
			Type: inventory.CTSNotifications, ID: n.ID, Name: n.Name, AccountID: n.DomainID,
			RegionID: n.Region, ProjectID: n.ProjectID, Created: n.Created, State: inventory.Succeeded,
		})
	})
}

func tagMap(tags []tag) map[string]string {
	if len(tags) == 0 {
		return nil
	}
	m := make(map[string]string, len(tags))
	for _, t := range tags {
		m[t.Key] = t.Value
	}
	return m
}
