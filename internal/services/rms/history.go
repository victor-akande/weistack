package rms

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/recorder"
)

// requireRecorded refuses history and relations in an account that has
// never had a resource recorder (A7, Q3 a).
func (s *Service) requireRecorded(r *http.Request, domain string) error {
	if err := s.bound(); err != nil {
		return err
	}
	ok, err := s.rec.Recorded(r.Context(), domain)
	if err != nil {
		return apierr.Internal(err)
	}
	if !ok {
		return errNotEnabled(http.StatusBadRequest)
	}
	return nil
}

type relationsResponse struct {
	Relations []recorder.Relation `json:"relations"`
	PageInfo  pageInfo            `json:"page_info"`
}

// relationsOf is the relationships of resource id among the entities:
// "out" those from it, "in" those to it.
func relationsOf(all []entity, id, direction string) []recorder.Relation {
	out := []recorder.Relation{}
	for _, e := range all {
		for _, rel := range e.relations {
			if direction == "out" && rel.FromResourceID == id || direction == "in" && rel.ToResourceID == id {
				out = append(out, rel)
			}
		}
	}
	return recorder.SortRelations(out)
}

func (s *Service) writeRelations(w http.ResponseWriter, r *http.Request, domain string, source func() ([]entity, error)) error {
	q := r.URL.Query()
	direction := q.Get("direction")
	if direction != "in" && direction != "out" {
		return errInvalidParameter
	}
	id := chi.URLParam(r, "resource_id")
	if len(id) > maxIDLen {
		return errIDTooLong
	}
	if err := s.requireRecorded(r, domain); err != nil {
		return err
	}
	all, err := source()
	if err != nil {
		return err
	}
	items, info, err := page(relationsOf(all, id, direction), q, maxRelationLimit, maxRelationLimit)
	if err != nil {
		return err
	}
	return writeJSON(w, relationsResponse{Relations: items, PageInfo: info})
}

// handleRelationsRecorded is GET resources/{resource_id}/relations
// (rms_04_0301): the relationships the recorder recorded.
func (s *Service) handleRelationsRecorded(w http.ResponseWriter, r *http.Request, domain string) error {
	return s.writeRelations(w, r, domain, func() ([]entity, error) { return s.tracked(r, domain, false) })
}

// handleRelationsLive is GET all-resources/{resource_id}/relations
// (rms_04_0302): the live relationships, which also need a recorder.
func (s *Service) handleRelationsLive(w http.ResponseWriter, r *http.Request, domain string) error {
	return s.writeRelations(w, r, domain, func() ([]entity, error) { return s.live(r, domain) })
}

// historyItem is HistoryItem; resource is BaseResourceEntity, which has
// no state.
type historyItem struct {
	DomainID     string              `json:"domain_id"`
	ResourceID   string              `json:"resource_id"`
	ResourceType string              `json:"resource_type"`
	CaptureTime  string              `json:"capture_time"`
	Status       string              `json:"status"`
	Relations    []recorder.Relation `json:"relations"`
	Resource     baseEntity          `json:"resource"`
}

type baseEntity struct {
	ID                string            `json:"id"`
	Name              string            `json:"name"`
	Provider          string            `json:"provider"`
	Type              string            `json:"type"`
	RegionID          string            `json:"region_id"`
	ProjectID         string            `json:"project_id"`
	ProjectName       string            `json:"project_name"`
	EpID              string            `json:"ep_id"`
	EpName            string            `json:"ep_name"`
	Checksum          string            `json:"checksum"`
	Created           string            `json:"created"`
	Updated           string            `json:"updated"`
	ProvisioningState string            `json:"provisioning_state"`
	Tags              map[string]string `json:"tags"`
	Properties        map[string]any    `json:"properties"`
}

type historyResponse struct {
	Items    []historyItem `json:"items"`
	PageInfo pageInfo      `json:"page_info"`
}

// captureTime is the documented form of capture_time, to the millisecond.
func captureTime(ms int64) string {
	return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z")
}

func historyItemOf(domain string, h recorder.HistoryItem) historyItem {
	e := entityOf(h.Identity, h.Resource, h.Checksum, "")
	rels := h.Resource.Relations
	if rels == nil {
		rels = []recorder.Relation{}
	}
	return historyItem{
		DomainID: domain, ResourceID: h.ID, ResourceType: h.ResourceType(),
		CaptureTime: captureTime(h.CaptureTime), Status: "ResourceChanged." + h.ChangeType,
		Relations: rels,
		Resource: baseEntity{
			ID: e.ID, Name: e.Name, Provider: e.Provider, Type: e.Type, RegionID: e.RegionID,
			ProjectID: e.ProjectID, ProjectName: e.ProjectName, EpID: e.EpID, EpName: e.EpName,
			Checksum: e.Checksum, Created: e.Created, Updated: e.Updated,
			ProvisioningState: e.ProvisioningState, Tags: e.Tags, Properties: e.Properties,
		},
	}
}

func parseMillis(q url.Values, name string) (int64, bool, error) {
	raw := q.Get(name)
	if raw == "" {
		return 0, false, nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		return 0, false, errInvalidParameter
	}
	return n, true, nil
}

// handleHistory is GET resources/{resource_id}/history (rms_04_0401):
// earlier_time and later_time in milliseconds, chronological_order
// Forward or Reverse (the default).
func (s *Service) handleHistory(w http.ResponseWriter, r *http.Request, domain string) error {
	q := r.URL.Query()
	id := chi.URLParam(r, "resource_id")
	if len(id) > maxIDLen {
		return errIDTooLong
	}
	earlier, hasEarlier, err := parseMillis(q, "earlier_time")
	if err != nil {
		return err
	}
	later, hasLater, err := parseMillis(q, "later_time")
	if err != nil {
		return err
	}
	var forward bool
	switch strings.ToLower(q.Get("chronological_order")) {
	case "", "reverse":
	case "forward":
		forward = true
	default:
		return errInvalidParameter
	}
	if err := s.requireRecorded(r, domain); err != nil {
		return err
	}
	all, err := s.rec.History(r.Context(), domain)
	if err != nil {
		return apierr.Internal(err)
	}
	all = slices.DeleteFunc(all, func(h recorder.HistoryItem) bool {
		return h.ID != id || hasEarlier && h.CaptureTime < earlier || hasLater && h.CaptureTime > later
	})
	if !forward {
		slices.Reverse(all)
	}
	items := make([]historyItem, 0, len(all))
	for _, h := range all {
		items = append(items, historyItemOf(domain, h))
	}
	out, info, err := page(items, q, defaultFullLimit, maxLimit)
	if err != nil {
		return err
	}
	return writeJSON(w, historyResponse{Items: out, PageInfo: info})
}
