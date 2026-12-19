package rms

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/inventory"
	"github.com/victor-akande/weistack/internal/core/recorder"
)

// entity is Config's ResourceEntity (SDK rms/v1 model ResourceEntity),
// field for field.
type entity struct {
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
	State             string            `json:"state"`

	relations []recorder.Relation
}

func entityOf(id recorder.Identity, snap recorder.ResourceSnapshot, checksum, state string) entity {
	tags, props := snap.Tags, snap.Properties
	if tags == nil {
		tags = map[string]string{}
	}
	if props == nil {
		props = map[string]any{}
	}
	return entity{
		ID: id.ID, Name: snap.Name, Provider: id.Provider, Type: id.Type,
		RegionID: id.Region, ProjectID: id.ProjectID, ProjectName: snap.ProjectName,
		EpID: snap.EpID, EpName: snap.EpName, Checksum: checksum,
		Created: snap.Created, Updated: snap.Updated, ProvisioningState: snap.ProvisioningState,
		Tags: tags, Properties: props, State: state, relations: snap.Relations,
	}
}

// visible reports whether a live resource shows in the account: its own,
// and those no account owns (Q8: under any domain_id for reading).
func visible(res inventory.Resource, domain string) bool {
	return res.AccountID == domain || res.AccountID == ""
}

// live is the account's resources from the live inventory, in the
// inventory's order.
func (s *Service) live(r *http.Request, domain string) ([]entity, error) {
	if err := s.bound(); err != nil {
		return nil, err
	}
	snap, err := s.inv.Collect(r.Context())
	if err != nil {
		return nil, apierr.Internal(err)
	}
	out := make([]entity, 0, len(snap.Resources))
	for _, res := range snap.Resources {
		if !visible(res, domain) {
			continue
		}
		rs := s.rec.Snapshot(res)
		sum, err := s.rec.Checksum(rs, recorder.StateNormal)
		if err != nil {
			return nil, apierr.Internal(err)
		}
		id := recorder.Identity{Provider: res.Type.Provider, Type: res.Type.Name, Region: res.RegionID, ProjectID: res.ProjectID, ID: res.ID}
		out = append(out, entityOf(id, rs, sum, recorder.StateNormal))
	}
	return out, nil
}

// tracked is the account's recorded resources, sorted by type, region,
// project and ID; deleted ones only when withDeleted.
func (s *Service) tracked(r *http.Request, domain string, withDeleted bool) ([]entity, error) {
	if err := s.bound(); err != nil {
		return nil, err
	}
	states, err := s.rec.State(r.Context(), domain)
	if err != nil {
		return nil, apierr.Internal(err)
	}
	out := make([]entity, 0, len(states))
	for _, st := range states {
		if st.State == recorder.StateDeleted && !withDeleted {
			continue
		}
		out = append(out, entityOf(st.Identity, st.Resource, st.Checksum, st.State))
	}
	slices.SortFunc(out, func(a, b entity) int {
		return cmp.Or(cmp.Compare(a.Provider, b.Provider), cmp.Compare(a.Type, b.Type),
			cmp.Compare(a.RegionID, b.RegionID), cmp.Compare(a.ProjectID, b.ProjectID), cmp.Compare(a.ID, b.ID))
	})
	return out, nil
}

// resourceDeleted reads tracked-resources' resource_deleted, false by
// default.
func resourceDeleted(q url.Values) (bool, error) {
	switch strings.ToLower(q.Get("resource_deleted")) {
	case "", "false":
		return false, nil
	case "true":
		return true, nil
	}
	return false, errInvalidParameter
}

func selectEntities(all []entity, f filter) []entity {
	return slices.DeleteFunc(all, func(e entity) bool { return !f.match(e) })
}

type listResponse struct {
	Resources []entity `json:"resources"`
	PageInfo  pageInfo `json:"page_info"`
}

func writeList(w http.ResponseWriter, q url.Values, all []entity, def int) error {
	items, info, err := page(all, q, def, maxLimit)
	if err != nil {
		return err
	}
	return writeJSON(w, listResponse{Resources: items, PageInfo: info})
}

// handleListAll is GET all-resources (rms_04_0104).
func (s *Service) handleListAll(w http.ResponseWriter, r *http.Request, domain string) error {
	q := r.URL.Query()
	f, err := parseFilter(q, true)
	if err != nil {
		return err
	}
	all, err := s.live(r, domain)
	if err != nil {
		return err
	}
	return writeList(w, q, selectEntities(all, f), defaultLimit)
}

// handleListTracked is GET tracked-resources (rms_04_0109).
func (s *Service) handleListTracked(w http.ResponseWriter, r *http.Request, domain string) error {
	q := r.URL.Query()
	f, err := parseFilter(q, true)
	if err != nil {
		return err
	}
	deleted, err := resourceDeleted(q)
	if err != nil {
		return err
	}
	all, err := s.tracked(r, domain, deleted)
	if err != nil {
		return err
	}
	return writeList(w, q, selectEntities(all, f), defaultLimit)
}

// handleShowAll is GET all-resources/{resource_id} (rms_04_0105): the
// first resource with the ID in the inventory's order (A9).
func (s *Service) handleShowAll(w http.ResponseWriter, r *http.Request, domain string) error {
	all, err := s.live(r, domain)
	if err != nil {
		return err
	}
	return writeFirst(w, all, chi.URLParam(r, "resource_id"))
}

// handleShowTracked is GET tracked-resources/{resource_id} (rms_04_0113),
// a deleted resource included.
func (s *Service) handleShowTracked(w http.ResponseWriter, r *http.Request, domain string) error {
	all, err := s.tracked(r, domain, true)
	if err != nil {
		return err
	}
	return writeFirst(w, all, chi.URLParam(r, "resource_id"))
}

func writeFirst(w http.ResponseWriter, all []entity, id string) error {
	if len(id) > maxIDLen {
		return errIDTooLong
	}
	i := slices.IndexFunc(all, func(e entity) bool { return e.ID == id })
	if i < 0 {
		return errNotFound()
	}
	return writeJSON(w, all[i])
}

// pathType reads {provider} and {type} (rms_04_0101, 0103): an unknown
// provider is RMS.00010003, an unknown type of a known one RMS.00010002.
func pathType(r *http.Request) (inventory.Type, error) {
	p, t := chi.URLParam(r, "provider"), chi.URLParam(r, "type")
	if len(p) > maxProviderLen || !knownProvider(p) {
		return inventory.Type{}, errInvalidService
	}
	typ, ok := inventory.ParseType(p + "." + t)
	if len(t) > maxTypeNameLen || !ok {
		return inventory.Type{}, errInvalidType
	}
	return typ, nil
}

// handleListType is GET provider/{provider}/type/{type}/resources
// (rms_04_0101): limit defaults to 200 there.
func (s *Service) handleListType(w http.ResponseWriter, r *http.Request, domain string) error {
	typ, err := pathType(r)
	if err != nil {
		return err
	}
	q := r.URL.Query()
	f := filter{types: map[string]bool{typ.String(): true}}
	if f.regions, err = valueSet(q["region_id"], true, 1, errRegionCount, shortID(errRegionTooLong)); err != nil {
		return err
	}
	if f.eps, err = valueSet(q["ep_id"], true, 1, errEPCount, shortID(errInvalidParameter)); err != nil {
		return err
	}
	if f.tags, err = parseTagMap(q); err != nil {
		return err
	}
	all, err := s.live(r, domain)
	if err != nil {
		return err
	}
	return writeList(w, q, selectEntities(all, f), defaultFullLimit)
}

// handleShowType is GET provider/{provider}/type/{type}/resources/{resource_id}
// (rms_04_0103).
func (s *Service) handleShowType(w http.ResponseWriter, r *http.Request, domain string) error {
	typ, err := pathType(r)
	if err != nil {
		return err
	}
	all, err := s.live(r, domain)
	if err != nil {
		return err
	}
	return writeFirst(w, selectEntities(all, filter{types: map[string]bool{typ.String(): true}}), chi.URLParam(r, "resource_id"))
}

// handleCountAll is GET all-resources/count (rms_04_0107).
func (s *Service) handleCountAll(w http.ResponseWriter, r *http.Request, domain string) error {
	f, err := parseFilter(r.URL.Query(), false)
	if err != nil {
		return err
	}
	all, err := s.live(r, domain)
	if err != nil {
		return err
	}
	return writeJSON(w, countResponse{TotalCount: len(selectEntities(all, f))})
}

// handleCountTracked is GET tracked-resources/count (rms_04_0110).
func (s *Service) handleCountTracked(w http.ResponseWriter, r *http.Request, domain string) error {
	q := r.URL.Query()
	f, err := parseFilter(q, false)
	if err != nil {
		return err
	}
	deleted, err := resourceDeleted(q)
	if err != nil {
		return err
	}
	all, err := s.tracked(r, domain, deleted)
	if err != nil {
		return err
	}
	return writeJSON(w, countResponse{TotalCount: len(selectEntities(all, f))})
}

type countResponse struct {
	TotalCount int `json:"total_count"`
}

// summary is ResourceSummaryResponseItem.
type summary struct {
	Provider string        `json:"provider"`
	Types    []summaryType `json:"types"`
}

type summaryType struct {
	Type    string          `json:"type"`
	Regions []summaryRegion `json:"regions"`
}

type summaryRegion struct {
	RegionID string `json:"region_id"`
	Count    int64  `json:"count"`
}

// summarize counts resources by provider, type and region, each sorted.
func summarize(all []entity) []summary {
	counts := map[[3]string]int64{}
	for _, e := range all {
		counts[[3]string{e.Provider, e.Type, e.RegionID}]++
	}
	keys := make([][3]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b [3]string) int {
		return cmp.Or(cmp.Compare(a[0], b[0]), cmp.Compare(a[1], b[1]), cmp.Compare(a[2], b[2]))
	})
	out := []summary{}
	for _, k := range keys {
		if len(out) == 0 || out[len(out)-1].Provider != k[0] {
			out = append(out, summary{Provider: k[0]})
		}
		p := &out[len(out)-1]
		if len(p.Types) == 0 || p.Types[len(p.Types)-1].Type != k[1] {
			p.Types = append(p.Types, summaryType{Type: k[1]})
		}
		t := &p.Types[len(p.Types)-1]
		t.Regions = append(t.Regions, summaryRegion{RegionID: k[2], Count: counts[k]})
	}
	return out
}

func summaryFilter(q url.Values) (filter, error) {
	if q.Get("id") != "" {
		q = cloneWithout(q, "id") // summary has no id parameter
	}
	return parseFilter(q, false)
}

func cloneWithout(q url.Values, key string) url.Values {
	c := make(url.Values, len(q))
	for k, v := range q {
		if k != key {
			c[k] = v
		}
	}
	return c
}

// handleSummaryAll is GET all-resources/summary (rms_04_0108).
func (s *Service) handleSummaryAll(w http.ResponseWriter, r *http.Request, domain string) error {
	f, err := summaryFilter(r.URL.Query())
	if err != nil {
		return err
	}
	all, err := s.live(r, domain)
	if err != nil {
		return err
	}
	return writeJSON(w, summarize(selectEntities(all, f)))
}

// handleSummaryTracked is GET tracked-resources/summary (rms_04_0112).
func (s *Service) handleSummaryTracked(w http.ResponseWriter, r *http.Request, domain string) error {
	q := r.URL.Query()
	f, err := summaryFilter(q)
	if err != nil {
		return err
	}
	deleted, err := resourceDeleted(q)
	if err != nil {
		return err
	}
	all, err := s.tracked(r, domain, deleted)
	if err != nil {
		return err
	}
	return writeJSON(w, summarize(selectEntities(all, f)))
}

// tagEntity is TagEntity: a key and its values, sorted.
type tagEntity struct {
	Key   string   `json:"key"`
	Value []string `json:"value"`
}

type tagsResponse struct {
	Tags     []tagEntity `json:"tags"`
	PageInfo pageInfo    `json:"page_info"`
}

func writeTags(w http.ResponseWriter, q url.Values, all []entity) error {
	key := q.Get("key")
	if len(key) > maxTagKeyLen {
		return errTagKeyTooLong
	}
	values := map[string]map[string]bool{}
	for _, e := range all {
		for k, v := range e.Tags {
			if key != "" && k != key {
				continue
			}
			if values[k] == nil {
				values[k] = map[string]bool{}
			}
			values[k][v] = true
		}
	}
	tags := make([]tagEntity, 0, len(values))
	for k, vs := range values {
		t := tagEntity{Key: k, Value: make([]string, 0, len(vs))}
		for v := range vs {
			t.Value = append(t.Value, v)
		}
		slices.Sort(t.Value)
		tags = append(tags, t)
	}
	slices.SortFunc(tags, func(a, b tagEntity) int { return cmp.Compare(a.Key, b.Key) })
	items, info, err := page(tags, q, defaultLimit, maxLimit)
	if err != nil {
		return err
	}
	return writeJSON(w, tagsResponse{Tags: items, PageInfo: info})
}

// handleTagsAll is GET all-resources/tags (rms_04_0106).
func (s *Service) handleTagsAll(w http.ResponseWriter, r *http.Request, domain string) error {
	all, err := s.live(r, domain)
	if err != nil {
		return err
	}
	return writeTags(w, r.URL.Query(), all)
}

// handleTagsTracked is GET tracked-resources/tags (rms_04_0111).
func (s *Service) handleTagsTracked(w http.ResponseWriter, r *http.Request, domain string) error {
	q := r.URL.Query()
	deleted, err := resourceDeleted(q)
	if err != nil {
		return err
	}
	all, err := s.tracked(r, domain, deleted)
	if err != nil {
		return err
	}
	return writeTags(w, q, all)
}
