package rms

import (
	"encoding/base64"
	"net/url"
	"strconv"
	"strings"

	"github.com/victor-akande/weistack/internal/core/inventory"
)

// Limits from the API reference.
const (
	maxDomainLen     = 36
	maxIDLen         = 512
	maxNameLen       = 256
	maxTypeLen       = 40
	maxProviderLen   = 20
	maxTypeNameLen   = 32
	maxShortIDLen    = 36 // a region, enterprise project or project ID
	maxTypes         = 100
	maxRegions       = 10
	maxEPs           = 10
	maxProjects      = 10
	maxTags          = 5
	maxTagKeyLen     = 128
	maxTagValueLen   = 255
	minMarkerLen     = 4
	maxMarkerLen     = 400
	maxLimit         = 200
	maxRelationLimit = 1000
	maxOffset        = 1000
	defaultLimit     = 100
	defaultFullLimit = 200
)

// filter selects resources by the query parameters every list, count and
// summary operation shares. A zero field selects everything.
type filter struct {
	types    map[string]bool // "provider.type"
	regions  map[string]bool
	eps      map[string]bool
	projects map[string]bool
	id       string
	name     string
	tags     []tagMatch
}

type tagMatch struct {
	key, value string
	hasValue   bool
}

func (f filter) match(e entity) bool {
	switch {
	case len(f.types) > 0 && !f.types[e.Provider+"."+e.Type]:
		return false
	case len(f.regions) > 0 && !f.regions[e.RegionID]:
		return false
	case len(f.eps) > 0 && !f.eps[e.EpID]:
		return false
	case len(f.projects) > 0 && !f.projects[e.ProjectID]:
		return false
	case f.id != "" && e.ID != f.id:
		return false
	case f.name != "" && e.Name != f.name:
		return false
	}
	for _, t := range f.tags {
		v, ok := e.Tags[t.key]
		if !ok || t.hasValue && v != t.value {
			return false
		}
	}
	return true
}

// parseFilter reads id, name, type, region_id, ep_id, project_id and
// tags. single says that type, region_id and ep_id take one value (the
// list operations) rather than an array (count and summary).
func parseFilter(q url.Values, single bool) (filter, error) {
	var f filter
	if id := q.Get("id"); id != "" {
		if len(id) > maxIDLen {
			return f, errIDTooLong
		}
		f.id = id
	}
	if name := q.Get("name"); name != "" {
		if len(name) > maxNameLen {
			return f, errNameTooLong
		}
		f.name = name
	}
	var err error
	if f.types, err = valueSet(q["type"], single, maxTypes, errTypeCount, func(t string) error {
		if len(t) > maxTypeLen {
			return errTypeTooLong
		}
		if _, ok := inventory.ParseType(t); !ok {
			return errInvalidType
		}
		return nil
	}); err != nil {
		return f, err
	}
	if f.regions, err = valueSet(q["region_id"], single, maxRegions, errRegionCount, shortID(errRegionTooLong)); err != nil {
		return f, err
	}
	if f.eps, err = valueSet(q["ep_id"], single, maxEPs, errEPCount, shortID(errInvalidParameter)); err != nil {
		return f, err
	}
	if f.projects, err = valueSet(q["project_id"], false, maxProjects, errProjectCount, shortID(errProjectTooLong)); err != nil {
		return f, err
	}
	f.tags, err = parseTags(q["tags"])
	return f, err
}

// shortID checks a region, enterprise project or project ID's length.
func shortID(tooLong error) func(string) error {
	return func(s string) error {
		if len(s) > maxShortIDLen {
			return tooLong
		}
		return nil
	}
}

// valueSet reads a parameter given once (single) or repeated, up to max
// values.
func valueSet(vals []string, single bool, maxN int, tooMany error, check func(string) error) (map[string]bool, error) {
	if len(vals) == 0 {
		return nil, nil
	}
	if single {
		vals = vals[:1]
	}
	if len(vals) > maxN {
		return nil, tooMany
	}
	set := make(map[string]bool, len(vals))
	for _, v := range vals {
		if v == "" {
			continue
		}
		if err := check(v); err != nil {
			return nil, err
		}
		set[v] = true
	}
	return set, nil
}

// parseTags reads tags given as "key" or "key=value", one to five.
func parseTags(vals []string) ([]tagMatch, error) {
	if len(vals) == 0 {
		return nil, nil
	}
	if len(vals) > maxTags {
		return nil, errTagCount
	}
	out := make([]tagMatch, 0, len(vals))
	for _, v := range vals {
		key, value, hasValue := strings.Cut(v, "=")
		if err := checkTag(key, value); err != nil {
			return nil, err
		}
		out = append(out, tagMatch{key: key, value: value, hasValue: hasValue})
	}
	return out, nil
}

// parseTagMap reads ListResources' tag map, which the SDKs send as
// tag[key]=value.
func parseTagMap(q url.Values) ([]tagMatch, error) {
	var out []tagMatch
	for name, vals := range q {
		key, ok := strings.CutPrefix(name, "tag[")
		if !ok || !strings.HasSuffix(key, "]") {
			continue
		}
		key = strings.TrimSuffix(key, "]")
		for _, v := range vals {
			if err := checkTag(key, v); err != nil {
				return nil, err
			}
			out = append(out, tagMatch{key: key, value: v, hasValue: v != ""})
		}
	}
	if len(out) > maxTags {
		return nil, errTagCount
	}
	return out, nil
}

func checkTag(key, value string) error {
	switch {
	case key == "":
		return badRequest("RMS.00010033", "Tag key is illegal.")
	case len(key) > maxTagKeyLen:
		return errTagKeyTooLong
	case len(value) > maxTagValueLen:
		return errTagValueTooLong
	}
	return nil
}

// parseLimit reads limit: def when absent, 1 to max.
func parseLimit(q url.Values, def, maxN int) (int, error) {
	raw := q.Get("limit")
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	switch {
	case err != nil:
		return 0, errInvalidParameter
	case n < 1:
		return 0, errLimitTooSmall
	case n > maxN && maxN == maxLimit:
		return 0, errLimitTooLarge
	case n > maxN:
		return 0, errInvalidParameter
	}
	return n, nil
}

// A marker is the position of the next page's first item, encoded so it
// is opaque and between 4 and 400 characters long, as documented.
func encodeMarker(pos int) string {
	return base64.RawURLEncoding.EncodeToString([]byte("pos:" + strconv.Itoa(pos)))
}

func parseMarker(q url.Values) (int, error) {
	raw := q.Get("marker")
	if raw == "" {
		return 0, nil
	}
	if len(raw) < minMarkerLen || len(raw) > maxMarkerLen {
		return 0, errMarkerLength
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return 0, errMarkerIllegal
	}
	n, err := strconv.Atoi(strings.TrimPrefix(string(b), "pos:"))
	if err != nil || n < 0 || !strings.HasPrefix(string(b), "pos:") {
		return 0, errMarkerIllegal
	}
	return n, nil
}

// pageInfo is Config's PageInfo; next_marker is null on the last page.
type pageInfo struct {
	CurrentCount int     `json:"current_count"`
	NextMarker   *string `json:"next_marker"`
}

// page cuts items at the request's marker and limit.
func page[T any](items []T, q url.Values, def, maxN int) ([]T, pageInfo, error) {
	limit, err := parseLimit(q, def, maxN)
	if err != nil {
		return nil, pageInfo{}, err
	}
	start, err := parseMarker(q)
	if err != nil {
		return nil, pageInfo{}, err
	}
	start = min(start, len(items))
	end := min(start+limit, len(items))
	out := items[start:end]
	info := pageInfo{CurrentCount: len(out)}
	if end < len(items) {
		m := encodeMarker(end)
		info.NextMarker = &m
	}
	return out, info, nil
}

// parseLanguage checks X-Language: zh-cn (the default) or en-us. WeiStack
// answers in English either way.
func parseLanguage(h string) error {
	switch strings.ToLower(h) {
	case "", "zh-cn", "en-us":
		return nil
	}
	return errLanguage
}

func parseInt(raw string) (int, error) { return strconv.Atoi(raw) }
