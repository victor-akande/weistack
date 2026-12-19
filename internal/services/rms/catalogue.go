package rms

import (
	"net/http"
	"slices"

	"github.com/victor-akande/weistack/internal/core/inventory"
)

// providerInfo is how ListProviders shows a cloud service: its display
// name and category as Huawei Cloud's console names them, in English.
type providerInfo struct {
	display, category string
}

var providers = map[string]providerInfo{
	"ecs":  {"ECS", "Compute"},
	"ims":  {"IMS", "Compute"},
	"evs":  {"EVS", "Storage"},
	"obs":  {"OBS", "Storage"},
	"vpc":  {"VPC", "Networking"},
	"nat":  {"NAT Gateway", "Networking"},
	"elb":  {"ELB", "Networking"},
	"rds":  {"RDS", "Databases"},
	"iam":  {"IAM", "Management & Governance"},
	"cts":  {"CTS", "Management & Governance"},
	"smn":  {"SMN", "Application"},
	"kms":  {"KMS", "Security & Compliance"},
	"csms": {"CSMS", "Security & Compliance"},
	"kps":  {"KPS", "Security & Compliance"},
}

func knownProvider(p string) bool {
	return slices.ContainsFunc(inventory.Types(), func(t inventory.TypeInfo) bool { return t.Type.Provider == p })
}

// ResourceProviderResponse and ResourceTypeResponse.
type providerView struct {
	Provider            string     `json:"provider"`
	DisplayName         string     `json:"display_name"`
	CategoryDisplayName string     `json:"category_display_name"`
	ResourceTypes       []typeView `json:"resource_types"`
}

type typeView struct {
	Name             string   `json:"name"`
	DisplayName      string   `json:"display_name"`
	Global           bool     `json:"global"`
	Regions          []string `json:"regions"`
	ConsoleEndpoint  string   `json:"console_endpoint_id"`
	ConsoleListURL   string   `json:"console_list_url"`
	ConsoleDetailURL string   `json:"console_detail_url"`
	Track            string   `json:"track"`
}

type providersResponse struct {
	ResourceProviders []providerView `json:"resource_providers"`
	TotalCount        int            `json:"total_count"`
}

// handleProviders is GET providers (rms_04_0102): the types WeiStack
// records, by provider, every one tracked by default. offset is 0 to
// 1000, limit 1 to 200.
func (s *Service) handleProviders(w http.ResponseWriter, r *http.Request, _ string) error {
	if err := parseLanguage(r.Header.Get("X-Language")); err != nil {
		return err
	}
	q := r.URL.Query()
	limit, err := parseLimit(q, defaultFullLimit, maxLimit)
	if err != nil {
		return err
	}
	offset := 0
	if raw := q.Get("offset"); raw != "" {
		n, err := parseInt(raw)
		switch {
		case err != nil || n < 0:
			return errInvalidParameter
		case n > maxOffset:
			return errOffsetTooLarge
		}
		offset = n
	}
	switch q.Get("track") {
	case "", "tracked":
	case "untracked":
		return writeJSON(w, providersResponse{ResourceProviders: []providerView{}})
	default:
		return errInvalidParameter
	}
	var all []providerView
	for _, t := range inventory.Types() {
		if len(all) == 0 || all[len(all)-1].Provider != t.Type.Provider {
			info := providers[t.Type.Provider]
			all = append(all, providerView{Provider: t.Type.Provider, DisplayName: info.display, CategoryDisplayName: info.category})
		}
		p := &all[len(all)-1]
		global := t.Placement == inventory.Global
		regions := []string{s.Region}
		if global {
			regions = []string{inventory.GlobalRegion}
		}
		p.ResourceTypes = append(p.ResourceTypes, typeView{Name: t.Type.Name, DisplayName: t.Type.Name, Global: global, Regions: regions, Track: "tracked"})
	}
	total := len(all)
	all = all[min(offset, total):]
	all = all[:min(limit, len(all))]
	return writeJSON(w, providersResponse{ResourceProviders: all, TotalCount: total})
}

// regionView is Region.
type regionView struct {
	RegionID    string `json:"region_id"`
	DisplayName string `json:"display_name"`
}

type regionsResponse struct {
	Value    []regionView `json:"value"`
	PageInfo pageInfo     `json:"page_info"`
}

// handleRegions is GET regions (rms_04_0601): the emulator's region.
func (s *Service) handleRegions(w http.ResponseWriter, r *http.Request, _ string) error {
	if err := parseLanguage(r.Header.Get("X-Language")); err != nil {
		return err
	}
	items, info, err := page([]regionView{{RegionID: s.Region, DisplayName: s.Region}}, r.URL.Query(), defaultFullLimit, maxLimit)
	if err != nil {
		return err
	}
	return writeJSON(w, regionsResponse{Value: items, PageInfo: info})
}
