package rms

import (
	"net/http"
	"strings"
	"testing"
)

// TestDocumentedErrors calls each route with what Config refuses.
func TestDocumentedErrors(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.vpc.set(vpcRes("prod", nil), eipRes())
	acct := base + acctID
	long := func(n int) string { return strings.Repeat("a", n) }
	cases := []struct {
		name, method, path, body string
	}{
		{"err_domain_too_long", http.MethodGet, base + long(maxDomainLen+1) + "/all-resources", ""},
		{"err_domain_unknown", http.MethodGet, base + "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3/all-resources", ""},
		{"err_type_unknown", http.MethodGet, acct + "/all-resources?type=vpc.nothing", ""},
		{"err_type_too_long", http.MethodGet, acct + "/all-resources?type=" + long(maxTypeLen+1), ""},
		{"err_id_too_long", http.MethodGet, acct + "/all-resources?id=" + long(maxIDLen+1), ""},
		{"err_name_too_long", http.MethodGet, acct + "/all-resources?name=" + long(maxNameLen+1), ""},
		{"err_region_too_long", http.MethodGet, acct + "/all-resources?region_id=" + long(maxShortIDLen+1), ""},
		{"err_limit_small", http.MethodGet, acct + "/all-resources?limit=0", ""},
		{"err_limit_large", http.MethodGet, acct + "/all-resources?limit=201", ""},
		{"err_limit_not_a_number", http.MethodGet, acct + "/all-resources?limit=ten", ""},
		{"err_marker_length", http.MethodGet, acct + "/all-resources?marker=abc", ""},
		{"err_marker_illegal", http.MethodGet, acct + "/all-resources?marker=" + encodeMarkerRaw("x"), ""},
		{"err_tags_count", http.MethodGet, acct + "/all-resources?tags=a&tags=b&tags=c&tags=d&tags=e&tags=f", ""},
		{"err_tag_key_too_long", http.MethodGet, acct + "/all-resources?tags=" + long(maxTagKeyLen+1), ""},
		{"err_tag_value_too_long", http.MethodGet, acct + "/all-resources?tags=k=" + long(maxTagValueLen+1), ""},
		{"err_tag_key_empty", http.MethodGet, acct + "/all-resources?tags==v", ""},
		{"err_count_types", http.MethodGet, acct + "/all-resources/count?" + strings.Repeat("type=vpc.vpcs&", maxTypes+1), ""},
		{"err_count_regions", http.MethodGet, acct + "/all-resources/count?" + strings.Repeat("region_id=r&", maxRegions+1), ""},
		{"err_count_eps", http.MethodGet, acct + "/all-resources/count?" + strings.Repeat("ep_id=0&", maxEPs+1), ""},
		{"err_count_projects", http.MethodGet, acct + "/all-resources/count?" + strings.Repeat("project_id=p&", maxProjects+1), ""},
		{"err_project_too_long", http.MethodGet, acct + "/all-resources/count?project_id=" + long(maxShortIDLen+1), ""},
		{"err_show_not_found", http.MethodGet, acct + "/all-resources/nothing", ""},
		{"err_provider_unknown", http.MethodGet, acct + "/provider/nothing/type/vpcs/resources", ""},
		{"err_provider_type_unknown", http.MethodGet, acct + "/provider/vpc/type/nothing/resources", ""},
		{"err_tracked_deleted_flag", http.MethodGet, acct + "/tracked-resources?resource_deleted=maybe", ""},
		{"err_tracked_not_found", http.MethodGet, acct + "/tracked-resources/nothing", ""},
		{"err_relations_direction", http.MethodGet, acct + "/resources/vpc-1/relations?direction=up", ""},
		{"err_history_order", http.MethodGet, acct + "/resources/vpc-1/history?chronological_order=sideways", ""},
		{"err_history_time", http.MethodGet, acct + "/resources/vpc-1/history?earlier_time=yesterday", ""},
		{"err_providers_language", http.MethodGet, acct + "/providers", ""},
		{"err_providers_offset", http.MethodGet, acct + "/providers?offset=1001", ""},
		{"err_providers_track", http.MethodGet, acct + "/providers?track=sometimes", ""},
		{"err_put_not_json", http.MethodPut, acct + "/tracker-config", "{"},
		{"err_put_no_channel", http.MethodPut, acct + "/tracker-config", `{"selector": {"all_supported": true, "resource_types": []}, "agency_name": "rms_tracker_agency"}`},
		{"err_put_empty_channel", http.MethodPut, acct + "/tracker-config", `{"channel": {}, "selector": {"all_supported": true, "resource_types": []}, "agency_name": "rms_tracker_agency"}`},
		{"err_put_retention", http.MethodPut, acct + "/tracker-config", strings.Replace(trackerBodyJSON, `"retention_period_in_days": 30`, `"retention_period_in_days": 29`, 1)},
		{"err_put_selector_empty", http.MethodPut, acct + "/tracker-config", strings.Replace(trackerBodyJSON, `"all_supported": true`, `"all_supported": false`, 1)},
		{"err_put_selector_type", http.MethodPut, acct + "/tracker-config", strings.Replace(trackerBodyJSON, `"resource_types": []`, `"resource_types": ["vpc.nothing"]`, 1)},
		{"err_put_foreign_bucket", http.MethodPut, acct + "/tracker-config", strings.Replace(trackerBodyJSON, `"ours"`, `"theirs"`, 1)},
		{"err_put_missing_bucket", http.MethodPut, acct + "/tracker-config", strings.Replace(trackerBodyJSON, `"ours"`, `"nobodys"`, 1)},
		{"err_put_foreign_topic", http.MethodPut, acct + "/tracker-config", strings.Replace(strings.Replace(trackerBodyJSON, topicURN, otherURN, 1), `"project_id": "`+testProject, `"project_id": "`+otherProj, 1)},
		{"err_put_topic_wrong_project", http.MethodPut, acct + "/tracker-config", strings.Replace(trackerBodyJSON, `"project_id": "`+testProject, `"project_id": "`+otherProj, 1)},
		{"err_put_agency", http.MethodPut, acct + "/tracker-config", strings.Replace(trackerBodyJSON, `rms_tracker_agency`, `nobody`, 1)},
	}
	for _, c := range cases {
		hdr := ""
		if c.name == "err_providers_language" {
			hdr = "fr-fr"
		}
		code, body := e.doWith(t, c.method, c.path, c.body, hdr)
		check(t, c.name, code, body)
	}
}
