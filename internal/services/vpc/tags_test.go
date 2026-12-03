package vpc

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/identity"
	policydoc "github.com/victor-akande/weistack/internal/core/policy"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
	"github.com/victor-akande/weistack/internal/core/vault"
	"github.com/victor-akande/weistack/internal/testutil/golden"
)

func (e *env) callV20(t *testing.T, method, path, body string) (int, []byte) {
	t.Helper()
	return e.callV20As(t, testProject, method, path, body)
}

func (e *env) callV20As(t *testing.T, project, method, path, body string) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	return e.send(t, method, "/v2.0/"+project+path, rd)
}

func (e *env) expectV20(t *testing.T, goldenName, method, path, body string) []byte {
	t.Helper()
	status, out := e.callV20(t, method, path, body)
	golden.Assert(t, filepath.Join("testdata", "golden", goldenName+".json"), status, out)
	return out
}

type tagFamilySpec struct {
	name            string
	pathPrefix      string
	maxPerResource  int
	createAction    string
	deleteAction    string
	listAction      string
	batchDeleteOp   string
	notFoundGolden  string
	invalidIDGolden string
	create          func(t *testing.T, e *env, tenant Tenant, name string) string
}

func tagFamilySpecs() []tagFamilySpec {
	return []tagFamilySpec{
		{
			name:            "vpc",
			pathPrefix:      "/vpcs",
			maxPerResource:  maxTagsPerVPC,
			createAction:    "vpc:vpcs:createTags",
			deleteAction:    "vpc:vpcs:deleteTags",
			listAction:      "vpc:vpcs:listTags",
			batchDeleteOp:   "BatchDeleteVpcTags",
			notFoundGolden:  "error_vpc_not_found",
			invalidIDGolden: "error_vpc_invalid",
			create: func(t *testing.T, e *env, tenant Tenant, name string) string {
				t.Helper()
				v, err := e.svc.CreateVPC(t.Context(), tenant, CreateVPCOption{Name: ptr(name), CIDR: ptr("10.0.0.0/16")})
				if err != nil {
					t.Fatalf("CreateVPC(%s): %v", name, err)
				}
				return v.ID
			},
		},
		{
			name:            "subnet",
			pathPrefix:      "/subnets",
			maxPerResource:  maxTagsPerSubnet,
			createAction:    "vpc:subnets:createTags",
			deleteAction:    "vpc:subnets:deleteTags",
			listAction:      "vpc:subnets:listTags",
			batchDeleteOp:   "BatchDeleteSubnetTags",
			notFoundGolden:  "error_subnet_not_found",
			invalidIDGolden: "error_subnet_invalid",
			create: func(t *testing.T, e *env, tenant Tenant, name string) string {
				t.Helper()
				vpcs, err := e.svc.ListVPCs(t.Context(), tenant, ListVPCsFilter{})
				if err != nil {
					t.Fatalf("ListVPCs: %v", err)
				}
				var vpcID string
				if len(vpcs) == 0 {
					v, err := e.svc.CreateVPC(t.Context(), tenant, CreateVPCOption{Name: ptr("vpc-for-subnets"), CIDR: ptr("10.0.0.0/16")})
					if err != nil {
						t.Fatalf("CreateVPC: %v", err)
					}
					vpcID = v.ID
				} else {
					vpcID = vpcs[0].ID
				}
				subs, err := e.svc.ListSubnets(t.Context(), tenant, ListSubnetsFilter{VPCID: vpcID})
				if err != nil {
					t.Fatalf("ListSubnets: %v", err)
				}
				oct := len(subs) + 1
				sn, err := e.svc.CreateSubnet(t.Context(), tenant, CreateSubnetOption{
					Name:      name,
					CIDR:      fmt.Sprintf("10.0.%d.0/24", oct),
					GatewayIP: fmt.Sprintf("10.0.%d.1", oct),
					VPCID:     vpcID,
				})
				if err != nil {
					t.Fatalf("CreateSubnet(%s): %v", name, err)
				}
				return sn.ID
			},
		},
		{
			name:           "security-group",
			pathPrefix:     "/security-groups",
			maxPerResource: maxTags,
			createAction:   "vpc:securityGroups:createTags",
			deleteAction:   "vpc:securityGroups:deleteTags",
			listAction:     "vpc:securityGroups:listTags",
			batchDeleteOp:  "BatchDeleteSecurityGroupTags",
			notFoundGolden: "error_vpc_0603",
			create: func(t *testing.T, e *env, tenant Tenant, name string) string {
				t.Helper()
				g, err := e.svc.CreateSecurityGroup(t.Context(), tenant, CreateSecurityGroupOption{Name: name}, false)
				if err != nil {
					t.Fatalf("CreateSecurityGroup(%s): %v", name, err)
				}
				return g.ID
			},
		},
	}
}

func TestTagsGoldenLifecycle(t *testing.T) {
	t.Parallel()
	for _, fam := range tagFamilySpecs() {
		t.Run(fam.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)

			// Empty project tag list and empty filter result.
			e.expectV20(t, "tag_project_list_empty", http.MethodGet, fam.pathPrefix+"/tags", "")
			e.expectV20(t, "tag_filter_empty", http.MethodPost, fam.pathPrefix+"/resource_instances/action",
				`{"action": "filter"}`)

			id1 := fam.create(t, e, testTenant, "resource1")
			id2 := fam.create(t, e, testTenant, "resource2")

			// Empty tags on a fresh resource.
			e.expectV20(t, "tag_show_empty", http.MethodGet, fam.pathPrefix+"/"+id1+"/tags", "")

			// Single tag create, overwrite and show.
			e.expectV20(t, "tag_no_content", http.MethodPost, fam.pathPrefix+"/"+id1+"/tags",
				`{"tag": {"key": "key1", "value": "old"}}`)
			e.expectV20(t, "tag_no_content", http.MethodPost, fam.pathPrefix+"/"+id1+"/tags",
				`{"tag": {"key": "key1", "value": "value1"}}`)
			e.expectV20(t, "tag_no_content", http.MethodPost, fam.pathPrefix+"/"+id1+"/tags",
				`{"tag": {"key": "key2", "value": "value3"}}`)
			e.expectV20(t, "tag_show", http.MethodGet, fam.pathPrefix+"/"+id1+"/tags", "")

			// Delete a single tag, plus deleting a missing key is a 204 no-op.
			e.expectV20(t, "tag_no_content", http.MethodDelete, fam.pathPrefix+"/"+id1+"/tags/key2", "")
			e.expectV20(t, "tag_no_content", http.MethodDelete, fam.pathPrefix+"/"+id1+"/tags/nonexistent", "")

			// Batch create tags on resource1 and resource2.
			e.expectV20(t, "tag_no_content", http.MethodPost, fam.pathPrefix+"/"+id1+"/tags/action",
				`{"action": "create", "tags": [{"key": "key1", "value": "value1"}, {"key": "key2", "value": "value1"}]}`)
			e.expectV20(t, "tag_no_content", http.MethodPost, fam.pathPrefix+"/"+id2+"/tags/action",
				`{"action": "create", "tags": [{"key": "key1", "value": "value2"}, {"key": "key2", "value": "value2"}]}`)

			// Project tag list: sorted by key, distinct values.
			e.expectV20(t, "tag_project_list", http.MethodGet, fam.pathPrefix+"/tags", "")

			// Filter with string limit/offset, matches, and tags.
			e.expectV20(t, "tag_filter", http.MethodPost, fam.pathPrefix+"/resource_instances/action", `{
				"offset": "0",
				"limit": "100",
				"action": "filter",
				"matches": [{"key": "resource_name", "value": "resource1"}],
				"tags": [
					{"key": "key1", "values": ["value1"]},
					{"key": "key2", "values": ["value1", "value2"]}
				]
			}`)

			// Count ignores limit/offset and returns only total_count (no resources key).
			countRaw := e.expectV20(t, "tag_count", http.MethodPost, fam.pathPrefix+"/resource_instances/action", `{
				"action": "count",
				"limit": -99,
				"offset": "ignored",
				"tags": [
					{"key": "key1", "values": ["value1"]},
					{"key": "key2", "values": ["value1", "value2"]}
				]
			}`)
			var rawMap map[string]any
			if err := json.Unmarshal(countRaw, &rawMap); err != nil {
				t.Fatalf("unmarshal count: %v", err)
			}
			if _, hasResources := rawMap["resources"]; hasResources {
				t.Errorf("count response must not contain resources key: %s", countRaw)
			}

			// Batch delete tags (including missing key and unchecked overlong value).
			e.expectV20(t, "tag_no_content", http.MethodPost, fam.pathPrefix+"/"+id1+"/tags/action",
				fmt.Sprintf(`{"action": "delete", "tags": [{"key": "key1", "value": %q}, {"key": "key2"}, {"key": "missing"}]}`,
					strings.Repeat("x", maxTagValueLen+10)))
			e.expectV20(t, "tag_show_empty", http.MethodGet, fam.pathPrefix+"/"+id1+"/tags", "")

			// Security group v3 view must keep tags as [] (never null) after deleting all tags.
			if fam.name == "security-group" {
				status, out := e.call3(t, http.MethodGet, "/security-groups/"+id1, "")
				if status != http.StatusOK {
					t.Fatalf("GET v3 secgroup: %d %s", status, out)
				}
				if strings.Contains(string(out), `"tags":null`) {
					t.Errorf("v3 security group has null tags after delete: %s", out)
				}
			}
		})
	}
}

func TestCreateTimeTagsAndWireVisibility(t *testing.T) {
	t.Parallel()
	e := newEnv(t)

	// VPC create-time tags: split on first '*', allow '*' in value and empty value.
	status, out := e.call(t, http.MethodPost, "/vpcs", `{
		"vpc": {
			"name": "tagged-vpc",
			"cidr": "10.0.0.0/16",
			"tags": ["env*prod", "expr*a*b", "empty*"]
		}
	}`)
	if status != http.StatusOK {
		t.Fatalf("create VPC with tags: %d %s", status, out)
	}
	if strings.Contains(string(out), `"tags"`) {
		t.Errorf("v1 create VPC response must not contain tags: %s", out)
	}
	v := decodeInto[vpcResponse](t, out).VPC

	// v1 show and list must not contain tags either.
	_, showOut := e.call(t, http.MethodGet, "/vpcs/"+v.ID, "")
	if strings.Contains(string(showOut), `"tags"`) {
		t.Errorf("v1 show VPC response must not contain tags: %s", showOut)
	}
	_, listOut := e.call(t, http.MethodGet, "/vpcs", "")
	if strings.Contains(string(listOut), `"tags"`) {
		t.Errorf("v1 list VPCs response must not contain tags: %s", listOut)
	}

	wantTags := []Tag{
		{Key: "env", Value: "prod"},
		{Key: "expr", Value: "a*b"},
		{Key: "empty", Value: ""},
	}

	// ShowVpcTags returns the stored tags.
	status, out = e.callV20(t, http.MethodGet, "/vpcs/"+v.ID+"/tags", "")
	if status != http.StatusOK {
		t.Fatalf("ShowVpcTags: %d %s", status, out)
	}
	if got := decodeInto[tagsResponse](t, out).Tags; !slices.Equal(got, wantTags) {
		t.Errorf("ShowVpcTags = %+v, want %+v", got, wantTags)
	}

	// v3 ShowVpc and ListVpcs carry stored tags.
	status, out = e.call3(t, http.MethodGet, "/vpcs/"+v.ID, "")
	if status != http.StatusOK {
		t.Fatalf("ShowVpcV3: %d %s", status, out)
	}
	if got := decodeInto[v3VPCResponse](t, out).VPC.Tags; !slices.Equal(got, wantTags) {
		t.Errorf("ShowVpcV3 tags = %+v, want %+v", got, wantTags)
	}
	status, out = e.call3(t, http.MethodGet, "/vpcs", "")
	if status != http.StatusOK {
		t.Fatalf("ListVpcsV3: %d %s", status, out)
	}
	v3List := decodeInto[listVPCsV3Response](t, out).VPCs
	if len(v3List) != 1 || !slices.Equal(v3List[0].Tags, wantTags) {
		t.Errorf("ListVpcsV3 tags = %+v, want %+v", v3List, wantTags)
	}

	// Subnet create-time tags.
	status, out = e.call(t, http.MethodPost, "/subnets", fmt.Sprintf(`{
		"subnet": {
			"name": "tagged-subnet",
			"cidr": "10.0.1.0/24",
			"gateway_ip": "10.0.1.1",
			"vpc_id": %q,
			"tags": ["env*prod", "expr*a*b", "empty*"]
		}
	}`, v.ID))
	if status != http.StatusOK {
		t.Fatalf("create subnet with tags: %d %s", status, out)
	}
	if strings.Contains(string(out), `"tags"`) {
		t.Errorf("v1 create subnet response must not contain tags: %s", out)
	}
	sn := decodeInto[subnetResponse](t, out).Subnet

	_, snShow := e.call(t, http.MethodGet, "/subnets/"+sn.ID, "")
	if strings.Contains(string(snShow), `"tags"`) {
		t.Errorf("v1 show subnet response must not contain tags: %s", snShow)
	}
	_, snList := e.call(t, http.MethodGet, "/subnets", "")
	if strings.Contains(string(snList), `"tags"`) {
		t.Errorf("v1 list subnets response must not contain tags: %s", snList)
	}

	status, out = e.callV20(t, http.MethodGet, "/subnets/"+sn.ID+"/tags", "")
	if status != http.StatusOK {
		t.Fatalf("ShowSubnetTags: %d %s", status, out)
	}
	if got := decodeInto[tagsResponse](t, out).Tags; !slices.Equal(got, wantTags) {
		t.Errorf("ShowSubnetTags = %+v, want %+v", got, wantTags)
	}

	// Create-time validation errors for VPC and subnet (all 400 VPC.1801).
	tooManyVPC := make([]string, maxTagsPerVPC+1)
	for i := range tooManyVPC {
		tooManyVPC[i] = fmt.Sprintf(`"k%d*v"`, i)
	}
	tooManySubnet := make([]string, maxTagsPerSubnet+1)
	for i := range tooManySubnet {
		tooManySubnet[i] = fmt.Sprintf(`"k%d*v"`, i)
	}
	badCreateTags := map[string]string{
		"missing star":  `["no-separator"]`,
		"empty key":     `["*val"]`,
		"key too long":  fmt.Sprintf(`[%q]`, strings.Repeat("k", maxTagKeyLen+1)+"*v"),
		"val too long":  fmt.Sprintf(`[%q]`, "k*"+strings.Repeat("v", maxTagValueLen+1)),
		"duplicate key": `["k*1", "k*2"]`,
	}
	for name, arr := range badCreateTags {
		t.Run("vpc_create_"+name, func(t *testing.T) {
			e.expect(t, "tag_error_invalid", http.MethodPost, "/vpcs", `{"vpc": {"cidr": "10.1.0.0/16", "tags": `+arr+`}}`)
		})
		t.Run("subnet_create_"+name, func(t *testing.T) {
			e.expect(t, "tag_error_invalid", http.MethodPost, "/subnets",
				fmt.Sprintf(`{"subnet": {"name": "bad-sn", "cidr": "10.0.2.0/24", "gateway_ip": "10.0.2.1", "vpc_id": %q, "tags": %s}}`, v.ID, arr))
		})
	}
	e.expect(t, "tag_error_invalid", http.MethodPost, "/vpcs",
		`{"vpc": {"cidr": "10.1.0.0/16", "tags": [`+strings.Join(tooManyVPC, ",")+`]}}`)
	e.expect(t, "tag_error_invalid", http.MethodPost, "/subnets",
		fmt.Sprintf(`{"subnet": {"name": "bad-sn", "cidr": "10.0.2.0/24", "gateway_ip": "10.0.2.1", "vpc_id": %q, "tags": [%s]}}`,
			v.ID, strings.Join(tooManySubnet, ",")))

	// Security group create-time tags share §4.3 length validation with VPC.9902.
	maxKey := strings.Repeat("键", maxTagKeyLen)
	maxVal := strings.Repeat("值", maxTagValueLen)
	status, out = e.call3(t, http.MethodPost, "/security-groups",
		fmt.Sprintf(`{"security_group": {"name": "sg-bounds", "tags": [{"key": %q, "value": %q}]}}`, maxKey, maxVal))
	if status != http.StatusCreated {
		t.Fatalf("create SG at tag boundaries: %d %s", status, out)
	}
	e.expect3(t, "error_secgroup_invalid", http.MethodPost, "/security-groups",
		fmt.Sprintf(`{"security_group": {"name": "sg-bad-key", "tags": [{"key": %q, "value": "v"}]}}`, maxKey+"x"))
	e.expect3(t, "error_secgroup_invalid", http.MethodPost, "/security-groups",
		fmt.Sprintf(`{"security_group": {"name": "sg-bad-val", "tags": [{"key": "k", "value": %q}]}}`, maxVal+"x"))
}

func TestLegacyRecordsWithoutTagsDecodeEmpty(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()

	const (
		legacyVPCID    = "11111111-1111-4111-8111-111111111111"
		legacySubnetID = "22222222-2222-4222-8222-222222222222"
	)
	vpcRaw := []byte(`{
		"id": "` + legacyVPCID + `",
		"name": "legacy-vpc",
		"description": "",
		"cidr": "10.0.0.0/16",
		"status": "OK",
		"block_service_endpoint_states": "off",
		"enable_network_address_usage_metrics": false,
		"enterprise_project_id": "0",
		"routes": [],
		"tenant_id": "` + testProject + `",
		"created_at": "2026-11-10T09:30:00",
		"updated_at": "2026-11-10T09:30:00"
	}`)
	subnetRaw := []byte(`{
		"id": "` + legacySubnetID + `",
		"name": "legacy-subnet",
		"description": "",
		"cidr": "10.0.1.0/24",
		"gateway_ip": "10.0.1.1",
		"ipv6_enable": false,
		"dhcp_enable": true,
		"primary_dns": "",
		"secondary_dns": "",
		"dnsList": [],
		"availability_zone": "",
		"vpc_id": "` + legacyVPCID + `",
		"status": "ACTIVE",
		"neutron_network_id": "` + legacySubnetID + `",
		"neutron_subnet_id": "33333333-3333-4333-8333-333333333333",
		"extra_dhcp_opts": [],
		"tenant_id": "` + testProject + `",
		"created_at": "2026-11-10T09:30:00",
		"updated_at": "2026-11-10T09:30:00",
		"enable_network_address_usage_metrics": false,
		"available_ip_address_count": 251
	}`)
	if _, err := e.store.Create(ctx, store.Scope{Region: testRegion, ProjectID: testProject, Kind: kindVPC}, legacyVPCID, vpcRaw); err != nil {
		t.Fatalf("seed legacy VPC: %v", err)
	}
	if _, err := e.store.Create(ctx, store.Scope{Region: testRegion, ProjectID: testProject, Kind: kindSubnet}, legacySubnetID, subnetRaw); err != nil {
		t.Fatalf("seed legacy subnet: %v", err)
	}

	e.expectV20(t, "tag_show_empty", http.MethodGet, "/vpcs/"+legacyVPCID+"/tags", "")
	e.expectV20(t, "tag_show_empty", http.MethodGet, "/subnets/"+legacySubnetID+"/tags", "")
}

func TestTagsErrorsAndBoundaries(t *testing.T) {
	t.Parallel()
	for _, fam := range tagFamilySpecs() {
		t.Run(fam.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			id := fam.create(t, e, testTenant, "err-target")

			// Missing resource not-found on every single-resource tag route.
			e.expectV20(t, fam.notFoundGolden, http.MethodPost, fam.pathPrefix+"/"+testUnknownID+"/tags",
				`{"tag": {"key": "k1", "value": "v1"}}`)
			e.expectV20(t, fam.notFoundGolden, http.MethodGet, fam.pathPrefix+"/"+testUnknownID+"/tags", "")
			e.expectV20(t, fam.notFoundGolden, http.MethodDelete, fam.pathPrefix+"/"+testUnknownID+"/tags/k1", "")
			e.expectV20(t, fam.notFoundGolden, http.MethodPost, fam.pathPrefix+"/"+testUnknownID+"/tags/action",
				`{"action": "create", "tags": [{"key": "k1", "value": "v1"}]}`)
			e.expectV20(t, fam.notFoundGolden, http.MethodPost, fam.pathPrefix+"/"+testUnknownID+"/tags/action",
				`{"action": "delete", "tags": [{"key": "k1"}]}`)

			// Invalid UUID on VPC and subnet routes returns the family's invalid-ID error.
			if fam.invalidIDGolden != "" {
				e.expectV20(t, fam.invalidIDGolden, http.MethodPost, fam.pathPrefix+"/not-a-uuid/tags",
					`{"tag": {"key": "k1", "value": "v1"}}`)
				e.expectV20(t, fam.invalidIDGolden, http.MethodGet, fam.pathPrefix+"/not-a-uuid/tags", "")
				e.expectV20(t, fam.invalidIDGolden, http.MethodDelete, fam.pathPrefix+"/not-a-uuid/tags/k1", "")
				e.expectV20(t, fam.invalidIDGolden, http.MethodPost, fam.pathPrefix+"/not-a-uuid/tags/action",
					`{"action": "create", "tags": [{"key": "k1", "value": "v1"}]}`)
			}

			// Single create validation errors (VPC.1801).
			overKey := strings.Repeat("键", maxTagKeyLen+1)
			overVal := strings.Repeat("值", maxTagValueLen+1)
			for name, body := range map[string]string{
				"empty body":     ``,
				"malformed json": `{"tag":`,
				"missing tag":    `{}`,
				"null tag":       `{"tag": null}`,
				"empty key":      `{"tag": {"key": "", "value": "v"}}`,
				"key over max":   fmt.Sprintf(`{"tag": {"key": %q, "value": "v"}}`, overKey),
				"value over max": fmt.Sprintf(`{"tag": {"key": "k", "value": %q}}`, overVal),
			} {
				t.Run("create_"+name, func(t *testing.T) {
					e.expectV20(t, "tag_error_invalid", http.MethodPost, fam.pathPrefix+"/"+id+"/tags", body)
				})
			}

			// Batch validation errors (VPC.1801).
			tooManyBatch := make([]string, maxBatchTags+1)
			for i := range tooManyBatch {
				tooManyBatch[i] = fmt.Sprintf(`{"key": "b%d", "value": "v"}`, i)
			}
			for name, body := range map[string]string{
				"empty body":          ``,
				"malformed json":      `{"action":`,
				"missing action":      `{"tags": [{"key": "k", "value": "v"}]}`,
				"unknown action":      `{"action": "update", "tags": [{"key": "k", "value": "v"}]}`,
				"empty tags create":   `{"action": "create", "tags": []}`,
				"empty tags delete":   `{"action": "delete", "tags": []}`,
				"null element create": `{"action": "create", "tags": [null]}`,
				"null element delete": `{"action": "delete", "tags": [null]}`,
				"too many batch":      `{"action": "delete", "tags": [` + strings.Join(tooManyBatch, ",") + `]}`,
				"duplicate keys":      `{"action": "create", "tags": [{"key": "dup", "value": "1"}, {"key": "dup", "value": "2"}]}`,
				"empty key create":    `{"action": "create", "tags": [{"key": "", "value": "v"}]}`,
				"overlong key create": fmt.Sprintf(`{"action": "create", "tags": [{"key": %q, "value": "v"}]}`, overKey),
				"overlong val create": fmt.Sprintf(`{"action": "create", "tags": [{"key": "k", "value": %q}]}`, overVal),
				"empty key delete":    `{"action": "delete", "tags": [{"key": ""}]}`,
			} {
				t.Run("batch_"+name, func(t *testing.T) {
					e.expectV20(t, "tag_error_invalid", http.MethodPost, fam.pathPrefix+"/"+id+"/tags/action", body)
				})
			}

			// Exact maxBatchTags items on batch delete succeeds.
			exactBatch := make([]string, maxBatchTags)
			for i := range exactBatch {
				exactBatch[i] = fmt.Sprintf(`{"key": "del-%d"}`, i)
			}
			e.expectV20(t, "tag_no_content", http.MethodPost, fam.pathPrefix+"/"+id+"/tags/action",
				`{"action": "delete", "tags": [`+strings.Join(exactBatch, ",")+`]}`)

			// Exact key/value rune length boundaries succeed.
			maxKey := strings.Repeat("键", maxTagKeyLen)
			maxVal := strings.Repeat("值", maxTagValueLen)
			e.expectV20(t, "tag_no_content", http.MethodPost, fam.pathPrefix+"/"+id+"/tags",
				fmt.Sprintf(`{"tag": {"key": %q, "value": %q}}`, maxKey, maxVal))
			e.expectV20(t, "tag_no_content", http.MethodDelete, fam.pathPrefix+"/"+id+"/tags/"+maxKey, "")

			// Fill up to per-resource cap (from constant); overwrite succeeds, adding one past cap fails.
			for i := range fam.maxPerResource {
				status, out := e.callV20(t, http.MethodPost, fam.pathPrefix+"/"+id+"/tags",
					fmt.Sprintf(`{"tag": {"key": "cap-%d", "value": "v%d"}}`, i, i))
				if status != http.StatusNoContent {
					t.Fatalf("fill tag %d/%d: %d %s", i+1, fam.maxPerResource, status, out)
				}
			}
			e.expectV20(t, "tag_no_content", http.MethodPost, fam.pathPrefix+"/"+id+"/tags",
				`{"tag": {"key": "cap-0", "value": "updated"}}`)
			e.expectV20(t, "tag_no_content", http.MethodPost, fam.pathPrefix+"/"+id+"/tags/action",
				`{"action": "create", "tags": [{"key": "cap-0", "value": "batch-updated"}]}`)
			e.expectV20(t, "tag_error_invalid", http.MethodPost, fam.pathPrefix+"/"+id+"/tags",
				`{"tag": {"key": "overflow", "value": "x"}}`)
			e.expectV20(t, "tag_error_invalid", http.MethodPost, fam.pathPrefix+"/"+id+"/tags/action",
				`{"action": "create", "tags": [{"key": "overflow-batch", "value": "x"}]}`)

			// Filter validation errors (VPC.1801).
			tooManyFilterKeys := make([]string, maxFilterTags+1)
			for i := range tooManyFilterKeys {
				tooManyFilterKeys[i] = fmt.Sprintf(`{"key": "fk%d", "values": ["v"]}`, i)
			}
			tooManyFilterVals := make([]string, maxFilterTagValues+1)
			for i := range tooManyFilterVals {
				tooManyFilterVals[i] = fmt.Sprintf(`"fv%d"`, i)
			}
			for name, body := range map[string]string{
				"empty body":          ``,
				"malformed json":      `{"action":`,
				"missing action":      `{}`,
				"unknown action":      `{"action": "list"}`,
				"limit zero":          `{"action": "filter", "limit": 0}`,
				"limit negative":      `{"action": "filter", "limit": -1}`,
				"limit over max":      fmt.Sprintf(`{"action": "filter", "limit": %d}`, maxTagFilterPage+1),
				"limit bad string":    `{"action": "filter", "limit": "abc"}`,
				"limit float":         `{"action": "filter", "limit": 1.5}`,
				"limit bool":          `{"action": "filter", "limit": true}`,
				"offset negative":     `{"action": "filter", "offset": -1}`,
				"offset neg string":   `{"action": "filter", "offset": "-5"}`,
				"offset bad string":   `{"action": "filter", "offset": "abc"}`,
				"offset float":        `{"action": "filter", "offset": 2.5}`,
				"null filter tag":     `{"action": "filter", "tags": [null]}`,
				"empty filter key":    `{"action": "filter", "tags": [{"key": "", "values": ["v"]}]}`,
				"overlong filter key": fmt.Sprintf(`{"action": "filter", "tags": [{"key": %q, "values": ["v"]}]}`, overKey),
				"overlong filter val": fmt.Sprintf(`{"action": "filter", "tags": [{"key": "k", "values": [%q]}]}`, overVal),
				"dup filter key":      `{"action": "filter", "tags": [{"key": "k", "values": ["v1"]}, {"key": "k", "values": ["v2"]}]}`,
				"dup filter val":      `{"action": "filter", "tags": [{"key": "k", "values": ["v1", "v1"]}]}`,
				"too many filter tag": `{"action": "filter", "tags": [` + strings.Join(tooManyFilterKeys, ",") + `]}`,
				"too many filter val": `{"action": "filter", "tags": [{"key": "k", "values": [` + strings.Join(tooManyFilterVals, ",") + `]}]}`,
				"null match":          `{"action": "filter", "matches": [null]}`,
				"bad match key":       `{"action": "filter", "matches": [{"key": "resource_id", "value": "x"}]}`,
				"overlong match val":  fmt.Sprintf(`{"action": "filter", "matches": [{"key": "resource_name", "value": %q}]}`, strings.Repeat("m", maxMatchValueLen+1)),
			} {
				t.Run("filter_"+name, func(t *testing.T) {
					e.expectV20(t, "tag_error_invalid", http.MethodPost, fam.pathPrefix+"/resource_instances/action", body)
				})
			}

			// Exact filter boundaries succeed.
			exactFilterKeys := make([]string, maxFilterTags)
			for i := range exactFilterKeys {
				exactFilterKeys[i] = fmt.Sprintf(`{"key": "fk%d", "values": []}`, i)
			}
			exactFilterVals := make([]string, maxFilterTagValues)
			for i := range exactFilterVals {
				exactFilterVals[i] = fmt.Sprintf(`"fv%d"`, i)
			}
			status, out := e.callV20(t, http.MethodPost, fam.pathPrefix+"/resource_instances/action", fmt.Sprintf(`{
				"action": "filter",
				"limit": %d,
				"offset": 0,
				"matches": [{"key": "resource_name", "value": %q}],
				"tags": [%s]
			}`, maxTagFilterPage, strings.Repeat("m", maxMatchValueLen), strings.Join(exactFilterKeys, ",")))
			if status != http.StatusOK {
				t.Fatalf("filter at max keys/limit/match len: %d %s", status, out)
			}
			status, out = e.callV20(t, http.MethodPost, fam.pathPrefix+"/resource_instances/action",
				`{"action": "filter", "tags": [{"key": "k", "values": [`+strings.Join(exactFilterVals, ",")+`]}]}`)
			if status != http.StatusOK {
				t.Fatalf("filter at max values: %d %s", status, out)
			}
		})
	}
}

func TestListByTagsFilteringMatchesAndPaging(t *testing.T) {
	t.Parallel()
	for _, fam := range tagFamilySpecs() {
		t.Run(fam.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)

			r1 := fam.create(t, e, testTenant, "svc-alpha")
			r2 := fam.create(t, e, testTenant, "svc-beta")
			r3 := fam.create(t, e, testTenant, "svc-gamma")
			// Another project's resource must never leak.
			otherTenant := Tenant{Region: testRegion, ProjectID: "ffffffffffffffffffffffffffffffff"}
			otherID := fam.create(t, e, otherTenant, "svc-alpha")

			batch := func(project, id, body string) {
				t.Helper()
				st, out := e.callV20As(t, project, http.MethodPost, fam.pathPrefix+"/"+id+"/tags/action", body)
				if st != http.StatusNoContent {
					t.Fatalf("batch tag %s: %d %s", id, st, out)
				}
			}
			batch(testProject, r1, `{"action": "create", "tags": [{"key": "env", "value": "prod"}, {"key": "team", "value": "core"}]}`)
			batch(testProject, r2, `{"action": "create", "tags": [{"key": "env", "value": "staging"}, {"key": "team", "value": "core"}]}`)
			batch(testProject, r3, `{"action": "create", "tags": [{"key": "env", "value": "prod"}, {"key": "team", "value": "edge"}]}`)
			batch(otherTenant.ProjectID, otherID, `{"action": "create", "tags": [{"key": "env", "value": "prod"}, {"key": "team", "value": "core"}]}`)

			// Empty values [] and null values both match any value for that key.
			for _, body := range []string{
				`{"action": "filter", "tags": [{"key": "team", "values": []}]}`,
				`{"action": "filter", "tags": [{"key": "team", "values": null}]}`,
			} {
				status, out := e.callV20(t, http.MethodPost, fam.pathPrefix+"/resource_instances/action", body)
				if status != http.StatusOK {
					t.Fatalf("filter %s: %d %s", body, status, out)
				}
				res := decodeInto[listByTagsFilterResponse](t, out)
				if res.TotalCount != 3 || len(res.Resources) != 3 {
					t.Fatalf("filter %s = total %d len %d, want 3", body, res.TotalCount, len(res.Resources))
				}
			}

			// Integer limit and offset paging; total_count stays 3.
			status, out := e.callV20(t, http.MethodPost, fam.pathPrefix+"/resource_instances/action",
				`{"action": "filter", "limit": 1, "offset": 1, "tags": [{"key": "team", "values": []}]}`)
			if status != http.StatusOK {
				t.Fatalf("filter paged: %d %s", status, out)
			}
			res := decodeInto[listByTagsFilterResponse](t, out)
			if res.TotalCount != 3 || len(res.Resources) != 1 || res.Resources[0].ResourceID != r2 || res.Resources[0].ResourceName != "svc-beta" {
				t.Fatalf("filter paged = %+v, want r2 (%s)", res, r2)
			}

			// Offset beyond total_count returns empty slice (not null) and total_count.
			status, out = e.callV20(t, http.MethodPost, fam.pathPrefix+"/resource_instances/action",
				`{"action": "filter", "limit": 10, "offset": 10, "tags": [{"key": "team", "values": []}]}`)
			if status != http.StatusOK {
				t.Fatalf("filter high offset: %d %s", status, out)
			}
			res = decodeInto[listByTagsFilterResponse](t, out)
			if res.TotalCount != 3 || res.Resources == nil || len(res.Resources) != 0 {
				t.Fatalf("filter high offset = %+v, want total=3, empty non-nil resources", res)
			}

			// AND across keys, OR across values.
			status, out = e.callV20(t, http.MethodPost, fam.pathPrefix+"/resource_instances/action", `{
				"action": "filter",
				"tags": [
					{"key": "env", "values": ["prod"]},
					{"key": "team", "values": ["core", "edge"]}
				]
			}`)
			if status != http.StatusOK {
				t.Fatalf("filter AND/OR: %d %s", status, out)
			}
			res = decodeInto[listByTagsFilterResponse](t, out)
			if res.TotalCount != 2 || len(res.Resources) != 2 ||
				res.Resources[0].ResourceID != r1 || res.Resources[1].ResourceID != r3 {
				t.Fatalf("filter AND/OR = %+v, want [%s, %s]", res, r1, r3)
			}

			// matches on resource_name is an exact match.
			status, out = e.callV20(t, http.MethodPost, fam.pathPrefix+"/resource_instances/action",
				`{"action": "filter", "matches": [{"key": "resource_name", "value": "svc-alpha"}]}`)
			if status != http.StatusOK {
				t.Fatalf("filter exact match: %d %s", status, out)
			}
			res = decodeInto[listByTagsFilterResponse](t, out)
			if res.TotalCount != 1 || len(res.Resources) != 1 || res.Resources[0].ResourceID != r1 {
				t.Fatalf("filter exact match = %+v, want r1 (%s)", res, r1)
			}
			status, out = e.callV20(t, http.MethodPost, fam.pathPrefix+"/resource_instances/action",
				`{"action": "filter", "matches": [{"key": "resource_name", "value": "svc-"}]}`)
			if status != http.StatusOK {
				t.Fatalf("filter substring match: %d %s", status, out)
			}
			res = decodeInto[listByTagsFilterResponse](t, out)
			if res.TotalCount != 0 || len(res.Resources) != 0 {
				t.Fatalf("filter substring must not match: %+v", res)
			}
		})
	}
}

type staticTagGrants struct {
	doc string
}

func (g staticTagGrants) Grants(context.Context, identity.Principal, authz.Scope) (authz.Grants, error) {
	if g.doc == "" {
		return authz.Grants{}, nil
	}
	p, err := policydoc.Parse([]byte(g.doc))
	if err != nil {
		return authz.Grants{}, err
	}
	return authz.Grants{
		Sources: []policydoc.Source{{Name: "vpc-tag-test", Policy: p}},
	}, nil
}

func allowOnlyActionsPolicy(actions ...string) string {
	quoted := make([]string, len(actions))
	for i, a := range actions {
		quoted[i] = fmt.Sprintf("%q", a)
	}
	return fmt.Sprintf(`{"Version": "5.0", "Statement": [{"Effect": "Allow", "Action": [%s]}]}`, strings.Join(quoted, ", "))
}

func TestTagsAuthzDeferredAndReadOnly(t *testing.T) {
	t.Parallel()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	acct, err := identity.NewAccount()
	if err != nil {
		t.Fatal(err)
	}
	key, err := vault.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	vlt, err := vault.New(key)
	if err != nil {
		t.Fatal(err)
	}

	for _, fam := range tagFamilySpecs() {
		t.Run(fam.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			id := fam.create(t, e, testTenant, "authz-res")

			r := chi.NewRouter()
			e.svc.Routes(r)

			do := func(provider authz.Provider, method, path, body string) (int, []byte, *authz.Gate, *reqctx.Info) {
				t.Helper()
				gate := authz.NewGate(authz.GateOptions{
					Principal: identity.Principal{AccountID: acct.ID, UserID: "u1", UserName: "tester"},
					Account:   acct.ID,
					Provider:  provider,
					Sealer:    vlt,
					Log:       log,
				})
				var rd io.Reader
				if body != "" {
					rd = strings.NewReader(body)
				}
				req := httptest.NewRequest(method, "/v2.0/"+testProject+path, rd)
				req.Host = testHost
				if body != "" {
					req.Header.Set("Content-Type", "application/json")
				}
				info := &reqctx.Info{RequestID: "req-1", Service: "vpc", Region: testRegion}
				ctx := authz.WithGate(reqctx.With(req.Context(), info), gate)
				w := httptest.NewRecorder()
				r.ServeHTTP(w, req.WithContext(ctx))
				return w.Code, w.Body.Bytes(), gate, info
			}

			// Deferred authz on batch route: no grants denies every body including empty/unknown.
			for _, body := range []string{
				`{}`,
				`{"action": "create", "tags": [{"key": "k", "value": "v"}]}`,
				`{"action": "delete", "tags": [{"key": "k"}]}`,
			} {
				code, out, gate, info := do(staticTagGrants{}, http.MethodPost, fam.pathPrefix+"/"+id+"/tags/action", body)
				if !gate.Consulted() {
					t.Errorf("no-grants body %s: gate was not consulted", body)
				}
				if code != http.StatusForbidden {
					t.Errorf("no-grants body %s = %d %s, want 403", body, code, out)
				}
				if strings.Contains(body, `"delete"`) && info.Operation() != fam.batchDeleteOp {
					t.Errorf("delete op = %q, want %q", info.Operation(), fam.batchDeleteOp)
				}
			}

			// Policy allowing only createTags: batch create succeeds (204), batch delete denied (403).
			createOnly := staticTagGrants{doc: allowOnlyActionsPolicy(fam.createAction)}
			code, out, _, _ := do(createOnly, http.MethodPost, fam.pathPrefix+"/"+id+"/tags/action",
				`{"action": "create", "tags": [{"key": "k1", "value": "v1"}]}`)
			if code != http.StatusNoContent {
				t.Fatalf("create-only batch create = %d %s, want 204", code, out)
			}
			code, out, _, info := do(createOnly, http.MethodPost, fam.pathPrefix+"/"+id+"/tags/action",
				`{"action": "delete", "tags": [{"key": "k1"}]}`)
			if code != http.StatusForbidden {
				t.Fatalf("create-only batch delete = %d %s, want 403", code, out)
			}
			if info.Operation() != fam.batchDeleteOp {
				t.Errorf("create-only batch delete op = %q, want %q", info.Operation(), fam.batchDeleteOp)
			}

			// Policy allowing only deleteTags: batch delete succeeds (204), batch create denied (403).
			deleteOnly := staticTagGrants{doc: allowOnlyActionsPolicy(fam.deleteAction)}
			code, out, _, info = do(deleteOnly, http.MethodPost, fam.pathPrefix+"/"+id+"/tags/action",
				`{"action": "delete", "tags": [{"key": "k1"}]}`)
			if code != http.StatusNoContent {
				t.Fatalf("delete-only batch delete = %d %s, want 204", code, out)
			}
			if info.Operation() != fam.batchDeleteOp {
				t.Errorf("delete-only batch delete op = %q, want %q", info.Operation(), fam.batchDeleteOp)
			}
			code, out, _, _ = do(deleteOnly, http.MethodPost, fam.pathPrefix+"/"+id+"/tags/action",
				`{"action": "create", "tags": [{"key": "k2", "value": "v2"}]}`)
			if code != http.StatusForbidden {
				t.Fatalf("delete-only batch create = %d %s, want 403", code, out)
			}

			// Readonly policy (only listTags): Show, List, ListByTags succeed (200); Create, Delete, Batch create/delete denied (403).
			readOnly := staticTagGrants{doc: allowOnlyActionsPolicy(fam.listAction)}
			for _, tc := range []struct {
				op, method, path, body string
			}{
				{"show", http.MethodGet, fam.pathPrefix + "/" + id + "/tags", ""},
				{"list", http.MethodGet, fam.pathPrefix + "/tags", ""},
				{"filter", http.MethodPost, fam.pathPrefix + "/resource_instances/action", `{"action": "filter"}`},
			} {
				code, out, _, _ := do(readOnly, tc.method, tc.path, tc.body)
				if code != http.StatusOK {
					t.Errorf("readonly %s = %d %s, want 200", tc.op, code, out)
				}
			}
			for _, tc := range []struct {
				op, method, path, body string
			}{
				{"create", http.MethodPost, fam.pathPrefix + "/" + id + "/tags", `{"tag": {"key": "k", "value": "v"}}`},
				{"delete", http.MethodDelete, fam.pathPrefix + "/" + id + "/tags/k", ""},
				{"batch_create", http.MethodPost, fam.pathPrefix + "/" + id + "/tags/action", `{"action": "create", "tags": [{"key": "k", "value": "v"}]}`},
				{"batch_delete", http.MethodPost, fam.pathPrefix + "/" + id + "/tags/action", `{"action": "delete", "tags": [{"key": "k"}]}`},
			} {
				code, out, _, _ := do(readOnly, tc.method, tc.path, tc.body)
				if code != http.StatusForbidden {
					t.Errorf("readonly %s = %d %s, want 403", tc.op, code, out)
				}
			}
		})
	}
}
