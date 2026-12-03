package sdk

import (
	"crypto/rand"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/huaweicloud/huaweicloud-sdk-go-v3/core/auth/basic"
	v5 "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/iam/v5/model"
	sts "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/sts/v1/model"
	v2 "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/vpc/v2/model"
	vpcv3 "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/vpc/v3"
	v3 "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/vpc/v3/model"
)

// vpc3In builds a VPC v3 client that signs with ak and sk in project.
func vpc3In(t *testing.T, ak, sk, project string) *vpcv3.VpcClient {
	t.Helper()
	cred, err := basic.NewCredentialsBuilder().WithAk(ak).WithSk(sk).WithProjectId(project).SafeBuild()
	if err != nil {
		t.Fatal(err)
	}
	hc, err := vpcv3.VpcClientBuilder().
		WithEndpoints([]string{realEndpoint}).WithCredential(cred).WithHttpConfig(httpConfigAt(emulatorAddr)).SafeBuild()
	if err != nil {
		t.Fatal(err)
	}
	return vpcv3.NewVpcClient(hc)
}

func assertResourceTags(t *testing.T, label string, got *[]v2.ResourceTag, want []v2.ResourceTag) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s: tags is nil, want %+v", label, want)
	}
	if !slices.Equal(*got, want) {
		t.Fatalf("%s: tags = %+v, want %+v", label, *got, want)
	}
}

func assertProjectTags(t *testing.T, label string, got *[]v2.ListTag, wantKeys []string, wantValues map[string][]string) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s: tags is nil", label)
	}
	keys := make([]string, 0, len(*got))
	byKey := make(map[string][]string, len(*got))
	for _, entry := range *got {
		keys = append(keys, entry.Key)
		vals := slices.Clone(entry.Values)
		slices.Sort(vals)
		byKey[entry.Key] = vals
	}
	if !slices.Equal(keys, wantKeys) {
		t.Fatalf("%s: keys = %v, want sorted %v", label, keys, wantKeys)
	}
	for k, want := range wantValues {
		wantSorted := slices.Clone(want)
		slices.Sort(wantSorted)
		if !slices.Equal(byKey[k], wantSorted) {
			t.Fatalf("%s: key %q values = %v, want %v", label, k, byKey[k], wantSorted)
		}
	}
}

// TestVPCTags exercises every VPC, subnet, and security group tag operation
// through the official vpc/v2 client (plus v3 tag visibility on VPCs and
// security groups) in isolated accounts.
func TestVPCTags(t *testing.T) {
	t.Parallel()

	t.Run("VPC", func(t *testing.T) {
		t.Parallel()
		suffix := strings.ToLower(rand.Text()[:6])
		acct := addAccount(t, "sdk-vpc-tags-"+suffix)
		c2 := vpcIn(t, acct.AK, acct.SK, acct.ProjectID)
		c3 := vpc3In(t, acct.AK, acct.SK, acct.ProjectID)

		// Invalid create-time tag format (missing '*') -> 400 VPC.1801.
		_, err := c2.CreateVpc(&v2.CreateVpcRequest{Body: &v2.CreateVpcRequestBody{Vpc: &v2.CreateVpcOption{
			Name: ptr("sdk-tag-vpc-bad-" + suffix),
			Cidr: ptr("10.10.0.0/16"),
			Tags: &[]string{"missing-star"},
		}}})
		wantError(t, err, http.StatusBadRequest, "VPC.1801")

		makeVPC := func(name, cidr string, tags []string) string {
			t.Helper()
			created, err := c2.CreateVpc(&v2.CreateVpcRequest{Body: &v2.CreateVpcRequestBody{Vpc: &v2.CreateVpcOption{
				Name: ptr(name),
				Cidr: ptr(cidr),
				Tags: &tags,
			}}})
			if err != nil || created.Vpc == nil || created.Vpc.Id == "" {
				t.Fatalf("CreateVpc(%s): %+v, %v", name, created, err)
			}
			id := created.Vpc.Id
			t.Cleanup(func() {
				eventually(t, name+" to be deletable", func() bool {
					_, err := c2.DeleteVpc(&v2.DeleteVpcRequest{VpcId: id})
					return err == nil
				})
			})
			eventually(t, name+" to become OK", func() bool {
				shown, err := c2.ShowVpc(&v2.ShowVpcRequest{VpcId: id})
				return err == nil && shown.Vpc.Status.Value() == "OK"
			})
			return id
		}

		name1 := "sdk-tag-vpc-1-" + suffix
		name2 := "sdk-tag-vpc-2-" + suffix
		id1 := makeVPC(name1, "10.11.0.0/16", []string{"init*v1"})
		id2 := makeVPC(name2, "10.12.0.0/16", []string{"init*v2"})

		// Verify create-time tag via v2 ShowVpcTags and v3 ShowVpc.
		shownTags1, err := c2.ShowVpcTags(&v2.ShowVpcTagsRequest{VpcId: id1})
		if err != nil {
			t.Fatalf("ShowVpcTags(1): %v", err)
		}
		assertResourceTags(t, "ShowVpcTags(1 initial)", shownTags1.Tags, []v2.ResourceTag{{Key: "init", Value: "v1"}})

		v3Shown, err := c3.ShowVpc(&v3.ShowVpcRequest{VpcId: id1})
		if err != nil || v3Shown.Vpc == nil {
			t.Fatalf("v3 ShowVpc(1): %+v, %v", v3Shown, err)
		}
		if !slices.Equal(v3Shown.Vpc.Tags, []v3.Tag{{Key: "init", Value: "v1"}}) {
			t.Fatalf("v3 ShowVpc(1) tags = %+v, want [{init v1}]", v3Shown.Vpc.Tags)
		}

		// CreateVpcResourceTag: add and overwrite.
		resAdd, err := c2.CreateVpcResourceTag(&v2.CreateVpcResourceTagRequest{
			VpcId: id1,
			Body:  &v2.CreateVpcResourceTagRequestBody{Tag: &v2.ResourceTag{Key: "env", Value: "dev"}},
		})
		if err != nil || resAdd.HttpStatusCode != http.StatusNoContent {
			t.Fatalf("CreateVpcResourceTag(add) = %+v, %v", resAdd, err)
		}
		resUpd, err := c2.CreateVpcResourceTag(&v2.CreateVpcResourceTagRequest{
			VpcId: id1,
			Body:  &v2.CreateVpcResourceTagRequestBody{Tag: &v2.ResourceTag{Key: "env", Value: "prod"}},
		})
		if err != nil || resUpd.HttpStatusCode != http.StatusNoContent {
			t.Fatalf("CreateVpcResourceTag(overwrite) = %+v, %v", resUpd, err)
		}

		// BatchCreateVpcTags on both VPCs.
		batchCreate := v2.GetBatchCreateVpcTagsRequestBodyActionEnum().CREATE
		bc1, err := c2.BatchCreateVpcTags(&v2.BatchCreateVpcTagsRequest{
			VpcId: id1,
			Body: &v2.BatchCreateVpcTagsRequestBody{
				Action: batchCreate,
				Tags: []v2.ResourceTag{
					{Key: "team", Value: "network"},
					{Key: "tier", Value: "core"},
				},
			},
		})
		if err != nil || bc1.HttpStatusCode != http.StatusNoContent {
			t.Fatalf("BatchCreateVpcTags(1) = %+v, %v", bc1, err)
		}
		if _, err := c2.BatchCreateVpcTags(&v2.BatchCreateVpcTagsRequest{
			VpcId: id2,
			Body: &v2.BatchCreateVpcTagsRequestBody{
				Action: batchCreate,
				Tags: []v2.ResourceTag{
					{Key: "env", Value: "staging"},
					{Key: "team", Value: "network"},
				},
			},
		}); err != nil {
			t.Fatalf("BatchCreateVpcTags(2): %v", err)
		}

		// ListVpcTags aggregates distinct values across the project, sorted by key.
		projTags, err := c2.ListVpcTags(&v2.ListVpcTagsRequest{})
		if err != nil {
			t.Fatalf("ListVpcTags: %v", err)
		}
		assertProjectTags(t, "ListVpcTags", projTags.Tags,
			[]string{"env", "init", "team", "tier"},
			map[string][]string{
				"env":  {"prod", "staging"},
				"init": {"v1", "v2"},
				"team": {"network"},
				"tier": {"core"},
			},
		)

		// ListVpcsByTags: count, filter (AND/OR/any-value), matches, and paging.
		countAct := v2.GetListVpcsByTagsRequestBodyActionEnum().COUNT
		filterAct := v2.GetListVpcsByTagsRequestBodyActionEnum().FILTER

		counted, err := c2.ListVpcsByTags(&v2.ListVpcsByTagsRequest{Body: &v2.ListVpcsByTagsRequestBody{
			Action: countAct,
			Tags:   &[]v2.ListTag{{Key: "team", Values: []string{"network"}}},
		}})
		if err != nil || counted.TotalCount == nil || *counted.TotalCount != 2 {
			t.Fatalf("ListVpcsByTags(count) = %+v, %v", counted, err)
		}

		// Paged filter across both VPCs with AND across keys and OR across values.
		seenIDs := map[string]bool{}
		for offset := int32(0); offset < 2; offset++ {
			page, err := c2.ListVpcsByTags(&v2.ListVpcsByTagsRequest{Body: &v2.ListVpcsByTagsRequestBody{
				Action: filterAct,
				Limit:  ptr(int32(1)),
				Offset: ptr(offset),
				Tags: &[]v2.ListTag{
					{Key: "team", Values: []string{"network"}},
					{Key: "env", Values: []string{"prod", "staging"}},
				},
			}})
			if err != nil || page.TotalCount == nil || *page.TotalCount != 2 ||
				page.Resources == nil || len(*page.Resources) != 1 {
				t.Fatalf("ListVpcsByTags(page offset=%d) = %+v, %v", offset, page, err)
			}
			r := (*page.Resources)[0]
			seenIDs[r.ResourceId] = true
			if r.ResourceName == "" || r.Tags == nil || len(*r.Tags) == 0 {
				t.Errorf("ListVpcsByTags(page offset=%d) resource = %+v", offset, r)
			}
		}
		if !seenIDs[id1] || !seenIDs[id2] {
			t.Fatalf("ListVpcsByTags paged IDs = %v, want %s and %s", seenIDs, id1, id2)
		}

		// Filter with empty values (any value for key) and matches (exact resource_name).
		byAny, err := c2.ListVpcsByTags(&v2.ListVpcsByTagsRequest{Body: &v2.ListVpcsByTagsRequestBody{
			Action: filterAct,
			Tags:   &[]v2.ListTag{{Key: "tier", Values: []string{}}},
		}})
		if err != nil || byAny.TotalCount == nil || *byAny.TotalCount != 1 ||
			byAny.Resources == nil || len(*byAny.Resources) != 1 || (*byAny.Resources)[0].ResourceId != id1 {
			t.Fatalf("ListVpcsByTags(any value) = %+v, %v", byAny, err)
		}

		byMatch, err := c2.ListVpcsByTags(&v2.ListVpcsByTagsRequest{Body: &v2.ListVpcsByTagsRequestBody{
			Action:  filterAct,
			Matches: &[]v2.Match{{Key: "resource_name", Value: name2}},
		}})
		if err != nil || byMatch.TotalCount == nil || *byMatch.TotalCount != 1 ||
			byMatch.Resources == nil || len(*byMatch.Resources) != 1 ||
			(*byMatch.Resources)[0].ResourceId != id2 || (*byMatch.Resources)[0].ResourceName != name2 {
			t.Fatalf("ListVpcsByTags(matches) = %+v, %v", byMatch, err)
		}

		// Error cases: duplicate key (400 VPC.1801), bad action (400 VPC.1801), missing VPC (404 VPC.0105).
		_, err = c2.BatchCreateVpcTags(&v2.BatchCreateVpcTagsRequest{
			VpcId: id1,
			Body: &v2.BatchCreateVpcTagsRequestBody{
				Action: batchCreate,
				Tags: []v2.ResourceTag{
					{Key: "dup", Value: "1"},
					{Key: "dup", Value: "2"},
				},
			},
		})
		wantError(t, err, http.StatusBadRequest, "VPC.1801")

		_, err = c2.ListVpcsByTags(&v2.ListVpcsByTagsRequest{Body: &v2.ListVpcsByTagsRequestBody{
			Action: v2.ListVpcsByTagsRequestBodyAction{},
		}})
		wantError(t, err, http.StatusBadRequest, "VPC.1801")

		_, err = c2.ShowVpcTags(&v2.ShowVpcTagsRequest{VpcId: unknownID})
		wantError(t, err, http.StatusNotFound, "VPC.0105")
		_, err = c2.CreateVpcResourceTag(&v2.CreateVpcResourceTagRequest{
			VpcId: unknownID,
			Body:  &v2.CreateVpcResourceTagRequestBody{Tag: &v2.ResourceTag{Key: "k", Value: "v"}},
		})
		wantError(t, err, http.StatusNotFound, "VPC.0105")
		_, err = c2.DeleteVpcTag(&v2.DeleteVpcTagRequest{VpcId: unknownID, Key: "k"})
		wantError(t, err, http.StatusNotFound, "VPC.0105")

		// DeleteVpcTag (existing + absent idempotent) and BatchDeleteVpcTags.
		delSingle, err := c2.DeleteVpcTag(&v2.DeleteVpcTagRequest{VpcId: id1, Key: "tier"})
		if err != nil || delSingle.HttpStatusCode != http.StatusNoContent {
			t.Fatalf("DeleteVpcTag(tier) = %+v, %v", delSingle, err)
		}
		if _, err := c2.DeleteVpcTag(&v2.DeleteVpcTagRequest{VpcId: id1, Key: "nonexistent"}); err != nil {
			t.Fatalf("DeleteVpcTag(nonexistent): %v", err)
		}

		batchDelete := v2.GetBatchDeleteVpcTagsRequestBodyActionEnum().DELETE
		bd1, err := c2.BatchDeleteVpcTags(&v2.BatchDeleteVpcTagsRequest{
			VpcId: id1,
			Body: &v2.BatchDeleteVpcTagsRequestBody{
				Action: batchDelete,
				Tags: []v2.ResourceTag{
					{Key: "init", Value: "v1"},
					{Key: "env", Value: "ignored"},
					{Key: "nonexistent", Value: ""},
				},
			},
		})
		if err != nil || bd1.HttpStatusCode != http.StatusNoContent {
			t.Fatalf("BatchDeleteVpcTags(1) = %+v, %v", bd1, err)
		}

		afterDel, err := c2.ShowVpcTags(&v2.ShowVpcTagsRequest{VpcId: id1})
		if err != nil {
			t.Fatalf("ShowVpcTags(1 after delete): %v", err)
		}
		assertResourceTags(t, "ShowVpcTags(1 after delete)", afterDel.Tags, []v2.ResourceTag{{Key: "team", Value: "network"}})

		v3After, err := c3.ShowVpc(&v3.ShowVpcRequest{VpcId: id1})
		if err != nil || v3After.Vpc == nil || !slices.Equal(v3After.Vpc.Tags, []v3.Tag{{Key: "team", Value: "network"}}) {
			t.Fatalf("v3 ShowVpc(1 after delete) = %+v, %v", v3After, err)
		}

		if _, err := c2.DeleteVpcTag(&v2.DeleteVpcTagRequest{VpcId: id1, Key: "team"}); err != nil {
			t.Fatalf("DeleteVpcTag(team): %v", err)
		}
		emptyTags, err := c2.ShowVpcTags(&v2.ShowVpcTagsRequest{VpcId: id1})
		if err != nil {
			t.Fatalf("ShowVpcTags(1 empty): %v", err)
		}
		assertResourceTags(t, "ShowVpcTags(1 empty)", emptyTags.Tags, []v2.ResourceTag{})
	})

	t.Run("Subnet", func(t *testing.T) {
		t.Parallel()
		suffix := strings.ToLower(rand.Text()[:6])
		acct := addAccount(t, "sdk-subnet-tags-"+suffix)
		c2 := vpcIn(t, acct.AK, acct.SK, acct.ProjectID)

		vc, err := c2.CreateVpc(&v2.CreateVpcRequest{Body: &v2.CreateVpcRequestBody{Vpc: &v2.CreateVpcOption{
			Name: ptr("sdk-tag-sub-vpc-" + suffix),
			Cidr: ptr("10.20.0.0/16"),
		}}})
		if err != nil || vc.Vpc == nil {
			t.Fatalf("CreateVpc: %+v, %v", vc, err)
		}
		vpcID := vc.Vpc.Id
		t.Cleanup(func() {
			eventually(t, "parent VPC to be deletable", func() bool {
				_, err := c2.DeleteVpc(&v2.DeleteVpcRequest{VpcId: vpcID})
				return err == nil
			})
		})
		eventually(t, "parent VPC to become OK", func() bool {
			shown, err := c2.ShowVpc(&v2.ShowVpcRequest{VpcId: vpcID})
			return err == nil && shown.Vpc.Status.Value() == "OK"
		})

		// Invalid create-time tag format -> 400 VPC.1801.
		_, err = c2.CreateSubnet(&v2.CreateSubnetRequest{Body: &v2.CreateSubnetRequestBody{Subnet: &v2.CreateSubnetOption{
			Name:      "sdk-tag-sub-bad-" + suffix,
			Cidr:      "10.20.99.0/24",
			GatewayIp: "10.20.99.1",
			VpcId:     vpcID,
			Tags:      &[]string{"badtag"},
		}}})
		wantError(t, err, http.StatusBadRequest, "VPC.1801")

		makeSubnet := func(name, cidr, gw string, tags []string) string {
			t.Helper()
			sc, err := c2.CreateSubnet(&v2.CreateSubnetRequest{Body: &v2.CreateSubnetRequestBody{Subnet: &v2.CreateSubnetOption{
				Name:      name,
				Cidr:      cidr,
				GatewayIp: gw,
				VpcId:     vpcID,
				Tags:      &tags,
			}}})
			if err != nil || sc.Subnet == nil || sc.Subnet.Id == "" {
				t.Fatalf("CreateSubnet(%s): %+v, %v", name, sc, err)
			}
			id := sc.Subnet.Id
			t.Cleanup(func() {
				eventually(t, name+" to be deletable", func() bool {
					_, err := c2.DeleteSubnet(&v2.DeleteSubnetRequest{VpcId: vpcID, SubnetId: id})
					return err == nil
				})
			})
			eventually(t, name+" to become ACTIVE", func() bool {
				shown, err := c2.ShowSubnet(&v2.ShowSubnetRequest{SubnetId: id})
				return err == nil && shown.Subnet.Status.Value() == "ACTIVE"
			})
			return id
		}

		name1 := "sdk-tag-sub-1-" + suffix
		name2 := "sdk-tag-sub-2-" + suffix
		sub1 := makeSubnet(name1, "10.20.1.0/24", "10.20.1.1", []string{"tier*app"})
		sub2 := makeSubnet(name2, "10.20.2.0/24", "10.20.2.1", []string{"tier*db"})

		// Verify create-time tag via ShowSubnetTags.
		shown1, err := c2.ShowSubnetTags(&v2.ShowSubnetTagsRequest{SubnetId: sub1})
		if err != nil {
			t.Fatalf("ShowSubnetTags(1): %v", err)
		}
		assertResourceTags(t, "ShowSubnetTags(1 initial)", shown1.Tags, []v2.ResourceTag{{Key: "tier", Value: "app"}})

		// CreateSubnetTag: add and overwrite.
		resAdd, err := c2.CreateSubnetTag(&v2.CreateSubnetTagRequest{
			SubnetId: sub1,
			Body:     &v2.CreateSubnetTagRequestBody{Tag: &v2.ResourceTag{Key: "env", Value: "dev"}},
		})
		if err != nil || resAdd.HttpStatusCode != http.StatusNoContent {
			t.Fatalf("CreateSubnetTag(add) = %+v, %v", resAdd, err)
		}
		resUpd, err := c2.CreateSubnetTag(&v2.CreateSubnetTagRequest{
			SubnetId: sub1,
			Body:     &v2.CreateSubnetTagRequestBody{Tag: &v2.ResourceTag{Key: "env", Value: "prod"}},
		})
		if err != nil || resUpd.HttpStatusCode != http.StatusNoContent {
			t.Fatalf("CreateSubnetTag(overwrite) = %+v, %v", resUpd, err)
		}

		// BatchCreateSubnetTags.
		batchCreate := v2.GetBatchCreateSubnetTagsRequestBodyActionEnum().CREATE
		bc1, err := c2.BatchCreateSubnetTags(&v2.BatchCreateSubnetTagsRequest{
			SubnetId: sub1,
			Body: &v2.BatchCreateSubnetTagsRequestBody{
				Action: batchCreate,
				Tags: []v2.ResourceTag{
					{Key: "team", Value: "core"},
					{Key: "zone", Value: "a"},
				},
			},
		})
		if err != nil || bc1.HttpStatusCode != http.StatusNoContent {
			t.Fatalf("BatchCreateSubnetTags(1) = %+v, %v", bc1, err)
		}
		if _, err := c2.BatchCreateSubnetTags(&v2.BatchCreateSubnetTagsRequest{
			SubnetId: sub2,
			Body: &v2.BatchCreateSubnetTagsRequestBody{
				Action: batchCreate,
				Tags: []v2.ResourceTag{
					{Key: "env", Value: "staging"},
					{Key: "team", Value: "core"},
				},
			},
		}); err != nil {
			t.Fatalf("BatchCreateSubnetTags(2): %v", err)
		}

		// ListSubnetTags.
		projTags, err := c2.ListSubnetTags(&v2.ListSubnetTagsRequest{})
		if err != nil {
			t.Fatalf("ListSubnetTags: %v", err)
		}
		assertProjectTags(t, "ListSubnetTags", projTags.Tags,
			[]string{"env", "team", "tier", "zone"},
			map[string][]string{
				"env":  {"prod", "staging"},
				"team": {"core"},
				"tier": {"app", "db"},
				"zone": {"a"},
			},
		)

		// ListSubnetsByTags: count, paged filter, and matches.
		countAct := v2.GetListSubnetsByTagsRequestBodyActionEnum().COUNT
		filterAct := v2.GetListSubnetsByTagsRequestBodyActionEnum().FILTER

		counted, err := c2.ListSubnetsByTags(&v2.ListSubnetsByTagsRequest{Body: &v2.ListSubnetsByTagsRequestBody{
			Action: countAct,
			Tags:   &[]v2.ListTag{{Key: "team", Values: []string{"core"}}},
		}})
		if err != nil || counted.TotalCount == nil || *counted.TotalCount != 2 {
			t.Fatalf("ListSubnetsByTags(count) = %+v, %v", counted, err)
		}

		seenIDs := map[string]bool{}
		for offset := int32(0); offset < 2; offset++ {
			page, err := c2.ListSubnetsByTags(&v2.ListSubnetsByTagsRequest{Body: &v2.ListSubnetsByTagsRequestBody{
				Action: filterAct,
				Limit:  ptr(int32(1)),
				Offset: ptr(offset),
				Tags:   &[]v2.ListTag{{Key: "team", Values: []string{"core"}}},
			}})
			if err != nil || page.TotalCount == nil || *page.TotalCount != 2 ||
				page.Resources == nil || len(*page.Resources) != 1 {
				t.Fatalf("ListSubnetsByTags(page offset=%d) = %+v, %v", offset, page, err)
			}
			seenIDs[(*page.Resources)[0].ResourceId] = true
		}
		if !seenIDs[sub1] || !seenIDs[sub2] {
			t.Fatalf("ListSubnetsByTags paged IDs = %v, want %s and %s", seenIDs, sub1, sub2)
		}

		byMatch, err := c2.ListSubnetsByTags(&v2.ListSubnetsByTagsRequest{Body: &v2.ListSubnetsByTagsRequestBody{
			Action:  filterAct,
			Matches: &[]v2.Match{{Key: "resource_name", Value: name1}},
		}})
		if err != nil || byMatch.TotalCount == nil || *byMatch.TotalCount != 1 ||
			byMatch.Resources == nil || len(*byMatch.Resources) != 1 || (*byMatch.Resources)[0].ResourceId != sub1 {
			t.Fatalf("ListSubnetsByTags(matches) = %+v, %v", byMatch, err)
		}

		// Error checks.
		_, err = c2.BatchCreateSubnetTags(&v2.BatchCreateSubnetTagsRequest{
			SubnetId: sub1,
			Body: &v2.BatchCreateSubnetTagsRequestBody{
				Action: batchCreate,
				Tags:   []v2.ResourceTag{{Key: "dup", Value: "1"}, {Key: "dup", Value: "2"}},
			},
		})
		wantError(t, err, http.StatusBadRequest, "VPC.1801")
		_, err = c2.ListSubnetsByTags(&v2.ListSubnetsByTagsRequest{Body: &v2.ListSubnetsByTagsRequestBody{
			Action: v2.ListSubnetsByTagsRequestBodyAction{},
		}})
		wantError(t, err, http.StatusBadRequest, "VPC.1801")
		_, err = c2.ShowSubnetTags(&v2.ShowSubnetTagsRequest{SubnetId: unknownID})
		wantError(t, err, http.StatusNotFound, "VPC.0202")

		// DeleteSubnetTag and BatchDeleteSubnetTags.
		delSingle, err := c2.DeleteSubnetTag(&v2.DeleteSubnetTagRequest{SubnetId: sub1, Key: "zone"})
		if err != nil || delSingle.HttpStatusCode != http.StatusNoContent {
			t.Fatalf("DeleteSubnetTag(zone) = %+v, %v", delSingle, err)
		}
		if _, err := c2.DeleteSubnetTag(&v2.DeleteSubnetTagRequest{SubnetId: sub1, Key: "nonexistent"}); err != nil {
			t.Fatalf("DeleteSubnetTag(nonexistent): %v", err)
		}

		batchDelete := v2.GetBatchDeleteSubnetTagsRequestBodyActionEnum().DELETE
		bd1, err := c2.BatchDeleteSubnetTags(&v2.BatchDeleteSubnetTagsRequest{
			SubnetId: sub1,
			Body: &v2.BatchDeleteSubnetTagsRequestBody{
				Action: batchDelete,
				Tags: []v2.ResourceTag{
					{Key: "tier", Value: "app"},
					{Key: "env", Value: "ignored"},
					{Key: "nonexistent", Value: ""},
				},
			},
		})
		if err != nil || bd1.HttpStatusCode != http.StatusNoContent {
			t.Fatalf("BatchDeleteSubnetTags(1) = %+v, %v", bd1, err)
		}

		afterDel, err := c2.ShowSubnetTags(&v2.ShowSubnetTagsRequest{SubnetId: sub1})
		if err != nil {
			t.Fatalf("ShowSubnetTags(1 after delete): %v", err)
		}
		assertResourceTags(t, "ShowSubnetTags(1 after delete)", afterDel.Tags, []v2.ResourceTag{{Key: "team", Value: "core"}})

		if _, err := c2.DeleteSubnetTag(&v2.DeleteSubnetTagRequest{SubnetId: sub1, Key: "team"}); err != nil {
			t.Fatalf("DeleteSubnetTag(team): %v", err)
		}
		emptyTags, err := c2.ShowSubnetTags(&v2.ShowSubnetTagsRequest{SubnetId: sub1})
		if err != nil {
			t.Fatalf("ShowSubnetTags(1 empty): %v", err)
		}
		assertResourceTags(t, "ShowSubnetTags(1 empty)", emptyTags.Tags, []v2.ResourceTag{})
	})

	t.Run("SecurityGroup", func(t *testing.T) {
		t.Parallel()
		suffix := strings.ToLower(rand.Text()[:6])
		acct := addAccount(t, "sdk-sg-tags-"+suffix)
		c2 := vpcIn(t, acct.AK, acct.SK, acct.ProjectID)
		c3 := vpc3In(t, acct.AK, acct.SK, acct.ProjectID)

		makeSG := func(name string, tags []v3.ResourceTag) string {
			t.Helper()
			gc, err := c3.CreateSecurityGroup(&v3.CreateSecurityGroupRequest{
				Body: &v3.CreateSecurityGroupRequestBody{
					SecurityGroup: &v3.CreateSecurityGroupOption{
						Name: name,
						Tags: &tags,
					},
				},
			})
			if err != nil || gc.SecurityGroup == nil || gc.SecurityGroup.Id == "" {
				t.Fatalf("CreateSecurityGroup(%s): %+v, %v", name, gc, err)
			}
			id := gc.SecurityGroup.Id
			t.Cleanup(func() {
				_, _ = c3.DeleteSecurityGroup(&v3.DeleteSecurityGroupRequest{SecurityGroupId: id})
			})
			return id
		}

		name1 := "sdk-tag-sg-1-" + suffix
		name2 := "sdk-tag-sg-2-" + suffix
		sg1 := makeSG(name1, []v3.ResourceTag{{Key: "role", Value: "web"}})
		sg2 := makeSG(name2, []v3.ResourceTag{{Key: "role", Value: "api"}})

		// Verify create-time tag via v2 ShowSecurityGroupTags and v3 ShowSecurityGroup.
		shown1, err := c2.ShowSecurityGroupTags(&v2.ShowSecurityGroupTagsRequest{SecurityGroupId: sg1})
		if err != nil {
			t.Fatalf("ShowSecurityGroupTags(1): %v", err)
		}
		assertResourceTags(t, "ShowSecurityGroupTags(1 initial)", shown1.Tags, []v2.ResourceTag{{Key: "role", Value: "web"}})

		v3Shown, err := c3.ShowSecurityGroup(&v3.ShowSecurityGroupRequest{SecurityGroupId: sg1})
		if err != nil || v3Shown.SecurityGroup == nil || !slices.Equal(v3Shown.SecurityGroup.Tags, []v3.ResourceTag{{Key: "role", Value: "web"}}) {
			t.Fatalf("v3 ShowSecurityGroup(1) = %+v, %v", v3Shown, err)
		}

		// CreateSecurityGroupTag: add and overwrite.
		resAdd, err := c2.CreateSecurityGroupTag(&v2.CreateSecurityGroupTagRequest{
			SecurityGroupId: sg1,
			Body:            &v2.CreateSecurityGroupTagRequestBody{Tag: &v2.ResourceTag{Key: "env", Value: "dev"}},
		})
		if err != nil || resAdd.HttpStatusCode != http.StatusNoContent {
			t.Fatalf("CreateSecurityGroupTag(add) = %+v, %v", resAdd, err)
		}
		resUpd, err := c2.CreateSecurityGroupTag(&v2.CreateSecurityGroupTagRequest{
			SecurityGroupId: sg1,
			Body:            &v2.CreateSecurityGroupTagRequestBody{Tag: &v2.ResourceTag{Key: "env", Value: "prod"}},
		})
		if err != nil || resUpd.HttpStatusCode != http.StatusNoContent {
			t.Fatalf("CreateSecurityGroupTag(overwrite) = %+v, %v", resUpd, err)
		}

		// BatchCreateSecurityGroupTags.
		batchCreate := v2.GetBatchCreateSecurityGroupTagsRequestBodyActionEnum().CREATE
		bc1, err := c2.BatchCreateSecurityGroupTags(&v2.BatchCreateSecurityGroupTagsRequest{
			SecurityGroupId: sg1,
			Body: &v2.BatchCreateSecurityGroupTagsRequestBody{
				Action: batchCreate,
				Tags: []v2.ResourceTag{
					{Key: "team", Value: "sec"},
					{Key: "tier", Value: "edge"},
				},
			},
		})
		if err != nil || bc1.HttpStatusCode != http.StatusNoContent {
			t.Fatalf("BatchCreateSecurityGroupTags(1) = %+v, %v", bc1, err)
		}
		if _, err := c2.BatchCreateSecurityGroupTags(&v2.BatchCreateSecurityGroupTagsRequest{
			SecurityGroupId: sg2,
			Body: &v2.BatchCreateSecurityGroupTagsRequestBody{
				Action: batchCreate,
				Tags: []v2.ResourceTag{
					{Key: "env", Value: "staging"},
					{Key: "team", Value: "sec"},
				},
			},
		}); err != nil {
			t.Fatalf("BatchCreateSecurityGroupTags(2): %v", err)
		}

		// ListSecurityGroupTags.
		projTags, err := c2.ListSecurityGroupTags(&v2.ListSecurityGroupTagsRequest{})
		if err != nil {
			t.Fatalf("ListSecurityGroupTags: %v", err)
		}
		assertProjectTags(t, "ListSecurityGroupTags", projTags.Tags,
			[]string{"env", "role", "team", "tier"},
			map[string][]string{
				"env":  {"prod", "staging"},
				"role": {"api", "web"},
				"team": {"sec"},
				"tier": {"edge"},
			},
		)

		// ListSecurityGroupsByTags: count, paged filter, and matches.
		countAct := v2.GetListSecurityGroupsByTagsRequestBodyActionEnum().COUNT
		filterAct := v2.GetListSecurityGroupsByTagsRequestBodyActionEnum().FILTER

		counted, err := c2.ListSecurityGroupsByTags(&v2.ListSecurityGroupsByTagsRequest{Body: &v2.ListSecurityGroupsByTagsRequestBody{
			Action: countAct,
			Tags:   &[]v2.ListTag{{Key: "team", Values: []string{"sec"}}},
		}})
		if err != nil || counted.TotalCount == nil || *counted.TotalCount != 2 {
			t.Fatalf("ListSecurityGroupsByTags(count) = %+v, %v", counted, err)
		}

		seenIDs := map[string]bool{}
		for offset := int32(0); offset < 2; offset++ {
			page, err := c2.ListSecurityGroupsByTags(&v2.ListSecurityGroupsByTagsRequest{Body: &v2.ListSecurityGroupsByTagsRequestBody{
				Action: filterAct,
				Limit:  ptr(int32(1)),
				Offset: ptr(offset),
				Tags:   &[]v2.ListTag{{Key: "team", Values: []string{"sec"}}},
			}})
			if err != nil || page.TotalCount == nil || *page.TotalCount != 2 ||
				page.Resources == nil || len(*page.Resources) != 1 {
				t.Fatalf("ListSecurityGroupsByTags(page offset=%d) = %+v, %v", offset, page, err)
			}
			seenIDs[(*page.Resources)[0].ResourceId] = true
		}
		if !seenIDs[sg1] || !seenIDs[sg2] {
			t.Fatalf("ListSecurityGroupsByTags paged IDs = %v, want %s and %s", seenIDs, sg1, sg2)
		}

		byMatch, err := c2.ListSecurityGroupsByTags(&v2.ListSecurityGroupsByTagsRequest{Body: &v2.ListSecurityGroupsByTagsRequestBody{
			Action:  filterAct,
			Matches: &[]v2.Match{{Key: "resource_name", Value: name2}},
		}})
		if err != nil || byMatch.TotalCount == nil || *byMatch.TotalCount != 1 ||
			byMatch.Resources == nil || len(*byMatch.Resources) != 1 || (*byMatch.Resources)[0].ResourceId != sg2 {
			t.Fatalf("ListSecurityGroupsByTags(matches) = %+v, %v", byMatch, err)
		}

		// Error checks.
		_, err = c2.BatchCreateSecurityGroupTags(&v2.BatchCreateSecurityGroupTagsRequest{
			SecurityGroupId: sg1,
			Body: &v2.BatchCreateSecurityGroupTagsRequestBody{
				Action: batchCreate,
				Tags:   []v2.ResourceTag{{Key: "dup", Value: "1"}, {Key: "dup", Value: "2"}},
			},
		})
		wantError(t, err, http.StatusBadRequest, "VPC.1801")
		_, err = c2.ListSecurityGroupsByTags(&v2.ListSecurityGroupsByTagsRequest{Body: &v2.ListSecurityGroupsByTagsRequestBody{
			Action: v2.ListSecurityGroupsByTagsRequestBodyAction{},
		}})
		wantError(t, err, http.StatusBadRequest, "VPC.1801")
		_, err = c2.ShowSecurityGroupTags(&v2.ShowSecurityGroupTagsRequest{SecurityGroupId: unknownID})
		wantError(t, err, http.StatusNotFound, "VPC.0603")

		// DeleteSecurityGroupTag and BatchDeleteSecurityGroupTags.
		delSingle, err := c2.DeleteSecurityGroupTag(&v2.DeleteSecurityGroupTagRequest{SecurityGroupId: sg1, Key: "tier"})
		if err != nil || delSingle.HttpStatusCode != http.StatusNoContent {
			t.Fatalf("DeleteSecurityGroupTag(tier) = %+v, %v", delSingle, err)
		}
		if _, err := c2.DeleteSecurityGroupTag(&v2.DeleteSecurityGroupTagRequest{SecurityGroupId: sg1, Key: "nonexistent"}); err != nil {
			t.Fatalf("DeleteSecurityGroupTag(nonexistent): %v", err)
		}

		batchDelete := v2.GetBatchDeleteSecurityGroupTagsRequestBodyActionEnum().DELETE
		bd1, err := c2.BatchDeleteSecurityGroupTags(&v2.BatchDeleteSecurityGroupTagsRequest{
			SecurityGroupId: sg1,
			Body: &v2.BatchDeleteSecurityGroupTagsRequestBody{
				Action: batchDelete,
				Tags: []v2.ResourceTag{
					{Key: "role", Value: "web"},
					{Key: "env", Value: "ignored"},
					{Key: "nonexistent", Value: ""},
				},
			},
		})
		if err != nil || bd1.HttpStatusCode != http.StatusNoContent {
			t.Fatalf("BatchDeleteSecurityGroupTags(1) = %+v, %v", bd1, err)
		}

		afterDel, err := c2.ShowSecurityGroupTags(&v2.ShowSecurityGroupTagsRequest{SecurityGroupId: sg1})
		if err != nil {
			t.Fatalf("ShowSecurityGroupTags(1 after delete): %v", err)
		}
		assertResourceTags(t, "ShowSecurityGroupTags(1 after delete)", afterDel.Tags, []v2.ResourceTag{{Key: "team", Value: "sec"}})

		v3After, err := c3.ShowSecurityGroup(&v3.ShowSecurityGroupRequest{SecurityGroupId: sg1})
		if err != nil || v3After.SecurityGroup == nil || !slices.Equal(v3After.SecurityGroup.Tags, []v3.ResourceTag{{Key: "team", Value: "sec"}}) {
			t.Fatalf("v3 ShowSecurityGroup(1 after delete) = %+v, %v", v3After, err)
		}

		if _, err := c2.DeleteSecurityGroupTag(&v2.DeleteSecurityGroupTagRequest{SecurityGroupId: sg1, Key: "team"}); err != nil {
			t.Fatalf("DeleteSecurityGroupTag(team): %v", err)
		}
		emptyTags, err := c2.ShowSecurityGroupTags(&v2.ShowSecurityGroupTagsRequest{SecurityGroupId: sg1})
		if err != nil {
			t.Fatalf("ShowSecurityGroupTags(1 empty): %v", err)
		}
		assertResourceTags(t, "ShowSecurityGroupTags(1 empty)", emptyTags.Tags, []v2.ResourceTag{})
	})
}

// TestVPCTagsPermissions runs only with WEISTACK_SDK_IAM=enforce. In an
// isolated account it creates a readonly IAM 5.0 user granted only tag list
// permissions for VPCs, subnets, and security groups, and verifies that reads
// succeed while single/batch create and delete are refused with 403.
func TestVPCTagsPermissions(t *testing.T) {
	if !enforcing {
		t.Skip("set WEISTACK_SDK_IAM=enforce")
	}
	t.Parallel()
	suffix := strings.ToLower(rand.Text()[:6])

	acct := addAccount(t, "sdk-vpc-tags-perm-"+suffix)
	_, acctIAM5 := iamClientsAs(t, acct.AK, acct.SK)
	rootV2 := vpcIn(t, acct.AK, acct.SK, acct.ProjectID)
	rootV3 := vpc3In(t, acct.AK, acct.SK, acct.ProjectID)
	acctSTS := stsIn(t, acct.AK, acct.SK, acct.ProjectID)

	// Root user creates a fixture VPC, subnet, and security group.
	vc, err := rootV2.CreateVpc(&v2.CreateVpcRequest{Body: &v2.CreateVpcRequestBody{Vpc: &v2.CreateVpcOption{
		Name: ptr("sdk-perm-vpc-" + suffix),
		Cidr: ptr("10.30.0.0/16"),
		Tags: &[]string{"env*prod"},
	}}})
	if err != nil || vc.Vpc == nil {
		t.Fatalf("CreateVpc(fixture): %+v, %v", vc, err)
	}
	vpcID := vc.Vpc.Id
	t.Cleanup(func() {
		eventually(t, "fixture VPC to be deletable", func() bool {
			_, err := rootV2.DeleteVpc(&v2.DeleteVpcRequest{VpcId: vpcID})
			return err == nil
		})
	})
	eventually(t, "fixture VPC to become OK", func() bool {
		shown, err := rootV2.ShowVpc(&v2.ShowVpcRequest{VpcId: vpcID})
		return err == nil && shown.Vpc.Status.Value() == "OK"
	})

	sc, err := rootV2.CreateSubnet(&v2.CreateSubnetRequest{Body: &v2.CreateSubnetRequestBody{Subnet: &v2.CreateSubnetOption{
		Name:      "sdk-perm-sub-" + suffix,
		Cidr:      "10.30.1.0/24",
		GatewayIp: "10.30.1.1",
		VpcId:     vpcID,
		Tags:      &[]string{"tier*app"},
	}}})
	if err != nil || sc.Subnet == nil {
		t.Fatalf("CreateSubnet(fixture): %+v, %v", sc, err)
	}
	subID := sc.Subnet.Id
	t.Cleanup(func() {
		eventually(t, "fixture subnet to be deletable", func() bool {
			_, err := rootV2.DeleteSubnet(&v2.DeleteSubnetRequest{VpcId: vpcID, SubnetId: subID})
			return err == nil
		})
	})
	eventually(t, "fixture subnet to become ACTIVE", func() bool {
		shown, err := rootV2.ShowSubnet(&v2.ShowSubnetRequest{SubnetId: subID})
		return err == nil && shown.Subnet.Status.Value() == "ACTIVE"
	})

	gc, err := rootV3.CreateSecurityGroup(&v3.CreateSecurityGroupRequest{
		Body: &v3.CreateSecurityGroupRequestBody{
			SecurityGroup: &v3.CreateSecurityGroupOption{
				Name: "sdk-perm-sg-" + suffix,
				Tags: &[]v3.ResourceTag{{Key: "role", Value: "web"}},
			},
		},
	})
	if err != nil || gc.SecurityGroup == nil {
		t.Fatalf("CreateSecurityGroup(fixture): %+v, %v", gc, err)
	}
	sgID := gc.SecurityGroup.Id
	t.Cleanup(func() {
		_, _ = rootV3.DeleteSecurityGroup(&v3.DeleteSecurityGroupRequest{SecurityGroupId: sgID})
	})

	// Create IAM 5.0 readonly user with tag list actions only.
	u, err := acctIAM5.CreateUserV5(&v5.CreateUserV5Request{
		Body: &v5.CreateUserReqBody{Name: "sdk-vpc-tag-reader-" + suffix, Enabled: true},
	})
	if err != nil {
		t.Fatalf("CreateUserV5: %v", err)
	}
	uid := u.User.UserId
	t.Cleanup(func() {
		_, _ = acctIAM5.DeleteUserV5(&v5.DeleteUserV5Request{UserId: uid})
	})

	akResp, err := acctIAM5.CreateAccessKeyV5(&v5.CreateAccessKeyV5Request{UserId: uid})
	if err != nil {
		t.Fatalf("CreateAccessKeyV5: %v", err)
	}

	const readonlyPolicy = `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["vpc:vpcs:listTags","vpc:subnets:listTags","vpc:securityGroups:listTags"]}]}`
	pol, err := acctIAM5.CreatePolicyV5(&v5.CreatePolicyV5Request{
		Body: &v5.CreatePolicyReqBody{
			PolicyName:     "sdk-vpc-tag-reader-" + suffix,
			PolicyDocument: readonlyPolicy,
		},
	})
	if err != nil {
		t.Fatalf("CreatePolicyV5: %v", err)
	}
	pid := pol.Policy.PolicyId
	t.Cleanup(func() {
		_, _ = acctIAM5.DeletePolicyV5(&v5.DeletePolicyV5Request{PolicyId: pid})
	})
	if _, err := acctIAM5.AttachUserPolicyV5(&v5.AttachUserPolicyV5Request{
		PolicyId: pid,
		Body:     &v5.AttachUserPolicyReqBody{UserId: uid},
	}); err != nil {
		t.Fatalf("AttachUserPolicyV5: %v", err)
	}
	t.Cleanup(func() {
		_, _ = acctIAM5.DetachUserPolicyV5(&v5.DetachUserPolicyV5Request{
			PolicyId: pid,
			Body:     &v5.DetachUserPolicyReqBody{UserId: uid},
		})
	})

	reader := vpcIn(t, akResp.AccessKey.AccessKeyId, akResp.AccessKey.SecretAccessKey, acct.ProjectID)

	// --- VPC: reads allowed, writes denied ---------------------------
	if res, err := reader.ShowVpcTags(&v2.ShowVpcTagsRequest{VpcId: vpcID}); err != nil || res.HttpStatusCode != http.StatusOK {
		t.Fatalf("reader ShowVpcTags = %+v, %v", res, err)
	}
	if res, err := reader.ListVpcTags(&v2.ListVpcTagsRequest{}); err != nil || res.HttpStatusCode != http.StatusOK {
		t.Fatalf("reader ListVpcTags = %+v, %v", res, err)
	}
	if res, err := reader.ListVpcsByTags(&v2.ListVpcsByTagsRequest{Body: &v2.ListVpcsByTagsRequestBody{
		Action: v2.GetListVpcsByTagsRequestBodyActionEnum().FILTER,
	}}); err != nil || res.HttpStatusCode != http.StatusOK || res.TotalCount == nil || *res.TotalCount != 1 {
		t.Fatalf("reader ListVpcsByTags(filter) = %+v, %v", res, err)
	}
	if res, err := reader.ListVpcsByTags(&v2.ListVpcsByTagsRequest{Body: &v2.ListVpcsByTagsRequestBody{
		Action: v2.GetListVpcsByTagsRequestBodyActionEnum().COUNT,
	}}); err != nil || res.HttpStatusCode != http.StatusOK || res.TotalCount == nil || *res.TotalCount != 1 {
		t.Fatalf("reader ListVpcsByTags(count) = %+v, %v", res, err)
	}

	_, err = reader.CreateVpcResourceTag(&v2.CreateVpcResourceTagRequest{
		VpcId: vpcID,
		Body:  &v2.CreateVpcResourceTagRequestBody{Tag: &v2.ResourceTag{Key: "k", Value: "v"}},
	})
	denialOf(t, err, "WeiStack.0403")
	_, err = reader.DeleteVpcTag(&v2.DeleteVpcTagRequest{VpcId: vpcID, Key: "env"})
	denialOf(t, err, "WeiStack.0403")
	_, err = reader.BatchCreateVpcTags(&v2.BatchCreateVpcTagsRequest{
		VpcId: vpcID,
		Body: &v2.BatchCreateVpcTagsRequestBody{
			Action: v2.GetBatchCreateVpcTagsRequestBodyActionEnum().CREATE,
			Tags:   []v2.ResourceTag{{Key: "k", Value: "v"}},
		},
	})
	encCreate := denialOf(t, err, "WeiStack.0403")
	_, err = reader.BatchDeleteVpcTags(&v2.BatchDeleteVpcTagsRequest{
		VpcId: vpcID,
		Body: &v2.BatchDeleteVpcTagsRequestBody{
			Action: v2.GetBatchDeleteVpcTagsRequestBodyActionEnum().DELETE,
			Tags:   []v2.ResourceTag{{Key: "env", Value: "prod"}},
		},
	})
	encDelete := denialOf(t, err, "WeiStack.0403")

	// Decode the batch create and batch delete denials to confirm deferred authz actions.
	decCreate, err := acctSTS.DecodeAuthorizationMessage(&sts.DecodeAuthorizationMessageRequest{
		Body: &sts.DecodeAuthorizationMessageReq{EncodedMessage: encCreate},
	})
	if err != nil || decCreate.DecodedMessage == nil || !strings.Contains(*decCreate.DecodedMessage, `"action":"vpc:vpcs:createTags"`) {
		t.Fatalf("DecodeAuthorizationMessage(batch create) = %+v, %v", decCreate, err)
	}
	decDelete, err := acctSTS.DecodeAuthorizationMessage(&sts.DecodeAuthorizationMessageRequest{
		Body: &sts.DecodeAuthorizationMessageReq{EncodedMessage: encDelete},
	})
	if err != nil || decDelete.DecodedMessage == nil || !strings.Contains(*decDelete.DecodedMessage, `"action":"vpc:vpcs:deleteTags"`) {
		t.Fatalf("DecodeAuthorizationMessage(batch delete) = %+v, %v", decDelete, err)
	}

	// --- Subnet: reads allowed, writes denied ------------------------
	if res, err := reader.ShowSubnetTags(&v2.ShowSubnetTagsRequest{SubnetId: subID}); err != nil || res.HttpStatusCode != http.StatusOK {
		t.Fatalf("reader ShowSubnetTags = %+v, %v", res, err)
	}
	if res, err := reader.ListSubnetTags(&v2.ListSubnetTagsRequest{}); err != nil || res.HttpStatusCode != http.StatusOK {
		t.Fatalf("reader ListSubnetTags = %+v, %v", res, err)
	}
	if res, err := reader.ListSubnetsByTags(&v2.ListSubnetsByTagsRequest{Body: &v2.ListSubnetsByTagsRequestBody{
		Action: v2.GetListSubnetsByTagsRequestBodyActionEnum().FILTER,
	}}); err != nil || res.HttpStatusCode != http.StatusOK || res.TotalCount == nil || *res.TotalCount != 1 {
		t.Fatalf("reader ListSubnetsByTags(filter) = %+v, %v", res, err)
	}
	if res, err := reader.ListSubnetsByTags(&v2.ListSubnetsByTagsRequest{Body: &v2.ListSubnetsByTagsRequestBody{
		Action: v2.GetListSubnetsByTagsRequestBodyActionEnum().COUNT,
	}}); err != nil || res.HttpStatusCode != http.StatusOK || res.TotalCount == nil || *res.TotalCount != 1 {
		t.Fatalf("reader ListSubnetsByTags(count) = %+v, %v", res, err)
	}

	_, err = reader.CreateSubnetTag(&v2.CreateSubnetTagRequest{
		SubnetId: subID,
		Body:     &v2.CreateSubnetTagRequestBody{Tag: &v2.ResourceTag{Key: "k", Value: "v"}},
	})
	denialOf(t, err, "WeiStack.0403")
	_, err = reader.DeleteSubnetTag(&v2.DeleteSubnetTagRequest{SubnetId: subID, Key: "tier"})
	denialOf(t, err, "WeiStack.0403")
	_, err = reader.BatchCreateSubnetTags(&v2.BatchCreateSubnetTagsRequest{
		SubnetId: subID,
		Body: &v2.BatchCreateSubnetTagsRequestBody{
			Action: v2.GetBatchCreateSubnetTagsRequestBodyActionEnum().CREATE,
			Tags:   []v2.ResourceTag{{Key: "k", Value: "v"}},
		},
	})
	denialOf(t, err, "WeiStack.0403")
	_, err = reader.BatchDeleteSubnetTags(&v2.BatchDeleteSubnetTagsRequest{
		SubnetId: subID,
		Body: &v2.BatchDeleteSubnetTagsRequestBody{
			Action: v2.GetBatchDeleteSubnetTagsRequestBodyActionEnum().DELETE,
			Tags:   []v2.ResourceTag{{Key: "tier", Value: "app"}},
		},
	})
	denialOf(t, err, "WeiStack.0403")

	// --- Security group: reads allowed, writes denied ----------------
	if res, err := reader.ShowSecurityGroupTags(&v2.ShowSecurityGroupTagsRequest{SecurityGroupId: sgID}); err != nil || res.HttpStatusCode != http.StatusOK {
		t.Fatalf("reader ShowSecurityGroupTags = %+v, %v", res, err)
	}
	if res, err := reader.ListSecurityGroupTags(&v2.ListSecurityGroupTagsRequest{}); err != nil || res.HttpStatusCode != http.StatusOK {
		t.Fatalf("reader ListSecurityGroupTags = %+v, %v", res, err)
	}
	if res, err := reader.ListSecurityGroupsByTags(&v2.ListSecurityGroupsByTagsRequest{Body: &v2.ListSecurityGroupsByTagsRequestBody{
		Action: v2.GetListSecurityGroupsByTagsRequestBodyActionEnum().FILTER,
	}}); err != nil || res.HttpStatusCode != http.StatusOK || res.TotalCount == nil || *res.TotalCount < 1 {
		t.Fatalf("reader ListSecurityGroupsByTags(filter) = %+v, %v", res, err)
	}
	if res, err := reader.ListSecurityGroupsByTags(&v2.ListSecurityGroupsByTagsRequest{Body: &v2.ListSecurityGroupsByTagsRequestBody{
		Action: v2.GetListSecurityGroupsByTagsRequestBodyActionEnum().COUNT,
	}}); err != nil || res.HttpStatusCode != http.StatusOK || res.TotalCount == nil || *res.TotalCount < 1 {
		t.Fatalf("reader ListSecurityGroupsByTags(count) = %+v, %v", res, err)
	}

	_, err = reader.CreateSecurityGroupTag(&v2.CreateSecurityGroupTagRequest{
		SecurityGroupId: sgID,
		Body:            &v2.CreateSecurityGroupTagRequestBody{Tag: &v2.ResourceTag{Key: "k", Value: "v"}},
	})
	denialOf(t, err, "WeiStack.0403")
	_, err = reader.DeleteSecurityGroupTag(&v2.DeleteSecurityGroupTagRequest{SecurityGroupId: sgID, Key: "role"})
	denialOf(t, err, "WeiStack.0403")
	_, err = reader.BatchCreateSecurityGroupTags(&v2.BatchCreateSecurityGroupTagsRequest{
		SecurityGroupId: sgID,
		Body: &v2.BatchCreateSecurityGroupTagsRequestBody{
			Action: v2.GetBatchCreateSecurityGroupTagsRequestBodyActionEnum().CREATE,
			Tags:   []v2.ResourceTag{{Key: "k", Value: "v"}},
		},
	})
	denialOf(t, err, "WeiStack.0403")
	_, err = reader.BatchDeleteSecurityGroupTags(&v2.BatchDeleteSecurityGroupTagsRequest{
		SecurityGroupId: sgID,
		Body: &v2.BatchDeleteSecurityGroupTagsRequestBody{
			Action: v2.GetBatchDeleteSecurityGroupTagsRequestBodyActionEnum().DELETE,
			Tags:   []v2.ResourceTag{{Key: "role", Value: "web"}},
		},
	})
	denialOf(t, err, "WeiStack.0403")
}
