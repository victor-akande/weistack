package sdk

import (
	"crypto/rand"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/huaweicloud/huaweicloud-sdk-go-v3/core/auth/basic"
	ecsv2 "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/ecs/v2"
	ecs "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/ecs/v2/model"
	v5 "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/iam/v5/model"
	imsv2 "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/ims/v2"
	ims "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/ims/v2/model"
	v2 "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/vpc/v2/model"
)

func imsIn(t *testing.T, ak, sk, project string) *imsv2.ImsClient {
	t.Helper()
	cred, err := basic.NewCredentialsBuilder().WithAk(ak).WithSk(sk).WithProjectId(project).SafeBuild()
	if err != nil {
		t.Fatal(err)
	}
	hc, err := imsv2.ImsClientBuilder().
		WithEndpoints([]string{"http://ims." + region + ".myhuaweicloud.com"}).
		WithCredential(cred).
		WithHttpConfig(httpConfig()).
		SafeBuild()
	if err != nil {
		t.Fatal(err)
	}
	return imsv2.NewImsClient(hc)
}

func ecsIn(t *testing.T, ak, sk, project string) *ecsv2.EcsClient {
	t.Helper()
	cred, err := basic.NewCredentialsBuilder().WithAk(ak).WithSk(sk).WithProjectId(project).SafeBuild()
	if err != nil {
		t.Fatal(err)
	}
	hc, err := ecsv2.EcsClientBuilder().
		WithEndpoints([]string{"http://ecs." + region + ".myhuaweicloud.com"}).
		WithCredential(cred).
		WithHttpConfig(httpConfig()).
		SafeBuild()
	if err != nil {
		t.Fatal(err)
	}
	return ecsv2.NewEcsClient(hc)
}

func newIMS(t *testing.T) *imsv2.ImsClient {
	t.Helper()
	hc, err := imsv2.ImsClientBuilder().
		WithEndpoints([]string{"http://ims." + region + ".myhuaweicloud.com"}).
		WithCredential(credentials(t)).
		WithHttpConfig(httpConfig()).
		SafeBuild()
	if err != nil {
		t.Fatalf("building IMS client: %v", err)
	}
	return imsv2.NewImsClient(hc)
}

// TestPublicImages finds a public image the way a learner's script
// would before creating a server: list with filters, then show by ID.
func TestPublicImages(t *testing.T) {
	c := newIMS(t)

	gold := ims.GetListImagesRequestImagetypeEnum().GOLD
	listed, err := c.ListImages(&ims.ListImagesRequest{
		Imagetype: &gold,
		Name:      ptr("Ubuntu 22.04 server 64bit"),
	})
	if err != nil {
		t.Fatalf("ListImages: %v", err)
	}
	if listed.Images == nil || len(*listed.Images) != 1 {
		t.Fatalf("ListImages returned %+v, want exactly the Ubuntu 22.04 image", listed.Images)
	}
	img := (*listed.Images)[0]
	if img.Id == "" || img.Name != "Ubuntu 22.04 server 64bit" || img.MinDisk != 40 || img.MinRam != 1024 || !img.Protected {
		t.Errorf("image = %+v", img)
	}
	// Values the SDK decodes into its own enum types.
	if img.Status.Value() != "active" || img.Visibility.Value() != "public" || img.Imagetype.Value() != "gold" ||
		img.OsType.Value() != "Linux" || img.Platform == nil || img.Platform.Value() != "Ubuntu" ||
		img.OsBit == nil || img.OsBit.Value() != "64" {
		t.Errorf("enum fields: status %q visibility %q type %q os %q", img.Status.Value(), img.Visibility.Value(), img.Imagetype.Value(), img.OsType.Value())
	}
	if img.OsVersion == nil || *img.OsVersion != "Ubuntu 22.04 server 64bit" || img.CreatedAt == "" || img.Self == "" {
		t.Errorf("image = %+v", img)
	}

	shown, err := c.GlanceShowImage(&ims.GlanceShowImageRequest{ImageId: img.Id})
	if err != nil {
		t.Fatalf("GlanceShowImage: %v", err)
	}
	if shown.Id == nil || *shown.Id != img.Id || shown.Name == nil || *shown.Name != img.Name ||
		shown.Status == nil || shown.Status.Value() != "active" || shown.MinDisk == nil || *shown.MinDisk != 40 {
		t.Errorf("GlanceShowImage = %+v", shown)
	}

	_, err = c.GlanceShowImage(&ims.GlanceShowImageRequest{ImageId: unknownID})
	wantError(t, err, 404, "IMG.0027")
	_, err = c.ListImages(&ims.ListImagesRequest{Limit: ptr(int32(5000))})
	wantError(t, err, 400, "IMG.0001")
}

// TestImagePaging walks the public images two at a time, following
// page_info.next_marker until it is absent.
func TestImagePaging(t *testing.T) {
	c := newIMS(t)

	gold := ims.GetListImagesRequestImagetypeEnum().GOLD
	sortKey := ims.GetListImagesRequestSortKeyEnum().NAME
	sortDir := ims.GetListImagesRequestSortDirEnum().ASC

	var (
		names  []string
		marker *string
	)
	for pages := 0; ; pages++ {
		if pages > 20 {
			t.Fatal("paging did not terminate")
		}
		res, err := c.ListImages(&ims.ListImagesRequest{
			Imagetype: &gold, SortKey: &sortKey, SortDir: &sortDir, Limit: ptr(int32(2)), Marker: marker,
		})
		if err != nil {
			t.Fatalf("ListImages: %v", err)
		}
		if res.Images != nil {
			for _, img := range *res.Images {
				names = append(names, img.Name)
			}
		}
		if res.PageInfo == nil || res.PageInfo.NextMarker == "" {
			break
		}
		marker = &res.PageInfo.NextMarker
	}

	if len(names) < 8 {
		t.Fatalf("paging returned %d public images, want at least the 8 built-in ones: %v", len(names), names)
	}
	for i := 1; i < len(names); i++ {
		if names[i-1] >= names[i] {
			t.Fatalf("names are not strictly ascending (duplicate or misordered): %v", names)
		}
	}
}

// TestPrivateImageErrors covers the private image operations as far as
// they go without a server to make an image of. The full create ->
// active -> update -> delete flow is exercised with ECS.
func TestPrivateImageErrors(t *testing.T) {
	c := newIMS(t)

	listed, err := c.ListImages(&ims.ListImagesRequest{Name: ptr("CentOS 7.9 64bit")})
	if err != nil || listed.Images == nil || len(*listed.Images) != 1 {
		t.Fatalf("ListImages = %+v, %v", listed, err)
	}
	public := (*listed.Images)[0].Id

	_, err = c.CreateImage(&ims.CreateImageRequest{Body: &ims.CreateImageRequestBody{
		Name: ptr("from-nowhere"), InstanceId: ptr(unknownID),
	}})
	wantError(t, err, 400, "IMG.0005")
	_, err = c.CreateImage(&ims.CreateImageRequest{Body: &ims.CreateImageRequestBody{InstanceId: ptr(unknownID)}})
	wantError(t, err, 400, "IMG.0013")

	replace := ims.GetUpdateImageRequestBodyOpEnum().REPLACE
	_, err = c.UpdateImage(&ims.UpdateImageRequest{ImageId: public, Body: &[]ims.UpdateImageRequestBody{
		{Op: replace, Path: "/name", Value: "mine-now"},
	}})
	wantError(t, err, 400, "IMG.0047")

	_, err = c.GlanceDeleteImage(&ims.GlanceDeleteImageRequest{ImageId: public})
	wantError(t, err, 400, "IMG.0094")
	_, err = c.GlanceDeleteImage(&ims.GlanceDeleteImageRequest{ImageId: unknownID})
	wantError(t, err, 404, "IMG.0027")

	_, err = c.ShowJob(&ims.ShowJobRequest{JobId: "00000000000000000000000000000000"})
	wantError(t, err, 400, "IMG.0023")
}

func assertIMSTags(t *testing.T, label string, got *[]ims.ResourceTag, want []ims.ResourceTag) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s: tags is nil, want %+v", label, want)
	}
	if !slices.Equal(*got, want) {
		t.Fatalf("%s: tags = %+v, want %+v", label, *got, want)
	}
}

func assertIMSProjectTags(t *testing.T, label string, got *[]ims.Tags, wantKeys []string, wantValues map[string][]string) {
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

// TestIMSTags exercises all six IMS image tag operations through the
// official ims/v2 client in an isolated account, including error paths
// and readonly IAM 5.0 enforcement when WEISTACK_SDK_IAM=enforce.
func TestIMSTags(t *testing.T) {
	t.Parallel()
	suffix := strings.ToLower(rand.Text()[:6])
	acct := addAccount(t, "sdk-ims-tags-"+suffix)

	net2 := vpcIn(t, acct.AK, acct.SK, acct.ProjectID)
	compute := ecsIn(t, acct.AK, acct.SK, acct.ProjectID)
	images := imsIn(t, acct.AK, acct.SK, acct.ProjectID)

	// --- Network setup (LIFO teardown: images -> server -> subnet -> VPC) ---
	vc, err := net2.CreateVpc(&v2.CreateVpcRequest{Body: &v2.CreateVpcRequestBody{Vpc: &v2.CreateVpcOption{
		Name: ptr("sdk-ims-tags-vpc-" + suffix),
		Cidr: ptr("10.72.0.0/16"),
	}}})
	if err != nil || vc.Vpc == nil || vc.Vpc.Id == "" {
		t.Fatalf("CreateVpc: %+v, %v", vc, err)
	}
	vpcID := vc.Vpc.Id
	t.Cleanup(func() {
		eventually(t, "ims-tags VPC to be deletable", func() bool {
			_, err := net2.DeleteVpc(&v2.DeleteVpcRequest{VpcId: vpcID})
			return err == nil
		})
	})
	eventually(t, "ims-tags VPC to become OK", func() bool {
		shown, err := net2.ShowVpc(&v2.ShowVpcRequest{VpcId: vpcID})
		return err == nil && shown.Vpc.Status.Value() == "OK"
	})

	sc, err := net2.CreateSubnet(&v2.CreateSubnetRequest{Body: &v2.CreateSubnetRequestBody{Subnet: &v2.CreateSubnetOption{
		Name:      "sdk-ims-tags-sub-" + suffix,
		Cidr:      "10.72.1.0/24",
		GatewayIp: "10.72.1.1",
		VpcId:     vpcID,
	}}})
	if err != nil || sc.Subnet == nil || sc.Subnet.Id == "" {
		t.Fatalf("CreateSubnet: %+v, %v", sc, err)
	}
	subnetID := sc.Subnet.Id
	t.Cleanup(func() {
		eventually(t, "ims-tags subnet to be deletable", func() bool {
			_, err := net2.DeleteSubnet(&v2.DeleteSubnetRequest{VpcId: vpcID, SubnetId: subnetID})
			return err == nil
		})
	})
	eventually(t, "ims-tags subnet to become ACTIVE", func() bool {
		shown, err := net2.ShowSubnet(&v2.ShowSubnetRequest{SubnetId: subnetID})
		return err == nil && shown.Subnet.Status.Value() == "ACTIVE"
	})

	// --- Public image and ECS server -----------------------------------------
	listed, err := images.ListImages(&ims.ListImagesRequest{Name: ptr("Ubuntu 22.04 server 64bit")})
	if err != nil || listed.Images == nil || len(*listed.Images) != 1 {
		t.Fatalf("finding Ubuntu public image: %+v, %v", listed, err)
	}
	publicImageID := (*listed.Images)[0].Id

	waitECSJob := func(what string, jobID *string, callErr error) {
		t.Helper()
		if callErr != nil || jobID == nil {
			t.Fatalf("%s: job %v, error %v", what, jobID, callErr)
		}
		eventually(t, what+" to finish", func() bool {
			job, err := compute.ShowJob(&ecs.ShowJobRequest{JobId: *jobID})
			if err != nil {
				t.Fatalf("ECS ShowJob: %v", err)
			}
			if job.Status != nil && job.Status.Value() == "FAIL" {
				t.Fatalf("%s failed: %v", what, job.FailReason)
			}
			return job.Status != nil && job.Status.Value() == "SUCCESS"
		})
	}

	srvResp, err := compute.CreatePostPaidServers(&ecs.CreatePostPaidServersRequest{Body: &ecs.CreatePostPaidServersRequestBody{
		Server: &ecs.PostPaidServer{
			Name:       "sdk-ims-tags-srv-" + suffix,
			ImageRef:   publicImageID,
			FlavorRef:  "s6.large.2",
			Vpcid:      vpcID,
			Nics:       []ecs.PostPaidServerNic{{SubnetId: &subnetID}},
			RootVolume: &ecs.PostPaidServerRootVolume{Volumetype: ecs.GetPostPaidServerRootVolumeVolumetypeEnum().GPSSD},
		},
	}})
	waitECSJob("create ECS server", srvResp.JobId, err)
	if srvResp.ServerIds == nil || len(*srvResp.ServerIds) != 1 {
		t.Fatalf("CreatePostPaidServers = %+v", srvResp)
	}
	serverID := (*srvResp.ServerIds)[0]
	t.Cleanup(func() {
		del, err := compute.DeleteServers(&ecs.DeleteServersRequest{Body: &ecs.DeleteServersRequestBody{
			Servers: []ecs.ServerId{{Id: serverID}},
		}})
		if err == nil && del.JobId != nil {
			eventually(t, "cleanup ECS server", func() bool {
				job, err := compute.ShowJob(&ecs.ShowJobRequest{JobId: *del.JobId})
				return err == nil && job.Status != nil && job.Status.Value() == "SUCCESS"
			})
		}
	})

	// --- Create two private images (one with initial tags, one without) ------
	createPrivateImage := func(name string, initialTags *[]ims.TagKeyValue) string {
		t.Helper()
		ic, err := images.CreateImage(&ims.CreateImageRequest{Body: &ims.CreateImageRequestBody{
			Name:       ptr(name),
			InstanceId: &serverID,
			ImageTags:  initialTags,
		}})
		if err != nil || ic.JobId == nil {
			t.Fatalf("CreateImage(%s): %+v, %v", name, ic, err)
		}
		var imageID string
		eventually(t, "image "+name+" job to succeed", func() bool {
			ij, err := images.ShowJob(&ims.ShowJobRequest{JobId: *ic.JobId})
			if err != nil {
				t.Fatalf("IMS ShowJob(%s): %v", name, err)
			}
			if ij.Status != nil && ij.Status.Value() == "FAIL" {
				t.Fatalf("image %s job failed: %v", name, ij.FailReason)
			}
			if ij.Entities != nil && ij.Entities.ImageId != nil {
				imageID = *ij.Entities.ImageId
			}
			return ij.Status != nil && ij.Status.Value() == "SUCCESS"
		})
		if imageID == "" {
			t.Fatalf("CreateImage(%s) succeeded without image_id", name)
		}
		t.Cleanup(func() {
			_, _ = images.GlanceDeleteImage(&ims.GlanceDeleteImageRequest{ImageId: imageID})
		})
		shown, err := images.GlanceShowImage(&ims.GlanceShowImageRequest{ImageId: imageID})
		if err != nil || shown.Status == nil || shown.Status.Value() != "active" {
			t.Fatalf("GlanceShowImage(%s) = %+v, %v; want active", name, shown, err)
		}
		return imageID
	}

	img1Name := "sdk-ims-tag-1-" + suffix
	img2Name := "sdk-ims-tag-2-" + suffix
	img1ID := createPrivateImage(img1Name, &[]ims.TagKeyValue{{Key: "init", Value: "v1"}})
	img2ID := createPrivateImage(img2Name, nil)

	// --- ListImageTags: initial tags & empty [] on untagged image ------------
	tags1, err := images.ListImageTags(&ims.ListImageTagsRequest{ImageId: img1ID})
	if err != nil || tags1.HttpStatusCode != http.StatusOK {
		t.Fatalf("ListImageTags(1 initial) = %+v, %v", tags1, err)
	}
	assertIMSTags(t, "ListImageTags(1 initial)", tags1.Tags, []ims.ResourceTag{{Key: "init", Value: "v1"}})

	tags2, err := images.ListImageTags(&ims.ListImageTagsRequest{ImageId: img2ID})
	if err != nil || tags2.HttpStatusCode != http.StatusOK {
		t.Fatalf("ListImageTags(2 initial) = %+v, %v", tags2, err)
	}
	assertIMSTags(t, "ListImageTags(2 initial)", tags2.Tags, []ims.ResourceTag{})

	// --- ListImageByTags: without_any_tag while img2 is untagged -------------
	filterAct := ims.GetListImageByTagsRequestBodyActionEnum().FILTER
	countAct := ims.GetListImageByTagsRequestBodyActionEnum().COUNT

	untagged, err := images.ListImageByTags(&ims.ListImageByTagsRequest{Body: &ims.ListImageByTagsRequestBody{
		Action:        filterAct,
		WithoutAnyTag: ptr(true),
	}})
	if err != nil || untagged.TotalCount == nil || *untagged.TotalCount != 1 ||
		untagged.Resources == nil || len(*untagged.Resources) != 1 {
		t.Fatalf("ListImageByTags(without_any_tag) = %+v, %v", untagged, err)
	}
	uRes := (*untagged.Resources)[0]
	if uRes.ResourceId != img2ID || uRes.ResourceName != img2Name ||
		uRes.ResourceDetail == nil || uRes.ResourceDetail.Status != "active" || len(uRes.Tags) != 0 {
		t.Fatalf("ListImageByTags(without_any_tag) resource = %+v", uRes)
	}

	// --- AddImageTag: add new key + overwrite existing key -------------------
	resAdd, err := images.AddImageTag(&ims.AddImageTagRequest{
		ImageId: img1ID,
		Body:    &ims.AddImageTagRequestBody{Tag: &ims.ResourceTag{Key: "env", Value: "dev"}},
	})
	if err != nil || resAdd.HttpStatusCode != http.StatusNoContent {
		t.Fatalf("AddImageTag(add) = %+v, %v", resAdd, err)
	}
	resUpd, err := images.AddImageTag(&ims.AddImageTagRequest{
		ImageId: img1ID,
		Body:    &ims.AddImageTagRequestBody{Tag: &ims.ResourceTag{Key: "env", Value: "prod"}},
	})
	if err != nil || resUpd.HttpStatusCode != http.StatusNoContent {
		t.Fatalf("AddImageTag(overwrite) = %+v, %v", resUpd, err)
	}
	tags1AfterAdd, err := images.ListImageTags(&ims.ListImageTagsRequest{ImageId: img1ID})
	if err != nil {
		t.Fatalf("ListImageTags(1 after add): %v", err)
	}
	assertIMSTags(t, "ListImageTags(1 after add)", tags1AfterAdd.Tags, []ims.ResourceTag{
		{Key: "init", Value: "v1"},
		{Key: "env", Value: "prod"},
	})

	// --- BatchAddOrDeleteTags (create) on both images ------------------------
	batchCreate := ims.GetBatchAddOrDeleteTagsRequestBodyActionEnum().CREATE
	batchDelete := ims.GetBatchAddOrDeleteTagsRequestBodyActionEnum().DELETE

	bc1, err := images.BatchAddOrDeleteTags(&ims.BatchAddOrDeleteTagsRequest{
		ImageId: img1ID,
		Body: &ims.BatchAddOrDeleteTagsRequestBody{
			Action: batchCreate,
			Tags: []ims.ResourceTag{
				{Key: "team", Value: "platform"},
				{Key: "tier", Value: "core"},
			},
		},
	})
	if err != nil || bc1.HttpStatusCode != http.StatusNoContent {
		t.Fatalf("BatchAddOrDeleteTags(create 1) = %+v, %v", bc1, err)
	}
	bc2, err := images.BatchAddOrDeleteTags(&ims.BatchAddOrDeleteTagsRequest{
		ImageId: img2ID,
		Body: &ims.BatchAddOrDeleteTagsRequestBody{
			Action: batchCreate,
			Tags: []ims.ResourceTag{
				{Key: "env", Value: "staging"},
				{Key: "team", Value: "platform"},
			},
		},
	})
	if err != nil || bc2.HttpStatusCode != http.StatusNoContent {
		t.Fatalf("BatchAddOrDeleteTags(create 2) = %+v, %v", bc2, err)
	}

	// --- ListImagesTags: project tags sorted by key with distinct values -----
	projTags, err := images.ListImagesTags(&ims.ListImagesTagsRequest{})
	if err != nil || projTags.HttpStatusCode != http.StatusOK {
		t.Fatalf("ListImagesTags = %+v, %v", projTags, err)
	}
	assertIMSProjectTags(t, "ListImagesTags", projTags.Tags,
		[]string{"env", "init", "team", "tier"},
		map[string][]string{
			"env":  {"prod", "staging"},
			"init": {"v1"},
			"team": {"platform"},
			"tier": {"core"},
		},
	)

	// --- ListImageByTags: count, filter (tags, tags_any, not_tags, not_tags_any, matches, paging) ---
	counted, err := images.ListImageByTags(&ims.ListImageByTagsRequest{Body: &ims.ListImageByTagsRequestBody{
		Action: countAct,
		Tags:   &[]ims.Tags{{Key: "team", Values: []string{"platform"}}},
	}})
	if err != nil || counted.HttpStatusCode != http.StatusOK || counted.TotalCount == nil || *counted.TotalCount != 2 {
		t.Fatalf("ListImageByTags(count) = %+v, %v", counted, err)
	}

	// Paged filter with tags (AND across keys, OR across values) and resource_detail.status == "active".
	seenIDs := map[string]bool{}
	for _, offset := range []string{"0", "1"} {
		page, err := images.ListImageByTags(&ims.ListImageByTagsRequest{Body: &ims.ListImageByTagsRequestBody{
			Action: filterAct,
			Limit:  ptr("1"),
			Offset: ptr(offset),
			Tags: &[]ims.Tags{
				{Key: "team", Values: []string{"platform"}},
				{Key: "env", Values: []string{"prod", "staging"}},
			},
		}})
		if err != nil || page.TotalCount == nil || *page.TotalCount != 2 ||
			page.Resources == nil || len(*page.Resources) != 1 {
			t.Fatalf("ListImageByTags(page offset=%s) = %+v, %v", offset, page, err)
		}
		r := (*page.Resources)[0]
		seenIDs[r.ResourceId] = true
		if r.ResourceDetail == nil || r.ResourceDetail.Status != "active" || r.ResourceName == "" || len(r.Tags) == 0 {
			t.Errorf("ListImageByTags(page offset=%s) resource = %+v", offset, r)
		}
	}
	if !seenIDs[img1ID] || !seenIDs[img2ID] {
		t.Fatalf("ListImageByTags paged IDs = %v, want %s and %s", seenIDs, img1ID, img2ID)
	}

	// tags_any: matches img1 (init=v1) OR img2 (env=staging).
	byTagsAny, err := images.ListImageByTags(&ims.ListImageByTagsRequest{Body: &ims.ListImageByTagsRequestBody{
		Action: filterAct,
		TagsAny: &[]ims.Tags{
			{Key: "init", Values: []string{"v1"}},
			{Key: "env", Values: []string{"staging"}},
		},
	}})
	if err != nil || byTagsAny.TotalCount == nil || *byTagsAny.TotalCount != 2 ||
		byTagsAny.Resources == nil || len(*byTagsAny.Resources) != 2 {
		t.Fatalf("ListImageByTags(tags_any) = %+v, %v", byTagsAny, err)
	}

	// not_tags: excludes img1 (has tier=core), keeps img2.
	byNotTags, err := images.ListImageByTags(&ims.ListImageByTagsRequest{Body: &ims.ListImageByTagsRequestBody{
		Action:  filterAct,
		NotTags: &[]ims.Tags{{Key: "tier", Values: []string{"core"}}},
	}})
	if err != nil || byNotTags.TotalCount == nil || *byNotTags.TotalCount != 1 ||
		byNotTags.Resources == nil || len(*byNotTags.Resources) != 1 ||
		(*byNotTags.Resources)[0].ResourceId != img2ID {
		t.Fatalf("ListImageByTags(not_tags) = %+v, %v", byNotTags, err)
	}

	// not_tags_any: excludes img1 (matches init=v1), keeps img2.
	byNotTagsAny, err := images.ListImageByTags(&ims.ListImageByTagsRequest{Body: &ims.ListImageByTagsRequestBody{
		Action: filterAct,
		NotTagsAny: &[]ims.Tags{
			{Key: "init", Values: []string{"v1"}},
			{Key: "tier", Values: []string{"nonexistent"}},
		},
	}})
	if err != nil || byNotTagsAny.TotalCount == nil || *byNotTagsAny.TotalCount != 1 ||
		byNotTagsAny.Resources == nil || len(*byNotTagsAny.Resources) != 1 ||
		(*byNotTagsAny.Resources)[0].ResourceId != img2ID {
		t.Fatalf("ListImageByTags(not_tags_any) = %+v, %v", byNotTagsAny, err)
	}

	// without_any_tag: now that both images are tagged, returns 0.
	noUntagged, err := images.ListImageByTags(&ims.ListImageByTagsRequest{Body: &ims.ListImageByTagsRequestBody{
		Action:        filterAct,
		WithoutAnyTag: ptr(true),
	}})
	if err != nil || noUntagged.TotalCount == nil || *noUntagged.TotalCount != 0 ||
		noUntagged.Resources == nil || len(*noUntagged.Resources) != 0 {
		t.Fatalf("ListImageByTags(without_any_tag=true when all tagged) = %+v, %v", noUntagged, err)
	}

	// matches on resource_name.
	byMatch, err := images.ListImageByTags(&ims.ListImageByTagsRequest{Body: &ims.ListImageByTagsRequestBody{
		Action:  filterAct,
		Matches: &[]ims.TagKeyValue{{Key: "resource_name", Value: img2Name}},
	}})
	if err != nil || byMatch.TotalCount == nil || *byMatch.TotalCount != 1 ||
		byMatch.Resources == nil || len(*byMatch.Resources) != 1 ||
		(*byMatch.Resources)[0].ResourceId != img2ID || (*byMatch.Resources)[0].ResourceName != img2Name ||
		(*byMatch.Resources)[0].ResourceDetail == nil || (*byMatch.Resources)[0].ResourceDetail.Status != "active" {
		t.Fatalf("ListImageByTags(matches) = %+v, %v", byMatch, err)
	}

	// --- BatchAddOrDeleteTags (delete, including absent key) -----------------
	bd1, err := images.BatchAddOrDeleteTags(&ims.BatchAddOrDeleteTagsRequest{
		ImageId: img1ID,
		Body: &ims.BatchAddOrDeleteTagsRequestBody{
			Action: batchDelete,
			Tags: []ims.ResourceTag{
				{Key: "init", Value: "v1"},
				{Key: "nonexistent", Value: ""},
			},
		},
	})
	if err != nil || bd1.HttpStatusCode != http.StatusNoContent {
		t.Fatalf("BatchAddOrDeleteTags(delete) = %+v, %v", bd1, err)
	}
	afterBatchDel, err := images.ListImageTags(&ims.ListImageTagsRequest{ImageId: img1ID})
	if err != nil {
		t.Fatalf("ListImageTags(1 after batch delete): %v", err)
	}
	assertIMSTags(t, "ListImageTags(1 after batch delete)", afterBatchDel.Tags, []ims.ResourceTag{
		{Key: "env", Value: "prod"},
		{Key: "team", Value: "platform"},
		{Key: "tier", Value: "core"},
	})

	// --- DeleteImageTag: 204 on existing key, 404 IMG.0027 on absent key -----
	delRes, err := images.DeleteImageTag(&ims.DeleteImageTagRequest{ImageId: img1ID, Key: "tier"})
	if err != nil || delRes.HttpStatusCode != http.StatusNoContent {
		t.Fatalf("DeleteImageTag(tier) = %+v, %v", delRes, err)
	}
	_, err = images.DeleteImageTag(&ims.DeleteImageTagRequest{ImageId: img1ID, Key: "tier"})
	wantError(t, err, http.StatusNotFound, "IMG.0027")

	afterSingleDel, err := images.ListImageTags(&ims.ListImageTagsRequest{ImageId: img1ID})
	if err != nil {
		t.Fatalf("ListImageTags(1 after single delete): %v", err)
	}
	assertIMSTags(t, "ListImageTags(1 after single delete)", afterSingleDel.Tags, []ims.ResourceTag{
		{Key: "env", Value: "prod"},
		{Key: "team", Value: "platform"},
	})

	// --- Error checks: public image -> 403 IMG.0047 --------------------------
	_, err = images.ListImageTags(&ims.ListImageTagsRequest{ImageId: publicImageID})
	wantError(t, err, http.StatusForbidden, "IMG.0047")
	_, err = images.AddImageTag(&ims.AddImageTagRequest{
		ImageId: publicImageID,
		Body:    &ims.AddImageTagRequestBody{Tag: &ims.ResourceTag{Key: "k", Value: "v"}},
	})
	wantError(t, err, http.StatusForbidden, "IMG.0047")
	_, err = images.BatchAddOrDeleteTags(&ims.BatchAddOrDeleteTagsRequest{
		ImageId: publicImageID,
		Body: &ims.BatchAddOrDeleteTagsRequestBody{
			Action: batchCreate,
			Tags:   []ims.ResourceTag{{Key: "k", Value: "v"}},
		},
	})
	wantError(t, err, http.StatusForbidden, "IMG.0047")
	_, err = images.DeleteImageTag(&ims.DeleteImageTagRequest{ImageId: publicImageID, Key: "k"})
	wantError(t, err, http.StatusForbidden, "IMG.0047")

	// --- Error checks: missing image -> 404 IMG.0027 -------------------------
	_, err = images.ListImageTags(&ims.ListImageTagsRequest{ImageId: unknownID})
	wantError(t, err, http.StatusNotFound, "IMG.0027")
	_, err = images.AddImageTag(&ims.AddImageTagRequest{
		ImageId: unknownID,
		Body:    &ims.AddImageTagRequestBody{Tag: &ims.ResourceTag{Key: "k", Value: "v"}},
	})
	wantError(t, err, http.StatusNotFound, "IMG.0027")
	_, err = images.BatchAddOrDeleteTags(&ims.BatchAddOrDeleteTagsRequest{
		ImageId: unknownID,
		Body: &ims.BatchAddOrDeleteTagsRequestBody{
			Action: batchCreate,
			Tags:   []ims.ResourceTag{{Key: "k", Value: "v"}},
		},
	})
	wantError(t, err, http.StatusNotFound, "IMG.0027")
	_, err = images.DeleteImageTag(&ims.DeleteImageTagRequest{ImageId: unknownID, Key: "k"})
	wantError(t, err, http.StatusNotFound, "IMG.0027")

	// --- Error checks: invalid tag / duplicate key / bad action -> 400 IMG.0001 ---
	_, err = images.AddImageTag(&ims.AddImageTagRequest{
		ImageId: img1ID,
		Body:    &ims.AddImageTagRequestBody{Tag: &ims.ResourceTag{Key: strings.Repeat("k", 37), Value: "v"}},
	})
	wantError(t, err, http.StatusBadRequest, "IMG.0001")

	_, err = images.BatchAddOrDeleteTags(&ims.BatchAddOrDeleteTagsRequest{
		ImageId: img1ID,
		Body: &ims.BatchAddOrDeleteTagsRequestBody{
			Action: batchCreate,
			Tags: []ims.ResourceTag{
				{Key: "dup", Value: "1"},
				{Key: "dup", Value: "2"},
			},
		},
	})
	wantError(t, err, http.StatusBadRequest, "IMG.0001")

	_, err = images.BatchAddOrDeleteTags(&ims.BatchAddOrDeleteTagsRequest{
		ImageId: img1ID,
		Body: &ims.BatchAddOrDeleteTagsRequestBody{
			Action: ims.BatchAddOrDeleteTagsRequestBodyAction{},
			Tags:   []ims.ResourceTag{{Key: "k", Value: "v"}},
		},
	})
	wantError(t, err, http.StatusBadRequest, "IMG.0001")

	_, err = images.ListImageByTags(&ims.ListImageByTagsRequest{Body: &ims.ListImageByTagsRequestBody{
		Action: ims.ListImageByTagsRequestBodyAction{},
	}})
	wantError(t, err, http.StatusBadRequest, "IMG.0001")

	// --- Enforced IAM 5.0 readonly user check --------------------------------
	if !enforcing {
		return
	}

	_, acctIAM5 := iamClientsAs(t, acct.AK, acct.SK)
	u, err := acctIAM5.CreateUserV5(&v5.CreateUserV5Request{
		Body: &v5.CreateUserReqBody{Name: "sdk-ims-tag-reader-" + suffix, Enabled: true},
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

	const readonlyPolicy = `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["ims:images:showImageTags","ims:images:listImageTags","ims:images:listImagesByTag","ims:images:list","ims:images:get"]}]}`
	pol, err := acctIAM5.CreatePolicyV5(&v5.CreatePolicyV5Request{
		Body: &v5.CreatePolicyReqBody{
			PolicyName:     "sdk-ims-tag-reader-" + suffix,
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

	reader := imsIn(t, akResp.AccessKey.AccessKeyId, akResp.AccessKey.SecretAccessKey, acct.ProjectID)

	// Reads allowed.
	if res, err := reader.ListImageTags(&ims.ListImageTagsRequest{ImageId: img1ID}); err != nil || res.HttpStatusCode != http.StatusOK {
		t.Fatalf("reader ListImageTags = %+v, %v", res, err)
	}
	if res, err := reader.ListImagesTags(&ims.ListImagesTagsRequest{}); err != nil || res.HttpStatusCode != http.StatusOK {
		t.Fatalf("reader ListImagesTags = %+v, %v", res, err)
	}
	if res, err := reader.ListImageByTags(&ims.ListImageByTagsRequest{Body: &ims.ListImageByTagsRequestBody{
		Action: filterAct,
	}}); err != nil || res.HttpStatusCode != http.StatusOK || res.TotalCount == nil || *res.TotalCount != 2 {
		t.Fatalf("reader ListImageByTags(filter) = %+v, %v", res, err)
	}
	if res, err := reader.ListImageByTags(&ims.ListImageByTagsRequest{Body: &ims.ListImageByTagsRequestBody{
		Action: countAct,
	}}); err != nil || res.HttpStatusCode != http.StatusOK || res.TotalCount == nil || *res.TotalCount != 2 {
		t.Fatalf("reader ListImageByTags(count) = %+v, %v", res, err)
	}

	// Writes denied with 403.
	_, err = reader.AddImageTag(&ims.AddImageTagRequest{
		ImageId: img1ID,
		Body:    &ims.AddImageTagRequestBody{Tag: &ims.ResourceTag{Key: "k", Value: "v"}},
	})
	denialOf(t, err, "WeiStack.0403")

	_, err = reader.BatchAddOrDeleteTags(&ims.BatchAddOrDeleteTagsRequest{
		ImageId: img1ID,
		Body: &ims.BatchAddOrDeleteTagsRequestBody{
			Action: batchCreate,
			Tags:   []ims.ResourceTag{{Key: "k", Value: "v"}},
		},
	})
	denialOf(t, err, "WeiStack.0403")

	_, err = reader.BatchAddOrDeleteTags(&ims.BatchAddOrDeleteTagsRequest{
		ImageId: img1ID,
		Body: &ims.BatchAddOrDeleteTagsRequestBody{
			Action: batchDelete,
			Tags:   []ims.ResourceTag{{Key: "env", Value: "prod"}},
		},
	})
	denialOf(t, err, "WeiStack.0403")

	_, err = reader.DeleteImageTag(&ims.DeleteImageTagRequest{ImageId: img1ID, Key: "env"})
	denialOf(t, err, "WeiStack.0403")
}
