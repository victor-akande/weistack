package sdk

import (
	"compress/gzip"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/huaweicloud/huaweicloud-sdk-go-obs/obs"
	"github.com/huaweicloud/huaweicloud-sdk-go-v3/core/auth/global"
	"github.com/huaweicloud/huaweicloud-sdk-go-v3/core/auth/signer"
	"github.com/huaweicloud/huaweicloud-sdk-go-v3/core/request"
	iam "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/iam/v3/model"
	rmsv1 "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/rms/v1"
	rms "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/rms/v1/model"
	rmsregion "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/rms/v1/region"
	smn "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/smn/v2/model"
	vpc "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/vpc/v2/model"
)

// rmsAs builds a Config client that signs with ak and sk, through the
// emulator's proxy, as Huawei's examples build it: by the SDK's one
// region, whose endpoint is the global rms.myhuaweicloud.com. Built so,
// the SDK finds the account's ID itself, from IAM.
func rmsAs(t *testing.T, ak, sk string) *rmsv1.RmsClient {
	t.Helper()
	creds, err := global.NewCredentialsBuilder().WithAk(ak).WithSk(sk).SafeBuild()
	if err != nil {
		t.Fatal(err)
	}
	hc, err := rmsv1.RmsClientBuilder().
		WithRegion(rmsregion.CN_NORTH_4).WithCredential(creds).WithHttpConfig(proxyConfig(t)).SafeBuild()
	if err != nil {
		t.Fatal(err)
	}
	return rmsv1.NewRmsClient(hc)
}

// rmsRaw calls a Config route the SDK lacks, signed as the SDK signs, by
// the emulator's /rms path prefix.
func rmsRaw(t *testing.T, ak, sk, path string, query url.Values, dst any) {
	t.Helper()
	endpoint := "http://" + emulatorAddr
	full := "/rms" + path
	b := request.NewHttpRequestBuilder().WithEndpoint(endpoint).WithPath(full).WithMethod(http.MethodGet).
		AddHeaderParam("Host", emulatorAddr)
	for k, v := range query {
		b.AddQueryParam(k, reflect.ValueOf(v))
	}
	signed, err := signer.Sign(b.Build(), ak, sk)
	if err != nil {
		t.Fatal(err)
	}
	r, err := http.NewRequest(http.MethodGet, endpoint+full+"?"+query.Encode(), nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Host", emulatorAddr)
	for k, v := range signed {
		r.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d %s", path, res.StatusCode, body)
	}
	if err := json.Unmarshal(body, dst); err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
}

func configCapture(t *testing.T) {
	t.Helper()
	res := adminDo(t, http.MethodPost, "/_weistack/config/capture", "")
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("capture: %d", res.StatusCode)
	}
}

// TestConfig enables the resource recorder through the SDK, records a VPC's
// creation, change and deletion, and reads it back through every family.
func TestConfig(t *testing.T) {
	const owner = "AKCONFIGRECORDER0000"
	ak, sk := signingAK(owner), signingSK()
	c := rmsAs(t, ak, sk)
	i3, _ := iamClientsAs(t, ak, sk)
	domains, err := i3.KeystoneListAuthDomains(&iam.KeystoneListAuthDomainsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	account := (*domains.Domains)[0].Id

	// No recorder yet.
	_, err = c.ShowTrackerConfig(&rms.ShowTrackerConfigRequest{})
	wantError(t, err, http.StatusNotFound, "RMS.00010091")

	// What the recorder needs: a bucket and an agency of the account.
	const bucket = "sdk-config-snapshots"
	o := newOBS(t, owner, obs.SignatureObs, false)
	if _, err := o.CreateBucket(&obs.CreateBucketInput{Bucket: bucket, BucketLocation: obs.BucketLocation{Location: region}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = o.DeleteBucket(bucket) })
	agency, err := i3.CreateAgency(&iam.CreateAgencyRequest{Body: &iam.CreateAgencyRequestBody{Agency: &iam.CreateAgencyOption{
		Name: "rms_tracker_agency", DomainId: account, TrustDomainName: ptr("op_svc_rms"),
	}}})
	if err != nil {
		t.Fatalf("CreateAgency = %v", err)
	}
	t.Cleanup(func() { _, _ = i3.DeleteAgency(&iam.DeleteAgencyRequest{AgencyId: agency.Agency.Id}) })

	// A VPC: recorded, renamed, recorded. It is there before the recorder,
	// which also captures by itself soon after a change: whichever capture
	// is the first, it finds the VPC.
	v := vpcAs(t, ak, sk)
	created, err := v.CreateVpc(&vpc.CreateVpcRequest{Body: &vpc.CreateVpcRequestBody{Vpc: &vpc.CreateVpcOption{
		Name: ptr("sdk-config-vpc"), Cidr: ptr("10.20.0.0/16"),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	id := created.Vpc.Id
	eventually(t, "the VPC to be OK", func() bool {
		got, err := v.ShowVpc(&vpc.ShowVpcRequest{VpcId: id})
		return err == nil && got.Vpc.Status.Value() == "OK"
	})

	put := &rms.CreateTrackerConfigRequest{Body: &rms.TrackerConfigBody{
		Channel:    &rms.ChannelConfigBody{Obs: &rms.TrackerObsChannelConfigBody{BucketName: bucket, RegionId: region}},
		Selector:   &rms.SelectorConfigBody{AllSupported: false, ResourceTypes: []string{"vpc.vpcs"}},
		AgencyName: "rms_tracker_agency",
	}}
	if _, err := c.CreateTrackerConfig(put); err != nil {
		t.Fatalf("CreateTrackerConfig = %v", err)
	}
	t.Cleanup(func() { _, _ = c.DeleteTrackerConfig(&rms.DeleteTrackerConfigRequest{}) })
	shown, err := c.ShowTrackerConfig(&rms.ShowTrackerConfigRequest{})
	if err != nil || shown.Channel.Obs.BucketName != bucket || shown.AgencyName == nil || *shown.AgencyName != "rms_tracker_agency" {
		t.Fatalf("ShowTrackerConfig = %+v, %v", shown, err)
	}

	configCapture(t)

	// The first capture after the bucket is set writes a snapshot to it
	// (C3b) [user-rms_06_0400].
	listed, err := o.ListObjects(&obs.ListObjectsInput{Bucket: bucket, ListObjsInput: obs.ListObjsInput{Prefix: "RMSLogs/" + account + "/Snapshot/"}})
	if err != nil || len(listed.Contents) != 1 || !strings.HasSuffix(listed.Contents[0].Key, "_part-1.json.gz") {
		t.Fatalf("snapshot objects = %+v, %v", listed, err)
	}
	snapKey := listed.Contents[0].Key
	t.Cleanup(func() { _, _ = o.DeleteObject(&obs.DeleteObjectInput{Bucket: bucket, Key: snapKey}) })
	got, err := o.GetObject(&obs.GetObjectInput{GetObjectMetadataInput: obs.GetObjectMetadataInput{Bucket: bucket, Key: snapKey}})
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(got.Body)
	if err != nil {
		t.Fatal(err)
	}
	var snap struct {
		SnapshotID string `json:"snapshot_id"`
		Items      []struct {
			Resource struct{ ID, Name string } `json:"resource"`
		} `json:"items"`
	}
	err = json.NewDecoder(zr).Decode(&snap)
	_ = got.Body.Close()
	if err != nil || snap.SnapshotID == "" || len(snap.Items) != 1 || snap.Items[0].Resource.ID != id {
		t.Fatalf("snapshot = %+v, %v", snap, err)
	}
	if _, err := v.UpdateVpc(&vpc.UpdateVpcRequest{VpcId: id, Body: &vpc.UpdateVpcRequestBody{Vpc: &vpc.UpdateVpcOption{Name: ptr("sdk-config-vpc-2")}}}); err != nil {
		t.Fatal(err)
	}
	configCapture(t)

	// Every family finds it.
	typ := "vpc.vpcs"
	all, err := c.ListAllResources(&rms.ListAllResourcesRequest{Type: &typ, Id: &id})
	if err != nil || len(*all.Resources) != 1 || *(*all.Resources)[0].Name != "sdk-config-vpc-2" {
		t.Fatalf("ListAllResources = %+v, %v", all, err)
	}
	if one, err := c.ShowResourceDetail(&rms.ShowResourceDetailRequest{ResourceId: id}); err != nil || *one.Provider != "vpc" || *one.Type != "vpcs" {
		t.Errorf("ShowResourceDetail = %+v, %v", one, err)
	}
	if one, err := c.ShowResourceById(&rms.ShowResourceByIdRequest{Provider: "vpc", Type: "vpcs", ResourceId: id}); err != nil || *one.Id != id {
		t.Errorf("ShowResourceById = %+v, %v", one, err)
	}
	byType, err := c.ListResources(&rms.ListResourcesRequest{Provider: "vpc", Type: "vpcs"})
	if err != nil || len(*byType.Resources) == 0 {
		t.Errorf("ListResources = %+v, %v", byType, err)
	}
	if n, err := c.CountAllResources(&rms.CountAllResourcesRequest{Id: &id}); err != nil || *n.TotalCount != 1 {
		t.Errorf("CountAllResources = %+v, %v", n, err)
	}
	if _, err := c.ListAllTags(&rms.ListAllTagsRequest{}); err != nil {
		t.Errorf("ListAllTags = %v", err)
	}
	if s, err := c.CollectAllResourcesSummary(&rms.CollectAllResourcesSummaryRequest{}); err != nil || s.Body == nil || len(*s.Body) == 0 {
		t.Errorf("CollectAllResourcesSummary = %+v, %v", s, err)
	}
	if p, err := c.ListProviders(&rms.ListProvidersRequest{}); err != nil || *p.TotalCount == 0 {
		t.Errorf("ListProviders = %+v, %v", p, err)
	}
	if r, err := c.ListRegions(&rms.ListRegionsRequest{}); err != nil || len(*r.Value) != 1 || *(*r.Value)[0].RegionId != region {
		t.Errorf("ListRegions = %+v, %v", r, err)
	}
	if _, err := c.ShowResourceRelations(&rms.ShowResourceRelationsRequest{ResourceId: id, Direction: rms.GetShowResourceRelationsRequestDirectionEnum().OUT}); err != nil {
		t.Errorf("ShowResourceRelations = %v", err)
	}
	if _, err := c.ShowResourceRelationsDetail(&rms.ShowResourceRelationsDetailRequest{ResourceId: id, Direction: rms.GetShowResourceRelationsDetailRequestDirectionEnum().OUT}); err != nil {
		t.Errorf("ShowResourceRelationsDetail = %v", err)
	}

	// The SDK has no tracked-resources operations.
	var tracked struct {
		Resources []struct {
			ID, Name, State string
		} `json:"resources"`
	}
	rmsRaw(t, ak, sk, "/v1/resource-manager/domains/"+account+"/tracked-resources", url.Values{"type": {"vpc.vpcs"}, "id": {id}}, &tracked)
	if len(tracked.Resources) != 1 || tracked.Resources[0].Name != "sdk-config-vpc-2" || tracked.Resources[0].State != "Normal" {
		t.Errorf("tracked-resources = %+v", tracked)
	}

	// Deleted, the history has all three, oldest first.
	if _, err := v.DeleteVpc(&vpc.DeleteVpcRequest{VpcId: id}); err != nil {
		t.Fatal(err)
	}
	configCapture(t)
	forward := rms.GetShowResourceHistoryRequestChronologicalOrderEnum().FORWARD
	h, err := c.ShowResourceHistory(&rms.ShowResourceHistoryRequest{ResourceId: id, ChronologicalOrder: &forward})
	if err != nil {
		t.Fatal(err)
	}
	// The recorder's background trigger may also have seen the VPC while
	// it was CREATING, so its change to OK can be one more UPDATE (#318).
	var statuses []string
	for _, it := range *h.Items {
		statuses = append(statuses, *it.Status)
	}
	history := strings.Join(statuses, ",")
	n := len(statuses)
	ok := n >= 3 && statuses[0] == "ResourceChanged.CREATE" && statuses[n-1] == "ResourceChanged.DELETE"
	for i := 1; ok && i < n-1; i++ {
		ok = statuses[i] == "ResourceChanged.UPDATE"
	}
	if !ok {
		t.Errorf("history = %s, want CREATE, one or more UPDATEs, DELETE", history)
	}

	if _, err := c.DeleteTrackerConfig(&rms.DeleteTrackerConfigRequest{}); err != nil {
		t.Fatalf("DeleteTrackerConfig = %v", err)
	}
	_, err = c.DeleteTrackerConfig(&rms.DeleteTrackerConfigRequest{})
	wantError(t, err, http.StatusNotFound, "RMS.00010091")
}

// TestConfigSMNDelivery: a recorder with an SMN channel sends each change
// to the topic's subscribers as Huawei's ResourceChanged notification
// [user-rms_06_0301], through a real HTTP subscription (C3a).
func TestConfigSMNDelivery(t *testing.T) {
	t.Parallel()
	suffix := strings.ToLower(rand.Text()[:6])
	acct := addAccount(t, "sdk-config-smn-"+suffix)
	c := rmsAs(t, acct.AK, acct.SK)
	i3, _ := iamClientsAs(t, acct.AK, acct.SK)
	s := smnIn(t, acct.AK, acct.SK, acct.ProjectID)

	// The topic, with a confirmed HTTP subscriber.
	rc := newSMNTestReceiver(t)
	topic, err := s.CreateTopic(&smn.CreateTopicRequest{Body: &smn.CreateTopicRequestBody{Name: "config-" + suffix}})
	if err != nil {
		t.Fatalf("CreateTopic = %v", err)
	}
	if _, err := s.AddSubscription(&smn.AddSubscriptionRequest{TopicUrn: *topic.TopicUrn,
		Body: &smn.AddSubscriptionRequestBody{Protocol: "http", Endpoint: rc.srv.URL}}); err != nil {
		t.Fatalf("AddSubscription = %v", err)
	}
	confirm := rc.waitFor(t, 1, 10*time.Second)
	subURL, _ := confirm.Fields["subscribe_url"].(string)
	res, err := http.Get(subURL) //nolint:noctx // a test against the local emulator
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()

	// The agency Config acts as, and the recorder.
	agency, err := i3.CreateAgency(&iam.CreateAgencyRequest{Body: &iam.CreateAgencyRequestBody{Agency: &iam.CreateAgencyOption{
		Name: "rms_tracker_agency", DomainId: acct.ID, TrustDomainName: ptr("op_svc_rms"),
	}}})
	if err != nil {
		t.Fatalf("CreateAgency = %v", err)
	}
	t.Cleanup(func() { _, _ = i3.DeleteAgency(&iam.DeleteAgencyRequest{AgencyId: agency.Agency.Id}) })
	if _, err := c.CreateTrackerConfig(&rms.CreateTrackerConfigRequest{Body: &rms.TrackerConfigBody{
		Channel: &rms.ChannelConfigBody{Smn: &rms.TrackerSmnChannelConfigBody{
			RegionId: region, ProjectId: acct.ProjectID, TopicUrn: *topic.TopicUrn,
		}},
		Selector:   &rms.SelectorConfigBody{AllSupported: false, ResourceTypes: []string{"vpc.vpcs"}},
		AgencyName: "rms_tracker_agency",
	}}); err != nil {
		t.Fatalf("CreateTrackerConfig = %v", err)
	}
	t.Cleanup(func() { _, _ = c.DeleteTrackerConfig(&rms.DeleteTrackerConfigRequest{}) })

	// A VPC is created: the subscriber hears about it.
	v := vpcIn(t, acct.AK, acct.SK, acct.ProjectID)
	created, err := v.CreateVpc(&vpc.CreateVpcRequest{Body: &vpc.CreateVpcRequestBody{Vpc: &vpc.CreateVpcOption{
		Name: ptr("config-smn-" + suffix), Cidr: ptr("10.30.0.0/16"),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	id := created.Vpc.Id
	t.Cleanup(func() { _, _ = v.DeleteVpc(&vpc.DeleteVpcRequest{VpcId: id}) })
	eventually(t, "the VPC to be OK", func() bool {
		got, err := v.ShowVpc(&vpc.ShowVpcRequest{VpcId: id})
		return err == nil && got.Vpc.Status.Value() == "OK"
	})
	configCapture(t)

	got := rc.waitFor(t, 2, 15*time.Second)
	if got.Fields["subject"] != "ResourceChanged" {
		t.Fatalf("subject = %v, want ResourceChanged: %s", got.Fields["subject"], got.Raw)
	}
	text, _ := got.Fields["message"].(string)
	var n struct {
		Type   string `json:"notification_type"`
		Domain string `json:"domain_id"`
		Detail struct {
			ResourceID   string `json:"resource_id"`
			ResourceType string `json:"resource_type"`
			EventType    string `json:"event_type"`
			Resource     struct {
				Name string `json:"name"`
			} `json:"resource"`
		} `json:"detail"`
	}
	if err := json.Unmarshal([]byte(text), &n); err != nil {
		t.Fatalf("message is not the notification JSON: %v: %q", err, text)
	}
	if n.Type != "ResourceChanged" || n.Domain != acct.ID || n.Detail.ResourceID != id || n.Detail.ResourceType != "vpc.vpcs" ||
		n.Detail.EventType != "CREATE" || n.Detail.Resource.Name != "config-smn-"+suffix {
		t.Fatalf("notification = %+v", n)
	}
}
