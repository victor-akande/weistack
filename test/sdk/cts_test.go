package sdk

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/huaweicloud/huaweicloud-sdk-go-v3/core/auth/basic"
	ctsv3 "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/cts/v3"
	cts "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/cts/v3/model"
	ctsregion "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/cts/v3/region"
)

// ctsAs builds a CTS client that signs with ak and sk in the project, using
// Huawei Cloud's real regional endpoint through the emulator proxy.
func ctsAs(t *testing.T, ak, sk string) *ctsv3.CtsClient {
	t.Helper()
	creds, err := basic.NewCredentialsBuilder().WithAk(ak).WithSk(sk).WithProjectId(projectID).SafeBuild()
	if err != nil {
		t.Fatal(err)
	}
	reg, err := ctsregion.SafeValueOf(region)
	if err != nil {
		t.Fatal(err)
	}
	hc, err := ctsv3.CtsClientBuilder().
		WithRegion(reg).
		WithCredential(creds).
		WithHttpConfig(proxyConfig(t)).
		SafeBuild()
	if err != nil {
		t.Fatal(err)
	}
	return ctsv3.NewCtsClient(hc)
}

// TestCTSTraces lists through the SDK the trace of a request it made, and
// pages until the marker runs out.
func TestCTSTraces(t *testing.T) {
	c := ctsAs(t, signingAK("AKCTS000000000000000"), signingSK())

	// CTS's reads are traced but shown only once asked for. The SDK has no
	// UpdateConfiguration, so set it directly.
	res := adminDo(t, http.MethodPut, "/cts/v3/"+projectID+"/configuration",
		`{"is_sync_global_trace":false,"is_support_read_only":false,"support_read_only_services":["CTS"]}`)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("UpdateConfiguration = %d", res.StatusCode)
	}

	service, resource := "CTS", "notification"
	ops, err := c.ListOperations(&cts.ListOperationsRequest{ServiceType: &service, ResourceType: &resource})
	if err != nil {
		t.Fatal(err)
	}
	if ops.Operations == nil || len(*ops.Operations) != 1 || !slices.Contains(*(*ops.Operations)[0].OperationList, "listOperations") {
		t.Fatalf("ListOperations = %v", ops)
	}

	from := time.Now().Add(-time.Minute).UnixMilli()
	name := "listOperations"
	var found *cts.Traces
	eventually(t, "the listOperations trace", func() bool {
		out, err := c.ListTraces(&cts.ListTracesRequest{
			TraceType: cts.GetListTracesRequestTraceTypeEnum().SYSTEM, From: &from, TraceName: &name, ServiceType: &service,
		})
		if err != nil {
			t.Fatal(err)
		}
		if out.Traces != nil && len(*out.Traces) > 0 {
			found = &(*out.Traces)[0]
		}
		return found != nil
	})
	if *found.Code != "200" || *found.OperationId != "ListOperations" || *found.ReadOnly != true || found.TraceId == nil ||
		found.RecordTime == nil || found.TraceRating.Value() != "normal" {
		t.Errorf("trace = %+v", found)
	}

	// Paging: one trace a page, until no marker.
	limit := int32(1)
	var next *string
	seen := map[string]bool{}
	for pages := 0; ; pages++ {
		if pages > 50 {
			t.Fatal("the pager does not end")
		}
		out, err := c.ListTraces(&cts.ListTracesRequest{
			TraceType: cts.GetListTracesRequestTraceTypeEnum().SYSTEM, From: &from, ServiceType: &service, Limit: &limit, Next: next,
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, tr := range *out.Traces {
			if seen[*tr.TraceId] {
				t.Fatalf("trace %s twice", *tr.TraceId)
			}
			seen[*tr.TraceId] = true
		}
		if out.MetaData == nil || out.MetaData.Marker == nil || *out.MetaData.Marker == "" {
			break
		}
		next = out.MetaData.Marker
	}
	if len(seen) < 2 {
		t.Errorf("%d traces paged", len(seen))
	}

	users, err := c.ListUserResources(&cts.ListUserResourcesRequest{})
	if err != nil || users.Users == nil {
		t.Fatalf("ListUserResources = %v, %v", users, err)
	}
	resources, err := c.ListTraceResources(&cts.ListTraceResourcesRequest{DomainId: "domain"})
	if err != nil || resources.Resources == nil || *(*resources.Resources)[0].ServiceType != "CTS" {
		t.Fatalf("ListTraceResources = %v, %v", resources, err)
	}
}
