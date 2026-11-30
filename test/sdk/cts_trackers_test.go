package sdk

import (
	"net/http"
	"testing"

	"github.com/huaweicloud/huaweicloud-sdk-go-obs/obs"
	cts "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/cts/v3/model"
)

// TestCTSTrackers drives trackers, their tags, quotas and the bucket
// check through the SDK. The system tracker is the suite's, shared with
// TestCTSTraces, so it is changed but never disabled.
func TestCTSTrackers(t *testing.T) {
	const owner = "AKCTSTRACKERS0000000"
	c := ctsAs(t, signingAK(owner), signingSK())
	o := newOBS(t, owner, obs.SignatureObs, false)
	const tracked = "sdk-cts-tracked"
	if _, err := o.CreateBucket(&obs.CreateBucketInput{Bucket: tracked, BucketLocation: obs.BucketLocation{Location: region}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = o.DeleteBucket(tracked) })

	// The system tracker is there from the start.
	sysName := "system"
	list, err := c.ListTrackers(&cts.ListTrackersRequest{TrackerName: &sysName})
	if err != nil || list.Trackers == nil || len(*list.Trackers) != 1 {
		t.Fatalf("ListTrackers(system) = %v, %v", list, err)
	}
	sys := (*list.Trackers)[0]
	if *sys.ProjectId != projectID || sys.Status.Value() != "enabled" || *sys.Id == "" {
		t.Errorf("system tracker = %+v", sys)
	}
	lts := true
	if _, err := c.UpdateTracker(&cts.UpdateTrackerRequest{Body: &cts.UpdateTrackerRequestBody{
		TrackerType: cts.GetUpdateTrackerRequestBodyTrackerTypeEnum().SYSTEM, TrackerName: "system", IsLtsEnabled: &lts,
	}}); err != nil {
		t.Fatalf("UpdateTracker(system) = %v", err)
	}

	// A data tracker on the bucket.
	name := "sdk-data"
	events := []cts.DataBucketDataEvent{cts.GetDataBucketDataEventEnum().READ, cts.GetDataBucketDataEventEnum().WRITE}
	bucket := tracked
	create := &cts.CreateTrackerRequest{Body: &cts.CreateTrackerRequestBody{
		TrackerType: cts.GetCreateTrackerRequestBodyTrackerTypeEnum().DATA, TrackerName: name,
		DataBucket: &cts.DataBucket{DataBucketName: &bucket, DataEvent: &events},
	}}
	created, err := c.CreateTracker(create)
	if err != nil {
		t.Fatalf("CreateTracker = %v", err)
	}
	if created.Id == nil || created.DataBucket == nil || *created.DataBucket.DataBucketName != tracked || created.Status.Value() != "enabled" {
		t.Errorf("CreateTracker = %+v", created)
	}
	_, err = c.CreateTracker(create)
	wantError(t, err, http.StatusBadRequest, "CTS.0208")

	// Tags.
	key, value := "env", "sdk"
	if _, err := c.BatchCreateResourceTags(&cts.BatchCreateResourceTagsRequest{
		ResourceId: *created.Id, ResourceType: cts.GetBatchCreateResourceTagsRequestResourceTypeEnum().CTS_TRACKER,
		Body: &cts.BatchCreateResourceTagsRequestBody{Tags: &[]cts.Tags{{Key: &key, Value: &value}}},
	}); err != nil {
		t.Fatalf("BatchCreateResourceTags = %v", err)
	}
	if _, err := c.BatchDeleteResourceTags(&cts.BatchDeleteResourceTagsRequest{
		ResourceId: *created.Id, ResourceType: cts.GetBatchDeleteResourceTagsRequestResourceTypeEnum().CTS_TRACKER,
		Body: &cts.BatchDeleteResourceTagsRequestBody{Tags: &[]cts.Tags{{Key: &key}}},
	}); err != nil {
		t.Fatalf("BatchDeleteResourceTags = %v", err)
	}

	// Disabled: a status-only update keeps the rest.
	disabled := cts.GetUpdateTrackerRequestBodyStatusEnum().DISABLED
	if _, err := c.UpdateTracker(&cts.UpdateTrackerRequest{Body: &cts.UpdateTrackerRequestBody{
		TrackerType: cts.GetUpdateTrackerRequestBodyTrackerTypeEnum().DATA, TrackerName: name, Status: &disabled,
	}}); err != nil {
		t.Fatalf("UpdateTracker(disable) = %v", err)
	}
	dataType := cts.GetListTrackersRequestTrackerTypeEnum().DATA
	list, err = c.ListTrackers(&cts.ListTrackersRequest{TrackerName: &name, TrackerType: &dataType})
	if err != nil || len(*list.Trackers) != 1 {
		t.Fatalf("ListTrackers(data) = %v, %v", list, err)
	}
	if k := (*list.Trackers)[0]; k.Status.Value() != "disabled" || len(*k.DataBucket.DataEvent) != 2 {
		t.Errorf("disabled data tracker = %+v", k)
	}

	quotas, err := c.ListQuotas(&cts.ListQuotasRequest{})
	if err != nil || quotas.Resources == nil || len(*quotas.Resources) != 2 {
		t.Fatalf("ListQuotas = %v, %v", quotas, err)
	}
	for _, q := range *quotas.Resources {
		if *q.Type == "system_tracker" && (*q.Used != 1 || *q.Quota != 1) {
			t.Errorf("system_tracker quota = %+v", q)
		}
	}

	checked, err := c.CheckObsBuckets(&cts.CheckObsBucketsRequest{DomainId: "domain", Body: &cts.CheckObsBucketsRequestBody{
		Buckets: &[]cts.CheckBucketRequest{{BucketName: tracked, BucketLocation: region}, {BucketName: "sdk-cts-missing", BucketLocation: region}},
	}})
	if err != nil || checked.Buckets == nil || len(*checked.Buckets) != 2 {
		t.Fatalf("CheckObsBuckets = %v, %v", checked, err)
	}
	if r := (*checked.Buckets)[0].CheckBucketResponse; !*r.Success {
		t.Errorf("the existing bucket = %+v", r)
	}
	if r := (*checked.Buckets)[1].CheckBucketResponse; *r.Success || *r.ErrorCode != "OBS.NoSuchBucket" || *r.ResponseCode != http.StatusNotFound {
		t.Errorf("the missing bucket = %+v", r)
	}

	dataDel := cts.GetDeleteTrackerRequestTrackerTypeEnum().DATA
	if _, err := c.DeleteTracker(&cts.DeleteTrackerRequest{TrackerName: &name, TrackerType: &dataDel}); err != nil {
		t.Fatalf("DeleteTracker = %v", err)
	}
	_, err = c.DeleteTracker(&cts.DeleteTrackerRequest{TrackerName: &name, TrackerType: &dataDel})
	wantError(t, err, http.StatusNotFound, "CTS.0214")
}

// TestCTSNotifications creates, lists, updates and deletes a key event
// notification through the SDK. Nothing is delivered (no SMN yet).
func TestCTSNotifications(t *testing.T) {
	c := ctsAs(t, signingAK("AKCTSNOTIFY000000000"), signingSK())
	topic := "urn:smn:" + region + ":" + projectID + ":sdk"
	name := "sdk_notification"
	created, err := c.CreateNotification(&cts.CreateNotificationRequest{Body: &cts.CreateNotificationRequestBody{
		NotificationName: name,
		OperationType:    cts.GetCreateNotificationRequestBodyOperationTypeEnum().CUSTOMIZED,
		Operations:       &[]cts.Operations{{ServiceType: "CTS", ResourceType: "tracker", TraceNames: []string{"createTracker"}}},
		NotifyUserList:   &[]cts.NotificationUsers{{UserGroup: "admin", UserList: []string{"alice"}}},
		TopicId:          &topic,
		Filter:           &cts.Filter{Condition: cts.GetFilterConditionEnum().OR, IsSupportFilter: true, Rule: []string{"code != 200"}},
	}})
	if err != nil {
		t.Fatalf("CreateNotification = %v", err)
	}
	if created.NotificationId == nil || created.Status.Value() != "enabled" || created.NotificationType.Value() != "smn" {
		t.Errorf("CreateNotification = %+v", created)
	}
	list, err := c.ListNotifications(&cts.ListNotificationsRequest{
		NotificationType: cts.GetListNotificationsRequestNotificationTypeEnum().SMN, NotificationName: &name,
	})
	if err != nil || list.Notifications == nil || len(*list.Notifications) != 1 || (*list.Notifications)[0].Filter == nil {
		t.Fatalf("ListNotifications = %v, %v", list, err)
	}
	updated, err := c.UpdateNotification(&cts.UpdateNotificationRequest{Body: &cts.UpdateNotificationRequestBody{
		NotificationId: *created.NotificationId, NotificationName: name,
		OperationType: cts.GetUpdateNotificationRequestBodyOperationTypeEnum().COMPLETE,
		Status:        cts.GetUpdateNotificationRequestBodyStatusEnum().DISABLED, TopicId: &topic,
	}})
	if err != nil || updated.Status.Value() != "disabled" || updated.Filter != nil {
		t.Fatalf("UpdateNotification = %+v, %v", updated, err)
	}
	_, err = c.CreateNotification(&cts.CreateNotificationRequest{Body: &cts.CreateNotificationRequestBody{
		NotificationName: name, OperationType: cts.GetCreateNotificationRequestBodyOperationTypeEnum().COMPLETE,
	}})
	wantError(t, err, http.StatusBadRequest, "CTS.0003")
	if _, err := c.DeleteNotification(&cts.DeleteNotificationRequest{NotificationId: *created.NotificationId + ",unknown"}); err != nil {
		t.Fatalf("DeleteNotification = %v", err)
	}
}
