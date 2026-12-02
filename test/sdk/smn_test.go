package sdk

import (
	"crypto/rand"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/huaweicloud/huaweicloud-sdk-go-v3/core/auth/basic"
	v5 "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/iam/v5/model"
	smnv2 "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/smn/v2"
	smn "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/smn/v2/model"
	smnregion "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/smn/v2/region"
	stsv1 "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/sts/v1"
	sts "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/sts/v1/model"
	stsregion "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/sts/v1/region"
)

// smnAs builds an SMN client that signs with ak and sk in the default project,
// using Huawei Cloud's real regional endpoint through the emulator proxy.
func smnAs(t *testing.T, ak, sk string) *smnv2.SmnClient {
	t.Helper()
	return smnIn(t, ak, sk, projectID)
}

// smnIn builds an SMN client that signs with ak and sk in project.
func smnIn(t *testing.T, ak, sk, project string) *smnv2.SmnClient {
	t.Helper()
	creds, err := basic.NewCredentialsBuilder().WithAk(ak).WithSk(sk).WithProjectId(project).SafeBuild()
	if err != nil {
		t.Fatal(err)
	}
	reg, err := smnregion.SafeValueOf(region)
	if err != nil {
		t.Fatal(err)
	}
	hc, err := smnv2.SmnClientBuilder().
		WithRegion(reg).
		WithCredential(creds).
		WithHttpConfig(proxyConfig(t)).
		SafeBuild()
	if err != nil {
		t.Fatal(err)
	}
	return smnv2.NewSmnClient(hc)
}

// stsIn builds an STS client that signs with ak and sk in project.
func stsIn(t *testing.T, ak, sk, project string) *stsv1.StsClient {
	t.Helper()
	creds, err := basic.NewCredentialsBuilder().WithAk(ak).WithSk(sk).WithProjectId(project).SafeBuild()
	if err != nil {
		t.Fatal(err)
	}
	reg, err := stsregion.SafeValueOf(region)
	if err != nil {
		t.Fatal(err)
	}
	hc, err := stsv1.StsClientBuilder().
		WithRegion(reg).
		WithCredential(creds).
		WithHttpConfig(proxyConfig(t)).
		SafeBuild()
	if err != nil {
		t.Fatal(err)
	}
	return stsv1.NewStsClient(hc)
}

// TestSMNTopicsAndAttributes exercises topic CRUD (including idempotent
// re-create, create without display_name, filters, paging, update and clear
// display_name, delete) and all four topic attribute operations through the
// official smn/v2 client.
func TestSMNTopicsAndAttributes(t *testing.T) {
	t.Parallel()
	suffix := strings.ToLower(rand.Text()[:6])

	// Smoke-check CreateTopic + DeleteTopic in the shared default project.
	shared := smnAs(t, signingAK("AKSMNTOPIC0000000000"), signingSK())
	sharedName := "sdk-smn-shared-" + suffix
	sharedCreated, err := shared.CreateTopic(&smn.CreateTopicRequest{
		Body: &smn.CreateTopicRequestBody{
			Name:        sharedName,
			DisplayName: "Shared Smoke",
		},
	})
	if err != nil || sharedCreated.TopicUrn == nil || *sharedCreated.TopicUrn == "" {
		t.Fatalf("shared CreateTopic: %+v, %v", sharedCreated, err)
	}
	if sharedCreated.HttpStatusCode != http.StatusCreated {
		t.Errorf("shared CreateTopic status = %d, want 201", sharedCreated.HttpStatusCode)
	}
	t.Cleanup(func() {
		_, _ = shared.DeleteTopic(&smn.DeleteTopicRequest{TopicUrn: *sharedCreated.TopicUrn})
	})

	// Run list, filter, paging, update, attribute, and delete checks in an
	// isolated account so concurrent tests cannot perturb counts or pages.
	acct := addAccount(t, "sdk-smn-topics-"+suffix)
	c := smnIn(t, acct.AK, acct.SK, acct.ProjectID)

	cleanupTopic := func(urn string) {
		t.Cleanup(func() {
			_, _ = c.DeleteTopic(&smn.DeleteTopicRequest{TopicUrn: urn})
		})
	}

	// 1. CreateTopic with display_name -> 201.
	t1Name := "sdk-smn-alpha-" + suffix
	t1Created, err := c.CreateTopic(&smn.CreateTopicRequest{
		Body: &smn.CreateTopicRequestBody{
			Name:        t1Name,
			DisplayName: "Alpha Display",
		},
	})
	if err != nil || t1Created.TopicUrn == nil || t1Created.RequestId == nil || *t1Created.RequestId == "" {
		t.Fatalf("CreateTopic(alpha): %+v, %v", t1Created, err)
	}
	if t1Created.HttpStatusCode != http.StatusCreated {
		t.Errorf("CreateTopic(alpha) status = %d, want 201", t1Created.HttpStatusCode)
	}
	t1URN := *t1Created.TopicUrn
	cleanupTopic(t1URN)

	// Idempotent re-create -> 200, same URN, original display_name preserved.
	t1Dup, err := c.CreateTopic(&smn.CreateTopicRequest{
		Body: &smn.CreateTopicRequestBody{
			Name:        t1Name,
			DisplayName: "Should Be Ignored",
		},
	})
	if err != nil || t1Dup.TopicUrn == nil || *t1Dup.TopicUrn != t1URN {
		t.Fatalf("CreateTopic(idempotent): %+v, %v", t1Dup, err)
	}
	if t1Dup.HttpStatusCode != http.StatusOK {
		t.Errorf("CreateTopic(idempotent) status = %d, want 200", t1Dup.HttpStatusCode)
	}

	// Small sleep so timestamps strictly advance and newest-first order is deterministic.
	time.Sleep(5 * time.Millisecond)

	// 2. CreateTopic without display_name (empty string) and explicit enterprise_project_id.
	const epID = "11111111-2222-3333-4444-555555555555"
	t2Name := "sdk-smn-beta-" + suffix
	t2Created, err := c.CreateTopic(&smn.CreateTopicRequest{
		Body: &smn.CreateTopicRequestBody{
			Name:                t2Name,
			EnterpriseProjectId: ptr(epID),
		},
	})
	if err != nil || t2Created.TopicUrn == nil {
		t.Fatalf("CreateTopic(beta): %+v, %v", t2Created, err)
	}
	if t2Created.HttpStatusCode != http.StatusCreated {
		t.Errorf("CreateTopic(beta) status = %d, want 201", t2Created.HttpStatusCode)
	}
	t2URN := *t2Created.TopicUrn
	cleanupTopic(t2URN)

	time.Sleep(5 * time.Millisecond)

	// 3. Create a third topic for multi-page ListTopics assertions.
	t3Name := "sdk-smn-gamma-" + suffix
	t3Created, err := c.CreateTopic(&smn.CreateTopicRequest{
		Body: &smn.CreateTopicRequestBody{
			Name:        t3Name,
			DisplayName: "Gamma Notice",
		},
	})
	if err != nil || t3Created.TopicUrn == nil {
		t.Fatalf("CreateTopic(gamma): %+v, %v", t3Created, err)
	}
	t3URN := *t3Created.TopicUrn
	cleanupTopic(t3URN)

	// 4. ListTopicDetails verifies all fields on alpha and beta.
	t1Details, err := c.ListTopicDetails(&smn.ListTopicDetailsRequest{TopicUrn: t1URN})
	if err != nil {
		t.Fatalf("ListTopicDetails(alpha): %v", err)
	}
	if derefStr(t1Details.TopicUrn) != t1URN ||
		derefStr(t1Details.Name) != t1Name ||
		derefStr(t1Details.DisplayName) != "Alpha Display" ||
		derefStr(t1Details.EnterpriseProjectId) != "0" ||
		t1Details.PushPolicy == nil || *t1Details.PushPolicy != 0 ||
		derefStr(t1Details.TopicId) == "" ||
		derefStr(t1Details.CreateTime) == "" ||
		derefStr(t1Details.UpdateTime) == "" {
		t.Fatalf("ListTopicDetails(alpha) = %+v", t1Details)
	}
	t1ID := *t1Details.TopicId

	t2Details, err := c.ListTopicDetails(&smn.ListTopicDetailsRequest{TopicUrn: t2URN})
	if err != nil {
		t.Fatalf("ListTopicDetails(beta): %v", err)
	}
	if derefStr(t2Details.DisplayName) != "" || derefStr(t2Details.EnterpriseProjectId) != epID {
		t.Fatalf("ListTopicDetails(beta) = %+v", t2Details)
	}

	// 5. ListTopics: newest-first ordering, paging (including offset past end), and filters.
	allTopics, err := c.ListTopics(&smn.ListTopicsRequest{})
	if err != nil || allTopics.TopicCount == nil || *allTopics.TopicCount != 3 || allTopics.Topics == nil || len(*allTopics.Topics) != 3 {
		t.Fatalf("ListTopics(all) = %+v, %v", allTopics, err)
	}
	gotOrder := []string{(*allTopics.Topics)[0].Name, (*allTopics.Topics)[1].Name, (*allTopics.Topics)[2].Name}
	wantOrder := []string{t3Name, t2Name, t1Name}
	if !slices.Equal(gotOrder, wantOrder) {
		t.Errorf("ListTopics order = %v, want newest-first %v", gotOrder, wantOrder)
	}

	page1, err := c.ListTopics(&smn.ListTopicsRequest{Offset: ptr(int32(0)), Limit: ptr(int32(2))})
	if err != nil || page1.TopicCount == nil || *page1.TopicCount != 3 || page1.Topics == nil || len(*page1.Topics) != 2 {
		t.Fatalf("ListTopics(page1) = %+v, %v", page1, err)
	}
	page2, err := c.ListTopics(&smn.ListTopicsRequest{Offset: ptr(int32(2)), Limit: ptr(int32(2))})
	if err != nil || page2.TopicCount == nil || *page2.TopicCount != 3 || page2.Topics == nil || len(*page2.Topics) != 1 || (*page2.Topics)[0].Name != t1Name {
		t.Fatalf("ListTopics(page2) = %+v, %v", page2, err)
	}
	pastEnd, err := c.ListTopics(&smn.ListTopicsRequest{Offset: ptr(int32(10)), Limit: ptr(int32(2))})
	if err != nil || pastEnd.TopicCount == nil || *pastEnd.TopicCount != 3 || pastEnd.Topics == nil || len(*pastEnd.Topics) != 0 {
		t.Fatalf("ListTopics(pastEnd) = %+v, %v", pastEnd, err)
	}

	byName, err := c.ListTopics(&smn.ListTopicsRequest{Name: ptr(t1Name)})
	if err != nil || byName.Topics == nil || len(*byName.Topics) != 1 || (*byName.Topics)[0].Name != t1Name {
		t.Fatalf("ListTopics(name) = %+v, %v", byName, err)
	}
	byFuzzyName, err := c.ListTopics(&smn.ListTopicsRequest{FuzzyName: ptr("beta-")})
	if err != nil || byFuzzyName.Topics == nil || len(*byFuzzyName.Topics) != 1 || (*byFuzzyName.Topics)[0].Name != t2Name {
		t.Fatalf("ListTopics(fuzzy_name) = %+v, %v", byFuzzyName, err)
	}
	byTopicID, err := c.ListTopics(&smn.ListTopicsRequest{TopicId: ptr(t1ID)})
	if err != nil || byTopicID.Topics == nil || len(*byTopicID.Topics) != 1 || (*byTopicID.Topics)[0].TopicId != t1ID {
		t.Fatalf("ListTopics(topic_id) = %+v, %v", byTopicID, err)
	}
	byFuzzyDisp, err := c.ListTopics(&smn.ListTopicsRequest{FuzzyDisplayName: ptr("Gamma")})
	if err != nil || byFuzzyDisp.Topics == nil || len(*byFuzzyDisp.Topics) != 1 || (*byFuzzyDisp.Topics)[0].Name != t3Name {
		t.Fatalf("ListTopics(fuzzy_display_name) = %+v, %v", byFuzzyDisp, err)
	}
	byEP, err := c.ListTopics(&smn.ListTopicsRequest{EnterpriseProjectId: ptr(epID)})
	if err != nil || byEP.Topics == nil || len(*byEP.Topics) != 1 || (*byEP.Topics)[0].Name != t2Name {
		t.Fatalf("ListTopics(enterprise_project_id) = %+v, %v", byEP, err)
	}

	// 6. UpdateTopic: set new display_name, then clear display_name to "".
	updResp, err := c.UpdateTopic(&smn.UpdateTopicRequest{
		TopicUrn: t1URN,
		Body:     &smn.UpdateTopicRequestBody{DisplayName: "Alpha Updated"},
	})
	if err != nil || derefStr(updResp.RequestId) == "" {
		t.Fatalf("UpdateTopic(set): %+v, %v", updResp, err)
	}
	afterSet, err := c.ListTopicDetails(&smn.ListTopicDetailsRequest{TopicUrn: t1URN})
	if err != nil || derefStr(afterSet.DisplayName) != "Alpha Updated" {
		t.Fatalf("ListTopicDetails(after set) = %+v, %v", afterSet, err)
	}

	if _, err := c.UpdateTopic(&smn.UpdateTopicRequest{
		TopicUrn: t1URN,
		Body:     &smn.UpdateTopicRequestBody{DisplayName: ""},
	}); err != nil {
		t.Fatalf("UpdateTopic(clear): %v", err)
	}
	afterClear, err := c.ListTopicDetails(&smn.ListTopicDetailsRequest{TopicUrn: t1URN})
	if err != nil || derefStr(afterClear.DisplayName) != "" {
		t.Fatalf("ListTopicDetails(after clear) = %+v, %v", afterClear, err)
	}

	// 7. Topic attributes: ListTopicAttributes (all + ?name=), UpdateTopicAttribute
	// (access_policy + introduction + empty clear), DeleteTopicAttributeByName, DeleteTopicAttributes.
	initAttrs, err := c.ListTopicAttributes(&smn.ListTopicAttributesRequest{TopicUrn: t1URN})
	if err != nil || initAttrs.Attributes == nil {
		t.Fatalf("ListTopicAttributes(initial): %+v, %v", initAttrs, err)
	}
	if initAttrs.Attributes.AccessPolicy == nil || *initAttrs.Attributes.AccessPolicy != "" ||
		initAttrs.Attributes.Introduction == nil || *initAttrs.Attributes.Introduction != "" ||
		derefStr(initAttrs.Attributes.CreateTime) == "" || derefStr(initAttrs.Attributes.UpdateTime) == "" {
		t.Fatalf("ListTopicAttributes(initial) = %+v", initAttrs.Attributes)
	}

	rawPolicy := "{\n  \"Statement\" : [ { \"Sid\": \"sdk-1\",  \"Effect\": \"Allow\" } ],\n  \"Version\": \"2016-09-07\"\n}"
	if _, err := c.UpdateTopicAttribute(&smn.UpdateTopicAttributeRequest{
		TopicUrn: t1URN,
		Name:     "access_policy",
		Body:     &smn.UpdateTopicAttributeRequestBody{Value: rawPolicy},
	}); err != nil {
		t.Fatalf("UpdateTopicAttribute(access_policy): %v", err)
	}
	if _, err := c.UpdateTopicAttribute(&smn.UpdateTopicAttributeRequest{
		TopicUrn: t1URN,
		Name:     "introduction",
		Body:     &smn.UpdateTopicAttributeRequestBody{Value: "SDK topic introduction"},
	}); err != nil {
		t.Fatalf("UpdateTopicAttribute(introduction): %v", err)
	}

	bothAttrs, err := c.ListTopicAttributes(&smn.ListTopicAttributesRequest{TopicUrn: t1URN})
	if err != nil || bothAttrs.Attributes == nil ||
		derefStr(bothAttrs.Attributes.AccessPolicy) != rawPolicy ||
		derefStr(bothAttrs.Attributes.Introduction) != "SDK topic introduction" {
		t.Fatalf("ListTopicAttributes(both) = %+v, %v", bothAttrs, err)
	}

	onlyPolicy, err := c.ListTopicAttributes(&smn.ListTopicAttributesRequest{
		TopicUrn: t1URN,
		Name:     ptr("access_policy"),
	})
	if err != nil || onlyPolicy.Attributes == nil ||
		derefStr(onlyPolicy.Attributes.AccessPolicy) != rawPolicy ||
		onlyPolicy.Attributes.Introduction != nil {
		t.Fatalf("ListTopicAttributes(?name=access_policy) = %+v, %v", onlyPolicy, err)
	}

	onlyIntro, err := c.ListTopicAttributes(&smn.ListTopicAttributesRequest{
		TopicUrn: t1URN,
		Name:     ptr("introduction"),
	})
	if err != nil || onlyIntro.Attributes == nil ||
		derefStr(onlyIntro.Attributes.Introduction) != "SDK topic introduction" ||
		onlyIntro.Attributes.AccessPolicy != nil {
		t.Fatalf("ListTopicAttributes(?name=introduction) = %+v, %v", onlyIntro, err)
	}

	// Clear introduction with empty string value.
	if _, err := c.UpdateTopicAttribute(&smn.UpdateTopicAttributeRequest{
		TopicUrn: t1URN,
		Name:     "introduction",
		Body:     &smn.UpdateTopicAttributeRequestBody{Value: ""},
	}); err != nil {
		t.Fatalf("UpdateTopicAttribute(clear introduction): %v", err)
	}
	afterEmptyIntro, err := c.ListTopicAttributes(&smn.ListTopicAttributesRequest{TopicUrn: t1URN})
	if err != nil || afterEmptyIntro.Attributes == nil ||
		derefStr(afterEmptyIntro.Attributes.Introduction) != "" ||
		derefStr(afterEmptyIntro.Attributes.AccessPolicy) != rawPolicy {
		t.Fatalf("ListTopicAttributes(after empty clear) = %+v, %v", afterEmptyIntro, err)
	}

	// Re-set introduction, then DeleteTopicAttributeByName on introduction.
	if _, err := c.UpdateTopicAttribute(&smn.UpdateTopicAttributeRequest{
		TopicUrn: t1URN,
		Name:     "introduction",
		Body:     &smn.UpdateTopicAttributeRequestBody{Value: "to be deleted by name"},
	}); err != nil {
		t.Fatalf("UpdateTopicAttribute(reset introduction): %v", err)
	}
	if _, err := c.DeleteTopicAttributeByName(&smn.DeleteTopicAttributeByNameRequest{
		TopicUrn: t1URN,
		Name:     "introduction",
	}); err != nil {
		t.Fatalf("DeleteTopicAttributeByName(introduction): %v", err)
	}
	afterDelIntro, err := c.ListTopicAttributes(&smn.ListTopicAttributesRequest{TopicUrn: t1URN})
	if err != nil || afterDelIntro.Attributes == nil ||
		derefStr(afterDelIntro.Attributes.Introduction) != "" ||
		derefStr(afterDelIntro.Attributes.AccessPolicy) != rawPolicy {
		t.Fatalf("ListTopicAttributes(after delete by name) = %+v, %v", afterDelIntro, err)
	}

	// DeleteTopicAttributes clears all attributes.
	if _, err := c.DeleteTopicAttributes(&smn.DeleteTopicAttributesRequest{TopicUrn: t1URN}); err != nil {
		t.Fatalf("DeleteTopicAttributes: %v", err)
	}
	afterDelAll, err := c.ListTopicAttributes(&smn.ListTopicAttributesRequest{TopicUrn: t1URN})
	if err != nil || afterDelAll.Attributes == nil ||
		derefStr(afterDelAll.Attributes.AccessPolicy) != "" ||
		derefStr(afterDelAll.Attributes.Introduction) != "" {
		t.Fatalf("ListTopicAttributes(after delete all) = %+v, %v", afterDelAll, err)
	}

	// 8. DeleteTopic returns 200 and removes the topic immediately.
	delResp, err := c.DeleteTopic(&smn.DeleteTopicRequest{TopicUrn: t3URN})
	if err != nil {
		t.Fatalf("DeleteTopic(gamma): %v", err)
	}
	if delResp.HttpStatusCode != http.StatusOK {
		t.Errorf("DeleteTopic status = %d, want 200", delResp.HttpStatusCode)
	}
	_, err = c.ListTopicDetails(&smn.ListTopicDetailsRequest{TopicUrn: t3URN})
	wantError(t, err, http.StatusNotFound, "SMN.0006")
}

// TestSMNTags exercises CreateResourceTag, ListResourceTags,
// BatchCreateOrDeleteResourceTags (create and delete), DeleteResourceTag, and
// ListProjectTags using topic_id as resource_id in an isolated account.
func TestSMNTags(t *testing.T) {
	t.Parallel()
	suffix := strings.ToLower(rand.Text()[:6])
	acct := addAccount(t, "sdk-smn-tags-"+suffix)
	c := smnIn(t, acct.AK, acct.SK, acct.ProjectID)

	makeTopic := func(label string) (urn, id string) {
		t.Helper()
		res, err := c.CreateTopic(&smn.CreateTopicRequest{
			Body: &smn.CreateTopicRequestBody{Name: "sdk-smn-tag-" + label + "-" + suffix},
		})
		if err != nil || res.TopicUrn == nil {
			t.Fatalf("CreateTopic(%s): %+v, %v", label, res, err)
		}
		urn = *res.TopicUrn
		t.Cleanup(func() {
			_, _ = c.DeleteTopic(&smn.DeleteTopicRequest{TopicUrn: urn})
		})
		det, err := c.ListTopicDetails(&smn.ListTopicDetailsRequest{TopicUrn: urn})
		if err != nil || det.TopicId == nil || *det.TopicId == "" {
			t.Fatalf("ListTopicDetails(%s): %+v, %v", label, det, err)
		}
		return urn, *det.TopicId
	}

	_, idA := makeTopic("a")
	_, idB := makeTopic("b")

	// 1. CreateResourceTag on A and B.
	ctA, err := c.CreateResourceTag(&smn.CreateResourceTagRequest{
		ResourceType: "smn_topic",
		ResourceId:   idA,
		Body: &smn.CreateResourceTagRequestBody{
			Tag: &smn.ResourceTag{Key: "env", Value: "prod"},
		},
	})
	if err != nil {
		t.Fatalf("CreateResourceTag(A): %v", err)
	}
	if ctA.HttpStatusCode != http.StatusNoContent {
		t.Errorf("CreateResourceTag status = %d, want 204", ctA.HttpStatusCode)
	}
	if _, err := c.CreateResourceTag(&smn.CreateResourceTagRequest{
		ResourceType: "smn_topic",
		ResourceId:   idB,
		Body: &smn.CreateResourceTagRequestBody{
			Tag: &smn.ResourceTag{Key: "env", Value: "staging"},
		},
	}); err != nil {
		t.Fatalf("CreateResourceTag(B): %v", err)
	}

	// 2. ListResourceTags on A.
	tagsA, err := c.ListResourceTags(&smn.ListResourceTagsRequest{
		ResourceType: "smn_topic",
		ResourceId:   idA,
	})
	if err != nil || tagsA.Tags == nil || len(*tagsA.Tags) != 1 ||
		(*tagsA.Tags)[0].Key != "env" || (*tagsA.Tags)[0].Value != "prod" {
		t.Fatalf("ListResourceTags(A) = %+v, %v", tagsA, err)
	}

	// 3. BatchCreateOrDeleteResourceTags (create).
	batchAdd, err := c.BatchCreateOrDeleteResourceTags(&smn.BatchCreateOrDeleteResourceTagsRequest{
		ResourceType: "smn_topic",
		ResourceId:   idA,
		Body: &smn.BatchCreateOrDeleteResourceTagsRequestBody{
			Action: "create",
			Tags: []smn.ResourceTag{
				{Key: "team", Value: "platform"},
				{Key: "tier", Value: "core"},
			},
		},
	})
	if err != nil {
		t.Fatalf("BatchCreateOrDeleteResourceTags(create A): %v", err)
	}
	if batchAdd.HttpStatusCode != http.StatusNoContent {
		t.Errorf("BatchCreateOrDeleteResourceTags(create) status = %d, want 204", batchAdd.HttpStatusCode)
	}
	if _, err := c.BatchCreateOrDeleteResourceTags(&smn.BatchCreateOrDeleteResourceTagsRequest{
		ResourceType: "smn_topic",
		ResourceId:   idB,
		Body: &smn.BatchCreateOrDeleteResourceTagsRequestBody{
			Action: "create",
			Tags:   []smn.ResourceTag{{Key: "team", Value: "platform"}},
		},
	}); err != nil {
		t.Fatalf("BatchCreateOrDeleteResourceTags(create B): %v", err)
	}

	// 4. ListProjectTags merges and sorts across both topics.
	projTags, err := c.ListProjectTags(&smn.ListProjectTagsRequest{ResourceType: "smn_topic"})
	if err != nil || projTags.Tags == nil {
		t.Fatalf("ListProjectTags: %+v, %v", projTags, err)
	}
	gotProj := make(map[string][]string, len(*projTags.Tags))
	for _, rt := range *projTags.Tags {
		gotProj[rt.Key] = rt.Values
	}
	if !slices.Equal(gotProj["env"], []string{"prod", "staging"}) ||
		!slices.Equal(gotProj["team"], []string{"platform"}) ||
		!slices.Equal(gotProj["tier"], []string{"core"}) {
		t.Fatalf("ListProjectTags = %+v", gotProj)
	}

	// 5. BatchCreateOrDeleteResourceTags (delete existing + missing key succeeds with 204).
	batchDel, err := c.BatchCreateOrDeleteResourceTags(&smn.BatchCreateOrDeleteResourceTagsRequest{
		ResourceType: "smn_topic",
		ResourceId:   idA,
		Body: &smn.BatchCreateOrDeleteResourceTagsRequestBody{
			Action: "delete",
			Tags: []smn.ResourceTag{
				{Key: "tier"},
				{Key: "nonexistent"},
			},
		},
	})
	if err != nil {
		t.Fatalf("BatchCreateOrDeleteResourceTags(delete A): %v", err)
	}
	if batchDel.HttpStatusCode != http.StatusNoContent {
		t.Errorf("BatchCreateOrDeleteResourceTags(delete) status = %d, want 204", batchDel.HttpStatusCode)
	}

	// 6. DeleteResourceTag deletes an existing key (204) and returns 404 WeiStack.0404 on missing key.
	delTag, err := c.DeleteResourceTag(&smn.DeleteResourceTagRequest{
		ResourceType: "smn_topic",
		ResourceId:   idA,
		Key:          "team",
	})
	if err != nil {
		t.Fatalf("DeleteResourceTag(team): %v", err)
	}
	if delTag.HttpStatusCode != http.StatusNoContent {
		t.Errorf("DeleteResourceTag status = %d, want 204", delTag.HttpStatusCode)
	}
	_, err = c.DeleteResourceTag(&smn.DeleteResourceTagRequest{
		ResourceType: "smn_topic",
		ResourceId:   idA,
		Key:          "team",
	})
	wantError(t, err, http.StatusNotFound, "WeiStack.0404")

	// Only "env=prod" remains on A.
	tagsAfter, err := c.ListResourceTags(&smn.ListResourceTagsRequest{
		ResourceType: "smn_topic",
		ResourceId:   idA,
	})
	if err != nil || tagsAfter.Tags == nil || len(*tagsAfter.Tags) != 1 ||
		(*tagsAfter.Tags)[0].Key != "env" || (*tagsAfter.Tags)[0].Value != "prod" {
		t.Fatalf("ListResourceTags(A after delete) = %+v, %v", tagsAfter, err)
	}
}

// TestSMNMessageTemplates exercises CreateMessageTemplate,
// ListMessageTemplates (filters + paging + oldest-first order),
// ListMessageTemplateDetails, UpdateMessageTemplate (recomputing tag_names),
// and DeleteMessageTemplate in an isolated account.
func TestSMNMessageTemplates(t *testing.T) {
	t.Parallel()
	suffix := strings.ToLower(rand.Text()[:6])
	acct := addAccount(t, "sdk-smn-tmpls-"+suffix)
	c := smnIn(t, acct.AK, acct.SK, acct.ProjectID)

	cleanupTmpl := func(id string) {
		t.Cleanup(func() {
			_, _ = c.DeleteMessageTemplate(&smn.DeleteMessageTemplateRequest{MessageTemplateId: id})
		})
	}

	// 1. CreateMessageTemplate with omitted protocol (defaults to "default").
	baseName := "sdk-tmpl-" + suffix
	c1, err := c.CreateMessageTemplate(&smn.CreateMessageTemplateRequest{
		Body: &smn.CreateMessageTemplateRequestBody{
			MessageTemplateName: baseName,
			Content:             "Hello {user}, event {event_id} for {user}",
		},
	})
	if err != nil || c1.MessageTemplateId == nil || *c1.MessageTemplateId == "" {
		t.Fatalf("CreateMessageTemplate(default): %+v, %v", c1, err)
	}
	if c1.HttpStatusCode != http.StatusCreated {
		t.Errorf("CreateMessageTemplate status = %d, want 201", c1.HttpStatusCode)
	}
	id1 := *c1.MessageTemplateId
	cleanupTmpl(id1)

	// Duplicate (name, protocol) -> 400 SMN.0025.
	_, err = c.CreateMessageTemplate(&smn.CreateMessageTemplateRequest{
		Body: &smn.CreateMessageTemplateRequestBody{
			MessageTemplateName: baseName,
			Protocol:            ptr("default"),
			Content:             "duplicate",
		},
	})
	wantError(t, err, http.StatusBadRequest, "SMN.0025")

	time.Sleep(5 * time.Millisecond)

	// Same name with another protocol ("http") is allowed.
	c2, err := c.CreateMessageTemplate(&smn.CreateMessageTemplateRequest{
		Body: &smn.CreateMessageTemplateRequestBody{
			MessageTemplateName: baseName,
			Protocol:            ptr("http"),
			Content:             "HTTP payload: {topic} -> {status}",
		},
	})
	if err != nil || c2.MessageTemplateId == nil {
		t.Fatalf("CreateMessageTemplate(http): %+v, %v", c2, err)
	}
	id2 := *c2.MessageTemplateId
	cleanupTmpl(id2)

	time.Sleep(5 * time.Millisecond)

	// Third template with a distinct name and "email" protocol for filters + paging.
	otherName := "sdk-other-" + suffix
	c3, err := c.CreateMessageTemplate(&smn.CreateMessageTemplateRequest{
		Body: &smn.CreateMessageTemplateRequestBody{
			MessageTemplateName: otherName,
			Protocol:            ptr("email"),
			Content:             "Email notice: {body}",
		},
	})
	if err != nil || c3.MessageTemplateId == nil {
		t.Fatalf("CreateMessageTemplate(email): %+v, %v", c3, err)
	}
	id3 := *c3.MessageTemplateId
	cleanupTmpl(id3)

	// 2. ListMessageTemplates: oldest-first order, paging, and filters.
	all, err := c.ListMessageTemplates(&smn.ListMessageTemplatesRequest{})
	if err != nil || all.MessageTemplateCount == nil || *all.MessageTemplateCount != 3 ||
		all.MessageTemplates == nil || len(*all.MessageTemplates) != 3 {
		t.Fatalf("ListMessageTemplates(all) = %+v, %v", all, err)
	}
	gotIDs := []string{
		(*all.MessageTemplates)[0].MessageTemplateId,
		(*all.MessageTemplates)[1].MessageTemplateId,
		(*all.MessageTemplates)[2].MessageTemplateId,
	}
	if !slices.Equal(gotIDs, []string{id1, id2, id3}) {
		t.Errorf("ListMessageTemplates order = %v, want oldest-first [%s %s %s]", gotIDs, id1, id2, id3)
	}

	page1, err := c.ListMessageTemplates(&smn.ListMessageTemplatesRequest{Offset: ptr(int32(0)), Limit: ptr(int32(2))})
	if err != nil || page1.MessageTemplateCount == nil || *page1.MessageTemplateCount != 3 ||
		page1.MessageTemplates == nil || len(*page1.MessageTemplates) != 2 {
		t.Fatalf("ListMessageTemplates(page1) = %+v, %v", page1, err)
	}
	page2, err := c.ListMessageTemplates(&smn.ListMessageTemplatesRequest{Offset: ptr(int32(2)), Limit: ptr(int32(2))})
	if err != nil || page2.MessageTemplateCount == nil || *page2.MessageTemplateCount != 3 ||
		page2.MessageTemplates == nil || len(*page2.MessageTemplates) != 1 ||
		(*page2.MessageTemplates)[0].MessageTemplateId != id3 {
		t.Fatalf("ListMessageTemplates(page2) = %+v, %v", page2, err)
	}
	pastEnd, err := c.ListMessageTemplates(&smn.ListMessageTemplatesRequest{Offset: ptr(int32(10)), Limit: ptr(int32(2))})
	if err != nil || pastEnd.MessageTemplateCount == nil || *pastEnd.MessageTemplateCount != 3 ||
		pastEnd.MessageTemplates == nil || len(*pastEnd.MessageTemplates) != 0 {
		t.Fatalf("ListMessageTemplates(pastEnd) = %+v, %v", pastEnd, err)
	}

	byName, err := c.ListMessageTemplates(&smn.ListMessageTemplatesRequest{MessageTemplateName: ptr(baseName)})
	if err != nil || byName.MessageTemplateCount == nil || *byName.MessageTemplateCount != 2 {
		t.Fatalf("ListMessageTemplates(name) = %+v, %v", byName, err)
	}
	byProto, err := c.ListMessageTemplates(&smn.ListMessageTemplatesRequest{Protocol: ptr("http")})
	if err != nil || byProto.MessageTemplateCount == nil || *byProto.MessageTemplateCount != 1 ||
		(*byProto.MessageTemplates)[0].MessageTemplateId != id2 {
		t.Fatalf("ListMessageTemplates(protocol) = %+v, %v", byProto, err)
	}

	// 3. ListMessageTemplateDetails checks content and extracted tag_names.
	det1, err := c.ListMessageTemplateDetails(&smn.ListMessageTemplateDetailsRequest{MessageTemplateId: id1})
	if err != nil {
		t.Fatalf("ListMessageTemplateDetails(1): %v", err)
	}
	if derefStr(det1.MessageTemplateId) != id1 ||
		derefStr(det1.MessageTemplateName) != baseName ||
		derefStr(det1.Protocol) != "default" ||
		derefStr(det1.Content) != "Hello {user}, event {event_id} for {user}" ||
		det1.TagNames == nil || !slices.Equal(*det1.TagNames, []string{"user", "event_id"}) {
		t.Fatalf("ListMessageTemplateDetails(1) = %+v", det1)
	}

	// 4. UpdateMessageTemplate updates content and recomputes tag_names.
	if _, err := c.UpdateMessageTemplate(&smn.UpdateMessageTemplateRequest{
		MessageTemplateId: id1,
		Body:              &smn.UpdateMessageTemplateRequestBody{Content: "Updated {severity}: {summary}"},
	}); err != nil {
		t.Fatalf("UpdateMessageTemplate(1): %v", err)
	}
	det1After, err := c.ListMessageTemplateDetails(&smn.ListMessageTemplateDetailsRequest{MessageTemplateId: id1})
	if err != nil || derefStr(det1After.Content) != "Updated {severity}: {summary}" ||
		det1After.TagNames == nil || !slices.Equal(*det1After.TagNames, []string{"severity", "summary"}) {
		t.Fatalf("ListMessageTemplateDetails(1 after update) = %+v, %v", det1After, err)
	}

	// 5. DeleteMessageTemplate returns 200, then 404 SMN.0027.
	delResp, err := c.DeleteMessageTemplate(&smn.DeleteMessageTemplateRequest{MessageTemplateId: id3})
	if err != nil {
		t.Fatalf("DeleteMessageTemplate(3): %v", err)
	}
	if delResp.HttpStatusCode != http.StatusOK {
		t.Errorf("DeleteMessageTemplate status = %d, want 200", delResp.HttpStatusCode)
	}
	_, err = c.ListMessageTemplateDetails(&smn.ListMessageTemplateDetailsRequest{MessageTemplateId: id3})
	wantError(t, err, http.StatusNotFound, "SMN.0027")
}

// TestSMNPermissions runs only with WEISTACK_SDK_IAM=enforce. In an isolated
// account it creates an IAM user with an IAM 5.0 policy allowing only
// smn:topic:listTopic and smn:topic:get, and verifies that user can call
// ListTopics and ListTopicDetails (200) while CreateTopic is refused with
// 403 SMN.0001 and a non-empty encoded_authorization_message.
func TestSMNPermissions(t *testing.T) {
	if !enforcing {
		t.Skip("set WEISTACK_SDK_IAM=enforce")
	}
	t.Parallel()
	suffix := strings.ToLower(rand.Text()[:6])

	acct := addAccount(t, "sdk-smn-perm-"+suffix)
	_, acctIAM5 := iamClientsAs(t, acct.AK, acct.SK)
	acctSMN := smnIn(t, acct.AK, acct.SK, acct.ProjectID)
	acctSTS := stsIn(t, acct.AK, acct.SK, acct.ProjectID)

	// Root user creates a fixture topic.
	fixtureName := "sdk-smn-perm-topic-" + suffix
	created, err := acctSMN.CreateTopic(&smn.CreateTopicRequest{
		Body: &smn.CreateTopicRequestBody{
			Name:        fixtureName,
			DisplayName: "Fixture Topic",
		},
	})
	if err != nil || created.TopicUrn == nil {
		t.Fatalf("CreateTopic(fixture): %+v, %v", created, err)
	}
	fixtureURN := *created.TopicUrn
	t.Cleanup(func() {
		_, _ = acctSMN.DeleteTopic(&smn.DeleteTopicRequest{TopicUrn: fixtureURN})
	})

	// Create IAM 5.0 user, access key, and read-only topic policy.
	u, err := acctIAM5.CreateUserV5(&v5.CreateUserV5Request{
		Body: &v5.CreateUserReqBody{
			Name:    "sdk-smn-reader-" + suffix,
			Enabled: true,
		},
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

	const policyDoc = `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["smn:topic:listTopic","smn:topic:get"]}]}`
	pol, err := acctIAM5.CreatePolicyV5(&v5.CreatePolicyV5Request{
		Body: &v5.CreatePolicyReqBody{
			PolicyName:     "sdk-smn-topic-reader-" + suffix,
			PolicyDocument: policyDoc,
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

	reader := smnIn(t, akResp.AccessKey.AccessKeyId, akResp.AccessKey.SecretAccessKey, acct.ProjectID)

	// Allowed: ListTopics and ListTopicDetails return 200.
	listed, err := reader.ListTopics(&smn.ListTopicsRequest{})
	if err != nil || listed.HttpStatusCode != http.StatusOK || listed.TopicCount == nil || *listed.TopicCount != 1 {
		t.Fatalf("reader ListTopics = %+v, %v", listed, err)
	}
	details, err := reader.ListTopicDetails(&smn.ListTopicDetailsRequest{TopicUrn: fixtureURN})
	if err != nil || details.HttpStatusCode != http.StatusOK || derefStr(details.Name) != fixtureName {
		t.Fatalf("reader ListTopicDetails = %+v, %v", details, err)
	}

	// Refused: CreateTopic returns 403 SMN.0001 with non-empty encoded_authorization_message.
	_, err = reader.CreateTopic(&smn.CreateTopicRequest{
		Body: &smn.CreateTopicRequestBody{Name: "sdk-smn-denied-" + suffix},
	})
	encoded := denialOf(t, err, "SMN.0001")
	decoded, err := acctSTS.DecodeAuthorizationMessage(&sts.DecodeAuthorizationMessageRequest{
		Body: &sts.DecodeAuthorizationMessageReq{EncodedMessage: encoded},
	})
	if err != nil || decoded.DecodedMessage == nil || !strings.Contains(*decoded.DecodedMessage, `"smn:topic:create"`) {
		t.Fatalf("decoded CreateTopic denial = %+v, %v", decoded, err)
	}

	// Refused: DeleteTopic on fixture topic also returns 403 SMN.0001 with encoded message.
	_, err = reader.DeleteTopic(&smn.DeleteTopicRequest{TopicUrn: fixtureURN})
	denialOf(t, err, "SMN.0001")
}
