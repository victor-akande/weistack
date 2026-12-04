package sdk

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"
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

// TestSMNSubscriptions exercises AddSubscription (including idempotent re-add
// and public-endpoint refusal), ListSubscriptions (filters and paging),
// ListSubscriptionsByTopic (without leaking extension secrets/headers),
// UpdateSubscription, unsigned ConfirmSubscription/UnsubscribeSubscription
// links (including under WEISTACK_SDK_IAM=enforce), CancelSubscription, and
// DeleteSubscriptionsByTopic in an isolated account.
func TestSMNSubscriptions(t *testing.T) {
	t.Parallel()
	suffix := strings.ToLower(rand.Text()[:6])
	acct := addAccount(t, "sdk-smn-subs-"+suffix)
	c := smnIn(t, acct.AK, acct.SK, acct.ProjectID)

	// Create a fixture topic.
	createdTopic, err := c.CreateTopic(&smn.CreateTopicRequest{
		Body: &smn.CreateTopicRequestBody{
			Name:        "sdk-smn-sub-topic-" + suffix,
			DisplayName: "Subscription Test Topic",
		},
	})
	if err != nil || createdTopic.TopicUrn == nil || *createdTopic.TopicUrn == "" {
		t.Fatalf("CreateTopic: %+v, %v", createdTopic, err)
	}
	topicURN := *createdTopic.TopicUrn
	t.Cleanup(func() {
		_, _ = c.DeleteTopic(&smn.DeleteTopicRequest{TopicUrn: topicURN})
	})

	// 1. Add an HTTP subscription with remark, custom header, and client_secret.
	const (
		httpEndpoint     = "http://127.0.0.1:9/hook"
		httpRemark       = "SDK HTTP webhook"
		httpClientSecret = "sdk-sub-client-secret-value"
		httpHeaderKey    = "X-SDK-Webhook-Auth"
		httpHeaderVal    = "Bearer sdk-sub-header-secret-value"
		emailEndpoint    = "alerts@example.com"
		emailRemark      = "SDK email alerts"
	)
	addHTTP, err := c.AddSubscription(&smn.AddSubscriptionRequest{
		TopicUrn: topicURN,
		Body: &smn.AddSubscriptionRequestBody{
			Protocol: "http",
			Endpoint: httpEndpoint,
			Remark:   ptr(httpRemark),
			Extension: &smn.SubscriptionExtension{
				ClientSecret: ptr(httpClientSecret),
				Header:       map[string]string{httpHeaderKey: httpHeaderVal},
			},
		},
	})
	if err != nil || addHTTP.SubscriptionUrn == nil || *addHTTP.SubscriptionUrn == "" || derefStr(addHTTP.RequestId) == "" {
		t.Fatalf("AddSubscription(http): %+v, %v", addHTTP, err)
	}
	if addHTTP.HttpStatusCode != http.StatusCreated {
		t.Errorf("AddSubscription(http) status = %d, want 201", addHTTP.HttpStatusCode)
	}
	httpSubURN := *addHTTP.SubscriptionUrn

	// Idempotent re-add returns 200 and the same subscription_urn.
	addHTTPDup, err := c.AddSubscription(&smn.AddSubscriptionRequest{
		TopicUrn: topicURN,
		Body: &smn.AddSubscriptionRequestBody{
			Protocol: "http",
			Endpoint: httpEndpoint,
			Remark:   ptr("ignored duplicate remark"),
		},
	})
	if err != nil || addHTTPDup.SubscriptionUrn == nil || *addHTTPDup.SubscriptionUrn != httpSubURN {
		t.Fatalf("AddSubscription(http idempotent): %+v, %v", addHTTPDup, err)
	}
	if addHTTPDup.HttpStatusCode != http.StatusOK {
		t.Errorf("AddSubscription(http idempotent) status = %d, want 200", addHTTPDup.HttpStatusCode)
	}

	// Small sleep so oldest-first ordering is deterministic.
	time.Sleep(5 * time.Millisecond)

	// 2. Add an email subscription.
	addEmail, err := c.AddSubscription(&smn.AddSubscriptionRequest{
		TopicUrn: topicURN,
		Body: &smn.AddSubscriptionRequestBody{
			Protocol: "email",
			Endpoint: emailEndpoint,
			Remark:   ptr(emailRemark),
		},
	})
	if err != nil || addEmail.SubscriptionUrn == nil || *addEmail.SubscriptionUrn == "" {
		t.Fatalf("AddSubscription(email): %+v, %v", addEmail, err)
	}
	if addEmail.HttpStatusCode != http.StatusCreated {
		t.Errorf("AddSubscription(email) status = %d, want 201", addEmail.HttpStatusCode)
	}
	emailSubURN := *addEmail.SubscriptionUrn

	// 3. ListSubscriptions: oldest-first order, filters, and paging.
	allSubs, err := c.ListSubscriptions(&smn.ListSubscriptionsRequest{})
	if err != nil || allSubs.SubscriptionCount == nil || *allSubs.SubscriptionCount != 2 ||
		allSubs.Subscriptions == nil || len(*allSubs.Subscriptions) != 2 {
		t.Fatalf("ListSubscriptions(all) = %+v, %v", allSubs, err)
	}
	gotURNs := []string{(*allSubs.Subscriptions)[0].SubscriptionUrn, (*allSubs.Subscriptions)[1].SubscriptionUrn}
	if !slices.Equal(gotURNs, []string{httpSubURN, emailSubURN}) {
		t.Errorf("ListSubscriptions order = %v, want oldest-first [%s %s]", gotURNs, httpSubURN, emailSubURN)
	}
	if (*allSubs.Subscriptions)[0].Owner != acct.ProjectID ||
		(*allSubs.Subscriptions)[0].TopicUrn != topicURN ||
		(*allSubs.Subscriptions)[0].Remark != httpRemark ||
		(*allSubs.Subscriptions)[0].Status != 0 {
		t.Errorf("ListSubscriptions[0] = %+v", (*allSubs.Subscriptions)[0])
	}

	byProto, err := c.ListSubscriptions(&smn.ListSubscriptionsRequest{Protocol: ptr("http")})
	if err != nil || byProto.SubscriptionCount == nil || *byProto.SubscriptionCount != 1 ||
		byProto.Subscriptions == nil || len(*byProto.Subscriptions) != 1 ||
		(*byProto.Subscriptions)[0].SubscriptionUrn != httpSubURN {
		t.Fatalf("ListSubscriptions(protocol=http) = %+v, %v", byProto, err)
	}
	byStatus0, err := c.ListSubscriptions(&smn.ListSubscriptionsRequest{Status: ptr(int32(0))})
	if err != nil || byStatus0.SubscriptionCount == nil || *byStatus0.SubscriptionCount != 2 {
		t.Fatalf("ListSubscriptions(status=0) = %+v, %v", byStatus0, err)
	}
	byStatus1, err := c.ListSubscriptions(&smn.ListSubscriptionsRequest{Status: ptr(int32(1))})
	if err != nil || byStatus1.SubscriptionCount == nil || *byStatus1.SubscriptionCount != 0 ||
		byStatus1.Subscriptions == nil || len(*byStatus1.Subscriptions) != 0 {
		t.Fatalf("ListSubscriptions(status=1) = %+v, %v", byStatus1, err)
	}
	byEndpoint, err := c.ListSubscriptions(&smn.ListSubscriptionsRequest{Endpoint: ptr(emailEndpoint)})
	if err != nil || byEndpoint.SubscriptionCount == nil || *byEndpoint.SubscriptionCount != 1 ||
		byEndpoint.Subscriptions == nil || len(*byEndpoint.Subscriptions) != 1 ||
		(*byEndpoint.Subscriptions)[0].SubscriptionUrn != emailSubURN {
		t.Fatalf("ListSubscriptions(endpoint) = %+v, %v", byEndpoint, err)
	}
	byFuzzy, err := c.ListSubscriptions(&smn.ListSubscriptionsRequest{FuzzyRemark: ptr("webhook")})
	if err != nil || byFuzzy.SubscriptionCount == nil || *byFuzzy.SubscriptionCount != 1 ||
		byFuzzy.Subscriptions == nil || len(*byFuzzy.Subscriptions) != 1 ||
		(*byFuzzy.Subscriptions)[0].SubscriptionUrn != httpSubURN {
		t.Fatalf("ListSubscriptions(fuzzy_remark) = %+v, %v", byFuzzy, err)
	}

	subPage1, err := c.ListSubscriptions(&smn.ListSubscriptionsRequest{Offset: ptr(int32(0)), Limit: ptr(int32(1))})
	if err != nil || subPage1.SubscriptionCount == nil || *subPage1.SubscriptionCount != 2 ||
		subPage1.Subscriptions == nil || len(*subPage1.Subscriptions) != 1 ||
		(*subPage1.Subscriptions)[0].SubscriptionUrn != httpSubURN {
		t.Fatalf("ListSubscriptions(page1) = %+v, %v", subPage1, err)
	}
	subPage2, err := c.ListSubscriptions(&smn.ListSubscriptionsRequest{Offset: ptr(int32(1)), Limit: ptr(int32(1))})
	if err != nil || subPage2.SubscriptionCount == nil || *subPage2.SubscriptionCount != 2 ||
		subPage2.Subscriptions == nil || len(*subPage2.Subscriptions) != 1 ||
		(*subPage2.Subscriptions)[0].SubscriptionUrn != emailSubURN {
		t.Fatalf("ListSubscriptions(page2) = %+v, %v", subPage2, err)
	}
	subPastEnd, err := c.ListSubscriptions(&smn.ListSubscriptionsRequest{Offset: ptr(int32(10)), Limit: ptr(int32(1))})
	if err != nil || subPastEnd.SubscriptionCount == nil || *subPastEnd.SubscriptionCount != 2 ||
		subPastEnd.Subscriptions == nil || len(*subPastEnd.Subscriptions) != 0 {
		t.Fatalf("ListSubscriptions(pastEnd) = %+v, %v", subPastEnd, err)
	}

	// 4. ListSubscriptionsByTopic: verify extension does not leak secrets/headers.
	byTopic, err := c.ListSubscriptionsByTopic(&smn.ListSubscriptionsByTopicRequest{TopicUrn: topicURN})
	if err != nil || byTopic.SubscriptionCount == nil || *byTopic.SubscriptionCount != 2 ||
		byTopic.Subscriptions == nil || len(*byTopic.Subscriptions) != 2 {
		t.Fatalf("ListSubscriptionsByTopic = %+v, %v", byTopic, err)
	}
	byTopicStr := byTopic.String()
	for _, secret := range []string{httpClientSecret, httpHeaderKey, strings.ToLower(httpHeaderKey), httpHeaderVal} {
		if strings.Contains(byTopicStr, secret) {
			t.Errorf("ListSubscriptionsByTopic leaked %q: %s", secret, byTopicStr)
		}
	}
	for _, item := range *byTopic.Subscriptions {
		if item.Extension == nil || item.Extension.VerificationCodeEnabled == nil || *item.Extension.VerificationCodeEnabled {
			t.Errorf("ListSubscriptionsByTopic item extension = %+v, want verification_code_enabled=false", item.Extension)
		}
	}

	byTopicFuzzy, err := c.ListSubscriptionsByTopic(&smn.ListSubscriptionsByTopicRequest{
		TopicUrn:    topicURN,
		FuzzyRemark: ptr("email"),
	})
	if err != nil || byTopicFuzzy.SubscriptionCount == nil || *byTopicFuzzy.SubscriptionCount != 1 ||
		byTopicFuzzy.Subscriptions == nil || len(*byTopicFuzzy.Subscriptions) != 1 ||
		(*byTopicFuzzy.Subscriptions)[0].SubscriptionUrn != emailSubURN {
		t.Fatalf("ListSubscriptionsByTopic(fuzzy_remark) = %+v, %v", byTopicFuzzy, err)
	}

	// 5. UpdateSubscription updates remark and returns 200 with subscription_urn.
	const updatedRemark = "SDK HTTP webhook updated"
	updSub, err := c.UpdateSubscription(&smn.UpdateSubscriptionRequest{
		TopicUrn:        topicURN,
		SubscriptionUrn: httpSubURN,
		Body:            &smn.UpdateSubscriptionRequestBody{Remark: ptr(updatedRemark)},
	})
	if err != nil || updSub.HttpStatusCode != http.StatusOK ||
		derefStr(updSub.SubscriptionUrn) != httpSubURN || derefStr(updSub.RequestId) == "" {
		t.Fatalf("UpdateSubscription = %+v, %v", updSub, err)
	}
	afterUpd, err := c.ListSubscriptions(&smn.ListSubscriptionsRequest{Endpoint: ptr(httpEndpoint)})
	if err != nil || afterUpd.Subscriptions == nil || len(*afterUpd.Subscriptions) != 1 ||
		(*afterUpd.Subscriptions)[0].Remark != updatedRemark {
		t.Fatalf("ListSubscriptions(after update) = %+v, %v", afterUpd, err)
	}

	// 6. Subscribing to a public IP literal is refused with 403 SMN.0069.
	_, err = c.AddSubscription(&smn.AddSubscriptionRequest{
		TopicUrn: topicURN,
		Body: &smn.AddSubscriptionRequestBody{
			Protocol: "http",
			Endpoint: "http://203.0.113.10/hook",
		},
	})
	wantError(t, err, http.StatusForbidden, "SMN.0069")

	// 7. Unsigned HTTP GET to /smn/rest/v2/notifications/subscription/unsubscribe
	// works with NO credentials even under WEISTACK_SDK_IAM=enforce, returning
	// 200 {"message":"You have successfully canceled your subscription."} and
	// setting the subscription status to 3.
	unsubURL := "http://" + emulatorAddr + "/smn/rest/v2/notifications/subscription/unsubscribe?subscription_urn=" + url.QueryEscape(httpSubURN)
	unsubReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, unsubURL, nil)
	if err != nil {
		t.Fatalf("new unsubscribe request: %v", err)
	}
	unsubRes, err := http.DefaultClient.Do(unsubReq)
	if err != nil {
		t.Fatalf("unsigned GET unsubscribe: %v", err)
	}
	unsubBody, err := io.ReadAll(unsubRes.Body)
	_ = unsubRes.Body.Close()
	if err != nil {
		t.Fatalf("read unsubscribe body: %v", err)
	}
	if unsubRes.StatusCode != http.StatusOK {
		t.Fatalf("unsigned GET unsubscribe status = %d, want 200: %s", unsubRes.StatusCode, unsubBody)
	}
	var unsubMsg struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(unsubBody, &unsubMsg); err != nil {
		t.Fatalf("decode unsubscribe body %q: %v", unsubBody, err)
	}
	if unsubMsg.Message != "You have successfully canceled your subscription." {
		t.Errorf("unsubscribe message = %q, want %q", unsubMsg.Message, "You have successfully canceled your subscription.")
	}

	cancelledList, err := c.ListSubscriptions(&smn.ListSubscriptionsRequest{Status: ptr(int32(3))})
	if err != nil || cancelledList.SubscriptionCount == nil || *cancelledList.SubscriptionCount != 1 ||
		cancelledList.Subscriptions == nil || len(*cancelledList.Subscriptions) != 1 ||
		(*cancelledList.Subscriptions)[0].SubscriptionUrn != httpSubURN ||
		(*cancelledList.Subscriptions)[0].Status != 3 {
		t.Fatalf("ListSubscriptions(status=3 after unsubscribe) = %+v, %v", cancelledList, err)
	}

	// 8. Unsigned HTTP GET to /smn/rest/v2/notifications/subscription/confirm
	// with a bad token returns 403 {"message":"Parameter: token is invalid."}
	// even under WEISTACK_SDK_IAM=enforce.
	confirmURL := "http://" + emulatorAddr + "/smn/rest/v2/notifications/subscription/confirm?topic_urn=" + url.QueryEscape(topicURN) + "&token=badtoken"
	confirmReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, confirmURL, nil)
	if err != nil {
		t.Fatalf("new confirm request: %v", err)
	}
	confirmRes, err := http.DefaultClient.Do(confirmReq)
	if err != nil {
		t.Fatalf("unsigned GET confirm: %v", err)
	}
	confirmBody, err := io.ReadAll(confirmRes.Body)
	_ = confirmRes.Body.Close()
	if err != nil {
		t.Fatalf("read confirm body: %v", err)
	}
	if confirmRes.StatusCode != http.StatusForbidden {
		t.Fatalf("unsigned GET confirm(badtoken) status = %d, want 403: %s", confirmRes.StatusCode, confirmBody)
	}
	var confirmErrMsg struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(confirmBody, &confirmErrMsg); err != nil {
		t.Fatalf("decode confirm error body %q: %v", confirmBody, err)
	}
	if confirmErrMsg.Message != "Parameter: token is invalid." {
		t.Errorf("confirm error message = %q, want %q", confirmErrMsg.Message, "Parameter: token is invalid.")
	}

	// 9. CancelSubscription (200) on one subscription and DeleteSubscriptionsByTopic (200)
	// on the other; verify both disappear.
	cancelResp, err := c.CancelSubscription(&smn.CancelSubscriptionRequest{SubscriptionUrn: httpSubURN})
	if err != nil {
		t.Fatalf("CancelSubscription: %v", err)
	}
	if cancelResp.HttpStatusCode != http.StatusOK || derefStr(cancelResp.RequestId) == "" {
		t.Errorf("CancelSubscription = %+v, want 200 with request_id", cancelResp)
	}

	delByTopicResp, err := c.DeleteSubscriptionsByTopic(&smn.DeleteSubscriptionsByTopicRequest{
		TopicUrn:        topicURN,
		SubscriptionUrn: emailSubURN,
	})
	if err != nil {
		t.Fatalf("DeleteSubscriptionsByTopic: %v", err)
	}
	if delByTopicResp.HttpStatusCode != http.StatusOK || derefStr(delByTopicResp.RequestId) == "" {
		t.Errorf("DeleteSubscriptionsByTopic = %+v, want 200 with request_id", delByTopicResp)
	}

	afterDel, err := c.ListSubscriptions(&smn.ListSubscriptionsRequest{})
	if err != nil || afterDel.SubscriptionCount == nil || *afterDel.SubscriptionCount != 0 ||
		afterDel.Subscriptions == nil || len(*afterDel.Subscriptions) != 0 {
		t.Fatalf("ListSubscriptions(after delete) = %+v, %v", afterDel, err)
	}
	afterDelByTopic, err := c.ListSubscriptionsByTopic(&smn.ListSubscriptionsByTopicRequest{TopicUrn: topicURN})
	if err != nil || afterDelByTopic.SubscriptionCount == nil || *afterDelByTopic.SubscriptionCount != 0 ||
		afterDelByTopic.Subscriptions == nil || len(*afterDelByTopic.Subscriptions) != 0 {
		t.Fatalf("ListSubscriptionsByTopic(after delete) = %+v, %v", afterDelByTopic, err)
	}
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

	// Root user creates a fixture topic and a fixture subscription.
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

	fixtureSub, err := acctSMN.AddSubscription(&smn.AddSubscriptionRequest{
		TopicUrn: fixtureURN,
		Body: &smn.AddSubscriptionRequestBody{
			Protocol: "email",
			Endpoint: "perm-fixture@example.com",
		},
	})
	if err != nil || fixtureSub.SubscriptionUrn == nil || *fixtureSub.SubscriptionUrn == "" {
		t.Fatalf("AddSubscription(fixture): %+v, %v", fixtureSub, err)
	}
	fixtureSubURN := *fixtureSub.SubscriptionUrn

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

	// Refused: AddSubscription and CancelSubscription return 403 SMN.0001 with
	// non-empty encoded_authorization_message.
	_, err = reader.AddSubscription(&smn.AddSubscriptionRequest{
		TopicUrn: fixtureURN,
		Body: &smn.AddSubscriptionRequestBody{
			Protocol: "email",
			Endpoint: "denied-sub@example.com",
		},
	})
	subEncoded := denialOf(t, err, "SMN.0001")
	subDecoded, err := acctSTS.DecodeAuthorizationMessage(&sts.DecodeAuthorizationMessageRequest{
		Body: &sts.DecodeAuthorizationMessageReq{EncodedMessage: subEncoded},
	})
	if err != nil || subDecoded.DecodedMessage == nil || !strings.Contains(*subDecoded.DecodedMessage, `"smn:topic:subscribe"`) {
		t.Fatalf("decoded AddSubscription denial = %+v, %v", subDecoded, err)
	}

	_, err = reader.CancelSubscription(&smn.CancelSubscriptionRequest{SubscriptionUrn: fixtureSubURN})
	cancelEncoded := denialOf(t, err, "SMN.0001")
	cancelDecoded, err := acctSTS.DecodeAuthorizationMessage(&sts.DecodeAuthorizationMessageRequest{
		Body: &sts.DecodeAuthorizationMessageReq{EncodedMessage: cancelEncoded},
	})
	if err != nil || cancelDecoded.DecodedMessage == nil || !strings.Contains(*cancelDecoded.DecodedMessage, `"smn:topic:deleteSubscription"`) {
		t.Fatalf("decoded CancelSubscription denial = %+v, %v", cancelDecoded, err)
	}

	// Refused: PublishMessage returns 403 SMN.0001 with smn:topic:publish.
	_, err = reader.PublishMessage(&smn.PublishMessageRequest{
		TopicUrn: fixtureURN,
		Body:     &smn.PublishMessageRequestBody{Message: ptr("denied")},
	})
	pubEncoded := denialOf(t, err, "SMN.0001")
	pubDecoded, err := acctSTS.DecodeAuthorizationMessage(&sts.DecodeAuthorizationMessageRequest{
		Body: &sts.DecodeAuthorizationMessageReq{EncodedMessage: pubEncoded},
	})
	if err != nil || pubDecoded.DecodedMessage == nil || !strings.Contains(*pubDecoded.DecodedMessage, `"smn:topic:publish"`) {
		t.Fatalf("decoded PublishMessage denial = %+v, %v", pubDecoded, err)
	}

	// Allowed: IAM user with smn:topic:publish can call PublishMessage (200).
	pubUser, err := acctIAM5.CreateUserV5(&v5.CreateUserV5Request{
		Body: &v5.CreateUserReqBody{
			Name:    "sdk-smn-publisher-" + suffix,
			Enabled: true,
		},
	})
	if err != nil {
		t.Fatalf("CreateUserV5(publisher): %v", err)
	}
	pubUID := pubUser.User.UserId
	t.Cleanup(func() {
		_, _ = acctIAM5.DeleteUserV5(&v5.DeleteUserV5Request{UserId: pubUID})
	})

	pubAK, err := acctIAM5.CreateAccessKeyV5(&v5.CreateAccessKeyV5Request{UserId: pubUID})
	if err != nil {
		t.Fatalf("CreateAccessKeyV5(publisher): %v", err)
	}

	const pubPolicyDoc = `{"Version":"5.0","Statement":[{"Effect":"Allow","Action":["smn:topic:publish"]}]}`
	pubPol, err := acctIAM5.CreatePolicyV5(&v5.CreatePolicyV5Request{
		Body: &v5.CreatePolicyReqBody{
			PolicyName:     "sdk-smn-topic-publisher-" + suffix,
			PolicyDocument: pubPolicyDoc,
		},
	})
	if err != nil {
		t.Fatalf("CreatePolicyV5(publisher): %v", err)
	}
	pubPID := pubPol.Policy.PolicyId
	t.Cleanup(func() {
		_, _ = acctIAM5.DeletePolicyV5(&v5.DeletePolicyV5Request{PolicyId: pubPID})
	})

	if _, err := acctIAM5.AttachUserPolicyV5(&v5.AttachUserPolicyV5Request{
		PolicyId: pubPID,
		Body:     &v5.AttachUserPolicyReqBody{UserId: pubUID},
	}); err != nil {
		t.Fatalf("AttachUserPolicyV5(publisher): %v", err)
	}
	t.Cleanup(func() {
		_, _ = acctIAM5.DetachUserPolicyV5(&v5.DetachUserPolicyV5Request{
			PolicyId: pubPID,
			Body:     &v5.DetachUserPolicyReqBody{UserId: pubUID},
		})
	})

	publisher := smnIn(t, pubAK.AccessKey.AccessKeyId, pubAK.AccessKey.SecretAccessKey, acct.ProjectID)
	pubResp, err := publisher.PublishMessage(&smn.PublishMessageRequest{
		TopicUrn: fixtureURN,
		Body:     &smn.PublishMessageRequestBody{Message: ptr("allowed publish")},
	})
	if err != nil || pubResp.HttpStatusCode != http.StatusOK || derefStr(pubResp.MessageId) == "" {
		t.Fatalf("publisher PublishMessage = %+v, %v", pubResp, err)
	}
}

type smnReceivedMsg struct {
	Headers http.Header
	Raw     []byte
	Fields  map[string]any
}

type smnTestReceiver struct {
	srv    *httptest.Server
	mu     sync.Mutex
	msgs   []smnReceivedMsg
	notify chan struct{}
}

func newSMNTestReceiver(t *testing.T) *smnTestReceiver {
	t.Helper()
	rc := &smnTestReceiver{
		notify: make(chan struct{}, 32),
	}
	rc.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var fields map[string]any
		_ = json.Unmarshal(raw, &fields)

		rc.mu.Lock()
		rc.msgs = append(rc.msgs, smnReceivedMsg{
			Headers: r.Header.Clone(),
			Raw:     raw,
			Fields:  fields,
		})
		rc.mu.Unlock()
		select {
		case rc.notify <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(rc.srv.Close)
	return rc
}

func (rc *smnTestReceiver) waitFor(t *testing.T, count int, timeout time.Duration) smnReceivedMsg {
	t.Helper()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		rc.mu.Lock()
		if len(rc.msgs) >= count {
			msg := rc.msgs[count-1]
			rc.mu.Unlock()
			return msg
		}
		rc.mu.Unlock()
		select {
		case <-rc.notify:
		case <-deadline.C:
			rc.mu.Lock()
			got := len(rc.msgs)
			rc.mu.Unlock()
			t.Fatalf("timed out waiting for %d SMN deliveries (got %d)", count, got)
		}
	}
}

func fetchSMNCert(t *testing.T, certURL string) ([]byte, *rsa.PublicKey) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, certURL, nil)
	if err != nil {
		t.Fatalf("new cert request %q: %v", certURL, err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %q: %v", certURL, err)
	}
	body, err := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if err != nil {
		t.Fatalf("read cert %q: %v", certURL, err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET %q status = %d, want 200: %s", certURL, res.StatusCode, body)
	}
	if ct := res.Header.Get("Content-Type"); !strings.Contains(ct, "application/x-pem-file") {
		t.Errorf("GET %q Content-Type = %q, want application/x-pem-file", certURL, ct)
	}
	block, _ := pem.Decode(body)
	if block == nil {
		t.Fatalf("GET %q returned invalid PEM: %s", certURL, body)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse cert from %q: %v", certURL, err)
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("cert key from %q is %T, want *rsa.PublicKey", certURL, cert.PublicKey)
	}
	return body, pub
}

func verifySMNMessage(t *testing.T, msg smnReceivedMsg, pub *rsa.PublicKey) {
	t.Helper()
	sigB64, _ := msg.Fields["signature"].(string)
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		t.Fatalf("decode signature %q: %v", sigB64, err)
	}
	sts := smnStringToSign(msg.Fields)
	sum := sha256.Sum256([]byte(sts))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig); err != nil {
		t.Fatalf("RSA signature verify failed: %v\nstring to sign:\n%s", err, sts)
	}
}

func smnStringToSign(fields map[string]any) string {
	typ, _ := fields["type"].(string)
	var keys []string
	if typ == "Notification" {
		keys = []string{"message", "message_id", "subject", "timestamp", "topic_urn", "type"}
	} else {
		keys = []string{"message", "message_id", "subscribe_url", "timestamp", "topic_urn", "type"}
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		v, ok := fields[k].(string)
		if !ok || (k == "subject" && v == "") {
			continue
		}
		b.WriteString(k)
		b.WriteByte('\n')
		b.WriteString(v)
		b.WriteByte('\n')
	}
	return b.String()
}

// TestSMNPublishAndDelivery exercises HTTP subscription confirmation, signing
// certificate downloads (both public routes), RSA signature verification, and
// PublishMessage in all three forms (message, message_structure, and
// message_template_name + tags) against the running emulator binary.
func TestSMNPublishAndDelivery(t *testing.T) {
	t.Parallel()
	suffix := strings.ToLower(rand.Text()[:6])
	acct := addAccount(t, "sdk-smn-pub-"+suffix)
	c := smnIn(t, acct.AK, acct.SK, acct.ProjectID)

	rc := newSMNTestReceiver(t)

	created, err := c.CreateTopic(&smn.CreateTopicRequest{
		Body: &smn.CreateTopicRequestBody{Name: "sdk-smn-pub-" + suffix},
	})
	if err != nil || created.TopicUrn == nil {
		t.Fatalf("CreateTopic: %+v, %v", created, err)
	}
	topicURN := *created.TopicUrn
	t.Cleanup(func() {
		_, _ = c.DeleteTopic(&smn.DeleteTopicRequest{TopicUrn: topicURN})
	})

	// 1. Subscribe local loopback receiver and wait for SubscriptionConfirmation.
	subResp, err := c.AddSubscription(&smn.AddSubscriptionRequest{
		TopicUrn: topicURN,
		Body: &smn.AddSubscriptionRequestBody{
			Protocol: "http",
			Endpoint: rc.srv.URL,
		},
	})
	if err != nil || subResp.SubscriptionUrn == nil {
		t.Fatalf("AddSubscription: %+v, %v", subResp, err)
	}

	confirmMsg := rc.waitFor(t, 1, 10*time.Second)
	if got := confirmMsg.Headers.Get("X-SMN-MESSAGE-TYPE"); got != "SubscriptionConfirmation" {
		t.Errorf("X-SMN-MESSAGE-TYPE = %q, want SubscriptionConfirmation", got)
	}
	if got, _ := confirmMsg.Fields["type"].(string); got != "SubscriptionConfirmation" {
		t.Fatalf("confirmation type = %q, want SubscriptionConfirmation", got)
	}
	if got, _ := confirmMsg.Fields["topic_urn"].(string); got != topicURN {
		t.Errorf("confirmation topic_urn = %q, want %q", got, topicURN)
	}
	if got, _ := confirmMsg.Fields["signature_version"].(string); got != "v1" {
		t.Errorf("signature_version = %q, want v1", got)
	}

	// 2. Download signing certificate via signing_cert_url (/smn/{certificate_id})
	// and via /v2/notifications/certifications/download/{certificate_id}, then
	// verify the SubscriptionConfirmation RSA signature.
	certURL, _ := confirmMsg.Fields["signing_cert_url"].(string)
	if certURL == "" {
		t.Fatalf("missing signing_cert_url in %s", confirmMsg.Raw)
	}
	pem1, pub := fetchSMNCert(t, certURL)
	verifySMNMessage(t, confirmMsg, pub)

	parsedCertURL, err := url.Parse(certURL)
	if err != nil {
		t.Fatalf("parse signing_cert_url %q: %v", certURL, err)
	}
	certID := path.Base(parsedCertURL.Path)
	altCertURL := "http://" + emulatorAddr + "/smn/v2/notifications/certifications/download/" + url.PathEscape(certID)
	pem2, _ := fetchSMNCert(t, altCertURL)
	if !bytes.Equal(pem1, pem2) {
		t.Errorf("cert PEM from %q differs from %q", certURL, altCertURL)
	}

	// Unknown certificate ID returns 404.
	unknownReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
		"http://"+emulatorAddr+"/smn/smn/SMN_"+region+"_00000000-0000-0000-0000-000000000000.pem", nil)
	if err != nil {
		t.Fatalf("new unknown cert request: %v", err)
	}
	unknownRes, err := http.DefaultClient.Do(unknownReq)
	if err != nil {
		t.Fatalf("GET unknown cert: %v", err)
	}
	_ = unknownRes.Body.Close()
	if unknownRes.StatusCode != http.StatusNotFound {
		t.Errorf("GET unknown cert status = %d, want 404", unknownRes.StatusCode)
	}

	// 3. Confirm subscription by GETting subscribe_url.
	subURL, _ := confirmMsg.Fields["subscribe_url"].(string)
	if subURL == "" {
		t.Fatalf("missing subscribe_url in %s", confirmMsg.Raw)
	}
	confirmReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, subURL, nil)
	if err != nil {
		t.Fatalf("new subscribe_url request: %v", err)
	}
	confirmRes, err := http.DefaultClient.Do(confirmReq)
	if err != nil {
		t.Fatalf("GET subscribe_url: %v", err)
	}
	_ = confirmRes.Body.Close()
	if confirmRes.StatusCode != http.StatusOK {
		t.Fatalf("GET subscribe_url status = %d, want 200", confirmRes.StatusCode)
	}

	subs, err := c.ListSubscriptionsByTopic(&smn.ListSubscriptionsByTopicRequest{TopicUrn: topicURN})
	if err != nil || subs.Subscriptions == nil || len(*subs.Subscriptions) != 1 || (*subs.Subscriptions)[0].Status != 1 {
		t.Fatalf("ListSubscriptionsByTopic after confirm = %+v, %v", subs, err)
	}

	// 4a. PublishMessage with plain message + subject.
	plainText := "plain message " + suffix
	pub1, err := c.PublishMessage(&smn.PublishMessageRequest{
		TopicUrn: topicURN,
		Body: &smn.PublishMessageRequestBody{
			Subject: ptr("Plain Subject"),
			Message: ptr(plainText),
		},
	})
	if err != nil || pub1.HttpStatusCode != http.StatusOK || derefStr(pub1.MessageId) == "" || derefStr(pub1.RequestId) == "" {
		t.Fatalf("PublishMessage(message): %+v, %v", pub1, err)
	}
	n1 := rc.waitFor(t, 2, 10*time.Second)
	verifySMNMessage(t, n1, pub)
	if got, _ := n1.Fields["type"].(string); got != "Notification" {
		t.Errorf("n1 type = %q, want Notification", got)
	}
	if got, _ := n1.Fields["subject"].(string); got != "Plain Subject" {
		t.Errorf("n1 subject = %q, want Plain Subject", got)
	}
	if got, _ := n1.Fields["message"].(string); got != plainText {
		t.Errorf("n1 message = %q, want %q", got, plainText)
	}
	if got, _ := n1.Fields["message_id"].(string); got != *pub1.MessageId {
		t.Errorf("n1 message_id = %q, want %q", got, *pub1.MessageId)
	}

	// 4b. PublishMessage with message_structure.
	httpText := "http structure " + suffix
	structJSON, _ := json.Marshal(map[string]string{
		"default": "default fallback " + suffix,
		"http":    httpText,
	})
	pub2, err := c.PublishMessage(&smn.PublishMessageRequest{
		TopicUrn: topicURN,
		Body: &smn.PublishMessageRequestBody{
			MessageStructure: ptr(string(structJSON)),
		},
	})
	if err != nil || pub2.HttpStatusCode != http.StatusOK || derefStr(pub2.MessageId) == "" {
		t.Fatalf("PublishMessage(message_structure): %+v, %v", pub2, err)
	}
	n2 := rc.waitFor(t, 3, 10*time.Second)
	verifySMNMessage(t, n2, pub)
	if got, _ := n2.Fields["message"].(string); got != httpText {
		t.Errorf("n2 message = %q, want %q", got, httpText)
	}
	if got, _ := n2.Fields["message_id"].(string); got != *pub2.MessageId {
		t.Errorf("n2 message_id = %q, want %q", got, *pub2.MessageId)
	}
	if _, hasSubject := n2.Fields["subject"]; hasSubject {
		t.Errorf("n2 unexpectedly has subject field: %v", n2.Fields["subject"])
	}

	// 4c. PublishMessage with message_template_name + tags.
	tmplName := "sdk-pub-tmpl-" + suffix
	tmplResp, err := c.CreateMessageTemplate(&smn.CreateMessageTemplateRequest{
		Body: &smn.CreateMessageTemplateRequestBody{
			MessageTemplateName: tmplName,
			Protocol:            ptr("http"),
			Content:             "Hello {user}, code {code}",
		},
	})
	if err != nil || tmplResp.MessageTemplateId == nil {
		t.Fatalf("CreateMessageTemplate: %+v, %v", tmplResp, err)
	}
	t.Cleanup(func() {
		_, _ = c.DeleteMessageTemplate(&smn.DeleteMessageTemplateRequest{MessageTemplateId: *tmplResp.MessageTemplateId})
	})

	pub3, err := c.PublishMessage(&smn.PublishMessageRequest{
		TopicUrn: topicURN,
		Body: &smn.PublishMessageRequestBody{
			MessageTemplateName: ptr(tmplName),
			Tags: map[string]string{
				"user": "alice",
				"code": suffix,
			},
		},
	})
	if err != nil || pub3.HttpStatusCode != http.StatusOK || derefStr(pub3.MessageId) == "" {
		t.Fatalf("PublishMessage(template): %+v, %v", pub3, err)
	}
	n3 := rc.waitFor(t, 4, 10*time.Second)
	verifySMNMessage(t, n3, pub)
	wantTmplMsg := "Hello alice, code " + suffix
	if got, _ := n3.Fields["message"].(string); got != wantTmplMsg {
		t.Errorf("n3 message = %q, want %q", got, wantTmplMsg)
	}
	if got, _ := n3.Fields["message_id"].(string); got != *pub3.MessageId {
		t.Errorf("n3 message_id = %q, want %q", got, *pub3.MessageId)
	}
}
