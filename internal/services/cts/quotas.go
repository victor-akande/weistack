package cts

import (
	"net/http"

	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/quota"
)

// ListQuotas and CheckObsBuckets.

// systemTrackerQuota is fixed: one management tracker per project.
const systemTrackerQuota = 1

// quotaView mirrors the SDK model CtsQuota.
type quotaView struct {
	Type  string `json:"type"`
	Used  int64  `json:"used"`
	Quota int64  `json:"quota"`
}

// handleListQuotas is GET /v3/{project_id}/quotas: data trackers
// (cts.data_tracker, -1 when unlimited) and the one system tracker, as
// Huawei's example answers.
func (s *Service) handleListQuotas(w http.ResponseWriter, r *http.Request, t tenant) error {
	all, err := s.listTrackers(r.Context(), t)
	if err != nil {
		return readFailed(err)
	}
	var data, system int64
	for _, k := range all {
		if k.Type == typeData {
			data++
		} else {
			system++
		}
	}
	return httpx.WriteJSON(w, http.StatusOK, struct {
		Resources []quotaView `json:"resources"`
	}{[]quotaView{
		{Type: "data_tracker", Used: data, Quota: int64(s.quotas.Get(quota.CTSDataTracker))},
		{Type: "system_tracker", Used: system, Quota: systemTrackerQuota},
	}})
}

// checkBucketBody mirrors the SDK model CheckObsBucketsRequestBody.
type checkBucketBody struct {
	Buckets []checkBucket `json:"buckets"`
}

// checkBucket mirrors the SDK models CheckBucketRequest and Bucket.
type checkBucket struct {
	BucketName          string               `json:"bucket_name"`
	BucketLocation      string               `json:"bucket_location"`
	KMSID               string               `json:"kms_id,omitempty"`
	IsSupportEncryption bool                 `json:"is_support_trace_files_encryption"`
	Result              *checkBucketResponse `json:"check_bucket_response,omitempty"`
}

// checkBucketResponse mirrors the SDK model CheckBucketResponse.
type checkBucketResponse struct {
	ErrorCode    string `json:"error_code,omitempty"`
	ErrorMessage string `json:"error_message,omitempty"`
	ResponseCode int    `json:"response_code"`
	Success      bool   `json:"success"`
}

// handleCheckObsBuckets is POST /v3/{domain_id}/checkbucket: whether
// each bucket could take trace files, as OBS answers for it. A missing
// bucket is OBS's NoSuchBucket, another account's its AccessDenied.
func (s *Service) handleCheckObsBuckets(w http.ResponseWriter, r *http.Request, _ tenant) error {
	ctx := r.Context()
	var b checkBucketBody
	if err := httpx.DecodeJSON(r, &b); err != nil {
		return invalid("send a JSON object with buckets")
	}
	if len(b.Buckets) == 0 {
		return invalid("buckets holds at least one bucket")
	}
	out := make([]checkBucket, 0, len(b.Buckets))
	for _, c := range b.Buckets {
		if c.BucketName == "" || c.BucketLocation == "" {
			return invalid("each bucket has bucket_name and bucket_location")
		}
		if !bucketNameRE.MatchString(c.BucketName) {
			return errBucketName
		}
		if c.IsSupportEncryption && c.KMSID == "" {
			return errKMSIDEmpty
		}
		res := &checkBucketResponse{ResponseCode: http.StatusOK, Success: true}
		account, ok := "", false
		if s.buckets != nil {
			var err error
			if account, ok, err = s.buckets.BucketAccount(ctx, c.BucketName); err != nil {
				return readFailed(err)
			}
		}
		switch {
		case !ok:
			res = &checkBucketResponse{ErrorCode: "OBS.NoSuchBucket", ErrorMessage: "The specified bucket does not exist.",
				ResponseCode: http.StatusNotFound}
		case account != "" && account != s.accountID(ctx):
			res = &checkBucketResponse{ErrorCode: "OBS.AccessDenied", ErrorMessage: "Access Denied",
				ResponseCode: http.StatusForbidden}
		}
		c.Result = res
		out = append(out, c)
	}
	return httpx.WriteJSON(w, http.StatusOK, checkBucketBody{Buckets: out})
}
