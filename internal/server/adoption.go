package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/victor-akande/weistack/internal/core/adoption"
	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/config"
	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// BucketAdopter gives an account the OBS buckets that were made without a
// known access key (OBS implements it, #300).
type BucketAdopter interface {
	AdoptBuckets(ctx context.Context, req adoption.Request) ([]adoption.Bucket, error)
}

// adoptRequest is the body of POST /_weistack/obs/adopt: buckets by name,
// or all.
type adoptRequest struct {
	Buckets []string `json:"buckets"`
	All     bool     `json:"all"`
	DryRun  bool     `json:"dry_run"`
}

type adoptResponse struct {
	DryRun    bool              `json:"dry_run"`
	AccountID string            `json:"account_id"`
	Buckets   []adoption.Bucket `json:"buckets"`
}

var (
	errAdoptBody = apierr.New(http.StatusBadRequest, "WeiStack.0400",
		`the body must be a JSON object with either buckets (a list of names) or "all": true, and optionally "dry_run": true`)
	errAdoptAccept = apierr.New(http.StatusConflict, "WeiStack.0409",
		"buckets are adopted only under -iam=enforce").
		WithHint("restart WeiStack with -iam=enforce: in accept mode, whoever made a bucket still reaches it")
	errAdoptTemporary = apierr.New(http.StatusForbidden, "WeiStack.0403",
		"buckets are adopted only with the administrator's own access key, not with temporary credentials").
		WithHint("sign with the keys weistack credentials prints, or run weistack obs adopt")
)

// handleAdoptBuckets is POST /_weistack/obs/adopt. adminAuth has admitted
// the administrator; this also refuses temporary credentials of theirs,
// and accept mode, where adminAuth checks nothing.
func (s *Server) handleAdoptBuckets(w http.ResponseWriter, r *http.Request) error {
	if s.cfg.IAM != config.IAMEnforce {
		return errAdoptAccept
	}
	p := auth.FromContext(r.Context()).Principal
	if !s.isAdministrator(p) || p.Temporary || p.Agency() || p.Via != nil {
		reqctx.From(r.Context()).SetDecision(audit.Decision{
			Outcome: audit.OutcomeDenied, By: audit.ByAdministrator, Detail: "temporary credentials",
		})
		return errAdoptTemporary
	}
	// Unknown fields are refused: a misspelt dry_run must not adopt.
	var body adoptRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		return errAdoptBody
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) || body.All == (len(body.Buckets) > 0) {
		return errAdoptBody
	}
	// The admin API works without an audit log, but not this: every
	// adoption is recorded.
	if !body.DryRun && s.audit.Failed() {
		return apierr.ErrAuditUnavailable
	}
	account := s.dir.Account().ID
	got, err := s.buckets.AdoptBuckets(r.Context(), adoption.Request{
		Account: account, Buckets: body.Buckets, All: body.All, DryRun: body.DryRun,
	})
	switch {
	case errors.Is(err, adoption.ErrNotFound):
		return apierr.New(http.StatusNotFound, "WeiStack.0404", "%s", err.Error())
	case errors.Is(err, adoption.ErrRefused):
		return apierr.New(http.StatusConflict, "WeiStack.0409", "%s", err.Error())
	case err != nil:
		return apierr.Internal(err)
	}
	if !body.DryRun && len(got) > 0 {
		for _, b := range got {
			s.recordAdoption(r, b)
		}
		// Config sees the buckets' new account without waiting for its sweep.
		if s.recorder != nil {
			s.recorder.Notify(reqctx.From(r.Context()).RequestID)
		}
		s.log.InfoContext(r.Context(), "buckets adopted", "count", len(got), "account_id", account)
	}
	return httpx.WriteJSON(w, http.StatusOK, adoptResponse{DryRun: body.DryRun, AccountID: account, Buckets: got})
}

// recordAdoption records the adoption of b as a system event, linked to
// the request that asked for it, whose own event names who did.
func (s *Server) recordAdoption(r *http.Request, b adoption.Bucket) {
	e := audit.System("bucket.adopted", "bucket="+b.Name+" adopted_by="+b.AdoptedBy)
	e.AccountID, e.Region = b.AdoptedBy, b.Region
	e.Op.ResourceID, e.Op.ResourceName = b.Name, b.Name
	info := reqctx.From(r.Context())
	e.Links = audit.Links{Origin: info.RequestID, TraceID: info.TraceID}
	ctx := context.WithoutCancel(r.Context())
	if err := s.audit.Record(ctx, e); err != nil {
		s.log.ErrorContext(ctx, "recording an adoption in the audit log", "error", err, "bucket", b.Name)
	}
}
