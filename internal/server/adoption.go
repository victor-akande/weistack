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
	// PreviewAdoption says where the named buckets stand, or, with no
	// names, every bucket no account made. It changes nothing.
	PreviewAdoption(ctx context.Context, names []string) ([]adoption.Bucket, error)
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
		WithHint("restart WeiStack with -iam=enforce to adopt; a dry run works in both modes")
	errAdoptTemporary = apierr.New(http.StatusForbidden, "WeiStack.0403",
		"buckets are adopted only with the administrator's own access key, not with temporary credentials").
		WithHint("sign with the keys weistack credentials prints, or run weistack obs adopt")
)

// handleAdoptBuckets is POST /_weistack/obs/adopt. A dry run only reads,
// so it needs what the rest of the admin API needs. Adopting also needs
// enforce mode, and the administrator's permanent key.
func (s *Server) handleAdoptBuckets(w http.ResponseWriter, r *http.Request) error {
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
	out := adoptResponse{DryRun: body.DryRun}
	if s.dir != nil {
		out.AccountID = s.dir.Account().ID
	}
	var err error
	if body.DryRun {
		out.Buckets, err = s.buckets.PreviewAdoption(r.Context(), body.Buckets)
	} else {
		out.Buckets, err = s.adoptBuckets(r, out.AccountID, body)
	}
	var apiErr *apierr.Error
	switch {
	case errors.As(err, &apiErr):
		return apiErr
	case errors.Is(err, adoption.ErrNotFound):
		return apierr.New(http.StatusNotFound, "WeiStack.0404", "%s", err.Error())
	case errors.Is(err, adoption.ErrRefused):
		return apierr.New(http.StatusConflict, "WeiStack.0409", "%s", err.Error())
	case err != nil:
		return apierr.Internal(err)
	}
	return httpx.WriteJSON(w, http.StatusOK, out)
}

func (s *Server) adoptBuckets(r *http.Request, account string, body adoptRequest) ([]adoption.Bucket, error) {
	if s.cfg.IAM != config.IAMEnforce {
		return nil, errAdoptAccept
	}
	p := auth.FromContext(r.Context()).Principal
	if !s.isAdministrator(p) || p.Temporary || p.Agency() || p.Via != nil {
		reqctx.From(r.Context()).SetDecision(audit.Decision{
			Outcome: audit.OutcomeDenied, By: audit.ByAdministrator, Detail: "temporary credentials",
		})
		return nil, errAdoptTemporary
	}
	got, err := s.buckets.AdoptBuckets(r.Context(), adoption.Request{
		Account: account, Buckets: body.Buckets, All: body.All,
		Announce: func(picked []adoption.Bucket) error { return s.announceAdoption(r, account, picked) },
	})
	if err != nil || len(got) == 0 {
		return got, err
	}
	// Config sees the buckets' new account without waiting for its sweep.
	if s.recorder != nil {
		s.recorder.Notify(reqctx.From(r.Context()).RequestID)
	}
	s.log.InfoContext(r.Context(), "buckets adopted", "count", len(got), "account_id", account)
	return got, nil
}

// flusher is an audit sink that can wait until what it was given is on
// disk, as audit.Log can.
type flusher interface {
	Flush(ctx context.Context) error
}

// announceAdoption records, as one system event a bucket, that the
// buckets are about to be adopted, and returns once the events are on
// disk. They come first because the audit log and the data are not one
// transaction: a failure here leaves every bucket as it was, so no
// adoption lacks its event. The events are linked to the request, whose
// own event says who asked and how it ended.
func (s *Server) announceAdoption(r *http.Request, account string, picked []adoption.Bucket) error {
	info := reqctx.From(r.Context())
	record := func(b adoption.Bucket) error {
		e := audit.System("bucket.adopting", "bucket="+b.Name+" account="+account)
		e.AccountID, e.Region = account, b.Region
		e.Op.ResourceID, e.Op.ResourceName = b.Name, b.Name
		e.Links = audit.Links{Origin: info.RequestID, TraceID: info.TraceID}
		return s.audit.Record(r.Context(), e)
	}
	fail := func(err error) error {
		s.log.ErrorContext(r.Context(), "adopting no bucket: recording it in the audit log failed", "error", err)
		return apierr.ErrAuditUnavailable
	}
	for _, b := range picked {
		if err := record(b); err != nil {
			return fail(err)
		}
	}
	if f, ok := s.audit.(flusher); ok {
		if err := f.Flush(r.Context()); err != nil {
			return fail(err)
		}
	}
	if s.audit.Failed() {
		return fail(errors.New("the audit log has stopped recording"))
	}
	return nil
}
