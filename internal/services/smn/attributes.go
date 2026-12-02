package smn

import (
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

const (
	attrAccessPolicy = "access_policy"
	attrIntroduction = "introduction"
)

type topicAttributeView struct {
	AccessPolicy *string `json:"access_policy,omitempty"`
	Introduction *string `json:"introduction,omitempty"`
	CreateTime   string  `json:"create_time"`
	UpdateTime   string  `json:"update_time"`
}

type listTopicAttributesResponse struct {
	RequestID  string             `json:"request_id"`
	Attributes topicAttributeView `json:"attributes"`
}

type updateTopicAttributeRequest struct {
	Value string `json:"value"`
}

type attrRequestIDResponse struct {
	RequestID string `json:"request_id"`
}

func isValidAttributeName(name string) bool {
	return name == attrAccessPolicy || name == attrIntroduction
}

func isJSONObject(raw string) bool {
	if !json.Valid([]byte(raw)) {
		return false
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		return false
	}
	return obj != nil
}

func (s *Service) handleListTopicAttributes(w http.ResponseWriter, r *http.Request, t Tenant) error {
	ctx := r.Context()
	tp, err := s.resolveTopicByURN(ctx, t, chi.URLParam(r, "topic_urn"))
	if err != nil {
		return err
	}

	name := r.URL.Query().Get("name")
	if name != "" && !isValidAttributeName(name) {
		return errAttributeNameInvalid
	}

	updateMS := tp.AttributesUpdatedAt
	if updateMS == 0 {
		updateMS = tp.CreatedAt
	}
	attrs := topicAttributeView{
		CreateTime: formatTime(tp.CreatedAt),
		UpdateTime: formatTime(updateMS),
	}
	switch name {
	case "":
		attrs.AccessPolicy = &tp.AccessPolicy
		attrs.Introduction = &tp.Introduction
	case attrAccessPolicy:
		attrs.AccessPolicy = &tp.AccessPolicy
	case attrIntroduction:
		attrs.Introduction = &tp.Introduction
	}

	return httpx.WriteJSON(w, http.StatusOK, listTopicAttributesResponse{
		RequestID:  reqctx.From(ctx).RequestID,
		Attributes: attrs,
	})
}

func (s *Service) handleUpdateTopicAttribute(w http.ResponseWriter, r *http.Request, t Tenant) error {
	ctx := r.Context()
	urn := chi.URLParam(r, "topic_urn")
	if _, err := s.resolveTopicByURN(ctx, t, urn); err != nil {
		return err
	}

	name := chi.URLParam(r, "name")
	if !isValidAttributeName(name) {
		return errAttributeNameInvalid
	}

	var body updateTopicAttributeRequest
	if err := decodeJSON(r, &body); err != nil {
		return err
	}

	switch name {
	case attrAccessPolicy:
		if len(body.Value) > maxAccessPolicyBytes {
			return errAttributeValueTooLong
		}
		if body.Value != "" && !isJSONObject(body.Value) {
			return errAccessPolicyInvalid
		}
	case attrIntroduction:
		if len(body.Value) > maxIntroductionBytes {
			return errAttributeValueTooLong
		}
	}

	s.mu.Lock()
	tp, err := s.resolveTopicByURN(ctx, t, urn)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	if name == attrAccessPolicy {
		tp.AccessPolicy = body.Value
	} else {
		tp.Introduction = body.Value
	}
	tp.AttributesUpdatedAt = s.nowMillis()
	err = s.topics(t).Put(ctx, tp.Name, tp)
	s.mu.Unlock()
	if err != nil {
		return err
	}

	return httpx.WriteJSON(w, http.StatusOK, attrRequestIDResponse{
		RequestID: reqctx.From(ctx).RequestID,
	})
}

func (s *Service) handleDeleteTopicAttributeByName(w http.ResponseWriter, r *http.Request, t Tenant) error {
	ctx := r.Context()
	urn := chi.URLParam(r, "topic_urn")
	name := chi.URLParam(r, "name")

	s.mu.Lock()
	tp, err := s.resolveTopicByURN(ctx, t, urn)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	switch name {
	case attrAccessPolicy:
		tp.AccessPolicy = ""
	case attrIntroduction:
		tp.Introduction = ""
	default:
		s.mu.Unlock()
		return errAttributeNameInvalid
	}
	tp.AttributesUpdatedAt = s.nowMillis()
	err = s.topics(t).Put(ctx, tp.Name, tp)
	s.mu.Unlock()
	if err != nil {
		return err
	}

	return httpx.WriteJSON(w, http.StatusOK, attrRequestIDResponse{
		RequestID: reqctx.From(ctx).RequestID,
	})
}

func (s *Service) handleDeleteTopicAttributes(w http.ResponseWriter, r *http.Request, t Tenant) error {
	ctx := r.Context()
	urn := chi.URLParam(r, "topic_urn")

	s.mu.Lock()
	tp, err := s.resolveTopicByURN(ctx, t, urn)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	tp.AccessPolicy = ""
	tp.Introduction = ""
	tp.AttributesUpdatedAt = s.nowMillis()
	err = s.topics(t).Put(ctx, tp.Name, tp)
	s.mu.Unlock()
	if err != nil {
		return err
	}

	return httpx.WriteJSON(w, http.StatusOK, attrRequestIDResponse{
		RequestID: reqctx.From(ctx).RequestID,
	})
}
