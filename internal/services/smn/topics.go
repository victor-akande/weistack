package smn

import (
	"errors"
	"net/http"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/quota"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

type createTopicRequestBody struct {
	Name                string `json:"name"`
	DisplayName         string `json:"display_name"`
	EnterpriseProjectID string `json:"enterprise_project_id"`
}

type createTopicResponse struct {
	RequestID string `json:"request_id"`
	TopicURN  string `json:"topic_urn"`
}

type topicItem struct {
	TopicURN            string `json:"topic_urn"`
	Name                string `json:"name"`
	DisplayName         string `json:"display_name"`
	PushPolicy          int    `json:"push_policy"`
	EnterpriseProjectID string `json:"enterprise_project_id"`
	TopicID             string `json:"topic_id"`
	CreateTime          string `json:"create_time"`
	UpdateTime          string `json:"update_time"`
}

type listTopicsResponse struct {
	RequestID  string      `json:"request_id"`
	TopicCount int         `json:"topic_count"`
	Topics     []topicItem `json:"topics"`
}

type listTopicDetailsResponse struct {
	RequestID           string `json:"request_id"`
	TopicURN            string `json:"topic_urn"`
	Name                string `json:"name"`
	DisplayName         string `json:"display_name"`
	PushPolicy          int    `json:"push_policy"`
	EnterpriseProjectID string `json:"enterprise_project_id"`
	TopicID             string `json:"topic_id"`
	CreateTime          string `json:"create_time"`
	UpdateTime          string `json:"update_time"`
}

type updateTopicRequestBody struct {
	DisplayName string `json:"display_name"`
}

type requestIDResponse struct {
	RequestID string `json:"request_id"`
}

func validDisplayName(s string) bool {
	return utf8.ValidString(s) && len(s) <= maxDisplayNameBytes
}

func (s *Service) handleCreateTopic(w http.ResponseWriter, r *http.Request, t Tenant) error {
	ctx := r.Context()
	var b createTopicRequestBody
	if err := decodeJSON(r, &b); err != nil {
		return err
	}
	if !validTopicName(b.Name) {
		return errTopicNameInvalid
	}
	if !validDisplayName(b.DisplayName) {
		return errDisplayNameInvalid
	}
	epID := "0"
	if b.EnterpriseProjectID != "" {
		if !epIDRE.MatchString(b.EnterpriseProjectID) {
			return errBadRequest("enterprise_project_id is invalid")
		}
		epID = b.EnterpriseProjectID
	}

	s.mu.Lock()
	tp, created, err := func() (Topic, bool, error) {
		defer s.mu.Unlock()

		if existing, err := s.topics(t).Get(ctx, b.Name); err == nil {
			return existing, false, nil
		} else if !errors.Is(err, store.ErrNotFound) {
			return Topic{}, false, err
		}

		existingAll, err := s.topics(t).List(ctx, nil)
		if err != nil {
			return Topic{}, false, err
		}
		if !s.quotas.Allows(quota.SMNTopic, len(existingAll), 1) {
			quota.Refuse(ctx, quota.SMNTopic)
			return Topic{}, false, errTopicQuotaExceeded
		}

		now := s.nowMillis()
		tp := Topic{
			ID:                  s.ids.Hex32(),
			Name:                b.Name,
			DisplayName:         b.DisplayName,
			EnterpriseProjectID: epID,
			PushPolicy:          0,
			CreatedAt:           now,
			UpdatedAt:           now,
			AttributesUpdatedAt: now,
		}
		if err := s.topics(t).Create(ctx, tp.Name, tp); err != nil {
			return Topic{}, false, err
		}
		return tp, true, nil
	}()
	if err != nil {
		return err
	}

	urn := topicURN(t, tp.Name)
	info := reqctx.From(ctx)
	info.SetResource(urn, tp.Name)

	status := http.StatusCreated
	if !created {
		status = http.StatusOK
	}
	return httpx.WriteJSON(w, status, createTopicResponse{
		RequestID: info.RequestID,
		TopicURN:  urn,
	})
}

func (s *Service) handleListTopics(w http.ResponseWriter, r *http.Request, t Tenant) error {
	ctx := r.Context()
	offset, limit, err := parsePaging(r)
	if err != nil {
		return err
	}

	q := r.URL.Query()
	epID := q.Get("enterprise_project_id")
	name := q.Get("name")
	fuzzyName := q.Get("fuzzy_name")
	topicID := q.Get("topic_id")
	fuzzyDisplayName := q.Get("fuzzy_display_name")
	if fuzzyDisplayName != "" && !validDisplayName(fuzzyDisplayName) {
		return errDisplayNameInvalid
	}

	matched, err := s.topics(t).List(ctx, func(tp Topic) bool {
		if epID != "" && tp.EnterpriseProjectID != epID {
			return false
		}
		if name != "" && tp.Name != name {
			return false
		}
		if fuzzyName != "" && !strings.Contains(tp.Name, fuzzyName) {
			return false
		}
		if topicID != "" && tp.ID != topicID {
			return false
		}
		if fuzzyDisplayName != "" && !strings.Contains(tp.DisplayName, fuzzyDisplayName) {
			return false
		}
		return true
	})
	if err != nil {
		return err
	}

	sort.Slice(matched, func(i, j int) bool {
		if matched[i].CreatedAt != matched[j].CreatedAt {
			return matched[i].CreatedAt > matched[j].CreatedAt
		}
		return matched[i].Name < matched[j].Name
	})

	paged := pageSlice(matched, offset, limit)
	items := make([]topicItem, 0, len(paged))
	for _, tp := range paged {
		items = append(items, topicItem{
			TopicURN:            topicURN(t, tp.Name),
			Name:                tp.Name,
			DisplayName:         tp.DisplayName,
			PushPolicy:          tp.PushPolicy,
			EnterpriseProjectID: tp.EnterpriseProjectID,
			TopicID:             tp.ID,
			CreateTime:          formatTime(tp.CreatedAt),
			UpdateTime:          formatTime(tp.UpdatedAt),
		})
	}

	return httpx.WriteJSON(w, http.StatusOK, listTopicsResponse{
		RequestID:  reqctx.From(ctx).RequestID,
		TopicCount: len(matched),
		Topics:     items,
	})
}

func (s *Service) handleListTopicDetails(w http.ResponseWriter, r *http.Request, t Tenant) error {
	ctx := r.Context()
	tp, err := s.resolveTopicByURN(ctx, t, urnParam(r, "topic_urn"))
	if err != nil {
		return err
	}

	return httpx.WriteJSON(w, http.StatusOK, listTopicDetailsResponse{
		RequestID:           reqctx.From(ctx).RequestID,
		TopicURN:            topicURN(t, tp.Name),
		Name:                tp.Name,
		DisplayName:         tp.DisplayName,
		PushPolicy:          tp.PushPolicy,
		EnterpriseProjectID: tp.EnterpriseProjectID,
		TopicID:             tp.ID,
		CreateTime:          formatTime(tp.CreatedAt),
		UpdateTime:          formatTime(tp.UpdatedAt),
	})
}

func (s *Service) handleUpdateTopic(w http.ResponseWriter, r *http.Request, t Tenant) error {
	ctx := r.Context()
	var b updateTopicRequestBody
	if err := decodeJSON(r, &b); err != nil {
		return err
	}
	if !validDisplayName(b.DisplayName) {
		return errDisplayNameInvalid
	}

	s.mu.Lock()
	err := func() error {
		defer s.mu.Unlock()

		tp, err := s.resolveTopicByURN(ctx, t, urnParam(r, "topic_urn"))
		if err != nil {
			return err
		}
		tp.DisplayName = b.DisplayName
		tp.UpdatedAt = s.nowMillis()
		return s.topics(t).Put(ctx, tp.Name, tp)
	}()
	if err != nil {
		return err
	}

	return httpx.WriteJSON(w, http.StatusOK, requestIDResponse{
		RequestID: reqctx.From(ctx).RequestID,
	})
}

func (s *Service) handleDeleteTopic(w http.ResponseWriter, r *http.Request, t Tenant) error {
	ctx := r.Context()

	s.mu.Lock()
	err := func() error {
		defer s.mu.Unlock()

		tp, err := s.resolveTopicByURN(ctx, t, urnParam(r, "topic_urn"))
		if err != nil {
			return err
		}
		subs, err := s.subscriptionsOf(ctx, t, tp.Name)
		if err != nil {
			return err
		}
		where := s.whereOf(ctx, t)
		urn := TopicResourceURN(where.Region, where.AccountID, tp.ID)
		if err := approval.Confirm(ctx, actionDeleteTopic, []string{urn}, deleteTopicEntries(where, tp, subs, urn)); err != nil {
			return err
		}
		if err := s.deleteSubscriptionsOf(ctx, t, subs); err != nil {
			return err
		}
		return s.topics(t).Delete(ctx, tp.Name)
	}()
	if err != nil {
		return err
	}

	return httpx.WriteJSON(w, http.StatusOK, requestIDResponse{
		RequestID: reqctx.From(ctx).RequestID,
	})
}
