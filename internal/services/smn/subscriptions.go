package smn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/audit"
	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/quota"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

var allowedSubProtocols = map[string]bool{
	"email":         true,
	"sms":           true,
	"functionstage": true,
	"functiongraph": true,
	"http":          true,
	"https":         true,
	"callnotify":    true,
	"wechat":        true,
	"dingding":      true,
	"feishu":        true,
	"welink":        true,
	"dingTalkBot":   true,
}

// forbiddenSubHeaders are HTTP framing/routing headers that a subscription's
// custom extension.header must never set (guide §3.5).
var forbiddenSubHeaders = map[string]bool{
	"host":              true,
	"content-length":    true,
	"content-type":      true,
	"transfer-encoding": true,
	"connection":        true,
}

type addSubscriptionRequestBody struct {
	Protocol      string                     `json:"protocol"`
	Endpoint      string                     `json:"endpoint"`
	Remark        string                     `json:"remark"`
	Extension     *subscriptionExtensionBody `json:"extension"`
	Subscriptions json.RawMessage            `json:"subscriptions"`
}

type subscriptionExtensionBody struct {
	ClientID                *string           `json:"client_id,omitempty"`
	ClientSecret            *string           `json:"client_secret,omitempty"`
	Keyword                 *string           `json:"keyword,omitempty"`
	SignSecret              *string           `json:"sign_secret,omitempty"`
	Header                  map[string]string `json:"header,omitempty"`
	AppKey                  *string           `json:"app_key,omitempty"`
	AppSecret               *string           `json:"app_secret,omitempty"`
	RobotCode               *string           `json:"robot_code,omitempty"`
	VerificationCodeEnabled *bool             `json:"verification_code_enabled,omitempty"`
}

type sealedSubscriptionExtension struct {
	ClientID                *string `json:"client_id,omitempty"`
	ClientSecret            *string `json:"client_secret,omitempty"`
	Keyword                 *string `json:"keyword,omitempty"`
	SignSecret              *string `json:"sign_secret,omitempty"`
	AppKey                  *string `json:"app_key,omitempty"`
	AppSecret               *string `json:"app_secret,omitempty"`
	RobotCode               *string `json:"robot_code,omitempty"`
	VerificationCodeEnabled *bool   `json:"verification_code_enabled,omitempty"`
}

type subscriptionURNResponse struct {
	RequestID       string `json:"request_id"`
	SubscriptionURN string `json:"subscription_urn"`
}

type subscriptionExtensionView struct {
	VerificationCodeEnabled bool `json:"verification_code_enabled"`
}

type subscriptionItem struct {
	TopicURN        string                    `json:"topic_urn"`
	Protocol        string                    `json:"protocol"`
	SubscriptionURN string                    `json:"subscription_urn"`
	Owner           string                    `json:"owner"`
	Endpoint        string                    `json:"endpoint"`
	Remark          string                    `json:"remark"`
	Status          int                       `json:"status"`
	FilterPolices   []any                     `json:"filter_polices"`
	Extension       subscriptionExtensionView `json:"extension"`
}

type listSubscriptionsResponse struct {
	RequestID         string             `json:"request_id"`
	SubscriptionCount int                `json:"subscription_count"`
	Subscriptions     []subscriptionItem `json:"subscriptions"`
}

type updateSubscriptionRequestBody struct {
	Remark           *string `json:"remark"`
	VerificationCode *string `json:"verification_code"`
}

func validateRemark(remark string) error {
	if !utf8.ValidString(remark) {
		return errRemarkInvalid
	}
	if len(remark) > maxRemarkBytes {
		return errRemarkTooLong
	}
	return nil
}

func (s *Service) validateSubEndpoint(ctx context.Context, protocol, endpoint string) error {
	if endpoint == "" || len(endpoint) > maxEndpointLen {
		return errEndpointInvalid
	}
	if protocol != "http" && protocol != "https" {
		return nil
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != protocol || u.Host == "" || u.Hostname() == "" || u.User != nil {
		return errEndpointInvalid
	}
	if ruleErr := s.guard.checkEndpoint(ctx, s.resolver, u); ruleErr != nil {
		reqctx.From(ctx).SetDecision(audit.Decision{
			Outcome: audit.OutcomeRefused,
			By:      audit.ByEndpointGuard,
			Detail:  "smn endpoint: " + ruleErr.Error(),
		})
		return errEndpointRefused
	}
	return nil
}

func validSubHeaderKey(k string) bool {
	if len(k) == 0 {
		return false
	}
	first := k[0]
	if (first < 'A' || first > 'Z') && (first < 'a' || first > 'z') {
		return false
	}
	if k[len(k)-1] == '-' {
		return false
	}
	prevDash := false
	for i := range len(k) {
		c := k[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
		isDigit := c >= '0' && c <= '9'
		if c == '-' {
			if prevDash {
				return false
			}
			prevDash = true
			continue
		}
		if !isLetter && !isDigit {
			return false
		}
		prevDash = false
	}
	return true
}

func validSubHeaderValue(v string) bool {
	for i := range len(v) {
		if v[i] < 0x20 || v[i] > 0x7e {
			return false
		}
	}
	return true
}

func validateSubHeaders(raw map[string]string) (map[string]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > maxHeaderPairs {
		return nil, errSubscriptionInvalid
	}
	out := make(map[string]string, len(raw))
	total := 0
	for k, v := range raw {
		if !validSubHeaderKey(k) || !validSubHeaderValue(v) {
			return nil, errSubscriptionInvalid
		}
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-smn") || forbiddenSubHeaders[lk] {
			return nil, errSubscriptionInvalid
		}
		if _, dup := out[lk]; dup {
			return nil, errSubscriptionInvalid
		}
		total += len(k) + len(v)
		if total > maxHeaderTotal {
			return nil, errSubscriptionInvalid
		}
		out[lk] = v
	}
	return out, nil
}

func (s *Service) sealExtension(ext *subscriptionExtensionBody) ([]byte, error) {
	if ext == nil {
		return nil, nil
	}
	if ext.ClientID == nil && ext.ClientSecret == nil && ext.Keyword == nil &&
		ext.SignSecret == nil && ext.AppKey == nil && ext.AppSecret == nil &&
		ext.RobotCode == nil && ext.VerificationCodeEnabled == nil {
		return nil, nil
	}
	raw, err := json.Marshal(sealedSubscriptionExtension{ //nolint:gosec // marshaled solely to seal in the vault; never returned or logged
		ClientID:                ext.ClientID,
		ClientSecret:            ext.ClientSecret,
		Keyword:                 ext.Keyword,
		SignSecret:              ext.SignSecret,
		AppKey:                  ext.AppKey,
		AppSecret:               ext.AppSecret,
		RobotCode:               ext.RobotCode,
		VerificationCodeEnabled: ext.VerificationCodeEnabled,
	})
	if err != nil {
		return nil, err
	}
	return s.vault.Seal(string(raw), vaultLabelExtension)
}

func (s *Service) handleAddSubscription(w http.ResponseWriter, r *http.Request, t Tenant) error {
	ctx := r.Context()
	var b addSubscriptionRequestBody
	if err := decodeJSON(r, &b); err != nil {
		return err
	}
	if raw := bytes.TrimSpace(b.Subscriptions); len(raw) > 0 && !bytes.Equal(raw, []byte("null")) {
		return apierr.NotImplemented("smn", "batch AddSubscription")
	}

	tp, err := s.resolveTopicByURN(ctx, t, chi.URLParam(r, "topic_urn"))
	if err != nil {
		return err
	}
	if !allowedSubProtocols[b.Protocol] {
		return errProtocolInvalid
	}
	if err := s.validateSubEndpoint(ctx, b.Protocol, b.Endpoint); err != nil {
		return err
	}
	if err := validateRemark(b.Remark); err != nil {
		return err
	}
	var headers map[string]string
	var sealedExt []byte
	if b.Extension != nil {
		headers, err = validateSubHeaders(b.Extension.Header)
		if err != nil {
			return err
		}
		sealedExt, err = s.sealExtension(b.Extension)
		if err != nil {
			return err
		}
	}

	isHTTP := b.Protocol == "http" || b.Protocol == "https"

	s.mu.Lock()
	sub, created, token, err := func() (Subscription, bool, string, error) {
		defer s.mu.Unlock()

		if _, err := s.topics(t).Get(ctx, tp.Name); errors.Is(err, store.ErrNotFound) {
			return Subscription{}, false, "", errTopicNotFound
		} else if err != nil {
			return Subscription{}, false, "", err
		}

		topicSubs, err := s.subscriptions(t).List(ctx, func(sub Subscription) bool {
			return sub.TopicName == tp.Name
		})
		if err != nil {
			return Subscription{}, false, "", err
		}

		for _, existing := range topicSubs {
			if existing.Protocol == b.Protocol && existing.Endpoint == b.Endpoint {
				var tok string
				if existing.Status == subStatusCancelled {
					existing.Status = subStatusUnconfirmed
					existing.UpdatedAt = s.nowMillis()
					if isHTTP {
						var tokErr error
						tok, tokErr = s.issueConfirmToken(&existing)
						if tokErr != nil {
							return Subscription{}, false, "", tokErr
						}
					}
					if err := s.subscriptions(t).Put(ctx, existing.ID, existing); err != nil {
						return Subscription{}, false, "", err
					}
				}
				return existing, false, tok, nil
			}
		}

		if !s.quotas.Allows(quota.SMNSubscription, len(topicSubs), 1) {
			quota.Refuse(ctx, quota.SMNSubscription)
			return Subscription{}, false, "", errSubscriptionQuotaExceeded
		}

		now := s.nowMillis()
		sub := Subscription{
			ID:              s.ids.Hex32(),
			TopicName:       tp.Name,
			Protocol:        b.Protocol,
			Endpoint:        b.Endpoint,
			Remark:          b.Remark,
			Status:          subStatusUnconfirmed,
			Header:          headers,
			SealedExtension: sealedExt,
			CreatedAt:       now,
			UpdatedAt:       now,
		}
		var tok string
		if isHTTP {
			var tokErr error
			tok, tokErr = s.issueConfirmToken(&sub)
			if tokErr != nil {
				return Subscription{}, false, "", tokErr
			}
		}
		if err := s.subscriptions(t).Create(ctx, sub.ID, sub); err != nil {
			return Subscription{}, false, "", err
		}
		return sub, true, tok, nil
	}()
	if err != nil {
		return err
	}

	subURN := subscriptionURN(t, tp.Name, sub.ID)
	if token != "" {
		if s.onConfirmToken != nil {
			s.onConfirmToken(subURN, token)
		}
		s.sendConfirmation(ctx, t, sub, token)
	}
	info := reqctx.From(ctx)
	info.SetResource(subURN, tp.Name)

	status := http.StatusCreated
	if !created {
		status = http.StatusOK
	}
	return httpx.WriteJSON(w, status, subscriptionURNResponse{
		RequestID:       info.RequestID,
		SubscriptionURN: subURN,
	})
}

func renderSubscriptionList(ctx context.Context, w http.ResponseWriter, t Tenant, matched []Subscription, offset, limit int) error {
	sort.Slice(matched, func(i, j int) bool {
		if matched[i].CreatedAt != matched[j].CreatedAt {
			return matched[i].CreatedAt < matched[j].CreatedAt
		}
		return matched[i].ID < matched[j].ID
	})

	paged := pageSlice(matched, offset, limit)
	items := make([]subscriptionItem, 0, len(paged))
	for _, sub := range paged {
		items = append(items, subscriptionItem{
			TopicURN:        topicURN(t, sub.TopicName),
			Protocol:        sub.Protocol,
			SubscriptionURN: subscriptionURN(t, sub.TopicName, sub.ID),
			Owner:           t.ProjectID,
			Endpoint:        sub.Endpoint,
			Remark:          sub.Remark,
			Status:          sub.Status,
			FilterPolices:   []any{},
			Extension:       subscriptionExtensionView{VerificationCodeEnabled: false},
		})
	}

	return httpx.WriteJSON(w, http.StatusOK, listSubscriptionsResponse{
		RequestID:         reqctx.From(ctx).RequestID,
		SubscriptionCount: len(matched),
		Subscriptions:     items,
	})
}

func (s *Service) handleListSubscriptions(w http.ResponseWriter, r *http.Request, t Tenant) error {
	ctx := r.Context()
	offset, limit, err := parsePaging(r)
	if err != nil {
		return err
	}

	q := r.URL.Query()
	protocol := q.Get("protocol")
	endpoint := q.Get("endpoint")
	fuzzyRemark := q.Get("fuzzy_remark")
	if fuzzyRemark != "" && (!utf8.ValidString(fuzzyRemark) || len(fuzzyRemark) > maxRemarkBytes) {
		return errRemarkInvalid
	}

	var hasStatus bool
	var statusFilter int
	if raw := q.Get("status"); raw != "" {
		v, convErr := strconv.Atoi(raw)
		if convErr != nil || v < 0 || v > 4 {
			return errBadRequest("status is invalid")
		}
		hasStatus = true
		statusFilter = v
	}

	matched, err := s.subscriptions(t).List(ctx, func(sub Subscription) bool {
		if protocol != "" && sub.Protocol != protocol {
			return false
		}
		if hasStatus && sub.Status != statusFilter {
			return false
		}
		if endpoint != "" && sub.Endpoint != endpoint {
			return false
		}
		if fuzzyRemark != "" && !strings.Contains(sub.Remark, fuzzyRemark) {
			return false
		}
		return true
	})
	if err != nil {
		return err
	}

	return renderSubscriptionList(ctx, w, t, matched, offset, limit)
}

func (s *Service) handleListSubscriptionsByTopic(w http.ResponseWriter, r *http.Request, t Tenant) error {
	ctx := r.Context()
	tp, err := s.resolveTopicByURN(ctx, t, chi.URLParam(r, "topic_urn"))
	if err != nil {
		return err
	}
	offset, limit, err := parsePaging(r)
	if err != nil {
		return err
	}

	fuzzyRemark := r.URL.Query().Get("fuzzy_remark")
	if fuzzyRemark != "" && (!utf8.ValidString(fuzzyRemark) || len(fuzzyRemark) > maxRemarkBytes) {
		return errRemarkInvalid
	}

	matched, err := s.subscriptions(t).List(ctx, func(sub Subscription) bool {
		if sub.TopicName != tp.Name {
			return false
		}
		if fuzzyRemark != "" && !strings.Contains(sub.Remark, fuzzyRemark) {
			return false
		}
		return true
	})
	if err != nil {
		return err
	}

	return renderSubscriptionList(ctx, w, t, matched, offset, limit)
}

func (s *Service) handleUpdateSubscription(w http.ResponseWriter, r *http.Request, t Tenant) error {
	ctx := r.Context()
	var b updateSubscriptionRequestBody
	if err := decodeJSON(r, &b); err != nil {
		return err
	}
	if b.Remark != nil {
		if err := validateRemark(*b.Remark); err != nil {
			return err
		}
	}

	tp, err := s.resolveTopicByURN(ctx, t, chi.URLParam(r, "topic_urn"))
	if err != nil {
		return err
	}
	rawSubURN := chi.URLParam(r, "subscription_urn")
	subRegion, subProject, subTopic, subID, ok := parseSubscriptionURN(rawSubURN)
	if !ok {
		return errSubscriptionURNInvalid
	}
	if subRegion != t.Region || subProject != t.ProjectID || subTopic != tp.Name {
		return errSubscriptionNotFound
	}

	s.mu.Lock()
	err = func() error {
		defer s.mu.Unlock()

		if _, err := s.topics(t).Get(ctx, tp.Name); errors.Is(err, store.ErrNotFound) {
			return errTopicNotFound
		} else if err != nil {
			return err
		}

		sub, err := s.subscriptions(t).Get(ctx, subID)
		if errors.Is(err, store.ErrNotFound) {
			return errSubscriptionNotFound
		}
		if err != nil {
			return err
		}
		if sub.TopicName != tp.Name {
			return errSubscriptionNotFound
		}
		if b.Remark != nil {
			sub.Remark = *b.Remark
		}
		sub.UpdatedAt = s.nowMillis()
		return s.subscriptions(t).Put(ctx, sub.ID, sub)
	}()
	if err != nil {
		return err
	}

	return httpx.WriteJSON(w, http.StatusOK, subscriptionURNResponse{
		RequestID:       reqctx.From(ctx).RequestID,
		SubscriptionURN: rawSubURN,
	})
}

func (s *Service) handleCancelSubscription(w http.ResponseWriter, r *http.Request, t Tenant) error {
	ctx := r.Context()
	rawSubURN := chi.URLParam(r, "subscription_urn")
	subRegion, subProject, subTopic, subID, ok := parseSubscriptionURN(rawSubURN)
	if !ok {
		return errSubscriptionURNInvalid
	}
	if subRegion != t.Region || subProject != t.ProjectID {
		return errSubscriptionNotFound
	}

	s.mu.Lock()
	err := func() error {
		defer s.mu.Unlock()

		sub, err := s.subscriptions(t).Get(ctx, subID)
		if errors.Is(err, store.ErrNotFound) {
			return errSubscriptionNotFound
		}
		if err != nil {
			return err
		}
		if sub.TopicName != subTopic {
			return errSubscriptionNotFound
		}
		return s.subscriptions(t).Delete(ctx, sub.ID)
	}()
	if err != nil {
		return err
	}

	return httpx.WriteJSON(w, http.StatusOK, requestIDResponse{
		RequestID: reqctx.From(ctx).RequestID,
	})
}

func (s *Service) handleDeleteSubscriptionsByTopic(w http.ResponseWriter, r *http.Request, t Tenant) error {
	ctx := r.Context()
	tp, err := s.resolveTopicByURN(ctx, t, chi.URLParam(r, "topic_urn"))
	if err != nil {
		return err
	}
	rawSubURN := chi.URLParam(r, "subscription_urn")
	subRegion, subProject, subTopic, subID, ok := parseSubscriptionURN(rawSubURN)
	if !ok {
		return errSubscriptionURNInvalid
	}
	if subRegion != t.Region || subProject != t.ProjectID || subTopic != tp.Name {
		return errSubscriptionNotFound
	}

	s.mu.Lock()
	err = func() error {
		defer s.mu.Unlock()

		if _, err := s.topics(t).Get(ctx, tp.Name); errors.Is(err, store.ErrNotFound) {
			return errTopicNotFound
		} else if err != nil {
			return err
		}

		sub, err := s.subscriptions(t).Get(ctx, subID)
		if errors.Is(err, store.ErrNotFound) {
			return errSubscriptionNotFound
		}
		if err != nil {
			return err
		}
		if sub.TopicName != tp.Name {
			return errSubscriptionNotFound
		}
		return s.subscriptions(t).Delete(ctx, sub.ID)
	}()
	if err != nil {
		return err
	}

	return httpx.WriteJSON(w, http.StatusOK, requestIDResponse{
		RequestID: reqctx.From(ctx).RequestID,
	})
}

// deleteSubscriptionsOf deletes every subscription belonging to topicName.
// Caller holds s.mu.
func (s *Service) deleteSubscriptionsOf(ctx context.Context, t Tenant, topicName string) error {
	subs, err := s.subscriptions(t).List(ctx, func(sub Subscription) bool {
		return sub.TopicName == topicName
	})
	if err != nil {
		return err
	}
	for _, sub := range subs {
		if err := s.subscriptions(t).Delete(ctx, sub.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
	}
	return nil
}
