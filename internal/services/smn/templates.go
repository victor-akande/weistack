package smn

import (
	"errors"
	"net/http"
	"regexp"
	"sort"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/quota"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

var templateTagRE = regexp.MustCompile(`\{([A-Za-z0-9_-]+)\}`)

type createMessageTemplateRequestBody struct {
	MessageTemplateName string `json:"message_template_name"`
	Protocol            string `json:"protocol"`
	Content             string `json:"content"`
}

type createMessageTemplateResponse struct {
	RequestID         string `json:"request_id"`
	MessageTemplateID string `json:"message_template_id"`
}

type messageTemplateView struct {
	MessageTemplateID   string   `json:"message_template_id"`
	MessageTemplateName string   `json:"message_template_name"`
	Protocol            string   `json:"protocol"`
	TagNames            []string `json:"tag_names"`
	CreateTime          string   `json:"create_time"`
	UpdateTime          string   `json:"update_time"`
}

type listMessageTemplatesResponse struct {
	RequestID            string                `json:"request_id"`
	MessageTemplateCount int                   `json:"message_template_count"`
	MessageTemplates     []messageTemplateView `json:"message_templates"`
}

type listMessageTemplateDetailsResponse struct {
	RequestID           string   `json:"request_id"`
	MessageTemplateID   string   `json:"message_template_id"`
	MessageTemplateName string   `json:"message_template_name"`
	Protocol            string   `json:"protocol"`
	TagNames            []string `json:"tag_names"`
	CreateTime          string   `json:"create_time"`
	UpdateTime          string   `json:"update_time"`
	Content             string   `json:"content"`
}

type updateMessageTemplateRequestBody struct {
	Content string `json:"content"`
}

type templateRequestIDResponse struct {
	RequestID string `json:"request_id"`
}

func isTemplateProtocol(p string) bool {
	switch p {
	case "default", "email", "sms", "functionstage", "http", "https":
		return true
	default:
		return false
	}
}

func validateTemplateContent(content string) error {
	if content == "" || len(content) > maxTemplateContentBytes || !utf8.ValidString(content) {
		return errTemplateContentInvalid
	}
	return nil
}

// extractTagNames returns the distinct {name} placeholders in content where
// name matches [A-Za-z0-9_-]+, in order of first use.
func extractTagNames(content string) []string {
	matches := templateTagRE.FindAllStringSubmatch(content, -1)
	if len(matches) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(matches))
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		name := m[1]
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return out
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func (s *Service) handleCreateMessageTemplate(w http.ResponseWriter, r *http.Request, t Tenant) error {
	ctx := r.Context()
	var body createMessageTemplateRequestBody
	if err := decodeJSON(r, &body); err != nil {
		return err
	}
	if !templateNameRE.MatchString(body.MessageTemplateName) {
		return errTemplateNameInvalid
	}
	protocol := body.Protocol
	if protocol == "" {
		protocol = "default"
	}
	if !isTemplateProtocol(protocol) {
		return errProtocolInvalid
	}
	if err := validateTemplateContent(body.Content); err != nil {
		return err
	}

	s.mu.Lock()
	tmpl, err := func() (Template, error) {
		defer s.mu.Unlock()

		all, err := s.templates(t).List(ctx, nil)
		if err != nil {
			return Template{}, err
		}
		for _, existing := range all {
			if existing.Name == body.MessageTemplateName && existing.Protocol == protocol {
				return Template{}, errTemplateExists
			}
		}
		if !s.quotas.Allows(quota.SMNMessageTemplate, len(all), 1) {
			quota.Refuse(ctx, quota.SMNMessageTemplate)
			return Template{}, errTemplateQuotaExceeded
		}

		now := s.nowMillis()
		rec := Template{
			ID:        s.ids.Hex32(),
			Name:      body.MessageTemplateName,
			Protocol:  protocol,
			Content:   body.Content,
			TagNames:  extractTagNames(body.Content),
			CreatedAt: now,
			UpdatedAt: now,
		}
		if err := s.templates(t).Create(ctx, rec.ID, rec); err != nil {
			return Template{}, err
		}
		reqctx.From(ctx).SetResource(rec.ID, rec.Name)
		return rec, nil
	}()
	if err != nil {
		return err
	}

	return httpx.WriteJSON(w, http.StatusCreated, createMessageTemplateResponse{
		RequestID:         reqctx.From(ctx).RequestID,
		MessageTemplateID: tmpl.ID,
	})
}

func (s *Service) handleListMessageTemplates(w http.ResponseWriter, r *http.Request, t Tenant) error {
	ctx := r.Context()
	offset, limit, err := parsePaging(r)
	if err != nil {
		return err
	}

	q := r.URL.Query()
	nameFilter := q.Get("message_template_name")
	protocolFilter := q.Get("protocol")

	matched, err := s.templates(t).List(ctx, func(tmpl Template) bool {
		if nameFilter != "" && tmpl.Name != nameFilter {
			return false
		}
		if protocolFilter != "" && tmpl.Protocol != protocolFilter {
			return false
		}
		return true
	})
	if err != nil {
		return err
	}

	sort.Slice(matched, func(i, j int) bool {
		if matched[i].CreatedAt != matched[j].CreatedAt {
			return matched[i].CreatedAt < matched[j].CreatedAt
		}
		return matched[i].ID < matched[j].ID
	})

	total := len(matched)
	paged := pageSlice(matched, offset, limit)
	items := make([]messageTemplateView, len(paged))
	for i, tmpl := range paged {
		items[i] = messageTemplateView{
			MessageTemplateID:   tmpl.ID,
			MessageTemplateName: tmpl.Name,
			Protocol:            tmpl.Protocol,
			TagNames:            nonNilStrings(tmpl.TagNames),
			CreateTime:          formatTime(tmpl.CreatedAt),
			UpdateTime:          formatTime(tmpl.UpdatedAt),
		}
	}

	return httpx.WriteJSON(w, http.StatusOK, listMessageTemplatesResponse{
		RequestID:            reqctx.From(ctx).RequestID,
		MessageTemplateCount: total,
		MessageTemplates:     items,
	})
}

func (s *Service) handleListMessageTemplateDetails(w http.ResponseWriter, r *http.Request, t Tenant) error {
	ctx := r.Context()
	id := chi.URLParam(r, "message_template_id")
	if !templateIDRE.MatchString(id) {
		return errTemplateIDInvalid
	}

	tmpl, err := s.templates(t).Get(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return errTemplateNotFound
	}
	if err != nil {
		return err
	}

	return httpx.WriteJSON(w, http.StatusOK, listMessageTemplateDetailsResponse{
		RequestID:           reqctx.From(ctx).RequestID,
		MessageTemplateID:   tmpl.ID,
		MessageTemplateName: tmpl.Name,
		Protocol:            tmpl.Protocol,
		TagNames:            nonNilStrings(tmpl.TagNames),
		CreateTime:          formatTime(tmpl.CreatedAt),
		UpdateTime:          formatTime(tmpl.UpdatedAt),
		Content:             tmpl.Content,
	})
}

func (s *Service) handleUpdateMessageTemplate(w http.ResponseWriter, r *http.Request, t Tenant) error {
	ctx := r.Context()
	id := chi.URLParam(r, "message_template_id")
	if !templateIDRE.MatchString(id) {
		return errTemplateIDInvalid
	}

	var body updateMessageTemplateRequestBody
	if err := decodeJSON(r, &body); err != nil {
		return err
	}
	if err := validateTemplateContent(body.Content); err != nil {
		return err
	}

	s.mu.Lock()
	err := func() error {
		defer s.mu.Unlock()

		tmpl, err := s.templates(t).Get(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			return errTemplateNotFound
		}
		if err != nil {
			return err
		}
		tmpl.Content = body.Content
		tmpl.TagNames = extractTagNames(body.Content)
		tmpl.UpdatedAt = s.nowMillis()
		return s.templates(t).Put(ctx, tmpl.ID, tmpl)
	}()
	if err != nil {
		return err
	}

	return httpx.WriteJSON(w, http.StatusOK, templateRequestIDResponse{
		RequestID: reqctx.From(ctx).RequestID,
	})
}

func (s *Service) handleDeleteMessageTemplate(w http.ResponseWriter, r *http.Request, t Tenant) error {
	ctx := r.Context()
	id := chi.URLParam(r, "message_template_id")
	if !templateIDRE.MatchString(id) {
		return errTemplateIDInvalid
	}

	s.mu.Lock()
	err := func() error {
		defer s.mu.Unlock()

		if _, err := s.templates(t).Get(ctx, id); errors.Is(err, store.ErrNotFound) {
			return errTemplateNotFound
		} else if err != nil {
			return err
		}
		if err := s.templates(t).Delete(ctx, id); errors.Is(err, store.ErrNotFound) {
			return errTemplateNotFound
		} else if err != nil {
			return err
		}
		return nil
	}()
	if err != nil {
		return err
	}

	return httpx.WriteJSON(w, http.StatusOK, templateRequestIDResponse{
		RequestID: reqctx.From(ctx).RequestID,
	})
}
