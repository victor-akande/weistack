package smn

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

type publishMessageAttrBody struct {
	Name   string   `json:"name"`
	Type   string   `json:"type"`
	Value  *string  `json:"value"`
	Values []string `json:"values"`
}

type publishMessageRequestBody struct {
	Subject             string                   `json:"subject"`
	Message             string                   `json:"message"`
	MessageStructure    string                   `json:"message_structure"`
	MessageTemplateName string                   `json:"message_template_name"`
	Tags                map[string]string        `json:"tags"`
	TimeToLive          string                   `json:"time_to_live"`
	MessageAttributes   []publishMessageAttrBody `json:"message_attributes"`
	Locale              string                   `json:"locale"`
}

type publishMessageResponse struct {
	RequestID string `json:"request_id"`
	MessageID string `json:"message_id"`
}

func parsePublishTTL(raw string) (int, bool) {
	if raw == "" {
		return defaultTTL, true
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < 1 || v > maxTTL {
		return 0, false
	}
	return v, true
}

func parseMessageStructure(raw string) (map[string]string, error) {
	if !utf8.ValidString(raw) || len(raw) > maxMessageBytes {
		return nil, errMessageStructureInvalid
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(raw), &obj); err != nil || obj == nil {
		return nil, errMessageStructureInvalid
	}
	out := make(map[string]string, len(obj))
	for k, v := range obj {
		s, ok := v.(string)
		if !ok {
			return nil, errMessageStructureInvalid
		}
		out[k] = s
	}
	if out["default"] == "" {
		return nil, errMessageStructureInvalid
	}
	return out, nil
}

func validateTemplateTags(tags map[string]string) error {
	if len(tags) == 0 {
		return errPublishTemplateName
	}
	for k, v := range tags {
		if k == "" || !utf8.ValidString(k) || utf8.RuneCountInString(k) > maxTemplateTagKeyLen {
			return errPublishTemplateName
		}
		if !utf8.ValidString(v) || strings.TrimSpace(v) == "" || len(v) > maxTemplateTagValueBytes {
			return errPublishTemplateName
		}
	}
	return nil
}

func renderTemplate(content string, tags map[string]string) string {
	return templateTagRE.ReplaceAllStringFunc(content, func(match string) string {
		key := match[1 : len(match)-1]
		if val, ok := tags[key]; ok {
			return val
		}
		return match
	})
}

func validateMessageAttributes(attrs []publishMessageAttrBody) (map[string]bool, error) {
	var protocolFilter map[string]bool
	for _, attr := range attrs {
		if len(attr.Name) < 1 || len(attr.Name) > maxAttributeNameLen || !attributeNameRE.MatchString(attr.Name) {
			return nil, errBadRequest("message_attributes.name is invalid")
		}
		switch attr.Type {
		case "STRING":
			if attr.Value == nil || len(attr.Values) > 0 || !utf8.ValidString(*attr.Value) {
				return nil, errBadRequest("message_attributes.value is invalid")
			}
		case "STRING_ARRAY", "PROTOCOL":
			if (attr.Value != nil && len(attr.Values) > 0) || (attr.Value == nil && len(attr.Values) == 0) {
				return nil, errBadRequest("message_attributes value is invalid")
			}
			var vals []string
			if attr.Value != nil {
				if !utf8.ValidString(*attr.Value) || (attr.Type == "PROTOCOL" && *attr.Value == "") {
					return nil, errBadRequest("message_attributes.value is invalid")
				}
				vals = []string{*attr.Value}
			} else {
				for _, v := range attr.Values {
					if !utf8.ValidString(v) || (attr.Type == "PROTOCOL" && v == "") {
						return nil, errBadRequest("message_attributes.values is invalid")
					}
				}
				vals = attr.Values
			}
			if attr.Type == "PROTOCOL" && attr.Name == "smn_protocol" {
				next := make(map[string]bool, len(vals))
				for _, p := range vals {
					if protocolFilter == nil || protocolFilter[p] {
						next[p] = true
					}
				}
				protocolFilter = next
			}
		default:
			return nil, errBadRequest("message_attributes.type is invalid")
		}
	}
	return protocolFilter, nil
}

func (s *Service) handlePublishMessage(w http.ResponseWriter, r *http.Request, t Tenant) error {
	ctx := r.Context()
	tp, err := s.resolveTopicByURN(ctx, t, urnParam(r, "topic_urn"))
	if err != nil {
		return err
	}

	var b publishMessageRequestBody
	if err := decodeJSON(r, &b); err != nil {
		return err
	}

	if b.Subject != "" {
		if !utf8.ValidString(b.Subject) || len(b.Subject) > maxSubjectBytes {
			return errSubjectInvalid
		}
	}

	var (
		form        int
		structMap   map[string]string
		tmplByProto map[string]Template
	)
	switch {
	case b.MessageStructure != "":
		form = formStructure
		structMap, err = parseMessageStructure(b.MessageStructure)
		if err != nil {
			return err
		}
	case b.MessageTemplateName != "":
		form = formTemplate
		if len(b.MessageTemplateName) > maxTemplateNameLen || !templateNameRE.MatchString(b.MessageTemplateName) {
			return errPublishTemplateName
		}
		if err := validateTemplateTags(b.Tags); err != nil {
			return err
		}
		tmpls, err := s.templates(t).List(ctx, func(tpl Template) bool {
			return tpl.Name == b.MessageTemplateName
		})
		if err != nil {
			return err
		}
		if len(tmpls) == 0 {
			return errTemplateNotFound
		}
		tmplByProto = make(map[string]Template, len(tmpls))
		for _, tpl := range tmpls {
			tmplByProto[tpl.Protocol] = tpl
		}
	case b.Message != "":
		form = formMessage
		if !utf8.ValidString(b.Message) || len(b.Message) > maxMessageBytes {
			return errMessageInvalid
		}
	default:
		return errMessageInvalid
	}

	ttl, ok := parsePublishTTL(b.TimeToLive)
	if !ok {
		return errBadRequest("time_to_live is invalid")
	}

	protocolFilter, err := validateMessageAttributes(b.MessageAttributes)
	if err != nil {
		return err
	}

	msgID, err := s.publish(ctx, t, tp, publishForm{
		structure: structMap, templates: tmplByProto, tags: b.Tags, message: b.Message,
		subject: b.Subject, ttl: ttl, protocols: protocolFilter, kind: form,
	})
	if err != nil {
		return err
	}
	return httpx.WriteJSON(w, http.StatusOK, publishMessageResponse{
		RequestID: reqctx.From(ctx).RequestID,
		MessageID: msgID,
	})
}

// Forms of a published message.
const (
	formStructure = iota + 1
	formTemplate
	formMessage
)

// publishForm is a validated message, in one of the three forms.
type publishForm struct {
	kind      int
	structure map[string]string
	templates map[string]Template
	tags      map[string]string
	message   string
	subject   string
	ttl       int
	protocols map[string]bool
}

// ErrTopicGone is Publish's error for a topic that does not exist.
var ErrTopicGone = errors.New("smn: topic does not exist")

// Publish sends message to every confirmed subscriber of the topic, as
// PublishMessage's message form does. It is how WeiStack's own services
// (Config) notify a topic; the caller has checked who may publish.
func (s *Service) Publish(ctx context.Context, region, projectID, topicURN, subject, message string) (string, error) {
	t := Tenant{Region: region, ProjectID: projectID}
	tp, err := s.resolveTopicByURN(ctx, t, topicURN)
	if err != nil {
		if errors.Is(err, errTopicNotFound) || errors.Is(err, errTopicURNInvalid) {
			return "", ErrTopicGone
		}
		return "", err
	}
	if !utf8.ValidString(message) || len(message) > maxMessageBytes {
		return "", errMessageInvalid
	}
	return s.publish(ctx, t, tp, publishForm{kind: formMessage, message: message, subject: subject, ttl: defaultTTL})
}

// publish fans a validated message out to the topic's subscribers.
func (s *Service) publish(ctx context.Context, t Tenant, tp Topic, f publishForm) (string, error) {
	form, structMap, tmplByProto, protocolFilter, ttl := f.kind, f.structure, f.templates, f.protocols, f.ttl
	subs, err := s.subscriptions(t).List(ctx, func(sub Subscription) bool {
		if sub.TopicName != tp.Name || sub.Status != subStatusConfirmed {
			return false
		}
		if sub.Protocol != "http" && sub.Protocol != "https" {
			return false
		}
		if protocolFilter != nil && !protocolFilter[sub.Protocol] {
			return false
		}
		return true
	})
	if err != nil {
		return "", err
	}
	sort.Slice(subs, func(i, j int) bool {
		return subs[i].ID < subs[j].ID
	})

	msgID := s.ids.Hex32()
	now := s.nowMillis()
	ts := formatTime(now)
	expiresAt := now + int64(ttl)*1000
	origin := lifecycle.OriginFrom(ctx)

	ds := make([]Delivery, 0, len(subs))
	for _, sub := range subs {
		var msgText string
		switch form {
		case formStructure:
			if v, exists := structMap[sub.Protocol]; exists && v != "" {
				msgText = v
			} else {
				msgText = structMap["default"]
			}
		case formTemplate:
			tpl, exists := tmplByProto[sub.Protocol]
			if !exists {
				tpl, exists = tmplByProto["default"]
			}
			if !exists {
				continue
			}
			msgText = renderTemplate(tpl.Content, f.tags)
		case formMessage:
			msgText = f.message
		}

		ds = append(ds, Delivery{
			ID:             s.ids.Hex32(),
			SubscriptionID: sub.ID,
			TopicName:      tp.Name,
			Type:           "Notification",
			MessageID:      msgID,
			Subject:        f.subject,
			Message:        msgText,
			Timestamp:      ts,
			NextAt:         now,
			ExpiresAt:      expiresAt,
			OriginRequest:  origin.RequestID,
			OriginTrace:    origin.TraceID,
			AccountID:      origin.AccountID,
		})
	}

	if len(ds) > 0 {
		if err := s.enqueue(ctx, t, ds...); err != nil {
			return "", err
		}
	}
	return msgID, nil
}
