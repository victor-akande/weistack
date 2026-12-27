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

	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/audit"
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

	p, err := s.plan(ctx, t, tp, b)
	if err != nil {
		return err
	}

	where := s.whereOf(ctx, t)
	urn := TopicResourceURN(where.Region, where.AccountID, tp.ID)
	if err := approval.Confirm(ctx, actionPublish, []string{urn}, p.entries(where, t, urn)); err != nil {
		return err
	}

	msgID, err := s.publish(ctx, t, p)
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

type plannedDelivery struct {
	sub     Subscription
	message string
}

// publishPlan holds the validated recipients and rendered messages for a single
// publish call. plan builds it without writing, and publish sends exactly this
// slice.
type publishPlan struct {
	topic      Topic
	subject    string
	ttl        int
	deliveries []plannedDelivery
	templates  []Template
	// unclear is set if a person would not see what is sent as it is sent.
	unclear bool
}

// messageTexts are the names that SMN documents for message_structure. Not
// every protocol of a subscription is among them.
var messageTexts = map[string]bool{
	"default":       true,
	"email":         true,
	"sms":           true,
	"http":          true,
	"https":         true,
	"functiongraph": true,
	"functionstage": true,
	"dingding":      true,
	"wechat":        true,
	"feishu":        true,
	"welink":        true,
	"welinkRed":     true,
	"dingTalkBot":   true,
}

// unclear reports whether the body, as a person sees it before approving,
// differs from what is sent: a text that is ignored, also one in
// message_structure that is empty or has a name that SMN does not document; a
// name twice in message_structure, of which the last counts; or a template
// variable whose name hides its value.
func (b publishMessageRequestBody) unclear() bool {
	switch {
	case b.MessageStructure != "":
		dup, ok := approval.DuplicateKeys([]byte(b.MessageStructure))
		if dup || !ok || b.Message != "" || b.MessageTemplateName != "" || len(b.Tags) > 0 {
			return true
		}
		texts, err := parseMessageStructure(b.MessageStructure)
		if err != nil {
			return true
		}
		for protocol, text := range texts {
			if text == "" || !messageTexts[protocol] {
				return true
			}
		}
		return false
	case b.MessageTemplateName != "":
		for name := range b.Tags {
			if audit.IsSecretName(name) {
				return true
			}
		}
		return b.Message != ""
	}
	return len(b.Tags) > 0
}

// plan validates b and resolves the exact recipients and templates for tp.
// It takes no lock and writes nothing, so both the approval lister and the
// handler call it.
func (s *Service) plan(ctx context.Context, t Tenant, tp Topic, b publishMessageRequestBody) (publishPlan, error) {
	if b.Subject != "" {
		if !utf8.ValidString(b.Subject) || len(b.Subject) > maxSubjectBytes {
			return publishPlan{}, errSubjectInvalid
		}
	}

	var (
		form        int
		structMap   map[string]string
		tmplByProto map[string]Template
		err         error
	)
	switch {
	case b.MessageStructure != "":
		form = formStructure
		structMap, err = parseMessageStructure(b.MessageStructure)
		if err != nil {
			return publishPlan{}, err
		}
	case b.MessageTemplateName != "":
		form = formTemplate
		if len(b.MessageTemplateName) > maxTemplateNameLen || !templateNameRE.MatchString(b.MessageTemplateName) {
			return publishPlan{}, errPublishTemplateName
		}
		if err := validateTemplateTags(b.Tags); err != nil {
			return publishPlan{}, err
		}
		tmpls, err := s.templates(t).List(ctx, func(tpl Template) bool {
			return tpl.Name == b.MessageTemplateName
		})
		if err != nil {
			return publishPlan{}, err
		}
		if len(tmpls) == 0 {
			return publishPlan{}, errTemplateNotFound
		}
		tmplByProto = make(map[string]Template, len(tmpls))
		for _, tpl := range tmpls {
			tmplByProto[tpl.Protocol] = tpl
		}
	case b.Message != "":
		form = formMessage
		if !utf8.ValidString(b.Message) || len(b.Message) > maxMessageBytes {
			return publishPlan{}, errMessageInvalid
		}
	default:
		return publishPlan{}, errMessageInvalid
	}

	ttl, ok := parsePublishTTL(b.TimeToLive)
	if !ok {
		return publishPlan{}, errBadRequest("time_to_live is invalid")
	}

	protocolFilter, err := validateMessageAttributes(b.MessageAttributes)
	if err != nil {
		return publishPlan{}, err
	}

	subs, err := s.deliverableSubs(ctx, t, tp.Name, protocolFilter)
	if err != nil {
		return publishPlan{}, err
	}

	usedTmpl := make(map[string]Template)
	deliveries := make([]plannedDelivery, 0, len(subs))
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
			usedTmpl[tpl.ID] = tpl
			msgText = renderTemplate(tpl.Content, b.Tags)
		case formMessage:
			msgText = b.Message
		}
		deliveries = append(deliveries, plannedDelivery{sub: sub, message: msgText})
	}

	templates := make([]Template, 0, len(usedTmpl))
	for _, tpl := range usedTmpl {
		templates = append(templates, tpl)
	}
	sort.Slice(templates, func(i, j int) bool {
		if templates[i].Protocol != templates[j].Protocol {
			return templates[i].Protocol < templates[j].Protocol
		}
		return templates[i].ID < templates[j].ID
	})

	return publishPlan{
		topic:      tp,
		subject:    b.Subject,
		ttl:        ttl,
		deliveries: deliveries,
		templates:  templates,
		unclear:    b.unclear(),
	}, nil
}

func (s *Service) deliverableSubs(ctx context.Context, t Tenant, topicName string, protocolFilter map[string]bool) ([]Subscription, error) {
	subs, err := s.subscriptions(t).List(ctx, func(sub Subscription) bool {
		if sub.TopicName != topicName || sub.Status != subStatusConfirmed {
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
		return nil, err
	}
	sort.Slice(subs, func(i, j int) bool {
		return subs[i].ID < subs[j].ID
	})
	return subs, nil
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
	subs, err := s.deliverableSubs(ctx, t, tp.Name, nil)
	if err != nil {
		return "", err
	}
	deliveries := make([]plannedDelivery, len(subs))
	for i, sub := range subs {
		deliveries[i] = plannedDelivery{sub: sub, message: message}
	}
	return s.publish(ctx, t, publishPlan{
		topic:      tp,
		subject:    subject,
		ttl:        defaultTTL,
		deliveries: deliveries,
	})
}

// publish enqueues exactly the deliveries in p.
func (s *Service) publish(ctx context.Context, t Tenant, p publishPlan) (string, error) {
	msgID := s.ids.Hex32()
	now := s.nowMillis()
	ts := formatTime(now)
	expiresAt := now + int64(p.ttl)*1000
	origin := lifecycle.OriginFrom(ctx)

	ds := make([]Delivery, 0, len(p.deliveries))
	for _, d := range p.deliveries {
		ds = append(ds, Delivery{
			ID:             s.ids.Hex32(),
			SubscriptionID: d.sub.ID,
			TopicName:      p.topic.Name,
			Type:           "Notification",
			MessageID:      msgID,
			Subject:        p.subject,
			Message:        d.message,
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
