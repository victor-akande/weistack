package smn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/approval"
	"github.com/victor-akande/weistack/internal/core/auth"
	"github.com/victor-akande/weistack/internal/core/authz"
)

const (
	actionPublish            = "smn:topic:publish"
	actionDeleteTopic        = "smn:topic:delete"
	actionDeleteSubscription = "smn:topic:deleteSubscription"
)

// ApprovalListers implements approval.DependentLister.
func (s *Service) ApprovalListers() map[string]approval.Lister {
	return map[string]approval.Lister{
		actionPublish:     s.listPublish,
		actionDeleteTopic: s.listDeleteTopic,
	}
}

func (s *Service) whereOf(ctx context.Context, t Tenant) approval.Where {
	acct := auth.FromContext(ctx).Principal.AccountID
	if acct == "" && s.dir != nil {
		acct = s.dir.Account().ID
	}
	return approval.Where{AccountID: acct, Region: t.Region, ProjectID: t.ProjectID}
}

func decodePublishBody(body []byte, dst *publishMessageRequestBody) bool {
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(dst); err != nil {
		return false
	}
	_, err := dec.Token()
	return errors.Is(err, io.EOF)
}

func unreadEntry(of, action string) []approval.Target {
	return []approval.Target{{Action: action, Of: of}}
}

// listPublish plans the publish call and returns its topic, recipients and
// templates as approval entries. It takes no lock and writes nothing.
func (s *Service) listPublish(ctx context.Context, w approval.Where, r approval.Request, t approval.Target) ([]approval.Target, error) {
	u, ok := authz.ParseURN(t.URN)
	if !ok || u.Path == "" || u.Path == "*" {
		return unreadEntry(t.URN, ""), nil
	}
	tenant := Tenant{Region: w.Region, ProjectID: w.ProjectID}
	tp, found, err := s.findTopicByID(ctx, tenant, u.Path)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}
	var body publishMessageRequestBody
	if !decodePublishBody(r.Body, &body) {
		return unreadEntry(t.URN, ""), nil
	}
	p, err := s.plan(ctx, tenant, tp, body)
	if err != nil {
		var apiErr *apierr.Error
		if errors.As(err, &apiErr) {
			return unreadEntry(t.URN, ""), nil
		}
		return nil, err
	}
	return p.entries(w, tenant, t.URN), nil
}

// listDeleteTopic lists the topic itself and all subscriptions that go with it.
// It takes no lock and writes nothing.
func (s *Service) listDeleteTopic(ctx context.Context, w approval.Where, _ approval.Request, t approval.Target) ([]approval.Target, error) {
	u, ok := authz.ParseURN(t.URN)
	if !ok || u.Path == "" || u.Path == "*" {
		return unreadEntry(t.URN, actionDeleteSubscription), nil
	}
	tenant := Tenant{Region: w.Region, ProjectID: w.ProjectID}
	tp, found, err := s.findTopicByID(ctx, tenant, u.Path)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}
	subs, err := s.subscriptionsOf(ctx, tenant, tp.Name)
	if err != nil {
		return nil, err
	}
	return deleteTopicEntries(w, tp, subs, t.URN), nil
}

// subscriptionsOf returns every subscription belonging to topicName, sorted by
// ID. It takes no lock so both listers and handlers under s.mu can call it.
func (s *Service) subscriptionsOf(ctx context.Context, t Tenant, topicName string) ([]Subscription, error) {
	subs, err := s.subscriptions(t).List(ctx, func(sub Subscription) bool {
		return sub.TopicName == topicName
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(subs, func(i, j int) bool {
		return subs[i].ID < subs[j].ID
	})
	return subs, nil
}

// entries has everything that p uses or reaches. Without a hash, as for an
// unclear plan, the call cannot be approved.
func (p publishPlan) entries(w approval.Where, t Tenant, of string) []approval.Target {
	if p.unclear {
		return unreadEntry(of, "")
	}
	out := make([]approval.Target, 0, 1+len(p.deliveries)+len(p.templates))
	out = append(out, approval.Target{
		URN:    TopicResourceURN(w.Region, w.AccountID, p.topic.ID),
		Of:     of,
		Effect: approval.EffectUses,
		ID:     p.topic.ID,
		Name:   p.topic.Name,
		Hash:   approval.HashOf(p.topic.ID),
	})
	for _, d := range p.deliveries {
		out = append(out, approval.Target{
			URN:    subscriptionURN(t, p.topic.Name, d.sub.ID),
			Of:     of,
			Effect: approval.EffectSentTo,
			ID:     d.sub.ID,
			Name:   subscriptionName(d.sub),
			Hash:   approval.HashOf(d.sub.ID),
		})
	}
	for _, tpl := range p.templates {
		out = append(out, approval.Target{
			URN:    authz.BuildURN(serviceOptions, w.Region, w.AccountID, "template", tpl.ID),
			Of:     of,
			Effect: approval.EffectUses,
			ID:     tpl.ID,
			Name:   fmt.Sprintf("template %s (%s), %d bytes", tpl.Name, tpl.Protocol, len(tpl.Content)),
			Hash:   approval.HashOf(tpl.ID, tpl.Content),
		})
	}
	return out
}

func deleteTopicEntries(w approval.Where, tp Topic, subs []Subscription, of string) []approval.Target {
	urn := TopicResourceURN(w.Region, w.AccountID, tp.ID)
	out := make([]approval.Target, 0, 1+len(subs))
	out = append(out, approval.Target{
		URN:    urn,
		Of:     of,
		Effect: approval.EffectDeleted,
		ID:     tp.ID,
		Name:   tp.Name,
		Hash:   approval.HashOf(tp.ID),
	})
	for _, sub := range subs {
		var created time.Time
		if sub.CreatedAt > 0 {
			created = time.UnixMilli(sub.CreatedAt).UTC()
		}
		out = append(out, approval.Target{
			Action:  actionDeleteSubscription,
			URN:     urn,
			Of:      of,
			Effect:  approval.EffectDeleted,
			ID:      sub.ID,
			Name:    subscriptionName(sub),
			Created: created,
			Hash:    approval.HashOf(sub.ID),
		})
	}
	return out
}

// subscriptionName returns a safe display name for the approval prompt and the
// audit log: protocol and host only for HTTP(S) endpoints (never userinfo,
// path or query), and protocol with a masked address for other protocols.
func subscriptionName(sub Subscription) string {
	switch sub.Protocol {
	case "http", "https":
		if host, ok := endpointHost(sub.Endpoint); ok {
			return sub.Protocol + " to " + host
		}
		return sub.Protocol + " to (invalid)"
	case "email":
		return "email to " + maskEmail(sub.Endpoint)
	case "sms", "callnotify":
		return sub.Protocol + " to " + maskPhone(sub.Endpoint)
	default:
		lower := strings.ToLower(sub.Endpoint)
		if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
			if host, ok := endpointHost(sub.Endpoint); ok {
				return sub.Protocol + " to " + host
			}
		}
		return sub.Protocol + " to ***"
	}
}

func endpointHost(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	host := u.Hostname()
	if host == "" {
		return "", false
	}
	if rawPort := u.Port(); rawPort != "" {
		p, parseErr := strconv.ParseUint(rawPort, 10, 16)
		if parseErr != nil || p == 0 {
			return "", false
		}
		return net.JoinHostPort(host, strconv.FormatUint(p, 10)), true
	}
	return host, true
}

// domainRE is a plain host name. Whatever else follows the "@" could be
// part of another address.
var domainRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

func maskEmail(raw string) string {
	local, domain, ok := strings.Cut(raw, "@")
	if !ok || local == "" || !domainRE.MatchString(domain) {
		return "***"
	}
	return "***@" + domain
}

func maskPhone(raw string) string {
	var digits []byte
	for i := range len(raw) {
		c := raw[i]
		switch {
		case c >= '0' && c <= '9':
			digits = append(digits, c)
		case c == '+' || c == '-' || c == ' ':
		default:
			return "***"
		}
	}
	if len(digits) < 8 {
		return "***"
	}
	return "***" + string(digits[len(digits)-4:])
}
