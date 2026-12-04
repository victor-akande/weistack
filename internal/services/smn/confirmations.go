package smn

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/victor-akande/weistack/internal/core/lifecycle"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

const (
	deliveryTypeConfirmation = "SubscriptionConfirmation"
	deliveryTypeUnsubscribed = "UnsubscribeConfirmation"
)

func (s *Service) sendConfirmation(ctx context.Context, t Tenant, sub Subscription, token string) {
	msg := fmt.Sprintf(
		"You are invited to subscribe to topic: %s. To confirm this subscription, please visit the subscribe_url included in this message. The subscribe_url is valid only within 48 hours.",
		topicURN(t, sub.TopicName),
	)
	s.enqueueConfirmation(ctx, t, sub, token, deliveryTypeConfirmation, msg)
}

func (s *Service) sendUnsubscribed(ctx context.Context, t Tenant, sub Subscription, token string) {
	msg := fmt.Sprintf(
		"You are unsubscribed from topic: %s. To subscribe to this topic again, please visit the subscribe_url included in this message. The subscribe_url is valid only within 48 hours.",
		topicURN(t, sub.TopicName),
	)
	s.enqueueConfirmation(ctx, t, sub, token, deliveryTypeUnsubscribed, msg)
}

func (s *Service) enqueueConfirmation(ctx context.Context, t Tenant, sub Subscription, token, deliveryType, message string) {
	rt := s.runtime()
	if rt.BaseURL == "" {
		return
	}

	subscribeURL := strings.TrimRight(rt.BaseURL, "/") +
		"/rest/v2/notifications/subscription/confirm?token=" + url.QueryEscape(token) +
		"&topic_urn=" + url.QueryEscape(topicURN(t, sub.TopicName))

	sealedLink, err := s.vault.Seal(subscribeURL, vaultLabelLink)
	if err != nil {
		s.log.WarnContext(ctx, "smn confirmation link seal failed",
			"error", err,
			"subscription_id", sub.ID,
			"topic", sub.TopicName,
			"type", deliveryType,
		)
		return
	}

	now := s.nowMillis()
	origin := lifecycle.OriginFrom(ctx)
	if origin.RequestID == "" || origin.TraceID == "" {
		info := reqctx.From(ctx)
		if origin.RequestID == "" {
			origin.RequestID = info.RequestID
		}
		if origin.TraceID == "" {
			origin.TraceID = info.TraceID
		}
	}

	d := Delivery{
		ID:             s.ids.Hex32(),
		SubscriptionID: sub.ID,
		TopicName:      sub.TopicName,
		Type:           deliveryType,
		MessageID:      s.ids.Hex32(),
		Message:        message,
		SealedLink:     sealedLink,
		Timestamp:      formatTime(now),
		NextAt:         now,
		ExpiresAt:      now + int64(confirmTokenTTL/time.Millisecond),
		OriginRequest:  origin.RequestID,
		OriginTrace:    origin.TraceID,
		AccountID:      origin.AccountID,
	}

	if err := s.enqueue(ctx, t, d); err != nil {
		s.log.WarnContext(ctx, "smn confirmation enqueue failed",
			"error", err,
			"subscription_id", sub.ID,
			"topic", sub.TopicName,
			"type", deliveryType,
		)
	}
}
