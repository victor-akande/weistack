package smn

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"

	"github.com/victor-akande/weistack/internal/core/httpx"
	"github.com/victor-akande/weistack/internal/core/reqctx"
	"github.com/victor-akande/weistack/internal/core/store"
)

type confirmSubscriptionResponse struct {
	RequestID       string `json:"request_id"`
	SubscriptionURN string `json:"subscription_urn"`
}

type linkMessageResponse struct {
	Message string `json:"message"`
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// issueConfirmToken generates a random confirmation token, stores its SHA-256
// hash and expiry on sub, and returns the plaintext token.
func (s *Service) issueConfirmToken(sub *Subscription) (string, error) {
	buf := make([]byte, confirmTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	token := hex.EncodeToString(buf)
	sub.TokenHash = hashToken(token)
	sub.TokenExpiresAt = s.clock.Now().UTC().Add(confirmTokenTTL).UnixMilli()
	return token, nil
}

func (s *Service) handleConfirmSubscription(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	info := reqctx.From(ctx)
	q := r.URL.Query()
	token := q.Get("token")
	rawTopicURN := q.Get("topic_urn")
	endpoint := q.Get("endpoint")

	if token == "" || rawTopicURN == "" {
		return errTokenInvalid
	}

	region, projectID, topicName, ok := parseTopicURN(rawTopicURN)
	if !ok {
		return errTopicURNInvalid
	}
	info.SetResource(rawTopicURN, topicName)
	if region != info.Region {
		return errTopicNotFound
	}

	t := Tenant{Region: region, ProjectID: projectID}
	wantHash := hashToken(token)

	s.mu.Lock()
	subURN, err := func() (string, error) {
		defer s.mu.Unlock()

		if _, err := s.topics(t).Get(ctx, topicName); errors.Is(err, store.ErrNotFound) {
			return "", errTopicNotFound
		} else if err != nil {
			return "", err
		}

		subs, err := s.subscriptions(t).List(ctx, func(sub Subscription) bool {
			return sub.TopicName == topicName
		})
		if err != nil {
			return "", err
		}

		var matched Subscription
		found := false
		for _, sub := range subs {
			if sub.TokenHash == "" {
				continue
			}
			if subtle.ConstantTimeCompare([]byte(sub.TokenHash), []byte(wantHash)) == 1 {
				if endpoint != "" && sub.Endpoint != endpoint {
					continue
				}
				matched = sub
				found = true
			}
		}
		if !found {
			return "", errTokenInvalid
		}

		now := s.nowMillis()
		if matched.TokenExpiresAt <= now {
			return "", errTokenInvalid
		}

		matched.Status = subStatusConfirmed
		matched.TokenHash = ""
		matched.TokenExpiresAt = 0
		matched.UpdatedAt = now
		if err := s.subscriptions(t).Put(ctx, matched.ID, matched); err != nil {
			return "", err
		}
		return subscriptionURN(t, topicName, matched.ID), nil
	}()
	if err != nil {
		return err
	}

	info.SetResource(subURN, topicName)
	return httpx.WriteJSON(w, http.StatusOK, confirmSubscriptionResponse{
		RequestID:       info.RequestID,
		SubscriptionURN: subURN,
	})
}

func (s *Service) handleUnsubscribeSubscription(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	info := reqctx.From(ctx)
	rawURN := r.URL.Query().Get("subscription_urn")

	region, projectID, topicName, subID, ok := parseSubscriptionURN(rawURN)
	if !ok {
		return errSubscriptionURNInvalid
	}
	info.SetResource(rawURN, topicName)
	if region != info.Region {
		return errSubscriptionNotFound
	}

	t := Tenant{Region: region, ProjectID: projectID}

	s.mu.Lock()
	sub, issuedToken, err := func() (Subscription, string, error) {
		defer s.mu.Unlock()

		sub, err := s.subscriptions(t).Get(ctx, subID)
		if errors.Is(err, store.ErrNotFound) {
			return Subscription{}, "", errSubscriptionNotFound
		}
		if err != nil {
			return Subscription{}, "", err
		}
		if sub.TopicName != topicName {
			return Subscription{}, "", errSubscriptionNotFound
		}

		sub.Status = subStatusCancelled
		sub.UpdatedAt = s.nowMillis()
		var tok string
		if sub.Protocol == "http" || sub.Protocol == "https" {
			tok, err = s.issueConfirmToken(&sub)
			if err != nil {
				return Subscription{}, "", err
			}
		} else {
			sub.TokenHash = ""
			sub.TokenExpiresAt = 0
		}

		if err := s.subscriptions(t).Put(ctx, sub.ID, sub); err != nil {
			return Subscription{}, "", err
		}
		return sub, tok, nil
	}()
	if err != nil {
		return err
	}

	if issuedToken != "" {
		if s.onConfirmToken != nil {
			s.onConfirmToken(rawURN, issuedToken)
		}
		s.sendUnsubscribed(ctx, t, sub, issuedToken)
	}

	return httpx.WriteJSON(w, http.StatusOK, linkMessageResponse{
		Message: "You have successfully canceled your subscription.",
	})
}
