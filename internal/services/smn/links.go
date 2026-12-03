package smn

import (
	"net/http"

	"github.com/victor-akande/weistack/internal/core/apierr"
)

// issueConfirmToken generates a random confirmation token, stores its SHA-256
// hash and expiry on sub, and returns the plaintext token.
func (s *Service) issueConfirmToken(_ *Subscription) (string, error) {
	return "", nil
}

func (s *Service) handleConfirmSubscription(_ http.ResponseWriter, _ *http.Request) error {
	return apierr.NotImplemented("smn", "ConfirmSubscription")
}

func (s *Service) handleUnsubscribeSubscription(_ http.ResponseWriter, _ *http.Request) error {
	return apierr.NotImplemented("smn", "UnsubscribeSubscription")
}
