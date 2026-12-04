package smn

import "context"

func (s *Service) sendConfirmation(_ context.Context, _ Tenant, _ Subscription, _ string) {}

func (s *Service) sendUnsubscribed(_ context.Context, _ Tenant, _ Subscription, _ string) {}
