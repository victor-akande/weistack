package iam

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/victor-akande/weistack/internal/core/agents"
	"github.com/victor-akande/weistack/internal/core/identity"
	"github.com/victor-akande/weistack/internal/core/store"
)

// Agents (#156). `weistack agent create` makes an AI agent's identity
// through the IAM API, signed with the administrator's keys: an IAM 5.0
// agency weistack-agent-NAME holding the agent's rights, and a user of
// the same name whose only right is to assume it. It then registers the
// agent here, so that WeiStack can stop it:
//
//   - Suspending an agent (by hand, or when the breaker trips on too many
//     denials) refuses every session of its agency at once, and any new
//     one, until it is resumed. Huawei has no such switch: it is a
//     WeiStack difference, for agent sessions only.
//   - Revoking an agent deletes its user, and with it the bootstrap key,
//     so no new session can start. Sessions already issued run until
//     they expire, as temporary credentials do on Huawei Cloud; WeiStack
//     ends a session whose agency is gone, so the agency is retired (with
//     the policies made for the agent) only once the last session it can
//     have issued has expired. Revoking "now" retires it at once.
//
// Agents belong to the primary account, whose administrator makes them.

const kindAgent = "iam.agent"

// Agent is an agent as WeiStack keeps it.
type Agent = agents.Record

func (s *Service) agentRecords() store.Collection[Agent] {
	return store.Of[Agent](s.store, global(kindAgent))
}

// primary is ctx in the primary account.
func (s *Service) primary(ctx context.Context) context.Context {
	return withAccount(ctx, s.dir.Account())
}

// RegisterAgent records an agent whose user and agency exist.
func (s *Service) RegisterAgent(ctx context.Context, a Agent) (Agent, error) {
	ctx = s.primary(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !validAgentName(a.Name) || a.TTLSeconds <= 0 {
		return Agent{}, fmt.Errorf("%w: a name of 1 to %d letters, digits, - or _, and a ttl", agents.ErrInvalid, maxAgentName)
	}
	u, err := s.users(ctx).Get(ctx, a.UserID)
	if err != nil || u.Name != agents.IdentityName(a.Name) {
		return Agent{}, fmt.Errorf("%w: user %q is not %s", agents.ErrInvalid, a.UserID, agents.IdentityName(a.Name))
	}
	ag, err := s.agencies(ctx).Get(ctx, a.AgencyID)
	if err != nil || ag.Name != agents.IdentityName(a.Name) || ag.Classic {
		return Agent{}, fmt.Errorf("%w: agency %q is not the trust agency %s", agents.ErrInvalid, a.AgencyID, agents.IdentityName(a.Name))
	}
	for _, id := range a.PolicyIDs {
		if _, err := s.policies(ctx).Get(ctx, id); err != nil {
			return Agent{}, fmt.Errorf("%w: no custom policy %q", agents.ErrInvalid, id)
		}
	}
	a.CreatedAt = s.now().UTC()
	a.Suspended, a.SuspendedAt, a.SuspendedBy, a.Cause, a.RevokedAt, a.RetireAt = false, nil, "", "", nil, nil
	if err := s.agentRecords().Create(ctx, a.Name, a); err != nil {
		if errors.Is(err, store.ErrExists) {
			return Agent{}, agents.ErrExists
		}
		return Agent{}, err
	}
	return a, nil
}

// maxAgentName keeps agents.Prefix+name within an agency name's 64.
const maxAgentName = 64 - len(agents.Prefix)

func validAgentName(name string) bool {
	if name == "" || len(name) > maxAgentName {
		return false
	}
	return strings.IndexFunc(name, func(c rune) bool {
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		return !letter && (c < '0' || c > '9') && c != '-' && c != '_'
	}) < 0
}

// ListAgents returns the agents, by name.
func (s *Service) ListAgents(ctx context.Context) ([]Agent, error) {
	all, err := s.agentRecords().List(s.primary(ctx), nil)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(all, func(a, b Agent) int { return strings.Compare(a.Name, b.Name) })
	return all, nil
}

// GetAgent returns one agent.
func (s *Service) GetAgent(ctx context.Context, name string) (Agent, error) {
	a, err := s.agentRecords().Get(s.primary(ctx), name)
	if errors.Is(err, store.ErrNotFound) {
		return Agent{}, agents.ErrNotFound
	}
	return a, err
}

// SuspendAgent opens the agent's breaker: by is "administrator" or
// "breaker". Suspending a suspended agent changes nothing and reports
// false.
func (s *Service) SuspendAgent(ctx context.Context, name, by, cause string) (Agent, bool, error) {
	changed := false
	a, err := s.agentRecords().Update(s.primary(ctx), name, func(a *Agent) error {
		if a.Suspended {
			return nil
		}
		now := s.now().UTC()
		a.Suspended, a.SuspendedAt, a.SuspendedBy, a.Cause = true, &now, by, cause
		changed = true
		return nil
	})
	if errors.Is(err, store.ErrNotFound) {
		return Agent{}, false, agents.ErrNotFound
	}
	return a, changed, err
}

// ResumeAgent closes the agent's breaker. A revoked agent cannot resume.
func (s *Service) ResumeAgent(ctx context.Context, name string) (Agent, bool, error) {
	changed := false
	a, err := s.agentRecords().Update(s.primary(ctx), name, func(a *Agent) error {
		if a.RevokedAt != nil {
			return agents.ErrRevoked
		}
		if !a.Suspended {
			return nil
		}
		a.Suspended, a.SuspendedAt, a.SuspendedBy, a.Cause = false, nil, "", ""
		changed = true
		return nil
	})
	if errors.Is(err, store.ErrNotFound) {
		return Agent{}, false, agents.ErrNotFound
	}
	s.breaker.forget(name)
	return a, changed, err
}

// RevokeAgent deletes the agent's user and its keys. Its sessions run
// until they expire, and its agency is retired then; with now, the agency
// is retired at once, which ends them. It returns the agent as recorded.
func (s *Service) RevokeAgent(ctx context.Context, name string, now bool) (Agent, error) {
	ctx = s.primary(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	a, err := s.agentRecords().Get(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return Agent{}, agents.ErrNotFound
	}
	if err != nil {
		return Agent{}, err
	}
	at := s.now().UTC()
	if a.RevokedAt == nil {
		if err := s.deleteUser(ctx, a.UserID); err != nil && !errors.Is(err, store.ErrNotFound) {
			return Agent{}, err
		}
		s.perms.changed()
		retire := at
		if ag, err := s.agencies(ctx).Get(ctx, a.AgencyID); err == nil {
			retire = at.Add(time.Duration(ag.MaxSession) * time.Second)
		}
		a.RevokedAt, a.RetireAt = &at, &retire
	}
	if now {
		a.RetireAt = &at
	}
	if err := s.agentRecords().Put(ctx, name, a); err != nil {
		return Agent{}, err
	}
	if now {
		if err := s.retireAgent(ctx, a); err != nil {
			return Agent{}, err
		}
	}
	return a, nil
}

// RetireAgents retires the revoked agents whose sessions have all
// expired, and returns them.
func (s *Service) RetireAgents(ctx context.Context) ([]Agent, error) {
	ctx = s.primary(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	due, err := s.agentRecords().List(ctx, func(a Agent) bool { return a.RetireAt != nil && !now.Before(*a.RetireAt) })
	if err != nil {
		return nil, err
	}
	for _, a := range due {
		if err := s.retireAgent(ctx, a); err != nil {
			return nil, err
		}
	}
	return due, nil
}

// retireAgent deletes a revoked agent's agency, the policies made for it
// and its record. The caller holds s.mu.
func (s *Service) retireAgent(ctx context.Context, a Agent) error {
	if err := s.deleteAgency(ctx, a.AgencyID); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	for _, id := range a.PolicyIDs {
		if err := s.detachAll(ctx, func(at policyAttachment) bool { return at.PolicyID == id }); err != nil {
			return err
		}
		if err := s.policies(ctx).Delete(ctx, id); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
	}
	s.perms.changed()
	s.breaker.forget(a.Name)
	if err := s.agentRecords().Delete(ctx, a.Name); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	return nil
}

// agentOf returns the agent whose agency a session of p assumed, if it
// is one.
func (s *Service) agentOf(ctx context.Context, accountID, agencyName string) (Agent, bool) {
	if !s.dir.Primary(identity.Account{ID: accountID}) || !strings.HasPrefix(agencyName, agents.Prefix) {
		return Agent{}, false
	}
	a, err := s.agentRecords().Get(s.primary(ctx), strings.TrimPrefix(agencyName, agents.Prefix))
	if err != nil {
		return Agent{}, false
	}
	return a, true
}

// AgentSuspended reports whether agencyName, in accountID, is a suspended
// agent's: its sessions are refused, and no new one starts.
func (s *Service) AgentSuspended(ctx context.Context, accountID, agencyName string) bool {
	a, ok := s.agentOf(ctx, accountID, agencyName)
	return ok && a.Suspended
}

// AgentDenied counts a denial of a session of agencyName. It returns the
// agent's name when that denial trips the breaker, which the caller then
// suspends and records.
func (s *Service) AgentDenied(ctx context.Context, accountID, agencyName string) (string, bool) {
	if s.breaker.limit <= 0 {
		return "", false
	}
	a, ok := s.agentOf(ctx, accountID, agencyName)
	if !ok || a.Suspended {
		return "", false
	}
	return a.Name, s.breaker.deny(a.Name, s.now())
}

// TripCause describes a trip of the breaker.
func (s *Service) TripCause() string {
	return fmt.Sprintf("%d denials within %s", s.breaker.limit, s.breaker.window)
}

// breaker counts each agent's denials in a sliding window.
type breaker struct {
	limit  int
	window time.Duration

	mu     sync.Mutex
	denied map[string][]time.Time
}

func (b *breaker) deny(name string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.denied == nil {
		b.denied = map[string][]time.Time{}
	}
	cut := now.Add(-b.window)
	times := slices.DeleteFunc(b.denied[name], func(t time.Time) bool { return !t.After(cut) })
	times = append(times, now)
	if len(times) >= b.limit {
		delete(b.denied, name)
		return true
	}
	b.denied[name] = times
	return false
}

func (b *breaker) forget(name string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.denied, name)
}

func (b *breaker) clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.denied = nil
}
