// Package agents holds what the IAM service and the admin API share
// about AI agents' identities (#156): the record, its name rule and the
// errors. IAM keeps the records (internal/services/iam/agents.go).
package agents

import (
	"errors"
	"time"
)

// Prefix starts the names of an agent's user and agency.
const Prefix = "weistack-agent-"

// Record is an agent as WeiStack keeps it.
type Record struct {
	Name       string    `json:"name"`
	UserID     string    `json:"user_id"`
	AgencyID   string    `json:"agency_id"`
	Policy     string    `json:"policy"`
	PolicyIDs  []string  `json:"policy_ids,omitempty"` // custom policies made for it, deleted with it
	TTLSeconds int       `json:"ttl_seconds"`
	CreatedAt  time.Time `json:"created_at"`

	Suspended   bool       `json:"suspended,omitempty"`
	SuspendedAt *time.Time `json:"suspended_at,omitempty"`
	// SuspendedBy is "administrator" or "breaker".
	SuspendedBy string `json:"suspended_by,omitempty"`
	Cause       string `json:"cause,omitempty"`

	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	// RetireAt is when the agency goes: the end of the longest session
	// it can have issued before the revocation.
	RetireAt *time.Time `json:"retire_at,omitempty"`
}

// IdentityName is the name of agent name's user and agency.
func IdentityName(name string) string { return Prefix + name }

// Errors of the agent registry, for the admin API to map.
var (
	ErrNotFound = errors.New("no such agent")
	ErrExists   = errors.New("the agent already exists")
	ErrInvalid  = errors.New("invalid agent")
	ErrRevoked  = errors.New("the agent is revoked")
)
