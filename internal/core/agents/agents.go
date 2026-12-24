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

// PolicyOperator is the Policy of an agent that may do everything but IAM.
const PolicyOperator = "operator"

// IdentityName is the name of agent name's user and agency.
func IdentityName(name string) string { return Prefix + name }

// Errors of the agent registry, for the admin API to map.
var (
	ErrNotFound = errors.New("no such agent")
	ErrExists   = errors.New("the agent already exists")
	ErrInvalid  = errors.New("invalid agent")
	ErrRevoked  = errors.New("the agent is revoked")
)

// File is an agent's file, written by `weistack agent create` (mode
// 0600): what the agent, or `weistack mcp` for it, starts its sessions
// from. AccessKey and SecretKey are the bootstrap key, whose only right
// is to assume the agency.
type File struct {
	Name        string `json:"name"`
	Endpoint    string `json:"endpoint"`
	LANEndpoint string `json:"lan_endpoint,omitempty"`
	Region      string `json:"region"`
	ProjectID   string `json:"project_id"`
	AccountID   string `json:"account_id"`
	AgencyURN   string `json:"agency_urn"`
	AgencyName  string `json:"agency_name"`
	TTLSeconds  int    `json:"ttl_seconds"`
	// Policy is readonly, operator or custom.
	Policy    string `json:"policy,omitempty"`
	AccessKey string `json:"access_key"`
	SecretKey string `json:"secret_key"`
	// CA is the PEM of WeiStack's CA, for the LAN endpoint.
	CA string `json:"ca,omitempty"`
}
