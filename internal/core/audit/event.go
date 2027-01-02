// Package audit keeps WeiStack's audit log: one append-only, hash-chained
// record of every request and system change, kept in the data directory.
// CTS, `weistack audit` and GET /_weistack/audit are views of it.
//
// The types in this file are the log's record format. Once released,
// fields may be added but never renamed or removed: data written by any
// release must open in every later one.
package audit

import (
	"context"
	"time"
)

// Event kinds.
const (
	KindAPI    = "api"    // a request to an emulated service
	KindAdmin  = "admin"  // a request to /_weistack
	KindSystem = "system" // a change WeiStack made on its own (lifecycle, recovery, pruning)
)

// Actor types.
const (
	ActorUser          = "User"
	ActorAssumedAgency = "AssumedAgency"
	ActorRoot          = "Root"
	ActorAdministrator = "Administrator"
	ActorAnonymous     = "Anonymous"
)

// Decision outcomes.
const (
	OutcomeAllowed    = "allowed"
	OutcomeDenied     = "denied"      // an IAM or authentication decision said no
	OutcomeRefused    = "refused"     // something other than IAM said no: quota, data budget, fault, rate, host or endpoint guard
	OutcomeNotChecked = "not_checked" // no gate: -iam=accept, or a public route
)

// Decision sources, for Decision.By.
const (
	ByAdministrator    = "administrator"
	ByAllPermissions   = "all_permissions"
	ByPolicy           = "policy"
	ByGrant            = "grant"
	ByPublic           = "public"
	BySelf             = "self"
	BySessionPolicy    = "session_policy"
	ByForeignProject   = "foreign_project"
	ByRefusal          = "refused" // authz.Refuse: a trust policy or similar
	ByAuthentication   = "authentication"
	ByHostGuard        = "host_guard"     // the Host-header guard, and admin operations over -lan
	ByEndpointGuard    = "endpoint_guard" // an outbound endpoint WeiStack will not send to (SMN)
	ByQuota            = "quota"
	ByDataBudget       = "data_budget"
	ByFault            = "fault"
	ByRate             = "rate"              // an AI agent over -agent-rate
	ByApproval         = "approval"          // a person must approve the call, or refused it
	ByAuditUnavailable = "audit_unavailable" // the audit log cannot be written, so a change is refused
	ByUnchecked        = "unchecked"         // the operation did not check its permission, a bug in WeiStack
)

// Ratings, as CTS's trace_rating.
const (
	RatingNormal   = "normal"   // 1xx-3xx
	RatingWarning  = "warning"  // 4xx
	RatingIncident = "incident" // 5xx
)

// Event is one record of the log.
type Event struct {
	Seq      uint64    `json:"seq"`
	Time     time.Time `json:"time"`     // when the request arrived, or the system change happened
	Recorded time.Time `json:"recorded"` // when the writer took it
	Kind     string    `json:"kind"`

	Region    string `json:"region,omitempty"`
	ProjectID string `json:"project_id,omitempty"`
	AccountID string `json:"account_id,omitempty"`

	Actor    Actor    `json:"actor"`
	Op       Op       `json:"op"`
	Result   Result   `json:"result"`
	Decision Decision `json:"decision"`
	Links    Links    `json:"links"`
	// Agent is what an AI agent's MCP client says about the call (#159),
	// absent for every other request. Added in v0.6: optional, so older
	// events encode, hash and verify as they were written.
	Agent *AgentContext `json:"agent,omitempty"`
	// Approval is set on the approval.* system events. Added in v0.8.
	Approval *ApprovalInfo `json:"approval,omitempty"`

	// Request and Response are the JSON bodies with every secret replaced
	// by HiddenValue, or "" when not kept. Never a raw body, query or
	// header. A Request that was read but not kept is a JSON string that
	// says why.
	Request  string `json:"request,omitempty"`
	Response string `json:"response,omitempty"`

	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
}

// HiddenValue replaces a secret in Request and Response. It is Huawei's
// own marker in CTS traces.
const HiddenValue = "HIDDEN_DUE_TO_SECURITY_REASONS"

// Actor is who acted.
type Actor struct {
	Type         string `json:"type,omitempty"`
	UserID       string `json:"user_id,omitempty"`
	UserName     string `json:"user_name,omitempty"`
	AccountName  string `json:"account_name,omitempty"`
	PrincipalURN string `json:"principal_urn,omitempty"`
	PrincipalID  string `json:"principal_id,omitempty"`
	AgencyName   string `json:"agency_name,omitempty"`
	SessionName  string `json:"session_name,omitempty"`
	AccessKeyID  string `json:"access_key_id,omitempty"`
	Temporary    bool   `json:"temporary,omitempty"`
	// Verified is true when WeiStack checked the signature or token. In
	// -iam=accept the identity is only claimed.
	Verified       bool      `json:"verified"`
	SourceIP       string    `json:"source_ip,omitempty"`
	UserAgent      string    `json:"user_agent,omitempty"`
	SessionCreated time.Time `json:"session_created,omitzero"`
	MFA            bool      `json:"mfa,omitempty"`
}

// Op is what was done.
type Op struct {
	Service      string   `json:"service,omitempty"`   // CTS service_type, such as "VPC"
	Operation    string   `json:"operation,omitempty"` // SDK operation, such as "CreateVpc"
	TraceName    string   `json:"trace_name,omitempty"`
	ResourceType string   `json:"resource_type,omitempty"`
	ResourceID   string   `json:"resource_id,omitempty"`
	ResourceName string   `json:"resource_name,omitempty"`
	Actions      []string `json:"actions,omitempty"` // IAM actions checked, in order
	ReadOnly     bool     `json:"read_only,omitempty"`
	Derived      bool     `json:"derived,omitempty"` // the trace name is not Huawei's
	Method       string   `json:"method,omitempty"`
	Path         string   `json:"path,omitempty"`  // never the query
	Route        string   `json:"route,omitempty"` // the route pattern, such as /v1/{project_id}/vpcs
}

// Result is how it ended.
type Result struct {
	Status    int    `json:"status,omitempty"`
	Code      string `json:"code,omitempty"` // the error code, "" on success
	Rating    string `json:"rating,omitempty"`
	Bytes     int64  `json:"bytes,omitempty"`
	Aborted   bool   `json:"aborted,omitempty"` // the client went away first
	LatencyMS int64  `json:"latency_ms"`
}

// Decision is why it was allowed or refused.
type Decision struct {
	Outcome   string `json:"outcome,omitempty"`
	By        string `json:"by,omitempty"`
	Policy    string `json:"policy,omitempty"`
	Statement string `json:"statement,omitempty"`
	Detail    string `json:"detail,omitempty"` // quota key, fault rule ID, refusal reason
	// Approval is the approval a person gave for the call, or that it
	// waits for. Added in v0.8.
	Approval string `json:"approval,omitempty"`
}

// Links tie the event to others.
type Links struct {
	RequestID    string `json:"request_id,omitempty"`
	TraceID      string `json:"trace_id,omitempty"`
	SpanID       string `json:"span_id,omitempty"`
	ParentSpanID string `json:"parent_span_id,omitempty"`
	JobID        string `json:"job_id,omitempty"`
	// Origin is the request ID a system event follows from.
	Origin string `json:"origin,omitempty"`
}

// AgentContext is what `weistack mcp` sends with each call: claims by
// the client, like the user agent. The identity is the verified Actor.
type AgentContext struct {
	// MCPCall is the JSON-RPC ID of the tool call that made the request.
	MCPCall string `json:"mcp_call,omitempty"`
	// Reason is why the agent says it made the call, with anything that
	// looks like a secret hidden (HideSecrets).
	Reason string `json:"reason,omitempty"`
	// Client is the MCP client's name and version, "name/version".
	Client string `json:"client,omitempty"`
}

// ApprovalInfo is an approval as its events record it.
type ApprovalInfo struct {
	ID      string   `json:"id"`
	State   string   `json:"state"`
	Digest  string   `json:"digest"`
	Rules   []string `json:"rules,omitempty"`
	Service string   `json:"service,omitempty"`
	Method  string   `json:"method,omitempty"`
	Path    string   `json:"path,omitempty"` // never the query
	// Targets are every resource shown to the person, dependents too.
	Targets []ApprovalTarget `json:"targets,omitempty"`
	// Asker sent the request that waits. RootKeyID is the permanent
	// access key its credentials came from, or "password"; RootUserID is
	// the user it belongs to.
	Asker        string `json:"asker,omitempty"`
	AskerSession string `json:"asker_session,omitempty"`
	AskerKeyID   string `json:"asker_key_id,omitempty"`
	RootKeyID    string `json:"root_key_id,omitempty"`
	RootUserID   string `json:"root_user_id,omitempty"`
	How          string `json:"how,omitempty"`  // answered: "administrator" or "passkey"
	Tier         string `json:"tier,omitempty"` // "high", or none
	// Passkey is the name of the passkey that answered, PasskeyLabel what
	// its owner called it, and PasskeyUser their user on this machine.
	Passkey      string `json:"passkey,omitempty"`
	PasskeyLabel string `json:"passkey_label,omitempty"`
	PasskeyUser  string `json:"passkey_user,omitempty"`
	// PasskeyAttachment is "platform" for a passkey on the device that the
	// browser ran on, and "cross-platform" for one on another device, such
	// as a phone. The browser said so; nothing proves it.
	PasskeyAttachment string `json:"passkey_attachment,omitempty"`
	Reason            string `json:"reason,omitempty"` // invalidated: why
}

// ApprovalTarget is one resource of an ApprovalInfo.
type ApprovalTarget struct {
	Action string `json:"action"`
	URN    string `json:"urn,omitempty"`
	ID     string `json:"id,omitempty"`
	Name   string `json:"name,omitempty"`
	// For and Of are set on what goes with a target: its action and URN.
	For    string `json:"for,omitempty"`
	Of     string `json:"of,omitempty"`
	Effect string `json:"effect,omitempty"`
	// Rules are the rules that name it.
	Rules []string `json:"rules,omitempty"`
}

// Sink takes events. Record may block while the log's buffer is full,
// and returns an error only when the event could not be queued (the log
// is closed or failing). With strict sync it returns once the event is on
// disk. It must be safe for concurrent use.
type Sink interface {
	Record(ctx context.Context, e Event) error
	// Failed reports whether the sink has stopped recording, so the
	// server can fail closed rather than serve changes it cannot account
	// for. A sink that cannot fail (Discard) always returns false.
	Failed() bool
}

// Discard is a Sink that keeps nothing, for tests that don't look at the log.
var Discard Sink = discard{}

type discard struct{}

func (discard) Record(context.Context, Event) error { return nil }
func (discard) Failed() bool                        { return false }

// RatingFor returns the rating of an HTTP status.
func RatingFor(status int) string {
	switch {
	case status >= 500:
		return RatingIncident
	case status >= 400:
		return RatingWarning
	default:
		return RatingNormal
	}
}
