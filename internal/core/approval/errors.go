package approval

import (
	"fmt"
	"net/http"

	"github.com/victor-akande/weistack/internal/core/apierr"
)

// The codes of a call that needs approval. They are WeiStack's own:
// Huawei Cloud has no such state.
const (
	CodeNeeded      = "WeiStack.0901"
	CodeWaiting     = "WeiStack.0902"
	CodeDenied      = "WeiStack.0903"
	CodeUnavailable = "WeiStack.0904"
	CodeTooMany     = "WeiStack.0905"
)

// Why a request cannot be approved: the closed list a client sees.
const (
	ReasonOff         = "approvals are off on this server (-approvals=deny)"
	ReasonUnavailable = "approvals are not available on this server now"
	ReasonTooLarge    = "the request is too large to show"
	ReasonUnreadable  = "the request cannot be shown"
	ReasonUnclear     = "WeiStack cannot tell exactly which resource it acts on"
	ReasonMissing     = "it names a resource that does not exist"
	ReasonPresigned   = "it is a pre-signed URL"
	ReasonHigh        = "it is a high-risk request, which only a passkey can approve"
)

// ReasonTargets is the Reason of a request with more targets than limit.
func ReasonTargets(limit int) string {
	return fmt.Sprintf("it acts on more than %d resources; send smaller batches", limit)
}

// The hints repeat what to do, in the X-WeiStack-Hint header.
const (
	hintNeeded = "a person must approve this call: tell them the ID, then send exactly the same request again; do not change it"
	hintDenied = "do not send this request again; ask the person what they want instead"
	hintNever  = "this call cannot be approved here: ask the administrator"
	hintMany   = "wait until a person has answered your earlier requests"
	hintFull   = "wait until a person has answered some of the waiting requests"
)

func errNeeded(id string, how Command) error {
	return apierr.New(http.StatusForbidden, CodeNeeded,
		"This request needs a person's approval. It is waiting as %s: %s. Send the same request again once it is approved.",
		id, how.said(id)).WithHint(hintNeeded)
}

func errWaiting(id string, how Command) error {
	return apierr.New(http.StatusForbidden, CodeWaiting,
		"Approval %s is still waiting for a person: %s. Send the same request again once it is approved.", id, how.said(id)).WithHint(hintNeeded)
}

func errDenied(id string) error {
	return apierr.New(http.StatusForbidden, CodeDenied,
		"A person denied this request (%s). Do not send it again; ask them what they want instead.", id).WithHint(hintDenied)
}

func errUnavailable(reason string) error {
	return apierr.New(http.StatusForbidden, CodeUnavailable,
		"This request needs a person's approval, and it cannot be given here: %s.", reason).WithHint(hintNever)
}

func errTooMany(limit int) error {
	return apierr.New(http.StatusForbidden, CodeTooMany,
		"Too many of your requests are waiting for approval (%d). Wait for a person to answer them.", limit).WithHint(hintMany)
}

// errFull is the limit for everybody. It says nothing of the others.
func errFull() error {
	return apierr.New(http.StatusForbidden, CodeTooMany,
		"Too many requests are waiting for approval on this server. Wait for a person to answer some of them.").WithHint(hintFull)
}
