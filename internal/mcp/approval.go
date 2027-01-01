package mcp

import (
	"encoding/json"
	"encoding/xml"
	"net/http"
	"regexp"
	"strings"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/approval"
)

// Approval describes a call that WeiStack held back or refused under
// approval rules (403 WeiStack.0901 to WeiStack.0905).
type Approval struct {
	ID      string `json:"id,omitempty"`
	State   string `json:"state"`
	Command string `json:"command,omitempty"`
	// Page is where a person approves it with a passkey, in place of Command.
	Page string `json:"page,omitempty"`
}

// approvalNeededHint tells the agent what to do when a call waits for a
// person. It is fixed text, never taken from the response body, so text
// that a request can influence stays data. The command does come from
// there, but only in one of the forms that WeiStack gives it.
const approvalNeededHint = "A person must approve this call. Tell them the command, which is for where WeiStack runs, wait, then make exactly the same call again. You cannot approve it yourself."

// approvalPageHint is for a call that only a passkey approves.
const approvalPageHint = "A person must approve this call with their passkey. Tell them the page, which they open in a browser on the machine where WeiStack runs, wait, then make exactly the same call again. You cannot approve it yourself."

// approvalImageHint is added when the command is the image's own.
const approvalImageHint = " The command runs inside WeiStack's container."

// approvalNoCommandHint is for an answer without an ID or a command to
// pass on.
const approvalNoCommandHint = `A person must approve this call. Ask them to run "weistack approvals status" where WeiStack runs, which lists what waits (with the service: under sudo, by the full path of weistack, and with -service), then make exactly the same call again. You cannot approve it yourself.`

// approvalIDRE matches a whole approval ID so surrounding punctuation is
// ignored and longer strings are not truncated into an ID.
var approvalIDRE = regexp.MustCompile(`(?:^|[^a-zA-Z0-9_-])(ap-[a-z2-9]{16})(?:$|[^a-zA-Z0-9_-])`)

// parseApproval recognises WeiStack's 403 approval refusals in any of
// apierr's envelopes and returns the structured approval block and hint.
// endpoint is the URL that answered.
func parseApproval(endpoint string, status int, header http.Header, body []byte) (*Approval, string) {
	if status != http.StatusForbidden {
		return nil, ""
	}
	code, msg := extractError(body)
	var state string
	switch code {
	case approval.CodeNeeded:
		state = "needed"
	case approval.CodeWaiting:
		state = "waiting"
	case approval.CodeDenied:
		state = "denied"
	case approval.CodeUnavailable:
		state = "unavailable"
	case approval.CodeTooMany:
		state = "too_many"
	default:
		return nil, ""
	}
	ap := &Approval{State: state}
	if state == "needed" || state == "waiting" || state == "denied" {
		if m := approvalIDRE.FindStringSubmatch(msg); len(m) == 2 {
			ap.ID = m[1]
		}
	}
	if state == "needed" || state == "waiting" {
		var ownKeys bool
		if ap.ID != "" {
			ap.Command, ownKeys = approval.CommandIn(msg, ap.ID, endpoint)
		}
		if ap.ID != "" {
			ap.Page = approval.PageIn(msg, ap.ID)
		}
		if ap.Page != "" {
			return ap, approvalPageHint
		}
		if ap.Command == "" {
			return ap, approvalNoCommandHint
		}
		hint := approvalNeededHint
		if strings.HasPrefix(ap.Command, approval.ImageProgram+" ") {
			hint += approvalImageHint
		}
		if ownKeys {
			hint += " Tell them also: " + approval.KeysNote + "."
		}
		return ap, hint
	}
	return ap, strings.TrimSpace(header.Get(apierr.HintHeader))
}

// extractError reads the error code and message from any of apierr's
// JSON or XML envelopes. Only top-level error fields or an "error"
// object are inspected so resource data elsewhere in a body cannot
// pose as an approval error.
func extractError(body []byte) (code, message string) {
	var obj map[string]any
	if json.Unmarshal(body, &obj) == nil {
		if c, m := errorFields(obj); c != "" {
			return c, m
		}
		if nested, ok := obj["error"].(map[string]any); ok {
			if c, m := errorFields(nested); c != "" {
				return c, m
			}
		}
		return "", ""
	}
	var x struct {
		XMLName xml.Name `xml:"Error"`
		Code    string   `xml:"Code"`
		Message string   `xml:"Message"`
	}
	if xml.Unmarshal(body, &x) == nil && x.XMLName.Local == "Error" && x.Code != "" {
		return x.Code, x.Message
	}
	return "", ""
}

func errorFields(m map[string]any) (code, message string) {
	if c, ok := m["error_code"].(string); ok && c != "" {
		msg, _ := m["error_msg"].(string)
		return c, msg
	}
	if c, ok := m["code"].(string); ok && c != "" {
		msg, _ := m["message"].(string)
		return c, msg
	}
	return "", ""
}
