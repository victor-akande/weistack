package smn

import (
	"encoding/json"
	"net/http"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
	"github.com/victor-akande/weistack/internal/core/reqctx"
)

// SMN renders errors in StyleRequestIDCodeMessage:
// {"request_id", "code", "message"}.
func smnErr(status int, code, msg string) *apierr.Error {
	return apierr.New(status, code, "%s", msg)
}

var (
	errTopicNameInvalid        = smnErr(http.StatusBadRequest, "SMN.0002", "Parameter: Name is invalid.")
	errDisplayNameInvalid      = smnErr(http.StatusBadRequest, "SMN.0003", "Parameter: DisplayName is invalid.")
	errTopicURNInvalid         = smnErr(http.StatusBadRequest, "SMN.0005", "Parameter: TopicUrn is invalid.")
	errProtocolInvalid         = smnErr(http.StatusBadRequest, "SMN.0011", "Parameter: Protocol is invalid.")
	errEndpointInvalid         = smnErr(http.StatusBadRequest, "SMN.0012", "Parameter: Endpoint is invalid.")
	errSubscriptionURNInvalid  = smnErr(http.StatusBadRequest, "SMN.0014", "Parameter: SubscriptionUrn is invalid.")
	errOffsetLimitInvalid      = smnErr(http.StatusBadRequest, "SMN.0015", "Parameter: Offset or limit is invalid.")
	errRemarkInvalid           = smnErr(http.StatusBadRequest, "SMN.0017", "Parameter: Remark is invalid.")
	errRemarkTooLong           = smnErr(http.StatusBadRequest, "SMN.0082", "The length of the remark parameter value has reached the maximum allowed.")
	errMessageStructureInvalid = smnErr(http.StatusBadRequest, "SMN.0021", "MessageStructure is invalid.")
	errTemplateContentInvalid  = smnErr(http.StatusBadRequest, "SMN.0024", "Parameter: content is invalid.")
	errTemplateExists          = smnErr(http.StatusBadRequest, "SMN.0025", "Template already exists.")
	errTemplateIDInvalid       = smnErr(http.StatusBadRequest, "SMN.0031", "Parameter: template_id is invalid.")
	errTemplateNameInvalid     = smnErr(http.StatusBadRequest, "SMN.0032", "Parameter: message_template_name is invalid.")
	errPublishTemplateName     = smnErr(http.StatusBadRequest, "SMN.0042", "Parameter: Message_template_name is invalid.")
	errTagInvalid              = smnErr(http.StatusBadRequest, "SMN.0038", "Parameter: tag is invalid.")
	errSubscriptionInvalid     = smnErr(http.StatusBadRequest, "SMN.0043", "Parameter: subscription is invalid.")
	errTemplateQuotaExceeded   = smnErr(http.StatusBadRequest, "SMN.0044", "Exceeded template limit.")
	errAttributeNameInvalid    = smnErr(http.StatusBadRequest, "SMN.0046", "Parameter: Attribute name is invalid.")
	errAccessPolicyInvalid     = smnErr(http.StatusBadRequest, "SMN.0048", "Parameter: Access policy is invalid.")

	errTopicQuotaExceeded        = smnErr(http.StatusForbidden, "SMN.0004", "Exceeded topic limit.")
	errSubscriptionQuotaExceeded = smnErr(http.StatusForbidden, "SMN.0007", "Exceeded subscription limit.")
	errSubjectInvalid            = smnErr(http.StatusForbidden, "SMN.0008", "Parameter: Subject is invalid.")
	errMessageInvalid            = smnErr(http.StatusForbidden, "SMN.0009", "Parameter: Message is invalid.")
	errTokenInvalid              = smnErr(http.StatusForbidden, "SMN.0022", "Parameter: token is invalid.")
	errAttributeValueTooLong     = smnErr(http.StatusForbidden, "SMN.0047", "Parameter: Value exceeds the maximum length.")
	errEndpointRefused           = smnErr(http.StatusForbidden, "SMN.0069", "Not authorized to subscribe internal endpoints.")
	errTooManyTags               = smnErr(http.StatusForbidden, "SMN.0075", "Parameter: tags are too many.")

	errTopicNotFound        = smnErr(http.StatusNotFound, "SMN.0006", "Topic not found.")
	errSubscriptionNotFound = smnErr(http.StatusNotFound, "SMN.0013", "Subscription resource not found.")
	errTemplateNotFound     = smnErr(http.StatusNotFound, "SMN.0027", "Template not found.")

	errQueueFull = smnErr(http.StatusTooManyRequests, "SMN.00359", "Topic publishing exceeds the flow control limit, please try again later.")

	errInternal = smnErr(http.StatusInternalServerError, "SMN.0018", "Service internal error.")
)

func errBadRequest(msg string) *apierr.Error {
	return apierr.New(http.StatusBadRequest, "WeiStack.0400", "%s", msg)
}

func errNotFound(msg string) *apierr.Error {
	return apierr.New(http.StatusNotFound, "WeiStack.0404", "%s", msg)
}

// denied is SMN's documented permission error.
func denied(d *authz.Denial) *apierr.Error {
	return smnErr(http.StatusForbidden, "SMN.0001", "No permission to request resources.").WithAuthorizationMessage(d.Encoded)
}

// writeLinkError writes the link routes' error envelope {"message": "..."}
// while still recording the SMN error code on the request's audit event.
func writeLinkError(w http.ResponseWriter, r *http.Request, status int, code, msg string) {
	reqctx.From(r.Context()).SetError(status, code)
	body, err := json.Marshal(struct {
		Message string `json:"message"`
	}{Message: msg})
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}
