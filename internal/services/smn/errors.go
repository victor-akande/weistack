package smn

import (
	"net/http"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
)

// SMN renders errors in StyleRequestIDCodeMessage:
// {"request_id", "code", "message"}.
func smnErr(status int, code, msg string) *apierr.Error {
	return apierr.New(status, code, "%s", msg)
}

var (
	errTopicNameInvalid       = smnErr(http.StatusBadRequest, "SMN.0002", "Parameter: Name is invalid.")
	errDisplayNameInvalid     = smnErr(http.StatusBadRequest, "SMN.0003", "Parameter: DisplayName is invalid.")
	errTopicURNInvalid        = smnErr(http.StatusBadRequest, "SMN.0005", "Parameter: TopicUrn is invalid.")
	errProtocolInvalid        = smnErr(http.StatusBadRequest, "SMN.0011", "Parameter: Protocol is invalid.")
	errOffsetLimitInvalid     = smnErr(http.StatusBadRequest, "SMN.0015", "Parameter: Offset or limit is invalid.")
	errTemplateContentInvalid = smnErr(http.StatusBadRequest, "SMN.0024", "Parameter: content is invalid.")
	errTemplateExists         = smnErr(http.StatusBadRequest, "SMN.0025", "Template already exists.")
	errTemplateIDInvalid      = smnErr(http.StatusBadRequest, "SMN.0031", "Parameter: template_id is invalid.")
	errTemplateNameInvalid    = smnErr(http.StatusBadRequest, "SMN.0032", "Parameter: message_template_name is invalid.")
	errTagInvalid             = smnErr(http.StatusBadRequest, "SMN.0038", "Parameter: tag is invalid.")
	errTemplateQuotaExceeded  = smnErr(http.StatusBadRequest, "SMN.0044", "Exceeded template limit.")
	errAttributeNameInvalid   = smnErr(http.StatusBadRequest, "SMN.0046", "Parameter: Attribute name is invalid.")
	errAccessPolicyInvalid    = smnErr(http.StatusBadRequest, "SMN.0048", "Parameter: Access policy is invalid.")

	errTopicQuotaExceeded    = smnErr(http.StatusForbidden, "SMN.0004", "Exceeded topic limit.")
	errAttributeValueTooLong = smnErr(http.StatusForbidden, "SMN.0047", "Parameter: Value exceeds the maximum length.")
	errTooManyTags           = smnErr(http.StatusForbidden, "SMN.0075", "Parameter: tags are too many.")

	errTopicNotFound    = smnErr(http.StatusNotFound, "SMN.0006", "Topic not found.")
	errTemplateNotFound = smnErr(http.StatusNotFound, "SMN.0027", "Template not found.")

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
