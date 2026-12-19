package rms

import (
	"net/http"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
)

// Config's documented error codes (api-rms ErrorCode), with their
// documented messages. Only these, and WeiStack's own codes, are used.
const (
	codeInvalidType        = "RMS.00010002"
	codeInvalidService     = "RMS.00010003"
	codeInvalidParameter   = "RMS.00010004"
	codeNotFound           = "RMS.00010005"
	codeAccessDenied       = "RMS.00010006"
	codeDomainTooLong      = "RMS.00010007"
	codeDomainIllegal      = "RMS.00010008"
	codeIDTooLong          = "RMS.00010009"
	codeNameTooLong        = "RMS.00010011"
	codeTypeCount          = "RMS.00010013"
	codeTypeTooLong        = "RMS.00010014"
	codeRegionCount        = "RMS.00010016"
	codeRegionTooLong      = "RMS.00010017"
	codeEPCount            = "RMS.00010019"
	codeProjectCount       = "RMS.00010021"
	codeProjectTooLong     = "RMS.00010022"
	codeLimitTooSmall      = "RMS.00010024"
	codeLimitTooLarge      = "RMS.00010025"
	codeOffsetTooLarge     = "RMS.00010027"
	codeTagCount           = "RMS.00010028"
	codeTagKeyTooLong      = "RMS.00010029"
	codeTagValueTooLong    = "RMS.00010031"
	codeMarkerIllegal      = "RMS.00010034"
	codeMarkerLength       = "RMS.00010035"
	codeLanguage           = "RMS.00010053"
	codeTrackerNotEnabled  = "RMS.00010091"
	hintRecorderNotEnabled = "enable the resource recorder first: PUT /v1/resource-manager/domains/{domain_id}/tracker-config"
)

func badRequest(code, msg string) *apierr.Error {
	return apierr.New(http.StatusBadRequest, code, "%s", msg)
}

var (
	errInvalidType      = badRequest(codeInvalidType, "resource type invalid.")
	errInvalidService   = badRequest(codeInvalidService, "service invalid.")
	errInvalidParameter = badRequest(codeInvalidParameter, "invalid parameter.")
	errDomainTooLong    = badRequest(codeDomainTooLong, "The max length of domainId must be less than or equal to 36.")
	errDomainIllegal    = badRequest(codeDomainIllegal, "domainId is illegal.")
	errIDTooLong        = badRequest(codeIDTooLong, "The max length of id must be less than or equal to 512.")
	errNameTooLong      = badRequest(codeNameTooLong, "The max length of name must be less than or equal to 256.")
	errTypeCount        = badRequest(codeTypeCount, "The size of resource type array must be between 1 and 100.")
	errTypeTooLong      = badRequest(codeTypeTooLong, "The max length of resource type must be less than or equal to 40.")
	errRegionCount      = badRequest(codeRegionCount, "The size of region id array must be between 1 and 10.")
	errRegionTooLong    = badRequest(codeRegionTooLong, "The max length of region id must be less than or equal to 36.")
	errEPCount          = badRequest(codeEPCount, "The size of enterprise project array must be between 1 and 10.")
	errProjectCount     = badRequest(codeProjectCount, "The max length of project id array must be between 1 and 10.")
	errProjectTooLong   = badRequest(codeProjectTooLong, "The max length of project id must be less than or equal to 36.")
	errLimitTooSmall    = badRequest(codeLimitTooSmall, "The minimum value of limit must be greater than or equal to 1.")
	errLimitTooLarge    = badRequest(codeLimitTooLarge, "The maximum value of limit must be less than or equal to 200.")
	errOffsetTooLarge   = badRequest(codeOffsetTooLarge, "The maximum value of offset must be less than or equal to 1000.")
	errTagCount         = badRequest(codeTagCount, "The number of tag keys must be between 1 and 5.")
	errTagKeyTooLong    = badRequest(codeTagKeyTooLong, "The length of a tag key must be less than or equal to 128.")
	errTagValueTooLong  = badRequest(codeTagValueTooLong, "The length of a tag value must be less than or equal to 255.")
	errMarkerIllegal    = badRequest(codeMarkerIllegal, "marker is illegal.")
	errMarkerLength     = badRequest(codeMarkerLength, "The length of marker must be between 4 and 400.")
	errLanguage         = badRequest(codeLanguage, "X-Language header is invalid.")
)

// errNotFound is a resource the account does not have.
func errNotFound() *apierr.Error {
	return apierr.New(http.StatusNotFound, codeNotFound, "resource not found.")
}

// errAccessDenied refuses a request for another account's data.
func errAccessDenied() *apierr.Error {
	return apierr.New(http.StatusForbidden, codeAccessDenied, "access denied.")
}

// errNotEnabled is an operation that needs the resource recorder. Huawei
// documents the code as a 400; with no recorder to show or delete,
// WeiStack answers 404 (A7, a WeiStack choice).
func errNotEnabled(status int) *apierr.Error {
	return apierr.New(status, codeTrackerNotEnabled, "The tracker-config is not enabled.").WithHint(hintRecorderNotEnabled)
}

// errTarget refuses a delivery target the account does not have (B1):
// the hint names the target without saying whether it exists elsewhere.
func errTarget(hint string) *apierr.Error {
	return badRequest(codeInvalidType, "resource type invalid.").WithHint(hint)
}

// deny renders an IAM denial as Config's documented 403.
func deny(d *authz.Denial) *apierr.Error {
	return errAccessDenied().WithAuthorizationMessage(d.Encoded)
}
