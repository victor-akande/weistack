package cts

import (
	"errors"
	"net/http"

	"github.com/victor-akande/weistack/internal/core/apierr"
	"github.com/victor-akande/weistack/internal/core/authz"
)

// CTS's documented error codes (API reference, "Error Codes"), in its
// flat envelope {"error_code", "error_msg"}. Huawei documents no codes
// for bad query parameters beyond CTS.0003, so every malformed input is
// CTS.0003.
var (
	errInvalid = apierr.New(http.StatusBadRequest, "CTS.0003", "The message body is empty or invalid.")
	errWrite   = apierr.New(http.StatusInternalServerError, "CTS.0004", "Failed to write data.")
	errRead    = apierr.New(http.StatusInternalServerError, "CTS.0005", "Failed to read data.")

	// Trackers.
	errTrackerLimit       = apierr.New(http.StatusBadRequest, "CTS.0200", "The number of trackers has reached the upper limit.")
	errSystemExists       = apierr.New(http.StatusBadRequest, "CTS.0201", "A management tracker has been created.")
	errTrackerType        = apierr.New(http.StatusBadRequest, "CTS.0202", "The value of the tracker_type parameter is incorrect.")
	errTrackerName        = apierr.New(http.StatusBadRequest, "CTS.0203", "The value of tracker_name parameter is in an incorrect format.")
	errSystemName         = apierr.New(http.StatusBadRequest, "CTS.0204", "The tracker_name parameter of a management tracker can only be set to system.")
	errStatus             = apierr.New(http.StatusBadRequest, "CTS.0205", "The status parameter can only be set to enabled or disabled.")
	errSystemDataBucket   = apierr.New(http.StatusBadRequest, "CTS.0206", "The data_bucket parameter cannot be included in the message body for a management tracker.")
	errDataNamedSystem    = apierr.New(http.StatusBadRequest, "CTS.0207", "The tracker_name parameter in the message body cannot be set to system for a data tracker.")
	errTrackerExists      = apierr.New(http.StatusBadRequest, "CTS.0208", "The tracker already exists.")
	errBucketTracked      = apierr.New(http.StatusBadRequest, "CTS.0209", "A type of operations on an OBS bucket can be tracked by only one tracker.")
	errDataBucketEmpty    = apierr.New(http.StatusBadRequest, "CTS.0210", "The OBS bucket to track cannot be empty.")
	errDataBucketMissing  = apierr.New(http.StatusBadRequest, "CTS.0211", "The tracked OBS bucket does not exist.")
	errDataBucketChanged  = apierr.New(http.StatusBadRequest, "CTS.0212", "The tracked OBS bucket cannot be modified.")
	errTransferIsTracked  = apierr.New(http.StatusBadRequest, "CTS.0213", "The OBS bucket used for trace transfer cannot be a tracked OBS bucket.")
	errTrackerNotFound    = apierr.New(http.StatusNotFound, "CTS.0214", "The tracker does not exist.")
	errBucketExists       = apierr.New(http.StatusBadRequest, "CTS.0215", "The OBS bucket already exists.")
	errBucketCreateFailed = apierr.New(http.StatusBadRequest, "CTS.0216", "Failed to create a bucket.")
	errBucketQuota        = apierr.New(http.StatusBadRequest, "CTS.0216", "Failed to create a bucket.") // OBS's bucket quota is reached
	errFilePrefix         = apierr.New(http.StatusBadRequest, "CTS.0218", "The value of file_prefix_name is in an incorrect format.")
	errDataEventEmpty     = apierr.New(http.StatusBadRequest, "CTS.0219", "The operation type cannot be empty.")
	errKMSIDEmpty         = apierr.New(http.StatusBadRequest, "CTS.0221", "The KMS ID is empty.")
	errKMSCheck           = apierr.New(http.StatusBadRequest, "CTS.0222", "KMS verification failed.")
	errDataEvent          = apierr.New(http.StatusBadRequest, "CTS.0225", "Only WRITE and/or READ operations on the OBS bucket can be tracked.")
	errBucketName         = apierr.New(http.StatusBadRequest, "CTS.0231", "Invalid bucket name. A bucket name must contain 3 to 63 characters, "+
		"including only lowercase letters, digits, hyphens (-), or periods (.). It must start with a digit or a lowercase letter.")
)

// invalid is errInvalid with a hint naming what is wrong. The body stays
// Huawei's; the hint goes in a header.
func invalid(hint string) *apierr.Error { return errInvalid.WithHint(hint) }

// readFailed reports a failure to read the log or the store.
func readFailed(err error) error { return errRead.WithCause(err) }

// writeFailed reports a failure to write the store; a full data budget
// keeps its own error, which says what to do.
func writeFailed(err error) error {
	if errors.Is(err, apierr.ErrDataFull) {
		return apierr.ErrDataFull
	}
	return errWrite.WithCause(err)
}

// denied is CTS's documented permission error.
func denied(d *authz.Denial) *apierr.Error {
	return apierr.New(http.StatusForbidden, "CTS.0013", "No permission. Please check roles.").WithAuthorizationMessage(d.Encoded)
}
