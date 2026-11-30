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
