package command

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/c6svault/cli/internal/remote"
)

type otpError struct {
	code, message string
	usage         bool
}

func (e *otpError) Error() string        { return e.message }
func otpFail(code, message string) error { return &otpError{code: code, message: message} }

func validOTPIdentifier(value, prefix string) bool {
	if !strings.HasPrefix(value, prefix) || len(value) <= len(prefix) || len(value) > 128 {
		return false
	}
	for _, c := range value[len(prefix):] {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func writeOTPFailure(stderr io.Writer, machine bool, err error) int {
	failure := &otpError{code: "otp_remote_unavailable", message: "The operation could not complete. Check connectivity and selected-profile status; no code was returned."}
	var specific *otpError
	var rejection *remote.Rejection
	var decryption *remote.ItemDecryptionError
	var document *remote.ItemDocumentError
	switch {
	case errors.As(err, &specific):
		failure = specific
	case errors.Is(err, context.Canceled):
		failure = &otpError{code: "otp_cancelled", message: "OTP operation cancelled; no code was returned."}
	case errors.Is(err, context.DeadlineExceeded):
		failure = &otpError{code: "otp_timeout", message: "OTP operation timed out; no code was returned."}
	case errors.Is(err, remote.ErrSessionExpired):
		failure = &otpError{code: "otp_authentication_required", message: "The server rejected the session; check c6s whoami for this profile."}
	case errors.Is(err, remote.ErrNotRegistered):
		failure = &otpError{code: "otp_vault_not_connected", message: "The selected profile needs an enrolled trusted CLI device and connected vault."}
	case errors.Is(err, remote.ErrApprovalRequired):
		failure = &otpError{code: "otp_access_denied", message: "The server denied access. Check this profile's device trust and vault permission."}
	case errors.As(err, &decryption):
		failure = &otpError{code: "otp_decryption_failed", message: "A hosted item could not be authenticated. Do not reset keys or reconnect with an older client."}
	case errors.As(err, &document):
		failure = &otpError{code: "otp_document_invalid", message: "A hosted item document is unsupported or invalid; check compatible client versions."}
	case errors.Is(err, remote.ErrInvalidResponse):
		failure = &otpError{code: "otp_invalid_response", message: "The service returned an invalid response; no code was returned."}
	case errors.As(err, &rejection):
		failure = &otpError{code: "otp_request_rejected", message: fmt.Sprintf("The server rejected the request (HTTP %d); no code was returned.", rejection.StatusCode)}
	}
	if machine {
		_ = json.NewEncoder(stderr).Encode(map[string]string{"code": failure.code, "message": failure.message, "operation": "otp"})
	} else {
		fmt.Fprintf(stderr, "%s: %s\n", failure.code, failure.message)
	}
	if failure.usage {
		return 2
	}
	return 1
}
