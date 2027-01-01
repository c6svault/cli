package remote

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ActionTransportError retains no URL, response body or raw transport message.
// Only read-only approval polling uses Retryable; mutations are never retried here.
type ActionTransportError struct{ Retryable bool }

func (*ActionTransportError) Error() string { return "action request transport failed" }
func (*ActionTransportError) Unwrap() error { return ErrRemoteRejected }

func newActionTransportError(err error) error {
	var certificate *tls.CertificateVerificationError
	var authority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	if errors.As(err, &certificate) || errors.As(err, &authority) || errors.As(err, &hostname) || errors.As(err, &invalid) {
		return &ActionTransportError{}
	}
	// url.Error itself implements net.Error even for permanent configuration errors.
	// Inspect its cause instead of treating every HTTP-client failure as transient.
	var requestError *url.Error
	if errors.As(err, &requestError) {
		err = requestError.Err
	}
	var network net.Error
	return &ActionTransportError{Retryable: errors.As(err, &network) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)}
}

// Retry-After is a minimum. Ten minutes is the maximum supported local wait;
// saturating there cannot cause an early retry within any supported wait command.
func parseActionRetryAfter(value string, now time.Time) time.Duration {
	const maximum = 10 * time.Minute
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 128 {
		return 0
	}
	digits := true
	for _, c := range value {
		if c < '0' || c > '9' {
			digits = false
			break
		}
	}
	if digits {
		seconds, err := strconv.ParseUint(value, 10, 64)
		if err != nil || seconds >= uint64(maximum/time.Second) {
			return maximum
		}
		return time.Duration(seconds) * time.Second
	}
	when, err := http.ParseTime(value)
	if err != nil || !when.After(now) {
		return 0
	}
	return min(when.Sub(now), maximum)
}
