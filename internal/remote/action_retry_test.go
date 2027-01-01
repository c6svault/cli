package remote

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestActionRetryAfterParsing(t *testing.T) {
	now := time.Date(2026, 9, 27, 1, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		value string
		want  time.Duration
	}{
		{"", 0}, {"0", 0}, {" 12 ", 12 * time.Second}, {"-1", 0}, {"+1", 0}, {"1.5", 0},
		{"malformed-private-body", 0}, {"601", 10 * time.Minute}, {strings.Repeat("9", 30), 10 * time.Minute},
		{now.Add(35 * time.Second).Format(http.TimeFormat), 35 * time.Second},
		{now.Add(-time.Second).Format(http.TimeFormat), 0}, {now.Add(time.Hour).Format(http.TimeFormat), 10 * time.Minute},
	} {
		if got := parseActionRetryAfter(tc.value, now); got != tc.want {
			t.Errorf("retry delay = %s, want %s", got, tc.want)
		}
	}
}

func FuzzActionRetryAfter(f *testing.F) {
	for _, seed := range []string{"0", "600", "999999999999999999999999999999", "Sun, 27 Sep 2026 01:00:30 GMT", "-1", "private\r\nheader"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		delay := parseActionRetryAfter(value, time.Date(2026, 9, 27, 1, 0, 0, 0, time.UTC))
		if delay < 0 || delay > 10*time.Minute {
			t.Fatal("unbounded retry delay")
		}
	})
}

func TestActionHTTPFailuresAreTypedAndNeverRetriedInAdapter(t *testing.T) {
	now := time.Now()
	for _, status := range []int{400, 401, 403, 404, 408, 409, 410, 429, 500, 501, 502, 503, 504} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			calls := 0
			client := roundTripFunc(func(*http.Request) (*http.Response, error) {
				calls++
				return &http.Response{StatusCode: status, Header: http.Header{"Retry-After": {"17"}}, Body: io.NopCloser(strings.NewReader("synthetic-private-response"))}, nil
			})
			s := NewActionServiceForTest(client, nil, nil, nil, func() time.Time { return now })
			req, _ := http.NewRequest(method, "https://example.invalid/private-token", nil)
			err := s.sendJSON(req, &struct{}{})
			if err == nil || calls != 1 || strings.Contains(err.Error(), "synthetic-private") || strings.Contains(err.Error(), "private-token") {
				t.Fatal("adapter retried or disclosed failed response")
			}
			switch status {
			case 401:
				if !errors.Is(err, ErrSessionExpired) {
					t.Fatal("authentication classification lost")
				}
			case 409:
				if !errors.Is(err, ErrGrantConsumed) {
					t.Fatal("consumption classification lost")
				}
			case 410:
				if !errors.Is(err, ErrRequestRejected) {
					t.Fatal("rejection classification lost")
				}
			default:
				var rejection *Rejection
				if !errors.As(err, &rejection) || rejection.StatusCode != status || rejection.RetryAfter != 17*time.Second {
					t.Fatal("safe status/retry hint was discarded")
				}
			}
		}
	}
}

func TestActionTransportAndCancellationClassification(t *testing.T) {
	for _, tc := range []struct {
		cause error
		retry bool
	}{
		{&net.DNSError{Name: "synthetic-private-host", IsTimeout: true}, true},
		{io.EOF, true}, {io.ErrUnexpectedEOF, true},
		{errors.New("synthetic-private-transport"), false},
		{&tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}, false},
		{x509.HostnameError{Host: "synthetic-private-host"}, false},
	} {
		cause := &url.Error{Op: "Get", URL: "https://example.invalid/private-token", Err: tc.cause}
		err := newActionTransportError(cause)
		var typed *ActionTransportError
		if !errors.As(err, &typed) || typed.Retryable != tc.retry || !errors.Is(err, ErrRemoteRejected) || strings.Contains(err.Error(), "private") {
			t.Fatal("transport classification or redaction failed")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	client := roundTripFunc(func(*http.Request) (*http.Response, error) {
		cancel()
		return nil, errors.New("synthetic-private-error")
	})
	s := NewActionServiceForTest(client, nil, nil, nil, time.Now)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.invalid", nil)
	if err := s.sendJSON(req, &struct{}{}); !errors.Is(err, context.Canceled) {
		t.Fatal("parent cancellation became a retryable transport failure")
	}
}
