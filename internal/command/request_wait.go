package command

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/remote"
)

var errActionRequestNotFound = errors.New("action request was not found in the bounded recent history")

type actionRequestReadError struct {
	cause        error
	verification bool
}

func (e *actionRequestReadError) Error() string {
	if e.verification {
		return "action request decryption failed"
	}
	return "action request read failed"
}
func (e *actionRequestReadError) Unwrap() error { return e.cause }

type approvalWaitRuntime struct {
	now            func() time.Time
	sleep          func(context.Context, time.Duration) error
	jitter         func(time.Duration) time.Duration
	defaultTimeout time.Duration
}

func defaultApprovalWaitRuntime() approvalWaitRuntime {
	return approvalWaitRuntime{
		now: time.Now, sleep: sleepApprovalWait,
		jitter: func(maximum time.Duration) time.Duration { return time.Duration(rand.Int64N(int64(maximum) + 1)) },
	}
}

func sleepApprovalWait(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ctx.Err()
	}
}

type approvalWaitDiagnostic struct {
	Code               string `json:"code"`
	Message            string `json:"message"`
	Operation          string `json:"operation"`
	RequestID          string `json:"requestId,omitempty"`
	State              string `json:"state,omitempty"`
	GrantState         string `json:"grantState,omitempty"`
	LastErrorCode      string `json:"lastErrorCode,omitempty"`
	NextAction         string `json:"nextAction"`
	ExecutionAttempted bool   `json:"executionAttempted"`
}

func waitActionRequestWithRuntime(rootContext context.Context, args []string, stdout, stderr io.Writer, profile account.Profile, token string, vault connectedRemoteVault, actions remoteActionService, runtime approvalWaitRuntime) int {
	defaultTimeout := runtime.defaultTimeout
	if defaultTimeout == 0 {
		defaultTimeout = 15 * time.Minute
	}
	requestID, timeout, execute, machine, err := parseRequestWaitArgumentsWithDefault(args, defaultTimeout)
	if err != nil {
		writeApprovalWaitDiagnostic(stderr, requestJSONRequested(args), waitDiagnostic("request_wait_invalid_arguments", "", remote.ActionRequest{}, ""))
		return 2
	}
	ctx, cancel := context.WithTimeout(rootContext, timeout)
	defer cancel()
	if !machine {
		fmt.Fprintf(stderr, "Waiting for approval: %s (local timeout %s)\n", requestID, timeout)
	}
	request, intent, diagnostic := awaitActionDecision(ctx, requestID, profile, token, actions, runtime)
	if diagnostic != nil {
		writeApprovalWaitDiagnostic(stderr, machine, diagnostic)
		return 1
	}
	if execute && intent.OTPSession == nil && intent.Changes == nil && intent.Share == nil && intent.OrganizationActions == nil {
		if request.GrantState != "available" {
			writeApprovalWaitDiagnostic(stderr, machine, waitDiagnostic("request_wait_grant_consumed", requestID, request, ""))
			return 1
		}
		arguments := []string{requestID}
		if machine {
			arguments = append(arguments, "--json")
		}
		// The completed approval deadline must never become a child lifetime limit.
		cancel()
		return executeActionRequest(rootContext, arguments, stdout, stderr, profile, token, vault, actions)
	}
	if machine {
		return encodeDeviceResult(stdout, stderr, mapActionRequestView(request, intent))
	}
	label := "Approved"
	if request.GrantState == "consumed" {
		label = "Executed"
	}
	fmt.Fprintf(stdout, "%s: %s\n", label, requestID)
	if intent.Share != nil && request.GrantState == "available" {
		fmt.Fprintf(stdout, "Get the link with `c6s item share-link %s`.\n", requestID)
	}
	if intent.OrganizationActions != nil && request.GrantState == "available" {
		fmt.Fprintf(stdout, "Get the result with `c6s org result %s`.\n", requestID)
	}
	return 0
}

// Only this read-only loop retries. It has no vault, grant or execution capability.
func awaitActionDecision(ctx context.Context, id string, profile account.Profile, token string, actions actionRequestReader, runtime approvalWaitRuntime) (remote.ActionRequest, actionintent.Intent, *approvalWaitDiagnostic) {
	var observed remote.ActionRequest
	lastError := ""
	backoff := 2 * time.Second
	fail := func(code string) (remote.ActionRequest, actionintent.Intent, *approvalWaitDiagnostic) {
		return remote.ActionRequest{}, actionintent.Intent{}, waitDiagnostic(code, id, observed, lastError)
	}
	for {
		if ctx.Err() != nil {
			return fail(waitContextCode(ctx.Err()))
		}
		request, intent, err := findActionRequest(ctx, profile, token, id, actions)
		if ctx.Err() != nil {
			return fail(waitContextCode(ctx.Err()))
		}
		delay := 2 * time.Second
		if err != nil {
			code, retry, retryAfter := classifyApprovalReadError(err)
			if !retry {
				return fail(code)
			}
			lastError = code
			delay = max(approvalPollDelay(backoff, runtime.jitter), retryAfter)
			backoff = min(backoff*2, 10*time.Second)
		} else {
			observed = request
			lastError = ""
			backoff = 2 * time.Second
			switch request.State {
			case "approved":
				switch request.GrantState {
				case "available", "consumed":
					return request, intent, nil
				case "expired":
					return fail("request_wait_expired")
				case "none":
					// The approver has already written the items; there is nothing to run.
					if intent.Changes != nil {
						return request, intent, nil
					}
					return fail("request_wait_grant_unavailable")
				default:
					return fail("request_wait_invalid_response")
				}
			case "rejected":
				return fail("request_wait_rejected")
			case "expired":
				return fail("request_wait_expired")
			case "pending":
				if request.GrantState != "none" || request.ExpiresAt.IsZero() {
					return fail("request_wait_invalid_response")
				}
				if !request.ExpiresAt.After(runtime.now()) {
					return fail("request_wait_expired")
				}
			default:
				return fail("request_wait_invalid_response")
			}
			delay = approvalPollDelay(delay, runtime.jitter)
		}
		if err := runtime.sleep(ctx, delay); err != nil {
			return fail(waitContextCode(err))
		}
	}
}

func approvalPollDelay(base time.Duration, jitter func(time.Duration) time.Duration) time.Duration {
	base = max(2*time.Second, min(base, 10*time.Second))
	maximum := min(base/4, time.Second)
	return min(base+max(0, min(jitter(maximum), maximum)), 10*time.Second)
}

func classifyApprovalReadError(err error) (code string, retry bool, retryAfter time.Duration) {
	if errors.Is(err, remote.ErrSessionExpired) {
		return "request_wait_authentication_required", false, 0
	}
	// The session may still be good; only its renewal did not get through.
	if errors.Is(err, account.ErrSessionRefreshUnavailable) {
		return "request_wait_service_unavailable", true, 0
	}
	// The renewed session is stored, and only its end time could not be saved.
	if errors.Is(err, account.ErrSessionMetadataUnavailable) {
		return "request_wait_read_failed", true, 0
	}
	if errors.Is(err, remote.ErrNotRegistered) {
		return "request_wait_not_connected", false, 0
	}
	var read *actionRequestReadError
	if errors.As(err, &read) && read.verification {
		return "request_wait_verification_failed", false, 0
	}
	if errors.Is(err, errActionRequestNotFound) {
		return "request_wait_not_found", false, 0
	}
	if errors.Is(err, remote.ErrInvalidResponse) {
		return "request_wait_invalid_response", false, 0
	}
	var transport *remote.ActionTransportError
	if errors.As(err, &transport) {
		return "request_wait_transport_unavailable", transport.Retryable, 0
	}
	var rejected *remote.Rejection
	if errors.As(err, &rejected) {
		switch rejected.StatusCode {
		case http.StatusUnauthorized:
			return "request_wait_authentication_required", false, 0
		case http.StatusForbidden:
			return "request_wait_access_denied", false, 0
		case http.StatusNotFound:
			return "request_wait_not_found", false, 0
		case http.StatusTooManyRequests:
			return "request_wait_rate_limited", true, max(0, rejected.RetryAfter)
		case http.StatusRequestTimeout, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return "request_wait_service_unavailable", true, max(0, rejected.RetryAfter)
		}
	}
	return "request_wait_read_failed", false, 0
}

func waitContextCode(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "request_wait_timeout"
	}
	return "request_wait_cancelled"
}

func validWaitRequestID(id string) bool {
	return len(id) == 30 && strings.HasPrefix(id, "req_") && strings.Trim(id[4:], "0123456789ABCDEFGHJKMNPQRSTVWXYZ") == ""
}

func waitDiagnostic(code, id string, observed remote.ActionRequest, lastError string) *approvalWaitDiagnostic {
	d := &approvalWaitDiagnostic{Code: code, Operation: "request.wait", NextAction: "inspect_same_request", LastErrorCode: lastError}
	// A mistyped argument is not safe request metadata. Do not echo arbitrary input.
	if validWaitRequestID(id) {
		d.RequestID = id
	}
	switch observed.State {
	case "pending", "approved", "rejected", "expired":
		d.State = observed.State
	}
	switch observed.GrantState {
	case "none", "available", "consumed", "expired":
		d.GrantState = observed.GrantState
	}
	switch code {
	case "request_wait_timeout":
		d.Message = "Local approval wait timed out; inspect the same request before continuing. This wait did not change its server state."
	case "request_wait_cancelled":
		d.Message = "Local approval wait was cancelled; inspect the same request before continuing. This wait did not change its server state."
	case "request_wait_rejected":
		d.Message, d.NextAction = "The action request was rejected. No execution was attempted by this wait.", "stop"
	case "request_wait_expired":
		d.Message, d.NextAction = "The request or its one-time grant expired. Do not recreate it without renewed user intent.", "stop"
	case "request_wait_grant_consumed":
		d.Message, d.NextAction = "The one-time grant was already consumed. Do not execute it again.", "stop"
	case "request_wait_grant_unavailable":
		d.Message = "The approved request has no available one-time grant. Inspect the same request; do not retry execution."
	case "request_wait_authentication_required":
		d.Message, d.NextAction = "Request status authentication failed. Check whoami for the same profile; do not reset account state.", "check_authentication"
	case "request_wait_access_denied":
		d.Message, d.NextAction = "Access to request status was denied. Check the same profile and device trust.", "check_access"
	case "request_wait_not_connected":
		d.Message, d.NextAction = "The existing local request connection could not be used. Diagnose device and vault status; do not reset them.", "check_connection"
	case "request_wait_not_found":
		d.Message = "The request is unavailable in bounded recent history. Check the same ID/profile; do not create a duplicate."
	case "request_wait_verification_failed":
		d.Message, d.NextAction = "The request intent could not be verified. Stop and diagnose the existing vault connection.", "check_connection"
	case "request_wait_invalid_response":
		d.Message, d.NextAction = "Request status failed validation. No execution was attempted by this wait.", "check_connection"
	case "request_wait_invalid_arguments":
		d.Message, d.NextAction = "Usage: c6s request wait <request-id> [--timeout 2s..10m] [--execute] [--json]", "check_help"
	default:
		d.Message, d.NextAction = "Request status could not be read safely. Diagnose the connection before trying the same request again.", "check_connection"
	}
	return d
}

// Inspect is a single read-only reconciliation operation, not a wait or retry.
// Reuse only the closed read-error classification; never emit a transport error
// or a stale observed lifecycle state from another request.
func inspectDiagnostic(code, id string) *approvalWaitDiagnostic {
	d := waitDiagnostic(code, id, remote.ActionRequest{}, "")
	d.Code = "request_inspect_" + strings.TrimPrefix(code, "request_wait_")
	d.Operation = "request.inspect"
	switch code {
	case "request_wait_invalid_arguments":
		d.Message = "Usage: c6s request inspect <request-id> [--json]"
	case "request_wait_invalid_response":
		d.Message = "Request status failed validation. No execution was attempted by this inspection."
	case "request_wait_transport_unavailable", "request_wait_rate_limited", "request_wait_service_unavailable":
		d.Message = "Request status is temporarily unavailable. Inspect the same request later; do not create or execute another request."
		d.NextAction = "inspect_same_request"
	}
	return d
}

func writeApprovalWaitDiagnostic(stderr io.Writer, machine bool, diagnostic *approvalWaitDiagnostic) {
	if machine {
		_ = json.NewEncoder(stderr).Encode(diagnostic)
		return
	}
	fmt.Fprintf(stderr, "%s: %s\n", diagnostic.Code, diagnostic.Message)
}
