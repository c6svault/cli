package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/remote"
)

const approvalWaitID = "req_01ARZ3NDEKTSV4RRFFQ69G5FAV"

type approvalReadStep struct {
	request remote.ActionRequest
	err     error
	missing bool
}

type approvalWaitActions struct {
	lifecycleActions
	steps                          []approvalReadStep
	reads, opens, grants, consumes int
	openError                      error
	onRead                         func(context.Context)
}

func (a *approvalWaitActions) List(ctx context.Context, _ account.Profile, _ string, _ string) ([]remote.ActionRequest, error) {
	step := a.steps[min(a.reads, len(a.steps)-1)]
	a.reads++
	if a.onRead != nil {
		a.onRead(ctx)
	}
	if step.missing || step.err != nil {
		return nil, step.err
	}
	return []remote.ActionRequest{step.request}, nil
}
func (a *approvalWaitActions) Open(account.Profile, remote.ActionRequest) (actionintent.Intent, error) {
	a.opens++
	return actionintent.Intent{Summary: "Synthetic reviewed action"}, a.openError
}
func (a *approvalWaitActions) Grant(context.Context, account.Profile, string, string) (remote.OneTimeGrant, error) {
	a.grants++
	return remote.OneTimeGrant{}, errors.New("unexpected grant read")
}
func (a *approvalWaitActions) Consume(context.Context, account.Profile, string, string, string) (remote.OneTimeGrant, error) {
	a.consumes++
	return remote.OneTimeGrant{}, errors.New("unexpected grant mutation")
}

func approvalState(state, grant string) remote.ActionRequest {
	return remote.ActionRequest{ID: approvalWaitID, State: state, GrantState: grant, ExpiresAt: time.Now().Add(time.Minute)}
}

func instantApprovalRuntime(t *testing.T, sleeps *[]time.Duration) approvalWaitRuntime {
	t.Helper()
	return approvalWaitRuntime{now: time.Now, jitter: func(time.Duration) time.Duration { return 0 }, sleep: func(_ context.Context, delay time.Duration) error {
		*sleeps = append(*sleeps, delay)
		if len(*sleeps) > 20 {
			t.Fatal("unbounded approval polling")
		}
		return nil
	}}
}

func decodeWaitDiagnostic(t *testing.T, data []byte, want string) approvalWaitDiagnostic {
	t.Helper()
	var d approvalWaitDiagnostic
	decoder := json.NewDecoder(bytes.NewReader(data))
	if decoder.Decode(&d) != nil || d.Code != want || d.Operation != "request.wait" || d.ExecutionAttempted || d.NextAction == "" {
		t.Fatalf("invalid wait diagnostic: %s", data)
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		t.Fatal("more than one diagnostic on stderr")
	}
	return d
}

func TestApprovalWaitTerminalStatesNeverFetchOrConsumeGrants(t *testing.T) {
	for _, tc := range []struct{ state, grant, code string }{
		{"approved", "available", ""}, {"approved", "consumed", ""},
		{"rejected", "none", "request_wait_rejected"}, {"expired", "none", "request_wait_expired"},
		{"approved", "expired", "request_wait_expired"}, {"approved", "none", "request_wait_grant_unavailable"},
		{"approved", "synthetic-private-state", "request_wait_invalid_response"},
		{"synthetic-private-state", "none", "request_wait_invalid_response"},
		{"pending", "available", "request_wait_invalid_response"},
	} {
		t.Run(tc.state+"/"+tc.grant, func(t *testing.T) {
			actions := &approvalWaitActions{steps: []approvalReadStep{{request: approvalState(tc.state, tc.grant)}}}
			var out, stderr bytes.Buffer
			var sleeps []time.Duration
			code := waitActionRequestWithRuntime(context.Background(), []string{approvalWaitID, "--json"}, &out, &stderr, account.Profile{}, "synthetic", nil, actions, instantApprovalRuntime(t, &sleeps))
			if tc.code == "" {
				var view actionRequestView
				if code != 0 || json.Unmarshal(out.Bytes(), &view) != nil || view.State != tc.state || view.GrantState != tc.grant || stderr.Len() != 0 {
					t.Fatal("terminal metadata result lost")
				}
			} else {
				if code != 1 || out.Len() != 0 {
					t.Fatal("wait failure emitted success")
				}
				decodeWaitDiagnostic(t, stderr.Bytes(), tc.code)
				if strings.Contains(stderr.String(), "synthetic-private") {
					t.Fatal("unvalidated state leaked")
				}
			}
			if actions.reads != 1 || actions.grants != 0 || actions.consumes != 0 || len(sleeps) != 0 {
				t.Fatal("terminal wait retried or touched grant")
			}
		})
	}
}

func TestApprovalWaitReadFailuresStopImmediately(t *testing.T) {
	for _, tc := range []struct {
		err     error
		open    bool
		missing bool
		code    string
	}{
		{remote.ErrSessionExpired, false, false, "request_wait_authentication_required"},
		{&remote.Rejection{StatusCode: 403}, false, false, "request_wait_access_denied"},
		{&remote.Rejection{StatusCode: 404}, false, false, "request_wait_not_found"},
		{nil, false, true, "request_wait_not_found"},
		{remote.ErrNotRegistered, true, false, "request_wait_not_connected"},
		{errors.New("synthetic-private-open-error"), true, false, "request_wait_verification_failed"},
		{&remote.ActionTransportError{Retryable: true}, true, false, "request_wait_verification_failed"},
		{remote.ErrInvalidResponse, false, false, "request_wait_invalid_response"},
		{errors.New("synthetic-private-server-error"), false, false, "request_wait_read_failed"},
		{&remote.ActionTransportError{}, false, false, "request_wait_transport_unavailable"},
		{&remote.Rejection{StatusCode: 501}, false, false, "request_wait_read_failed"},
	} {
		a := &approvalWaitActions{steps: []approvalReadStep{{request: approvalState("pending", "none"), err: tc.err, missing: tc.missing}}}
		if tc.open {
			a.openError, a.steps[0].err = tc.err, nil
		}
		var out, stderr bytes.Buffer
		var sleeps []time.Duration
		code := waitActionRequestWithRuntime(context.Background(), []string{approvalWaitID, "--execute", "--json"}, &out, &stderr, account.Profile{}, "synthetic-private-token", nil, a, instantApprovalRuntime(t, &sleeps))
		if code != 1 || out.Len() != 0 || a.reads != 1 || a.grants != 0 || a.consumes != 0 || len(sleeps) != 0 {
			t.Fatal("permanent failure retried or tried execution")
		}
		d := decodeWaitDiagnostic(t, stderr.Bytes(), tc.code)
		if d.RequestID != approvalWaitID || strings.Contains(stderr.String(), "synthetic-private") {
			t.Fatal("identifier lost or private error escaped")
		}
	}
}

func TestApprovalWaitTransientBackoffRetryAfterAndReset(t *testing.T) {
	transient := func(status int, hint time.Duration) approvalReadStep {
		return approvalReadStep{err: &remote.Rejection{StatusCode: status, RetryAfter: hint}}
	}
	a := &approvalWaitActions{steps: []approvalReadStep{
		transient(503, 0), transient(429, 7*time.Second), transient(408, 0), transient(500, 0), transient(502, 0),
		{request: approvalState("pending", "none")}, transient(504, 0),
		{err: &remote.ActionTransportError{Retryable: true}}, {request: approvalState("approved", "available")},
	}}
	var sleeps []time.Duration
	r, _, d := awaitActionDecision(context.Background(), approvalWaitID, account.Profile{}, "synthetic", a, instantApprovalRuntime(t, &sleeps))
	want := []time.Duration{2 * time.Second, 7 * time.Second, 8 * time.Second, 10 * time.Second, 10 * time.Second, 2 * time.Second, 2 * time.Second, 4 * time.Second}
	if d != nil || r.GrantState != "available" || !reflect.DeepEqual(sleeps, want) || a.grants != 0 || a.consumes != 0 {
		t.Fatalf("incorrect backoff/reset: %v", sleeps)
	}
}

func TestApprovalWaitTimeoutAndCancellationPreserveKnownState(t *testing.T) {
	for _, stop := range []error{context.DeadlineExceeded, context.Canceled} {
		a := &approvalWaitActions{steps: []approvalReadStep{{request: approvalState("pending", "none")}, {err: &remote.Rejection{StatusCode: 429, RetryAfter: time.Minute}}}}
		var sleeps []time.Duration
		runtime := instantApprovalRuntime(t, &sleeps)
		runtime.sleep = func(_ context.Context, delay time.Duration) error {
			sleeps = append(sleeps, delay)
			if len(sleeps) == 2 {
				return stop
			}
			return nil
		}
		var out, stderr bytes.Buffer
		if waitActionRequestWithRuntime(context.Background(), []string{approvalWaitID, "--json", "--execute"}, &out, &stderr, account.Profile{}, "synthetic", nil, a, runtime) != 1 || out.Len() != 0 {
			t.Fatal("interrupted wait succeeded")
		}
		d := decodeWaitDiagnostic(t, stderr.Bytes(), waitContextCode(stop))
		if d.State != "pending" || d.GrantState != "none" || d.LastErrorCode != "request_wait_rate_limited" || a.consumes != 0 {
			t.Fatal("wait lost its last observation or mutated grant")
		}
	}
}

func TestApprovalWaitRealDeadlinePreventsEarlyRetryAfter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := &approvalWaitActions{steps: []approvalReadStep{{err: &remote.Rejection{StatusCode: 503, RetryAfter: 10 * time.Minute}}}}
		var out, stderr bytes.Buffer
		start := time.Now()
		if waitActionRequest(context.Background(), []string{approvalWaitID, "--timeout", "2s", "--json"}, &out, &stderr, account.Profile{}, "synthetic", nil, a) != 1 {
			t.Fatal("expected deadline")
		}
		decodeWaitDiagnostic(t, stderr.Bytes(), "request_wait_timeout")
		if time.Since(start) != 2*time.Second || a.reads != 1 {
			t.Fatal("deadline extended or Retry-After ignored")
		}
	})
}

func TestApprovalWaitCancellationDuringReadAndBeforeStart(t *testing.T) {
	for _, before := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		a := &approvalWaitActions{steps: []approvalReadStep{{request: approvalState("approved", "available")}}, onRead: func(context.Context) { cancel() }}
		if before {
			cancel()
		}
		var out, stderr bytes.Buffer
		if waitActionRequest(ctx, []string{approvalWaitID, "--execute", "--json"}, &out, &stderr, account.Profile{}, "synthetic", nil, a) != 1 {
			t.Fatal("cancelled wait executed")
		}
		decodeWaitDiagnostic(t, stderr.Bytes(), "request_wait_cancelled")
		if a.consumes != 0 || (before && a.reads != 0) {
			t.Fatal("cancelled wait touched remote state")
		}
	}
}

func TestApprovalWaitUsageAndProgressOutput(t *testing.T) {
	var out, stderr bytes.Buffer
	if waitActionRequest(context.Background(), []string{approvalWaitID, "--callback", "synthetic-private-argument", "--json"}, &out, &stderr, account.Profile{}, "", nil, nil) != 2 {
		t.Fatal("callback accepted")
	}
	decodeWaitDiagnostic(t, stderr.Bytes(), "request_wait_invalid_arguments")
	if strings.Contains(stderr.String(), "synthetic-private") || out.Len() != 0 {
		t.Fatal("invalid args leaked")
	}
	out.Reset()
	stderr.Reset()
	a := &approvalWaitActions{steps: []approvalReadStep{{request: approvalState("approved", "available")}}}
	if waitActionRequest(context.Background(), []string{approvalWaitID}, &out, &stderr, account.Profile{}, "", nil, a) != 0 || strings.Contains(out.String(), "Waiting") || !strings.Contains(stderr.String(), "Waiting") {
		t.Fatal("progress mixed into success output")
	}
}

func TestApprovalWaitConsumedExecuteNeverReplays(t *testing.T) {
	a := &approvalWaitActions{steps: []approvalReadStep{{request: approvalState("approved", "consumed")}}}
	var out, stderr bytes.Buffer
	if waitActionRequest(context.Background(), []string{approvalWaitID, "--execute", "--json"}, &out, &stderr, account.Profile{}, "", nil, a) != 1 {
		t.Fatal("consumed request replayed")
	}
	decodeWaitDiagnostic(t, stderr.Bytes(), "request_wait_grant_consumed")
	if out.Len() != 0 || a.grants != 0 || a.consumes != 0 {
		t.Fatal("replay touched execution")
	}
}

func TestApprovalPollJitterBounds(t *testing.T) {
	for _, base := range []time.Duration{0, time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 10 * time.Second, time.Hour} {
		for _, jitter := range []time.Duration{-time.Hour, 0, time.Millisecond, time.Hour} {
			got := approvalPollDelay(base, func(time.Duration) time.Duration { return jitter })
			if got < 2*time.Second || got > 10*time.Second {
				t.Fatal("polling escaped bounds")
			}
		}
	}
	if approvalPollDelay(2*time.Second, func(d time.Duration) time.Duration { return d }) != 2500*time.Millisecond {
		t.Fatal("pending reads have no jitter")
	}
}

func TestApprovalWaitExpiryDoesNotShortenAvailableGrant(t *testing.T) {
	for _, state := range []string{"pending", "approved"} {
		request := approvalState(state, "none")
		request.ExpiresAt = time.Now().Add(-time.Second)
		if state == "approved" {
			request.GrantState = "available"
		}
		a := &approvalWaitActions{steps: []approvalReadStep{{request: request}}}
		var sleeps []time.Duration
		_, _, d := awaitActionDecision(context.Background(), approvalWaitID, account.Profile{}, "", a, instantApprovalRuntime(t, &sleeps))
		if state == "pending" && (d == nil || d.Code != "request_wait_expired") {
			t.Fatal("expired pending request remained executable")
		}
		if state == "approved" && d != nil {
			t.Fatal("review expiry shortened an available grant")
		}
	}
}

func TestApprovalWaitExecuteUsesRootContextAndRunsOnlyOnce(t *testing.T) {
	intent, vault := syntheticInput()
	intent.Process.Executable = "/bin/sleep"
	intent.Process.Arguments = []string{"3"}
	if runtime.GOOS == "windows" {
		t.Setenv("C6S_TEST_REQUEST_DELAY", "3s")
		intent.Process.Executable = os.Args[0]
		intent.Process.Arguments = []string{"-test.run=^TestWindowsRequestFixture$"}
	}
	recordFiles(t, &intent)
	request := approvalState("approved", "available")
	actions := &lifecycleActions{requests: []remote.ActionRequest{request}, intents: map[string]actionintent.Intent{approvalWaitID: intent}}
	var out, stderr bytes.Buffer
	start := time.Now()
	if waitActionRequest(context.Background(), []string{approvalWaitID, "--timeout", "2s", "--execute", "--json"}, &out, &stderr, account.Profile{}, "synthetic", vault, actions) != 0 {
		t.Fatalf("execution failed: %s", stderr.String())
	}
	var result struct {
		ExitCode   int
		GrantState string
	}
	if json.Unmarshal(out.Bytes(), &result) != nil || result.ExitCode != 0 || result.GrantState != "consumed" || actions.consumed != 1 || time.Since(start) < 3*time.Second {
		t.Fatal("wait deadline killed approved child or grant was not consumed once")
	}
	out.Reset()
	stderr.Reset()
	if waitActionRequest(context.Background(), []string{approvalWaitID, "--execute", "--json"}, &out, &stderr, account.Profile{}, "synthetic", vault, actions) != 1 || actions.consumed != 1 {
		t.Fatal("wait replayed a consumed grant")
	}
	decodeWaitDiagnostic(t, stderr.Bytes(), "request_wait_grant_consumed")
}
