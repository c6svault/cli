package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/remote"
)

func TestInspectRequestReadErrorsAreValueFreeAndMachineReadable(t *testing.T) {
	for _, tc := range []struct {
		name      string
		step      approvalReadStep
		openError error
		want      string
	}{
		{"missing", approvalReadStep{missing: true}, nil, "not_found"},
		{"authentication", approvalReadStep{err: remote.ErrSessionExpired}, nil, "authentication_required"},
		{"denial", approvalReadStep{err: &remote.Rejection{StatusCode: http.StatusForbidden}}, nil, "access_denied"},
		{"temporary", approvalReadStep{err: &remote.Rejection{StatusCode: http.StatusServiceUnavailable}}, nil, "service_unavailable"},
		{"invalid", approvalReadStep{err: remote.ErrInvalidResponse}, nil, "invalid_response"},
		{"verification", approvalReadStep{request: approvalState("approved", "available")}, errors.New("synthetic-private-error"), "verification_failed"},
		{"unknown", approvalReadStep{err: errors.New("synthetic-private-error")}, nil, "read_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &approvalWaitActions{steps: []approvalReadStep{tc.step}, openError: tc.openError}
			var out, stderr bytes.Buffer
			if got := inspectActionRequest(context.Background(), []string{approvalWaitID, "--json"}, &out, &stderr, account.Profile{}, "synthetic", a); got != 1 || out.Len() != 0 || a.reads != 1 || a.grants != 0 || a.consumes != 0 {
				t.Fatal("unexpected inspection behavior")
			}
			var d approvalWaitDiagnostic
			decoder := json.NewDecoder(&stderr)
			if decoder.Decode(&d) != nil || decoder.Decode(&struct{}{}) != io.EOF || d.Operation != "request.inspect" || d.Code != "request_inspect_"+tc.want || d.RequestID != approvalWaitID || d.ExecutionAttempted || d.NextAction == "" || d.State != "" || d.GrantState != "" || strings.Contains(d.Message, "synthetic-private-error") {
				t.Fatal("invalid inspection diagnostic", d)
			}
		})
	}
}

func TestInspectRequestInvalidInputDoesNotRead(t *testing.T) {
	a := &approvalWaitActions{}
	var out, stderr bytes.Buffer
	if got := inspectActionRequest(context.Background(), []string{"synthetic-private-argument", "--json"}, &out, &stderr, account.Profile{}, "synthetic", a); got != 2 || out.Len() != 0 || a.reads != 0 {
		t.Fatal("invalid input read a request")
	}
	var d approvalWaitDiagnostic
	if json.Unmarshal(stderr.Bytes(), &d) != nil || d.Code != "request_inspect_invalid_arguments" || d.RequestID != "" || strings.Contains(stderr.String(), "synthetic-private-argument") {
		t.Fatal("invalid usage diagnostic")
	}
}

func TestInspectRequestTerminalSuccessRemainsReadOnly(t *testing.T) {
	a := &approvalWaitActions{steps: []approvalReadStep{{request: approvalState("approved", "consumed")}}}
	var out, stderr bytes.Buffer
	if got := inspectActionRequest(context.Background(), []string{approvalWaitID, "--json"}, &out, &stderr, account.Profile{}, "synthetic", a); got != 0 || stderr.Len() != 0 || a.reads != 1 || a.grants != 0 || a.consumes != 0 {
		t.Fatal("terminal inspection attempted execution")
	}
	var v actionRequestView
	if json.Unmarshal(out.Bytes(), &v) != nil || v.GrantState != "consumed" || v.EffectiveState != "executed" {
		t.Fatal("terminal status changed")
	}
}
