package command

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/typedvault"
)

type inputVaultFixture struct {
	attachmentVaultFixture
	items []typedvault.ItemMetadata
	reads *int
}

func (v inputVaultFixture) ItemMetadata(context.Context, account.Profile, string, []string) ([]typedvault.ItemMetadata, error) {
	*v.reads++
	return v.items, nil
}

func syntheticInput() (actionintent.Intent, inputVaultFixture) {
	intent := actionintent.Intent{SchemaVersion: 5, Summary: "Synthetic short input", Process: actionintent.Process{
		Executable: "/usr/bin/true", Arguments: []string{}, Secrets: []actionintent.SecretReference{
			{ItemID: "itm_synthetic", FieldID: "fld_synthetic", Revision: 1, Environment: "C6S_SYNTHETIC_SHORT", Use: "value"},
		},
	}}
	if runtime.GOOS == "windows" {
		intent.Process.Executable = os.Args[0]
		intent.Process.Arguments = []string{"-test.run=^TestWindowsRequestFixture$"}
	}
	return intent, inputVaultFixture{items: fieldFixture("itm_synthetic", "fld_synthetic", "concealed", "approved_injection", 1), reads: new(int)}
}

func TestInputErrorsDistinguishCauses(t *testing.T) {
	cases := []struct {
		name, code string
		change     func(*actionintent.Intent, *inputVaultFixture)
	}{
		{"policy", "request_input_policy_denied", func(_ *actionintent.Intent, v *inputVaultFixture) {
			v.items[0].Fields[0].AgentPolicy = "future_policy"
		}},
		{"never", "request_input_policy_denied", func(_ *actionintent.Intent, v *inputVaultFixture) { v.items[0].Fields[0].AgentPolicy = "never_agent" }},
		{"raw_totp", "request_input_use_invalid", func(_ *actionintent.Intent, v *inputVaultFixture) { v.items[0].Fields[0].Kind = "totp_seed" }},
		{"totp_ordinary", "request_input_use_invalid", func(i *actionintent.Intent, _ *inputVaultFixture) { i.Process.Secrets[0].Use = "totp" }},
		{"revision", "request_item_revision_unavailable", func(_ *actionintent.Intent, v *inputVaultFixture) { v.items[0].Revision = 2 }},
		{"item", "request_item_revision_unavailable", func(_ *actionintent.Intent, v *inputVaultFixture) { v.items = nil }},
		{"field", "request_field_unavailable", func(_ *actionintent.Intent, v *inputVaultFixture) { v.items[0].Fields = nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			intent, vault := syntheticInput()
			tc.change(&intent, &vault)
			err := checkSecretReferences(intent, nil, vault.items)
			var diagnostic *actionintent.InputError
			if !errors.As(err, &diagnostic) || diagnostic.Code != tc.code {
				t.Fatal("wrong diagnostic category")
			}
			var output bytes.Buffer
			writeRequestInputError(&output, err, "create", true)
			if parsed, ok := actionintent.ParseInputError(output.Bytes()); !ok || parsed.GrantConsumed || parsed.ProcessStarted {
				t.Fatal("invalid structured diagnostic")
			}
		})
	}
}

func TestInputPreflightDoesNotCreateRequest(t *testing.T) {
	intent, vault := syntheticInput()
	vault.items[0].Fields[0].AgentPolicy = "never_agent"
	actions := &lifecycleActions{intents: map[string]actionintent.Intent{}}
	var out, stderr bytes.Buffer
	args := []string{"--summary", intent.Summary, "--inject", "itm_synthetic:fld_synthetic:1:C6S_SYNTHETIC_SHORT", "--json", "--", "/usr/bin/true"}
	if runtime.GOOS == "windows" {
		args[len(args)-1] = os.Args[0]
	}
	if createActionRequest(context.Background(), args, &out, &stderr, account.Profile{}, "synthetic", vault, actions) != 1 || len(actions.requests) != 0 || out.Len() != 0 {
		t.Fatal("invalid input created a request or emitted success output")
	}
	if diagnostic, ok := actionintent.ParseInputError(stderr.Bytes()); !ok || diagnostic.Operation != "create" || diagnostic.Code != "request_input_policy_denied" {
		t.Fatal("creation preflight diagnostic missing")
	}
	vault.items[0].Fields[0].AgentPolicy = "reference_only"
	if createActionRequest(context.Background(), args, &out, &stderr, account.Profile{}, "synthetic", vault, actions) != 0 || len(actions.requests) != 1 || actions.consumed != 0 {
		t.Fatal("creation failed or consumed a grant")
	}
}

type attachmentPreflightVault struct {
	attachmentVaultFixture
	checked []actionintent.AttachmentReference
	err     error
}

func (v *attachmentPreflightVault) ValidateAttachmentForInjection(_ context.Context, _ account.Profile, _ string, reference actionintent.AttachmentReference) error {
	reference.Environment = ""
	v.checked = append(v.checked, reference)
	return v.err
}

func TestCreateRequestPreflightsExactAttachment(t *testing.T) {
	args := []string{"--summary", "Synthetic request", "--inject-file", lifecycleItem + ":" + lifecycleAttachment + ":14:FILE_PATH", "--json", "--", "/usr/bin/true"}
	if runtime.GOOS == "windows" {
		args[len(args)-1] = os.Args[0]
	}
	want := actionintent.AttachmentReference{ItemID: lifecycleItem, AttachmentID: lifecycleAttachment, Revision: 14}
	vault := &attachmentPreflightVault{err: errors.New("synthetic private diagnostic")}
	actions := &lifecycleActions{intents: map[string]actionintent.Intent{}}
	var out, stderr bytes.Buffer
	if code := createActionRequest(context.Background(), args, &out, &stderr, account.Profile{}, "synthetic", vault, actions); code != 1 || len(actions.requests) != 0 || out.Len() != 0 {
		t.Fatal("failed preflight created a request or emitted success output")
	}
	if !strings.Contains(stderr.String(), "exact attachment revision") || strings.Contains(stderr.String(), "synthetic private diagnostic") {
		t.Fatal("expected a safe attachment preflight diagnostic")
	}
	vault.err = nil
	stderr.Reset()
	if code := createActionRequest(context.Background(), args, &out, &stderr, account.Profile{}, "synthetic", vault, actions); code != 0 || len(actions.requests) != 1 || actions.consumed != 0 {
		t.Fatal("eligible attachment did not produce one pending request")
	}
	if len(vault.checked) != 2 || vault.checked[0] != want || vault.checked[1] != want {
		t.Fatal("preflight did not verify the pinned reference on both attempts")
	}
	bound := actions.intents[actions.requests[0].ID].Process.Attachments
	want.Environment = "FILE_PATH"
	if len(bound) != 1 || bound[0] != want {
		t.Fatal("the posted intent did not preserve the pinned attachment binding")
	}
}

// This helper runs only inside a synthetic test child; it performs no external action.
func TestShortInputProcessHelper(t *testing.T) {
	value := os.Getenv("C6S_SYNTHETIC_SHORT")
	if value == "" {
		return
	}
	fmt.Fprintln(os.Stdout, "stdout-marker:"+value)
	fmt.Fprintln(os.Stderr, "stderr-marker:"+value)
	if len(value) < 4 {
		fmt.Fprintln(os.Stdout, "transformed:"+hex.EncodeToString([]byte(value)))
		fmt.Fprintln(os.Stderr, strings.Repeat("x", maximumProcessOutput+100))
	}
	os.Exit(7)
}

func TestShortApprovedExecutionDiscardsOutputAndRejectsReplay(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"7", "08", "314", "four", "한"} {
		intent, vault := syntheticInput()
		intent.Process.Executable = executable
		intent.Process.Arguments = []string{"-test.run=^TestShortInputProcessHelper$"}
		recordFiles(t, &intent)
		request := remote.ActionRequest{ID: "req_synthetic", State: "approved", GrantState: "available", ExpiresAt: time.Now().Add(time.Minute)}
		actions := &lifecycleActions{value: value, requests: []remote.ActionRequest{request}, intents: map[string]actionintent.Intent{request.ID: intent}}
		var out, stderr bytes.Buffer
		if executeActionRequest(context.Background(), []string{request.ID, "--json"}, &out, &stderr, account.Profile{}, "synthetic", vault, actions) != 0 {
			t.Fatal("synthetic execution failed")
		}
		var result struct {
			Stdout, Stderr, GrantState, OutputSuppressionReason string
			ExitCode                                            int
			OutputSuppressed, OutputTruncated                   bool
		}
		if json.Unmarshal(out.Bytes(), &result) != nil || result.ExitCode != 7 || result.GrantState != "consumed" || actions.consumed != 1 || stderr.Len() != 0 {
			t.Fatal("incorrect execution/grant result")
		}
		if len(value) < 4 {
			if !result.OutputSuppressed || result.OutputSuppressionReason != "short_protected_input" || result.Stdout != "" || result.Stderr != "" || result.OutputTruncated {
				t.Fatal("short protected output was retained or forwarded")
			}
		} else if result.OutputSuppressed || !strings.Contains(result.Stdout, "[REDACTED]") || strings.Contains(result.Stdout+result.Stderr, value) {
			t.Fatal("normal bounded redaction regressed")
		}
		out.Reset()
		stderr.Reset()
		if executeActionRequest(context.Background(), []string{request.ID, "--json"}, &out, &stderr, account.Profile{}, "synthetic", vault, actions) != 1 || actions.consumed != 1 {
			t.Fatal("consumed synthetic request replayed")
		}
	}
}

func TestDiscardWriterRetainsNoBytesAndEmptyRedactionIsIgnored(t *testing.T) {
	buffer := limitedBuffer{discard: true}
	input := bytes.Repeat([]byte("fixture"), maximumProcessOutput)
	if n, err := buffer.Write(input); err != nil || n != len(input) || len(buffer.Bytes()) != 0 || buffer.truncated {
		t.Fatal("discard writer retained output")
	}
	if string(redactOutput([]byte("unchanged"), []string{""})) != "unchanged" {
		t.Fatal("empty redaction changed output")
	}
}
