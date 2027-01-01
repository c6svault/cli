package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/localvault"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/requestsettings"
	"github.com/c6svault/cli/internal/typedvault"
)

// RFC 6238 Appendix B public test seed; never read a real profile or vault.
const otpSyntheticURI = "otpauth://totp/Example:synthetic?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example&algorithm=SHA1&digits=8&period=30"

type otpSessionActions struct {
	lifecycleActions
	now     time.Time
	reads   int
	readErr error
	openErr error
}

func (a *otpSessionActions) ReadOTP(_ context.Context, _ account.Profile, _, id, token string) (remote.OneTimeGrant, error) {
	a.reads++
	if a.readErr != nil {
		return remote.OneTimeGrant{}, a.readErr
	}
	return remote.OneTimeGrant{RequestID: id, Token: &token, ServerTime: &a.now, ExpiresAt: time.Unix(600, 0)}, nil
}
func (a *otpSessionActions) OpenDelivery(_ account.Profile, _ remote.ActionRequest, intent actionintent.Intent, grant remote.OneTimeGrant) (remote.ReleasedResult, error) {
	start := grant.ServerTime.Truncate(30 * time.Second)
	return remote.ReleasedResult{Codes: map[string]remote.ReleasedCode{intent.OTPSession.FieldID: {Code: fmt.Sprintf("%06d", start.Unix()), SlotStart: start, SlotEnd: start.Add(30 * time.Second)}}}, a.openErr
}

func otpSessionFixture(t *testing.T) (*otpSessionActions, *account.FileStore, *remotePolicyTokenStore) {
	t.Helper()
	profiles := account.NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	p, err := profiles.Upsert("https://c6s.example.invalid", "google", "test", "usr_test", "org_test", time.Now().Add(time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	intent := actionintent.Intent{SchemaVersion: 5, Summary: "Codes", OTPSession: &actionintent.OTPSession{ItemID: lifecycleItem, FieldID: "fld_otp", Revision: 4}}
	return &otpSessionActions{now: time.Unix(65, 0), lifecycleActions: lifecycleActions{
		requests: []remote.ActionRequest{approvalState("approved", "available")}, intents: map[string]actionintent.Intent{approvalWaitID: intent},
	}}, profiles, &remotePolicyTokenStore{values: map[string][]byte{p.ID: []byte("synthetic token")}}
}

func TestOTPSessionRequestPinsOneField(t *testing.T) {
	actions, profiles, tokens := otpSessionFixture(t)
	actions.requests = nil
	vault := inputVaultFixture{items: fieldFixture(lifecycleItem, "fld_otp", "totp_seed", "never_agent", 4), reads: new(int)}
	var out, stderr bytes.Buffer
	if runOTPSession([]string{"session", lifecycleItem, "--duration", "7m", "--json"}, &out, &stderr, profiles, tokens, vault, actions, requestsettings.Builtin()) != 0 {
		t.Fatal(stderr.String())
	}
	var view actionRequestView
	want := actionintent.OTPSession{ItemID: lifecycleItem, FieldID: "fld_otp", Revision: 4}
	if json.Unmarshal(out.Bytes(), &view) != nil || view.OTPSession == nil || *view.OTPSession != want || len(actions.requests) != 1 || actions.intents[view.ID].ExecutionTTLSeconds != 420 {
		t.Fatalf("session = %s", out.String())
	}
	for name, change := range map[string]func(*typedvault.ItemMetadata){
		"otp_field_ineligible": func(i *typedvault.ItemMetadata) { i.Fields[0].AgentPolicy = "approved_injection" },
		"otp_field_not_found":  func(i *typedvault.ItemMetadata) { i.Fields[0].Kind = "concealed" },
		"otp_field_ambiguous":  func(i *typedvault.ItemMetadata) { i.Fields = append(i.Fields, i.Fields[0]) },
		"otp_item_not_found":   func(i *typedvault.ItemMetadata) { i.ID = "itm_other" },
	} {
		vault.items = fieldFixture(lifecycleItem, "fld_otp", "totp_seed", "never_agent", 4)
		change(&vault.items[0])
		stderr.Reset()
		if runOTPSession([]string{"session", lifecycleItem, "--json"}, &out, &stderr, profiles, tokens, vault, actions, requestsettings.Builtin()) != 1 || !strings.Contains(stderr.String(), name) || len(actions.requests) != 1 {
			t.Errorf("%s: %s", name, stderr.String())
		}
	}
}

func TestOTPGetReadsRepeatedlyWithoutConsuming(t *testing.T) {
	actions, profiles, tokens := otpSessionFixture(t)
	for range 2 {
		var out, stderr bytes.Buffer
		if runOTPSession([]string{"get", approvalWaitID, "--json"}, &out, &stderr, profiles, tokens, nil, actions, requestsettings.Builtin()) != 0 {
			t.Fatal(stderr.String())
		}
		var got otpCodeResult
		if json.Unmarshal(out.Bytes(), &got) != nil || got.Code != "000060" || got.RemainingSeconds != 25 || got.PeriodSeconds != 30 || got.SessionExpiresAt.Unix() != 600 || stderr.Len() != 0 {
			t.Fatalf("code result = %s", out.String())
		}
	}
	if actions.reads != 2 || actions.consumed != 0 || len(actions.forgotten) != 0 {
		t.Fatal("reading a code used up the session")
	}
}

func TestOTPGetWaitsForAFreshCode(t *testing.T) {
	actions, _, _ := otpSessionFixture(t)
	actions.now = time.Unix(88, 0)
	wait := func(_ context.Context, delay time.Duration) error {
		if delay != 2050*time.Millisecond {
			t.Fatalf("delay = %s", delay)
		}
		actions.now = time.Unix(90, 0)
		return nil
	}
	got, err := readOTPSession(context.Background(), approvalWaitID, 5*time.Second, account.Profile{}, "synthetic", actions, wait)
	if err != nil || got.Code != "000090" || got.RemainingSeconds != 30 || actions.reads != 2 {
		t.Fatalf("fresh code = %#v, %v", got, err)
	}
}

func TestOTPGetExplainsUnavailableSessions(t *testing.T) {
	for want, change := range map[string]func(*otpSessionActions){
		"otp_session_pending":         func(a *otpSessionActions) { a.requests[0] = approvalState("pending", "none") },
		"otp_session_rejected":        func(a *otpSessionActions) { a.requests[0] = approvalState("rejected", "none") },
		"otp_session_ended":           func(a *otpSessionActions) { a.readErr = remote.ErrGrantConsumed },
		"otp_session_not_found":       func(a *otpSessionActions) { a.requests = nil },
		"otp_session_key_unavailable": func(a *otpSessionActions) { a.openErr = remote.ErrRequestKeyUnavailable },
		"otp_session_required": func(a *otpSessionActions) {
			a.intents[approvalWaitID], _ = syntheticInput()
		},
	} {
		actions, profiles, tokens := otpSessionFixture(t)
		change(actions)
		var out, stderr bytes.Buffer
		if runOTPSession([]string{"get", approvalWaitID, "--json"}, &out, &stderr, profiles, tokens, nil, actions, requestsettings.Builtin()) != 1 || out.Len() != 0 || !strings.Contains(stderr.String(), want+`"`) {
			t.Errorf("%s: %s", want, stderr.String())
		}
	}
}

func TestOTPInvalidUsageFailsBeforeCredentials(t *testing.T) {
	for _, args := range [][]string{
		{"get"}, {"get", "Title"}, {"get", "itm_test"}, {"get", approvalWaitID, "--min-validity", "-1s"},
		{"get", approvalWaitID, "--min-validity", "61s"}, {"get", approvalWaitID, "--min-validity", "0.1s"}, {"get", approvalWaitID, "--output", "file"},
		{"session"}, {"session", "itm_test\nPRIVATE"}, {"session", "itm_test", "--field"}, {"session", "itm_test", "--duration", "25h"}, {"session", "itm_test", "--yes"},
		{"policy", "itm_test", "--field", "fld_otp", "--revision", "4", "--code-policy", "allow_read", "--yes"}, {"other"},
	} {
		var out, stderr bytes.Buffer
		if code := Run(append([]string{"otp"}, append(args, "--json")...), &out, &stderr, "test"); code != 2 || out.Len() != 0 {
			t.Fatal("invalid syntax touched credentials or printed output", args)
		}
		if strings.Contains(stderr.String(), "PRIVATE") {
			t.Fatal("invalid identifier echoed")
		}
	}
}

func TestOTPHelpNeverLoadsProfile(t *testing.T) {
	for _, args := range [][]string{{"otp"}, {"otp", "-h"}, {"otp", "get", "--help"}, {"help", "otp", "session"}} {
		var out, stderr bytes.Buffer
		if Run(args, &out, &stderr, "test") != 0 || out.Len() == 0 || stderr.Len() != 0 {
			t.Fatal("OTP help requires account")
		}
	}
}

func TestOTPFailureCategoriesNeverEchoRemoteDetails(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code string
	}{
		{context.Canceled, "otp_cancelled"},
		{context.DeadlineExceeded, "otp_timeout"},
		{remote.ErrSessionExpired, "otp_authentication_required"},
		{remote.ErrNotRegistered, "otp_vault_not_connected"},
		{remote.ErrApprovalRequired, "otp_access_denied"},
		{&remote.ItemDecryptionError{ItemID: "PRIVATE", Revision: 3}, "otp_decryption_failed"},
		{&remote.ItemDocumentError{ItemID: "PRIVATE", Revision: 3}, "otp_document_invalid"},
		{remote.ErrInvalidResponse, "otp_invalid_response"},
		{&remote.Rejection{StatusCode: 409}, "otp_request_rejected"},
		{errors.New("PRIVATE " + otpSyntheticURI), "otp_remote_unavailable"},
	} {
		var out bytes.Buffer
		if writeOTPFailure(&out, true, tc.err) != 1 {
			t.Fatal("wrong exit status")
		}
		var result map[string]string
		if json.Unmarshal(out.Bytes(), &result) != nil || result["code"] != tc.code || result["operation"] != "otp" {
			t.Fatal("wrong fixed error category")
		}
		if strings.Contains(out.String(), "PRIVATE") || strings.Contains(out.String(), "GEZDG") {
			t.Fatal("diagnostic leaked protected error data")
		}
	}
}

func TestOTPSyncMappingPreservesDerivedPolicy(t *testing.T) {
	item := localvault.Item{ID: "itm_local", Title: "Synthetic", Kind: "login", Revision: 1, Fields: []localvault.Field{{ID: "fld_otp", Kind: "totp_seed", Sensitive: true, AgentPolicy: "never_agent", OTPCodePolicy: "allow_read", Value: otpSyntheticURI}}}
	got := mapLocalItem(item).Fields()[0]
	if got.OTPCodePolicy != "allow_read" || got.AgentPolicy != "never_agent" || got.Value != otpSyntheticURI {
		t.Fatal("sync mapping lost code policy or changed seed")
	}
}
