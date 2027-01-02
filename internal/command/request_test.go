package command

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/attachmentcrypto"
	"github.com/c6svault/cli/internal/privatefile"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/sealedresult"
	"github.com/c6svault/cli/internal/typedvault"
)

type requestListFixture struct {
	requests []remote.ActionRequest
	intents  map[string]actionintent.Intent
}

func (f requestListFixture) Create(context.Context, account.Profile, string, remote.VaultConnection, actionintent.Intent) (remote.ActionRequest, error) {
	return remote.ActionRequest{}, errors.New("not implemented")
}
func (f requestListFixture) List(context.Context, account.Profile, string, string) ([]remote.ActionRequest, error) {
	return f.requests, nil
}
func (f requestListFixture) Open(_ account.Profile, request remote.ActionRequest) (actionintent.Intent, error) {
	intent, ok := f.intents[request.ID]
	if !ok {
		return actionintent.Intent{}, errors.New("invalid envelope")
	}
	return intent, nil
}
func (f requestListFixture) Grant(context.Context, account.Profile, string, string) (remote.OneTimeGrant, error) {
	return remote.OneTimeGrant{}, errors.New("not implemented")
}
func (f requestListFixture) Consume(context.Context, account.Profile, string, string, string) (remote.OneTimeGrant, error) {
	return remote.OneTimeGrant{}, errors.New("not implemented")
}

func (f requestListFixture) ReadOTP(context.Context, account.Profile, string, string, string) (remote.OneTimeGrant, error) {
	return remote.OneTimeGrant{}, errors.New("not implemented")
}
func (f requestListFixture) End(context.Context, account.Profile, string, string) error {
	return errors.New("not implemented")
}
func (f requestListFixture) CanOpen(string, string) error { return nil }
func (f requestListFixture) Forget(string, string) error  { return nil }
func (f requestListFixture) OpenDelivery(_ account.Profile, _ remote.ActionRequest, intent actionintent.Intent, _ remote.OneTimeGrant) (remote.ReleasedResult, error) {
	return releaseFixture(intent, lifecycleValue), nil
}

// releaseFixture is what an approver would release for exactly this intent.
func releaseFixture(intent actionintent.Intent, value string) remote.ReleasedResult {
	values, codes, files := intent.ResultBindings()
	released := remote.ReleasedResult{Values: map[string]string{}, Codes: map[string]remote.ReleasedCode{}, Attachments: map[string]sealedresult.AttachmentKey{}}
	for name := range values {
		released.Values[name] = value
	}
	for name := range codes {
		released.Codes[name] = remote.ReleasedCode{Code: "048213", SlotStart: time.Unix(0, 0), SlotEnd: time.Unix(30, 0)}
	}
	for name := range files {
		digest := sha256.Sum256([]byte(lifecycleFile))
		released.Attachments[name] = sealedresult.AttachmentKey{ContentKey: bytes.Repeat([]byte{5}, 32), PlaintextLength: len(lifecycleFile), PlaintextSHA256: hex.EncodeToString(digest[:])}
	}
	return released
}

// attachmentVaultFixture serves metadata and ciphertext, as the real vault does.
type attachmentVaultFixture struct{}

func (attachmentVaultFixture) ItemMetadata(context.Context, account.Profile, string, []string) ([]typedvault.ItemMetadata, error) {
	return nil, errors.New("unexpected synthetic metadata lookup")
}
func (attachmentVaultFixture) OrganizationItemMetadata(context.Context, account.Profile, string, actionintent.VaultReference, []string) ([]typedvault.ItemMetadata, error) {
	return nil, remote.ErrNoOrganizationKey
}
func (v attachmentVaultFixture) Status(string) (remote.VaultConnection, error) {
	return remote.VaultConnection{Connected: true}, nil
}
func (v attachmentVaultFixture) ValidateAttachmentForInjection(context.Context, account.Profile, string, actionintent.AttachmentReference) error {
	return nil
}
func (attachmentVaultFixture) DownloadAttachment(_ context.Context, _ account.Profile, _ string, reference actionintent.AttachmentReference) (remote.EncryptedAttachment, error) {
	context := attachmentcrypto.Context{OrganizationID: "org_synthetic", VaultID: "vlt_synthetic", ItemID: reference.ItemID, AttachmentID: reference.AttachmentID, Revision: reference.Revision}
	if reference.Vault != nil {
		context.OrganizationID, context.VaultID = reference.Vault.OrganizationID, reference.Vault.VaultID
	}
	aad := []byte("c6s/attachment/v1")
	for _, value := range []string{context.OrganizationID, context.VaultID, context.ItemID, context.AttachmentID} {
		aad = append(binary.BigEndian.AppendUint32(aad, uint32(len(value))), value...)
	}
	block, err := aes.NewCipher(bytes.Repeat([]byte{5}, 32))
	if err != nil {
		return remote.EncryptedAttachment{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return remote.EncryptedAttachment{}, err
	}
	ciphertext := gcm.Seal(make([]byte, 12), make([]byte, 12), []byte(lifecycleFile), binary.BigEndian.AppendUint64(aad, reference.Revision))
	digest := sha256.Sum256(ciphertext)
	return remote.EncryptedAttachment{Context: context, Ciphertext: ciphertext, CiphertextSHA256: hex.EncodeToString(digest[:])}, nil
}

func fieldFixture(item, field, kind, policy string, revision uint64) []typedvault.ItemMetadata {
	return []typedvault.ItemMetadata{{Summary: typedvault.Summary{ID: item, Title: "Synthetic item", Revision: revision}, Fields: []typedvault.FieldMetadata{{ID: field, Kind: kind, Sensitivity: "secret", AgentPolicy: policy}}}}
}

func TestParseActionIntentChecksReferenceMetadata(t *testing.T) {
	intent, machine, err := parseActionIntent([]string{"--summary", "Deploy", "--inject", "itm_1:fld_1:7:API_TOKEN", "--json", "--", "/usr/bin/env", "deploy"})
	if err != nil || !machine || intent.Process.Executable != "/usr/bin/env" {
		t.Fatalf("parseActionIntent() = %#v, %v, %v", intent, machine, err)
	}
	if err := checkSecretReferences(intent, nil, fieldFixture("itm_1", "fld_1", "concealed", "approved_injection", 7)); err != nil {
		t.Fatal(err)
	}
}

func TestRequestListShowsUnreadableRequestsWithoutAWarning(t *testing.T) {
	issued := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	fixture := requestListFixture{
		requests: []remote.ActionRequest{
			{ID: "req_unreadable", State: "approved", GrantState: "available", IssuedAt: issued, ExpiresAt: issued.Add(time.Minute)},
			{ID: "req_own", State: "pending", GrantState: "none", IssuedAt: issued, ExpiresAt: issued.Add(time.Minute)},
		},
		intents: map[string]actionintent.Intent{"req_own": {SchemaVersion: 5, Summary: "Own request"}},
	}
	var stdout, stderr strings.Builder
	if code := listActionRequests(context.Background(), []string{"--json"}, &stdout, &stderr, account.Profile{}, "token", fixture); code != 0 || stderr.Len() != 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
	var views []actionRequestView
	if err := json.Unmarshal([]byte(stdout.String()), &views); err != nil || len(views) != 2 || views[1].Summary != "Own request" || views[1].DetailsUnavailable {
		t.Fatalf("views = %q, %v", stdout.String(), err)
	}
	if view := views[0]; !view.DetailsUnavailable || view.EffectiveState != "approved" || !view.IssuedAt.Equal(issued) || view.Arguments == nil || view.SecretBindings == nil {
		t.Fatalf("view = %#v", view)
	}
	stdout.Reset()
	if code := listActionRequests(context.Background(), nil, &stdout, &stderr, account.Profile{}, "token", fixture); code != 0 || stderr.Len() != 0 || !strings.Contains(stdout.String(), "details not readable on this CLI") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func TestParseActionIntentEncodesZeroArgumentsAsArray(t *testing.T) {
	intent, _, err := parseActionIntent([]string{"--summary", "Run", "--inject", "itm_1:fld_1:1:TOKEN", "--", "/usr/bin/true"})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(intent)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"arguments":[]`) || strings.Contains(string(encoded), `"arguments":null`) {
		t.Fatalf("zero-argument intent = %s", encoded)
	}
}

func TestParseTOTPIntent(t *testing.T) {
	intent, machine, err := parseActionIntent([]string{"--summary", "Authenticate", "--inject-totp", "itm_1:fld_otp:7:OTP_CODE", "--json", "--", "/usr/bin/env"})
	if err != nil || !machine || intent.SchemaVersion != 5 || intent.Process.Secrets[0].Use != "totp" {
		t.Fatalf("parseActionIntent() = %#v, %v, %v", intent, machine, err)
	}
	if err := checkSecretReferences(intent, nil, fieldFixture("itm_1", "fld_otp", "totp_seed", "never_agent", 7)); err != nil {
		t.Fatal(err)
	}
}

func TestParseAndMaterializeAttachmentIntent(t *testing.T) {
	intent, _, err := parseActionIntent([]string{
		"--summary", "Use key", "--inject-file", lifecycleItem + ":" + lifecycleAttachment + ":2:KEY_FILE",
		"--", "/usr/bin/true",
	})
	if err != nil || intent.SchemaVersion != 5 || len(intent.Process.Attachments) != 1 {
		t.Fatalf("parseActionIntent() = %#v, %v", intent, err)
	}
	download, err := attachmentVaultFixture{}.DownloadAttachment(context.Background(), account.Profile{}, "", actionintent.AttachmentReference{ItemID: lifecycleItem, AttachmentID: lifecycleAttachment, Revision: 2})
	if err != nil {
		t.Fatal(err)
	}
	keys := releaseFixture(intent, "").Attachments
	bindings, redactions, cleanup, err := materializeAttachmentFiles(intent.Process.Attachments, []remote.EncryptedAttachment{download}, keys)
	if err != nil {
		t.Fatal(err)
	}
	path := bindings["KEY_FILE"]
	if !privatefile.IsPrivate(path) || len(redactions) != 1 || redactions[0] != lifecycleFile {
		t.Fatal("private file permissions/redaction failed")
	}
	cleanup()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("private file survived cleanup: %v", err)
	}
	download.Ciphertext[len(download.Ciphertext)-1] ^= 1
	if _, _, _, err := materializeAttachmentFiles(intent.Process.Attachments, []remote.EncryptedAttachment{download}, keys); err == nil {
		t.Fatal("changed ciphertext was materialized")
	}
}

func TestOTPSlotDelayWaitsOnlyForUnsafeFinalWindow(t *testing.T) {
	end := time.Unix(30, 0)
	for _, test := range []struct{ at, want int64 }{{10, 0}, {25, 0}, {29, 1050}} {
		now := time.Unix(test.at, 0)
		if got := otpSlotDelay(remote.OneTimeGrant{ServerTime: &now, OTPSlotEndsAt: &end}, 5*time.Second); got.Milliseconds() != test.want {
			t.Fatalf("delay at %d = %s", test.at, got)
		}
	}
	if otpSlotDelay(remote.OneTimeGrant{}, 5*time.Second) != 0 {
		t.Fatal("a request without codes waited")
	}
}

func TestIntentUsesTOTPOnlyForExplicitDerivedReference(t *testing.T) {
	value := actionintent.Intent{Process: actionintent.Process{Secrets: []actionintent.SecretReference{{Use: "value"}}}}
	if intentUsesTOTP(value) {
		t.Fatal("ordinary value intent reported TOTP use")
	}
	value.Process.Secrets = append(value.Process.Secrets, actionintent.SecretReference{Use: "totp"})
	if !intentUsesTOTP(value) {
		t.Fatal("TOTP intent was not detected")
	}
}

func TestEffectiveActionRequestStateSeparatesDecisionAndGrant(t *testing.T) {
	tests := []struct {
		request remote.ActionRequest
		want    string
	}{
		{request: remote.ActionRequest{State: "pending", GrantState: "none"}, want: "pending"},
		{request: remote.ActionRequest{State: "approved", GrantState: "available"}, want: "executable"},
		{request: remote.ActionRequest{State: "approved", GrantState: "consumed"}, want: "executed"},
		{request: remote.ActionRequest{State: "approved", GrantState: "expired"}, want: "expired"},
		{request: remote.ActionRequest{State: "rejected", GrantState: "none"}, want: "rejected"},
	}
	for _, test := range tests {
		if got := effectiveActionRequestState(test.request); got != test.want {
			t.Fatalf("effectiveActionRequestState(%#v) = %q, want %q", test.request, got, test.want)
		}
	}
}

func TestExecutionUsesGrantLifecycleInsteadOfRequestReviewExpiry(t *testing.T) {
	request := remote.ActionRequest{State: "approved", GrantState: "available", ExpiresAt: time.Now().Add(-time.Minute)}
	if err := actionRequestExecutionError(request); err != nil {
		t.Fatalf("available grant was rejected after request review expiry: %v", err)
	}
	request.GrantState = "consumed"
	if err := actionRequestExecutionError(request); err == nil || !strings.Contains(err.Error(), "consumed") {
		t.Fatalf("consumed grant error = %v", err)
	}
	request.GrantState = "expired"
	if err := actionRequestExecutionError(request); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired grant error = %v", err)
	}
}

func TestParseRequestWaitArguments(t *testing.T) {
	requestID, timeout, execute, machine, err := parseRequestWaitArguments([]string{approvalWaitID, "--timeout", "45s", "--execute", "--json"})
	if err != nil || requestID != approvalWaitID || timeout != 45*time.Second || !execute || !machine {
		t.Fatalf("parseRequestWaitArguments() = %q, %s, %v, %v, %v", requestID, timeout, execute, machine, err)
	}
	if _, _, _, _, err := parseRequestWaitArguments([]string{approvalWaitID, "--timeout", "500ms"}); err == nil {
		t.Fatal("unsafe polling timeout was accepted")
	}
	if _, _, _, _, err := parseRequestWaitArguments([]string{approvalWaitID, "--callback", "https://example.com"}); err == nil {
		t.Fatal("unsupported callback was accepted")
	}
	for _, id := range []string{"", "req_123", "synthetic-private-token", "req_01ARZ3NDEKTSV4RRFFQ69G5FA!", "req_01ARZ3NDEKTSV4RRFFQ69G5FAI"} {
		if _, _, _, _, err := parseRequestWaitArguments([]string{id}); err == nil {
			t.Fatal("invalid request identifier accepted")
		}
	}
}

func TestRedactOutput(t *testing.T) {
	result := string(redactOutput([]byte("before secret-value after"), []string{"secret-value"}))
	if strings.Contains(result, "secret-value") || result != "before [REDACTED] after" {
		t.Fatalf("redacted output = %q", result)
	}
}
