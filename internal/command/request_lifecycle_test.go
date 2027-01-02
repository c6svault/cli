package command

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/typedvault"
)

const lifecycleValue = "synthetic-lifecycle-protected-value"
const lifecycleFile = "synthetic-lifecycle-protected-file"
const lifecycleItem = "itm_01ARZ3NDEKTSV4RRFFQ69G5FAV"
const lifecycleAttachment = "att_01ARZ3NDEKTSV4RRFFQ69G5FAV"

// This store deliberately rejects changes: execution must not touch the account
// credential. All records belong to this test, not the OS Keychain.
type lifecycleCredential struct{ mutations atomic.Int32 }

func (*lifecycleCredential) Get(string) ([]byte, error) { return []byte(strings.Repeat("A", 43)), nil }
func (s *lifecycleCredential) Set(string, []byte) error {
	s.mutations.Add(1)
	return errors.New("credential mutation")
}
func (s *lifecycleCredential) Delete(string) error {
	s.mutations.Add(1)
	return errors.New("credential deletion")
}
func (*lifecycleCredential) Protection() string { return "synthetic-memory" }

// Model only the coordinator state boundary. Cryptographic decisions and SQL
// atomicity have their own tests; no production approval bypass is introduced.
type lifecycleActions struct {
	mu           sync.Mutex
	requests     []remote.ActionRequest
	intents      map[string]actionintent.Intent
	consumed     int
	issuedGrants map[string]remote.OneTimeGrant
	value        string
	keyMissing   bool
	forgotten    []string
}

func (f *lifecycleActions) ReadOTP(context.Context, account.Profile, string, string, string) (remote.OneTimeGrant, error) {
	return remote.OneTimeGrant{}, errors.New("unexpected code read")
}
func (f *lifecycleActions) End(_ context.Context, _ account.Profile, _ string, id string) error {
	return f.Forget("", id)
}
func (f *lifecycleActions) CanOpen(string, string) error {
	if f.keyMissing {
		return remote.ErrRequestKeyUnavailable
	}
	return nil
}
func (f *lifecycleActions) Forget(_ string, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.forgotten = append(f.forgotten, id)
	return nil
}
func (f *lifecycleActions) OpenDelivery(_ account.Profile, _ remote.ActionRequest, intent actionintent.Intent, grant remote.OneTimeGrant) (remote.ReleasedResult, error) {
	if grant.ConsumedAt == nil {
		return remote.ReleasedResult{}, errors.New("input requested without consumed grant")
	}
	return releaseFixture(intent, cmp.Or(f.value, lifecycleValue)), nil
}

func (f *lifecycleActions) Create(_ context.Context, _ account.Profile, _ string, _ remote.VaultConnection, intent actionintent.Intent) (remote.ActionRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := remote.ActionRequest{ID: fmt.Sprintf("req_synthetic_%d", len(f.requests)+1), State: "pending", GrantState: "none", ExpiresAt: time.Now().Add(time.Minute)}
	f.requests = append(f.requests, r)
	f.intents[r.ID] = intent
	return r, nil
}
func (f *lifecycleActions) List(context.Context, account.Profile, string, string) ([]remote.ActionRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]remote.ActionRequest(nil), f.requests...), nil
}
func (f *lifecycleActions) Open(_ account.Profile, r remote.ActionRequest) (actionintent.Intent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	intent, ok := f.intents[r.ID]
	if !ok {
		return actionintent.Intent{}, errors.New("unavailable synthetic request")
	}
	return intent, nil
}
func (f *lifecycleActions) Grant(_ context.Context, _ account.Profile, _ string, id string) (remote.OneTimeGrant, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.requests {
		if r.ID == id && r.State == "approved" && r.GrantState == "available" {
			if existing, ok := f.issuedGrants[id]; ok {
				return existing, nil
			}
			if f.issuedGrants == nil {
				f.issuedGrants = map[string]remote.OneTimeGrant{}
			}
			token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
			grant := remote.OneTimeGrant{RequestID: id, Token: &token, ExpiresAt: time.Now().Add(time.Minute)}
			f.issuedGrants[id] = grant
			return grant, nil
		}
	}
	return remote.OneTimeGrant{}, errors.New("grant unavailable")
}
func (f *lifecycleActions) Consume(_ context.Context, _ account.Profile, _ string, id, token string) (remote.OneTimeGrant, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, r := range f.requests {
		grant, ok := f.issuedGrants[id]
		if r.ID == id && r.State == "approved" && r.GrantState == "available" && ok && grant.Token != nil && *grant.Token == token && grant.ExpiresAt.After(time.Now()) {
			f.requests[i].GrantState = "consumed"
			f.consumed++
			consumedAt := time.Now()
			grant.ConsumedAt = &consumedAt
			f.issuedGrants[id] = grant
			return grant, nil
		}
	}
	return remote.OneTimeGrant{}, errors.New("grant unavailable")
}

type lifecycleVault struct{ attachmentVaultFixture }

func (lifecycleVault) ItemMetadata(context.Context, account.Profile, string, []string) ([]typedvault.ItemMetadata, error) {
	return fieldFixture(lifecycleItem, "fld_synthetic", "concealed", "approved_injection", 1), nil
}

func TestRequestLifecycleSurvivesChildFailureAndRejectsReplay(t *testing.T) {
	t.Setenv("C6S_TEST_EXECUTION_CONTEXT", "invoking-process")
	root := t.TempDir()
	profiles := account.NewFileStore(filepath.Join(root, "accounts.json"))
	profile, err := profiles.Upsert("https://synthetic.example", "google", "synthetic", "usr_synthetic", "org_synthetic", time.Now().Add(time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	profiles.Select(profile.ID)
	before, err := os.ReadFile(filepath.Join(root, "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	tokens := &lifecycleCredential{}
	actions := &lifecycleActions{intents: map[string]actionintent.Intent{}}
	vault := lifecycleVault{}
	call := func(args ...string) ([]byte, error) {
		t.Helper()
		var out, stderr bytes.Buffer
		code := runActionRequest(args[1:], &out, &stderr, profiles, tokens, vault, actions)
		for _, protected := range []string{lifecycleValue, lifecycleFile, strings.Repeat("A", 43)} {
			if strings.Contains(out.String()+stderr.String(), protected) {
				t.Fatal("protected test input escaped output redaction")
			}
		}
		if code != 0 {
			return out.Bytes(), fmt.Errorf("command exit %d", code)
		}
		return out.Bytes(), nil
	}
	create := []string{"request", "create", "--summary", "Synthetic lifecycle", "--inject", lifecycleItem + ":fld_synthetic:1:SYNTHETIC_TOKEN", "--inject-file", lifecycleItem + ":" + lifecycleAttachment + ":1:SYNTHETIC_FILE", "--json", "--", "/bin/sh", "-c", `printf '%s\n' "$SYNTHETIC_TOKEN"; cat "$SYNTHETIC_FILE"; printf '\n%s\n%s\n' "$C6S_TEST_EXECUTION_CONTEXT" "$SYNTHETIC_FILE"; exit 7`}
	if runtime.GOOS == "windows" {
		create = append(create[:len(create)-3], os.Args[0], "-test.run=^TestWindowsRequestFixture$")
	}
	out, err := call(create...)
	var request actionRequestView
	if err != nil || json.Unmarshal(out, &request) != nil || request.State != "pending" {
		t.Fatal("request creation failed")
	}
	if _, err := call("request", "execute", request.ID, "--json"); err == nil {
		t.Fatal("pending request executed")
	}
	// Test-only decision transition. There is no command or production API bypass.
	actions.mu.Lock()
	if actions.consumed != 0 {
		t.Error("pending request consumed a grant")
	}
	actions.requests[0].State, actions.requests[0].GrantState = "approved", "available"
	actions.mu.Unlock()
	out, err = call("request", "execute", request.ID, "--json")
	var executed struct {
		ExitCode   int    `json:"exitCode"`
		GrantState string `json:"grantState"`
		Stdout     string `json:"stdout"`
	}
	if err != nil || json.Unmarshal(out, &executed) != nil || executed.ExitCode != 7 || executed.GrantState != "consumed" || !strings.Contains(executed.Stdout, "invoking-process") {
		t.Fatal("execution did not preserve client context, child exit or consumed grant")
	}
	lines := strings.Split(strings.TrimSpace(executed.Stdout), "\n")
	if _, err := os.Stat(lines[len(lines)-1]); !os.IsNotExist(err) {
		t.Fatal("approved private file survived child failure")
	}
	if _, err := call("request", "execute", request.ID, "--json"); err == nil {
		t.Fatal("consumed grant replayed")
	}
	if _, err := call("request", "list", "--json"); err != nil {
		t.Fatal("metadata access ended after child failure")
	}
	if _, err := call(create...); err != nil {
		t.Fatal("new request failed after child failure")
	}
	actions.mu.Lock()
	consumed, count := actions.consumed, len(actions.requests)
	actions.mu.Unlock()
	after, err := os.ReadFile(filepath.Join(root, "accounts.json"))
	if err != nil || !bytes.Equal(before, after) || tokens.mutations.Load() != 0 || consumed != 1 || count != 2 {
		t.Fatal("execution changed account state or repeated a grant")
	}
}

type exactGrantActions struct {
	requestListFixture
	available, receipt                          remote.OneTimeGrant
	grantErr, consumeErr                        error
	grants, consumes, opened                    int
	expireDuringPreflight, mutateTokenOnConsume bool
}

func (a *exactGrantActions) Grant(context.Context, account.Profile, string, string) (remote.OneTimeGrant, error) {
	a.grants++
	if a.expireDuringPreflight {
		a.available.ExpiresAt = time.Now().Add(300 * time.Millisecond)
	}
	return a.available, a.grantErr
}
func (a *exactGrantActions) OpenDelivery(p account.Profile, r remote.ActionRequest, i actionintent.Intent, g remote.OneTimeGrant) (remote.ReleasedResult, error) {
	a.opened++
	return a.requestListFixture.OpenDelivery(p, r, i, g)
}
func (a *exactGrantActions) Consume(context.Context, account.Profile, string, string, string) (remote.OneTimeGrant, error) {
	a.consumes++
	if a.mutateTokenOnConsume {
		*a.available.Token = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
		a.receipt.Token = a.available.Token
	}
	return a.receipt, a.consumeErr
}

type grantReceiptProbeVault struct {
	inputVaultFixture
	downloads      int
	beforeDownload func()
}

func (v *grantReceiptProbeVault) DownloadAttachment(ctx context.Context, p account.Profile, t string, reference actionintent.AttachmentReference) (remote.EncryptedAttachment, error) {
	v.downloads++
	if v.beforeDownload != nil {
		v.beforeDownload()
	}
	return v.inputVaultFixture.DownloadAttachment(ctx, p, t, reference)
}

// Synthetic child only. A missing marker proves no child entered this helper.
func TestExactGrantReceiptChildFixture(t *testing.T) {
	marker := os.Getenv("C6S_TEST_GRANT_RECEIPT_MARKER")
	if marker == "" {
		return
	}
	relative, err := filepath.Rel(os.TempDir(), marker)
	if err != nil || !filepath.IsLocal(relative) || filepath.Base(relative) != "child-started" {
		t.Fatal("synthetic marker scope")
	}
	file, err := os.OpenFile(marker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal("synthetic marker")
	}
	_, writeErr := file.WriteString("synthetic child started")
	if closeErr := file.Close(); writeErr != nil || closeErr != nil {
		t.Fatal("synthetic marker write")
	}
}

func TestExecuteRequiresExactGrantReceiptsBeforeResolutionOrLaunch(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name                    string
		change                  func(*exactGrantActions)
		wantInputs, wantConsume int
		wantStart               bool
	}{
		{"grant absent", func(a *exactGrantActions) { a.grantErr = errors.New("synthetic unavailable") }, 0, 0, false},
		{"grant missing token", func(a *exactGrantActions) { a.available.Token = nil }, 0, 0, false},
		{"grant malformed token", func(a *exactGrantActions) { v := "not-a-valid-grant"; a.available.Token = &v }, 0, 0, false},
		{"grant wrong request", func(a *exactGrantActions) { a.available.RequestID += "-foreign" }, 0, 0, false},
		{"grant already consumed", func(a *exactGrantActions) { now := time.Now(); a.available.ConsumedAt = &now }, 0, 0, false},
		{"grant expired", func(a *exactGrantActions) { a.available.ExpiresAt = time.Now().Add(-time.Second) }, 0, 0, false},
		{"unknown consume", func(a *exactGrantActions) { a.consumeErr = errors.New("synthetic unknown outcome") }, 1, 1, false},
		{"empty consume", func(a *exactGrantActions) { a.receipt = remote.OneTimeGrant{} }, 1, 1, false},
		{"missing consumed timestamp", func(a *exactGrantActions) { a.receipt.ConsumedAt = nil }, 1, 1, false},
		{"wrong consume request", func(a *exactGrantActions) { a.receipt.RequestID += "-foreign" }, 1, 1, false},
		{"wrong consume token", func(a *exactGrantActions) {
			v := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32))
			a.receipt.Token = &v
		}, 1, 1, false},
		{"changed expiry", func(a *exactGrantActions) { a.receipt.ExpiresAt = a.receipt.ExpiresAt.Add(time.Second) }, 1, 1, false},
		{"late consumed timestamp", func(a *exactGrantActions) { v := a.receipt.ExpiresAt; a.receipt.ConsumedAt = &v }, 1, 1, false},
		{"expires in preflight", func(a *exactGrantActions) { a.expireDuringPreflight = true }, 1, 0, false},
		{"mutated transport token", func(a *exactGrantActions) { a.mutateTokenOnConsume = true }, 1, 1, false},
		{"exact confirmed", func(a *exactGrantActions) {}, 1, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "child-started")
			t.Setenv("C6S_TEST_GRANT_RECEIPT_MARKER", marker)
			intent, input := syntheticInput()
			intent.Process.Executable = executable
			intent.Process.Arguments = []string{"-test.run=^TestExactGrantReceiptChildFixture$"}
			intent.Process.Attachments = []actionintent.AttachmentReference{{ItemID: lifecycleItem, AttachmentID: lifecycleAttachment, Revision: 1, Environment: "C6S_SYNTHETIC_ATTACHMENT"}}
			recordFiles(t, &intent)
			request := remote.ActionRequest{ID: "req_synthetic", State: "approved", GrantState: "available", ExpiresAt: time.Now().Add(-time.Second)} // review deadline must not shorten legitimate grant
			token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
			available := remote.OneTimeGrant{RequestID: request.ID, Token: &token, ExpiresAt: time.Now().Add(time.Minute)}
			confirmed := available
			now := time.Now()
			confirmed.ConsumedAt = &now
			actions := &exactGrantActions{requestListFixture: requestListFixture{requests: []remote.ActionRequest{request}, intents: map[string]actionintent.Intent{request.ID: intent}}, available: available, receipt: confirmed}
			tc.change(actions)
			vault := &grantReceiptProbeVault{inputVaultFixture: input}
			if actions.expireDuringPreflight {
				vault.beforeDownload = func() { time.Sleep(max(0, time.Until(actions.available.ExpiresAt)) + 5*time.Millisecond) }
			}
			originalToken := token
			var out, stderr bytes.Buffer
			code := executeActionRequest(context.Background(), []string{request.ID, "--json"}, &out, &stderr, account.Profile{}, "synthetic", vault, actions)
			if actions.grants != 1 || actions.consumes != tc.wantConsume || *vault.reads != 0 || vault.downloads != tc.wantInputs {
				t.Fatal("receipt crossed preflight boundary or changed request count")
			}
			if tc.wantStart {
				if code != 0 || actions.opened != 1 {
					t.Fatal("exact confirmed receipt did not start synthetic child")
				}
				if data, e := os.ReadFile(marker); e != nil || string(data) != "synthetic child started" {
					t.Fatal("synthetic child marker control")
				}
			} else {
				if code != 1 || out.Len() != 0 || actions.opened != 0 {
					t.Fatal("unconfirmed receipt crossed materialization boundary")
				}
				if _, e := os.Stat(marker); !os.IsNotExist(e) {
					t.Fatal("child started with unconfirmed grant")
				}
			}
			if strings.Contains(stderr.String()+out.String(), originalToken) || strings.Contains(stderr.String()+out.String(), token) || strings.Contains(stderr.String()+out.String(), lifecycleValue) {
				t.Fatal("protected fixture data escaped")
			}
		})
	}
}

func TestExecutionNeedsTheRequestKeyBeforeConsuming(t *testing.T) {
	intent, vault := syntheticInput()
	recordFiles(t, &intent)
	session := actionintent.Intent{SchemaVersion: 5, Summary: "Codes", OTPSession: &actionintent.OTPSession{ItemID: lifecycleItem, FieldID: "fld_otp", Revision: 1}}
	for name, tc := range map[string]struct {
		intent  actionintent.Intent
		missing bool
		want    string
	}{
		"other CLI": {intent, true, "execute it on the CLI that created it"},
		"session":   {session, false, "c6s otp get"},
	} {
		request := remote.ActionRequest{ID: "req_synthetic", State: "approved", GrantState: "available"}
		actions := &lifecycleActions{keyMissing: tc.missing, requests: []remote.ActionRequest{request}, intents: map[string]actionintent.Intent{request.ID: tc.intent}}
		var out, stderr bytes.Buffer
		if executeActionRequest(context.Background(), []string{request.ID, "--json"}, &out, &stderr, account.Profile{}, "synthetic", vault, actions) != 1 ||
			actions.consumed != 0 || !strings.Contains(stderr.String(), tc.want) {
			t.Errorf("%s: consumed=%d stderr=%q", name, actions.consumed, stderr.String())
		}
	}
}

func TestExecutionInjectsApprovedCodeAndForgetsTheKey(t *testing.T) {
	intent, vault := syntheticInput()
	intent.Process.Executable, intent.Process.Arguments = os.Args[0], []string{"-test.run=^TestShortInputProcessHelper$"}
	intent.Process.Secrets[0].Use = "totp"
	recordFiles(t, &intent)
	request := remote.ActionRequest{ID: "req_synthetic", State: "approved", GrantState: "available"}
	actions := &lifecycleActions{requests: []remote.ActionRequest{request}, intents: map[string]actionintent.Intent{request.ID: intent}}
	var out, stderr bytes.Buffer
	if executeActionRequest(context.Background(), []string{request.ID, "--json"}, &out, &stderr, account.Profile{}, "synthetic", vault, actions) != 0 {
		t.Fatal(stderr.String())
	}
	if !strings.Contains(out.String(), "stdout-marker:[REDACTED]") || strings.Contains(out.String(), "048213") || len(actions.forgotten) != 1 || *vault.reads != 0 {
		t.Fatalf("unexpected execution output %q or key still held", out.String())
	}
}
