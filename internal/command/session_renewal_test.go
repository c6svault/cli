package command

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/actionintent"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/requestsettings"
)

// sessionServer keeps one session, and a renewal replaces it at once, as the service does.
type sessionServer struct {
	*httptest.Server
	mu           sync.Mutex
	access       string
	refresh      string
	renewals     int
	unavailable  int
	revoked      bool
	request      remote.ActionRequest
	ahead        time.Duration
	beforeAnswer func()
}

func (s *sessionServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/v1/auth/native/refresh" {
		var body struct {
			RefreshToken string `json:"refreshToken"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		s.mu.Lock()
		defer s.mu.Unlock()
		switch {
		case s.unavailable > 0:
			s.unavailable--
			w.WriteHeader(http.StatusServiceUnavailable)
		case s.revoked || body.RefreshToken != s.refresh:
			w.WriteHeader(http.StatusUnauthorized)
		default:
			s.renewals++
			s.access, s.refresh = strings.Repeat(string(rune('a'+s.renewals)), 43), strings.Repeat(string(rune('n'+s.renewals)), 43)
			now := time.Now().Add(s.ahead).UTC()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"accessToken": s.access, "refreshToken": s.refresh, "tokenType": "Bearer", "expiresAt": now.Add(time.Hour), "refreshExpiresAt": now.Add(720 * time.Hour),
				"user": map[string]any{"id": "usr_test", "personalOrganizationId": teamOrganization, "state": "active", "createdAt": now},
			})
		}
		return
	}
	if before := s.beforeAnswer; before != nil {
		s.beforeAnswer = nil
		before()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revoked || r.Header.Get("Authorization") != "Bearer "+s.access {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	_ = json.NewEncoder(w).Encode(remote.ActionRequestPage{Items: []remote.ActionRequest{s.request}})
}

// servedActions lists over HTTP like the real service; the grants stay synthetic.
type servedActions struct {
	*lifecycleActions
	service *remote.ActionService
}

func (a servedActions) List(ctx context.Context, profile account.Profile, token, state string) ([]remote.ActionRequest, error) {
	return a.service.List(ctx, profile, token, state)
}

type sessionFixture struct {
	server   *sessionServer
	profiles *account.FileStore
	profile  account.Profile
	actions  servedActions
	// Each c6s process has its own store over the same files.
	tokens, otherProcess *account.RefreshingStore
}

func (f *sessionFixture) at(now time.Time) {
	f.server.ahead = time.Until(now)
	f.tokens.Now = func() time.Time { return now }
	f.actions.service = remote.NewActionServiceForTest(f.server.Client(), nil, nil, rand.Reader, f.tokens.Now)
}

func newSessionFixture(t *testing.T) *sessionFixture {
	t.Helper()
	now := time.Now()
	intent, _ := syntheticInput()
	recordFiles(t, &intent)
	request := approvalState("approved", "available")
	request.OrganizationID, request.SourceDeviceID = teamOrganization, "dev_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	request.IntentEnvelope, request.IntentDigest, request.IssuedAt, request.CreatedAt = "synthetic", "synthetic", now, now
	server := &sessionServer{access: strings.Repeat("A", 43), refresh: strings.Repeat("R", 43), request: request}
	server.Server = httptest.NewTLSServer(server)
	t.Cleanup(server.Close)
	profiles := account.NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	base := &logoutTokens{values: map[string][]byte{}}
	profile, err := (account.Manager{Profiles: profiles, Tokens: base}).StoreRefreshableSession(server.URL, "google", "test",
		server.access, server.refresh, "usr_test", teamOrganization, now.Add(time.Hour), now.Add(720*time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	login := account.NewLoginService()
	login.HTTPClient = server.Client()
	f := &sessionFixture{server: server, profiles: profiles, profile: profile,
		tokens: account.NewRefreshingStore(profiles, base, login), otherProcess: account.NewRefreshingStore(profiles, base, login),
		actions: servedActions{lifecycleActions: &lifecycleActions{requests: []remote.ActionRequest{request}, intents: map[string]actionintent.Intent{approvalWaitID: intent}}}}
	f.otherProcess.Now = func() time.Time { return now.Add(56 * time.Minute) }
	f.at(now)
	return f
}

func (f *sessionFixture) renewElsewhere(t *testing.T) {
	t.Helper()
	if _, err := f.otherProcess.Get(f.profile.ID); err != nil {
		t.Error(err)
	}
}

func TestApprovalWaitOutlivesARenewalByAnotherCommand(t *testing.T) {
	f := newSessionFixture(t)
	f.server.beforeAnswer = func() { f.renewElsewhere(t) }
	var out, stderr bytes.Buffer
	code := runActionRequest([]string{"wait", approvalWaitID, "--execute", "--json"}, &out, &stderr, f.profiles, f.tokens, nil, f.actions)
	if code != 0 || stderr.Len() != 0 || f.actions.consumed != 1 || f.server.renewals != 1 {
		t.Fatalf("wait = %d %s, consumed %d, renewals %d", code, stderr.String(), f.actions.consumed, f.server.renewals)
	}
}

func awaitWithSession(t *testing.T, f *sessionFixture, sleep func(int)) (*approvalWaitDiagnostic, int) {
	t.Helper()
	token, err := f.tokens.Get(f.profile.ID)
	if err != nil {
		t.Fatal(err)
	}
	var sleeps []time.Duration
	runtime := instantApprovalRuntime(t, &sleeps)
	instant := runtime.sleep
	runtime.sleep = func(ctx context.Context, delay time.Duration) error {
		err := instant(ctx, delay)
		if sleep != nil {
			sleep(len(sleeps))
		}
		return err
	}
	session := newSessionRenewal(f.profiles, f.tokens, f.profile, string(token))
	// The service is read on each call, so that a test can move its clock.
	_, _, diagnostic := awaitActionDecision(context.Background(), approvalWaitID, f.profile, string(token), renewingActions{movingActions{f: f}, session}, runtime)
	return diagnostic, len(sleeps)
}

type movingActions struct {
	remoteActionService
	f *sessionFixture
}

func (m movingActions) List(ctx context.Context, p account.Profile, token, state string) ([]remote.ActionRequest, error) {
	return m.f.actions.List(ctx, p, token, state)
}
func (m movingActions) Open(p account.Profile, r remote.ActionRequest) (actionintent.Intent, error) {
	return m.f.actions.Open(p, r)
}

func TestApprovalWaitRenewsItsOwnEndedSession(t *testing.T) {
	f := newSessionFixture(t)
	f.server.request.State, f.server.request.GrantState = "pending", "none"
	f.server.unavailable = 1
	diagnostic, sleeps := awaitWithSession(t, f, func(count int) {
		switch count {
		case 1:
			f.at(time.Now().Add(61 * time.Minute))
		case 2:
			// The first renewal did not get through, and the wait goes on.
			f.server.request.State, f.server.request.GrantState = "approved", "available"
		}
	})
	if diagnostic != nil || sleeps != 2 || f.server.renewals != 1 {
		t.Fatalf("wait = %+v after %d sleeps, renewals %d", diagnostic, sleeps, f.server.renewals)
	}
}

func TestApprovalWaitStopsAtOnceWhenSignedOut(t *testing.T) {
	for name, end := range map[string]func(*sessionFixture){
		"revoked": func(f *sessionFixture) { f.server.revoked = true },
		"revoked and due for renewal": func(f *sessionFixture) {
			f.server.revoked = true
			f.at(time.Now().Add(56 * time.Minute))
		},
		"signed out here": func(f *sessionFixture) {
			f.server.revoked = true
			_ = f.tokens.Delete(f.profile.ID)
		},
	} {
		f := newSessionFixture(t)
		f.server.beforeAnswer = func() { end(f) }
		diagnostic, sleeps := awaitWithSession(t, f, nil)
		if diagnostic == nil || diagnostic.Code != "request_wait_authentication_required" || sleeps != 0 || f.server.renewals != 0 {
			t.Errorf("%s: %+v after %d sleeps, renewals %d", name, diagnostic, sleeps, f.server.renewals)
		}
	}
}

// unsavedMetadata fails once after the renewed session is stored.
type unsavedMetadata struct {
	*account.RefreshingStore
	failed bool
}

func (s *unsavedMetadata) Get(id string) ([]byte, error) {
	token, err := s.RefreshingStore.Get(id)
	if err == nil && !s.failed {
		s.failed = true
		return nil, account.ErrSessionMetadataUnavailable
	}
	return token, err
}

func TestApprovalWaitRetriesWhenSessionMetadataWasNotSaved(t *testing.T) {
	f := newSessionFixture(t)
	f.renewElsewhere(t)
	var sleeps []time.Duration
	old := strings.Repeat("A", 43)
	session := newSessionRenewal(f.profiles, &unsavedMetadata{RefreshingStore: f.tokens}, f.profile, old)
	_, _, diagnostic := awaitActionDecision(context.Background(), approvalWaitID, f.profile, old, renewingActions{f.actions, session}, instantApprovalRuntime(t, &sleeps))
	if diagnostic != nil || len(sleeps) != 1 {
		t.Fatalf("wait = %+v after %d sleeps", diagnostic, len(sleeps))
	}
}

// replacedSession refuses the first token of a command, from the chosen call on.
type replacedSession struct {
	remoteActionService
	tokens  *remotePolicyTokenStore
	current string
	from    string
}

func (a *replacedSession) check(call, token string) error {
	if call == a.from && a.current == "synthetic token" {
		a.current = "renewed token"
		for id := range a.tokens.values {
			a.tokens.values[id] = []byte(a.current)
		}
	}
	if token != a.current {
		return remote.ErrSessionExpired
	}
	return nil
}
func (a *replacedSession) List(ctx context.Context, p account.Profile, token, state string) ([]remote.ActionRequest, error) {
	if err := a.check("list", token); err != nil {
		return nil, err
	}
	return a.remoteActionService.List(ctx, p, token, state)
}
func (a *replacedSession) Grant(ctx context.Context, p account.Profile, token, id string) (remote.OneTimeGrant, error) {
	if err := a.check("grant", token); err != nil {
		return remote.OneTimeGrant{}, err
	}
	return a.remoteActionService.Grant(ctx, p, token, id)
}
func (a *replacedSession) Consume(ctx context.Context, p account.Profile, token, id, grant string) (remote.OneTimeGrant, error) {
	if err := a.check("consume", token); err != nil {
		return remote.OneTimeGrant{}, err
	}
	return a.remoteActionService.Consume(ctx, p, token, id, grant)
}
func (a *replacedSession) ReadOTP(ctx context.Context, p account.Profile, token, id, grant string) (remote.OneTimeGrant, error) {
	if err := a.check("otp", token); err != nil {
		return remote.OneTimeGrant{}, err
	}
	return a.remoteActionService.ReadOTP(ctx, p, token, id, grant)
}

func TestEveryWaitingCommandFollowsARenewedSession(t *testing.T) {
	for _, from := range []string{"list", "grant", "consume"} {
		var out, stderr bytes.Buffer
		share, asked := itemShareFixture(t)
		share.actions = &replacedSession{approvingActions{asked}, share.tokens.(*remotePolicyTokenStore), "synthetic token", from}
		if share.run([]string{"share", shareItem, "--email", "a@example.com"}, &out, &stderr) != 0 || asked.consumed != 1 {
			t.Errorf("share from %s: %s", from, stderr.String())
		}
		organization, asked := organizationFixture(t, `{}`)
		organization.actions = &replacedSession{organization.actions, organization.tokens.(*remotePolicyTokenStore), "synthetic token", from}
		if code, _, message := runOrganizationFixture(t, organization, "vault", "rename", teamVault, "Finance"); code != 0 || asked.consumed != 1 {
			t.Errorf("organization from %s: %s", from, message)
		}
	}
	change, deciding := itemChangeFixture(t, "approved", true)
	change.actions = &replacedSession{deciding, change.tokens.(*remotePolicyTokenStore), "synthetic token", "list"}
	var out, stderr bytes.Buffer
	if code, _ := change.runItemChange([]string{"set", lifecycleItem, "--remote", "--field", "password", "--value-stdin"}, strings.NewReader(changedValue), &out, &stderr); code != 0 {
		t.Errorf("item change: %s", stderr.String())
	}
	codes, profiles, tokens := otpSessionFixture(t)
	if runOTPSession([]string{"get", approvalWaitID}, &out, &stderr, profiles, tokens, nil, &replacedSession{codes, tokens, "synthetic token", "otp"}, requestsettings.Builtin()) != 0 {
		t.Errorf("otp get: %s", stderr.String())
	}
}

// expiringVault answers a download with the server's own refusal.
type expiringVault struct {
	connectedRemoteVault
	tokens *remotePolicyTokenStore
}

func (v expiringVault) DownloadAttachment(_ context.Context, p account.Profile, token string, _ actionintent.AttachmentReference) (remote.EncryptedAttachment, error) {
	if token == "synthetic token" {
		v.tokens.values[p.ID] = []byte("renewed token")
		return remote.EncryptedAttachment{}, &remote.Rejection{StatusCode: http.StatusUnauthorized}
	}
	return remote.EncryptedAttachment{CiphertextSHA256: token}, nil
}

func TestAttachmentDownloadFollowsARenewedSession(t *testing.T) {
	_, profiles, tokens := otpSessionFixture(t)
	profile, err := profiles.Resolve("")
	if err != nil {
		t.Fatal(err)
	}
	vault := renewingVault{expiringVault{tokens: tokens}, newSessionRenewal(profiles, tokens, profile, "synthetic token")}
	if got, err := vault.DownloadAttachment(context.Background(), profile, "synthetic token", actionintent.AttachmentReference{}); err != nil || got.CiphertextSHA256 != "renewed token" {
		t.Fatalf("download = %+v, %v", got, err)
	}
}
