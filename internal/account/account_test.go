package account

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/deviceidentity"
	"github.com/c6svault/cli/internal/privatefile"
)

type memoryTokens struct{ values map[string][]byte }

func newMemoryTokens() *memoryTokens { return &memoryTokens{values: map[string][]byte{}} }
func (s *memoryTokens) Get(account string) ([]byte, error) {
	value, ok := s.values[account]
	if !ok {
		return nil, deviceidentity.ErrNotFound
	}
	return append([]byte(nil), value...), nil
}
func (s *memoryTokens) Set(account string, value []byte) error {
	s.values[account] = append([]byte(nil), value...)
	return nil
}
func (s *memoryTokens) Delete(account string) error { delete(s.values, account); return nil }
func (s *memoryTokens) Protection() string          { return "memory" }

func TestProfilesSetDefaultWithoutPersistingTokens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c6s", "accounts.json")
	store := NewFileStore(path)
	store.random = bytes.NewReader(bytes.Repeat([]byte{0x41}, 64))
	tokens := newMemoryTokens()
	manager := Manager{Profiles: store, Tokens: tokens}
	now := time.Date(2026, 8, 29, 12, 0, 0, 0, time.UTC)
	first, err := manager.StoreSession("https://c6s.example", "google", "work", strings.Repeat("A", 43),
		"usr_first", "org_first", now.Add(time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	store.random = bytes.NewReader(bytes.Repeat([]byte{0x42}, 64))
	second, err := manager.StoreSession("https://c6s.example", "apple", "personal", strings.Repeat("B", 43),
		"usr_second", "org_second", now.Add(time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetDefault("work"); err != nil {
		t.Fatal(err)
	}
	current, err := store.Resolve("")
	if err != nil || current.ID != first.ID || second.ID == first.ID {
		t.Fatalf("current = %#v, error = %v", current, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), strings.Repeat("A", 43)) || strings.Contains(string(data), strings.Repeat("B", 43)) ||
		strings.Contains(string(data), "accessToken") {
		t.Fatal("profile file contains a bearer credential")
	}
	if !privatefile.IsPrivate(path) {
		t.Fatal("profile permissions are not private")
	}
}

func TestProfileResolutionUsesExplicitThenDefaultAndRejectsAmbiguity(t *testing.T) {
	store := NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	store.random = bytes.NewReader(bytes.Repeat([]byte{0x41}, 64))
	now := time.Now().UTC()
	work, err := store.Upsert("https://c6s.example", "google", "work", "usr_work", "org_work", now.Add(time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	store.random = bytes.NewReader(bytes.Repeat([]byte{0x42}, 64))
	personal, err := store.Upsert("https://c6s.example", "google", "personal", "usr_personal", "org_personal", now.Add(time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := store.Resolve("")
	if err != nil || resolved.ID != work.ID {
		t.Fatalf("default = %#v, error = %v", resolved, err)
	}
	store.Select("personal")
	resolved, err = store.Resolve("")
	if err != nil || resolved.ID != personal.ID {
		t.Fatalf("selected = %#v, error = %v", resolved, err)
	}
	document, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	document.DefaultProfileID = ""
	if err := store.Save(document); err != nil {
		t.Fatal(err)
	}
	store.Select("")
	if _, err := store.Resolve(""); !errors.Is(err, ErrAmbiguousProfile) {
		t.Fatalf("ambiguous error = %v", err)
	}
}

func TestLegacyCurrentProfileMigratesToDefaultProfile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "accounts.json")
	now := time.Now().UTC().Truncate(time.Second)
	profile := Profile{ID: "acc_legacy", Alias: "work", Server: "https://c6s.example", Provider: "google",
		UserID: "usr_work", OrganizationID: "org_work", ExpiresAt: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now}
	legacy, _ := json.Marshal(map[string]any{"version": 1, "currentId": profile.ID, "profiles": []Profile{profile}})
	if err := os.WriteFile(path, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	document, err := NewFileStore(path).Load()
	if err != nil || document.Version != profileVersion || document.DefaultProfileID != profile.ID {
		t.Fatalf("document = %#v, error = %v", document, err)
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "currentId") || !strings.Contains(string(data), "defaultProfileId") {
		t.Fatalf("migration output = %s", data)
	}
}

func TestProfileAliasCannotBeReboundToAnotherUser(t *testing.T) {
	store := NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	store.random = bytes.NewReader(bytes.Repeat([]byte{0x41}, 64))
	now := time.Now().UTC()
	if _, err := store.Upsert("https://c6s.example", "google", "team", "usr_one", "org_one", now.Add(time.Hour), now); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Upsert("https://other.example", "apple", "TEAM", "usr_two", "org_two", now.Add(time.Hour), now); err == nil {
		t.Fatal("duplicate alias was accepted")
	}
}

func TestRefreshingStoreRotatesExpiredCredentialOnce(t *testing.T) {
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	refreshes := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/v1/auth/native/refresh" {
			http.NotFound(writer, request)
			return
		}
		refreshes++
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"accessToken":"`+strings.Repeat("N", 43)+`","refreshToken":"`+strings.Repeat("S", 43)+`","tokenType":"Bearer","expiresAt":"2026-09-01T12:15:00Z","refreshExpiresAt":"2026-10-01T12:00:00Z","user":{"id":"usr_test","personalOrganizationId":"org_test","state":"active","createdAt":"2026-08-29T11:00:00Z"}}`)
	}))
	defer server.Close()
	profiles := NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	tokens := newMemoryTokens()
	manager := Manager{Profiles: profiles, Tokens: tokens}
	profile, err := manager.StoreRefreshableSession(server.URL, "google", "default", strings.Repeat("A", 43),
		strings.Repeat("R", 43), "usr_test", "org_test", now.Add(-time.Minute), now.Add(30*24*time.Hour), now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	login := NewLoginService()
	login.Now = func() time.Time { return now }
	store := NewRefreshingStore(profiles, tokens, login)
	store.Now = func() time.Time { return now }
	for range 2 {
		value, err := store.Get(profile.ID)
		if err != nil || string(value) != strings.Repeat("N", 43) {
			t.Fatalf("token = %q, error = %v", value, err)
		}
	}
	if refreshes != 1 {
		t.Fatalf("refresh requests = %d, want 1", refreshes)
	}
}

func TestRefreshClassifiesEndedAndTemporarySessions(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		want   error
	}{
		{name: "ended", status: http.StatusUnauthorized, want: ErrSessionRefreshRejected},
		{name: "temporary", status: http.StatusServiceUnavailable, want: ErrSessionRefreshUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				writer.WriteHeader(test.status)
			}))
			defer server.Close()
			_, err := NewLoginService().Refresh(context.Background(), server.URL, strings.Repeat("R", 43))
			if !errors.Is(err, test.want) {
				t.Fatalf("error = %v, want %v", err, test.want)
			}
		})
	}
}

func TestLoginUsesLoopbackStatePKCEAndReturnsNoTokenInMetadata(t *testing.T) {
	for _, provider := range []string{"google", "apple"} {
		t.Run(provider, func(t *testing.T) { verifyProviderLogin(t, provider) })
	}
}

func verifyProviderLogin(t *testing.T, provider string) {
	t.Helper()
	var tokenRequest map[string]any
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	defer server.Close()
	mux.HandleFunc("GET /v1/auth/"+provider+"/authorize", func(writer http.ResponseWriter, request *http.Request) {
		redirectURI, err := url.Parse(request.URL.Query().Get("redirect_uri"))
		if err != nil || request.URL.Query().Get("client") != "cli" || request.URL.Query().Get("code_challenge") == "" || request.URL.Query().Get("intent") != "login" {
			t.Errorf("authorize query = %q", request.URL.RawQuery)
			return
		}
		query := redirectURI.Query()
		query.Set("code", strings.Repeat("C", 43))
		query.Set("state", request.URL.Query().Get("app_state"))
		redirectURI.RawQuery = query.Encode()
		go func() {
			response, err := http.Get(redirectURI.String())
			if err == nil {
				_ = response.Body.Close()
			}
		}()
		writer.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/auth/native/token", func(writer http.ResponseWriter, request *http.Request) {
		if err := json.NewDecoder(request.Body).Decode(&tokenRequest); err != nil {
			t.Error(err)
		}
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"accessToken":"`+strings.Repeat("T", 43)+`","refreshToken":"`+strings.Repeat("R", 43)+`","tokenType":"Bearer","expiresAt":"2026-08-29T12:15:00Z","refreshExpiresAt":"2026-09-28T12:00:00Z","user":{"id":"usr_test","personalOrganizationId":"org_test","state":"active","createdAt":"2026-08-29T11:00:00Z"}}`)
	})

	service := NewLoginService()
	service.Random = bytes.NewReader(bytes.Repeat([]byte{0x31}, 64))
	service.Now = func() time.Time { return time.Date(2026, 8, 29, 12, 0, 0, 0, time.UTC) }
	service.Timeout = 5 * time.Second
	service.OpenURL = func(value string) error {
		go func() {
			response, err := http.Get(value)
			if err == nil {
				_ = response.Body.Close()
			}
		}()
		return nil
	}
	result, err := service.Login(context.Background(), server.URL, provider)
	if err != nil {
		t.Fatal(err)
	}
	verifier, _ := tokenRequest["codeVerifier"].(string)
	if result.Provider != provider || result.AccessToken != strings.Repeat("T", 43) || result.UserID != "usr_test" || tokenRequest["client"] != "cli" ||
		len(verifier) != 43 || tokenRequest["sessionVersion"] != float64(2) {
		t.Fatalf("result = %#v, token request = %#v", result, tokenRequest)
	}
	encoded, _ := json.Marshal(result)
	if strings.Contains(string(encoded), strings.Repeat("T", 43)) {
		t.Fatal("login result JSON exposed the access token")
	}
}

func TestLoginRejectsUnknownProviderBeforeOpeningBrowser(t *testing.T) {
	service := NewLoginService()
	service.OpenURL = func(string) error { t.Fatal("unexpected browser open"); return nil }
	for _, provider := range []string{"", "github", "google/../../other", "Apple"} {
		if _, err := service.Login(context.Background(), DefaultServer, provider); err == nil {
			t.Fatal("unknown provider accepted")
		}
	}
}

func TestAccountEntryOutcomesAreAllowlistedAndActionable(t *testing.T) {
	for _, code := range []string{"signup_closed", "signup_limited", "consent_required", "verified_email_required", "account_not_found"} {
		message := loginOutcomeError(code).Error()
		if !strings.Contains(message, "("+code+"); ") || safeResult(code) != code {
			t.Fatalf("missing safe result or recovery guidance for %s", code)
		}
	}
	const untrusted = "arbitrary-provider-response\nprivate-data"
	if safeResult(untrusted) != "invalid" || strings.Contains(loginOutcomeError(untrusted).Error(), untrusted) {
		t.Fatal("untrusted callback content entered diagnostics")
	}
}

func TestResolveEmptyStoreIsDistinctFromUnknownAccount(t *testing.T) {
	store := NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	if _, err := store.Resolve(""); !errors.Is(err, ErrNoAccount) {
		t.Fatalf("empty store error = %v", err)
	}
}
