package command

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/deviceidentity"
)

type logoutTokens struct {
	values            map[string][]byte
	getErr, deleteErr error
	afterDelete       func()
}

func (s *logoutTokens) Get(id string) ([]byte, error) {
	if s.getErr != nil {
		return nil, s.getErr
	}
	value, ok := s.values[id]
	if !ok {
		return nil, deviceidentity.ErrNotFound
	}
	return append([]byte(nil), value...), nil
}
func (s *logoutTokens) Set(id string, value []byte) error {
	s.values[id] = append([]byte(nil), value...)
	return nil
}
func (s *logoutTokens) Delete(id string) error {
	if s.deleteErr != nil {
		return s.deleteErr
	}
	delete(s.values, id)
	if s.afterDelete != nil {
		s.afterDelete()
	}
	return nil
}
func (s *logoutTokens) Protection() string { return "synthetic" }

type logoutTransport func(*http.Request) (*http.Response, error)

func (f logoutTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestLogoutRemovesExpiredSessionWithoutRenewing(t *testing.T) {
	now := time.Now().UTC()
	profiles := account.NewFileStore(t.TempDir() + "/accounts.json")
	tokens := &logoutTokens{values: map[string][]byte{}}
	profile, err := (account.Manager{Profiles: profiles, Tokens: tokens}).StoreRefreshableSession(
		"https://c6s.example", "google", "work", strings.Repeat("A", 43), strings.Repeat("R", 43),
		"usr_work", "org_work", now.Add(-time.Hour), now.Add(-time.Minute), now)
	if err != nil {
		t.Fatal(err)
	}
	login := account.NewLoginService()
	login.HTTPClient = &http.Client{Transport: logoutTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodDelete || r.URL.Path != "/v1/sessions/current" {
			t.Error("logout attempted session renewal")
		}
		return nil, errors.New("synthetic offline")
	})}
	var stdout, stderr bytes.Buffer
	code := runAccount([]string{"logout"}, &stdout, &stderr, profiles,
		account.NewRefreshingStore(profiles, tokens, login), login, nil, nil, nil, "https://c6s.example")
	if code != 0 {
		t.Fatalf("logout exit = %d; stderr = %q", code, stderr.String())
	}
	if _, err := tokens.Get(profile.ID); !errors.Is(err, deviceidentity.ErrNotFound) {
		t.Fatal("logout retained the expired credential")
	}
	if _, err := profiles.Resolve(profile.ID); !errors.Is(err, account.ErrAccountNotFound) {
		t.Fatal("logout retained the selected profile")
	}
}

func TestLogoutStoredCredentialAndRemoteOutcomes(t *testing.T) {
	for _, test := range []struct {
		name                                    string
		legacy                                  bool
		expiry                                  time.Duration
		status                                  int
		offline, missing, malformed, unreadable bool
		warning                                 bool
	}{
		{name: "legacy success", legacy: true, status: http.StatusNoContent},
		{name: "refreshable success", status: http.StatusNoContent},
		{name: "expired refresh success", expiry: -time.Hour, status: http.StatusNoContent},
		{name: "rejected expired access", status: http.StatusUnauthorized, warning: true},
		{name: "forbidden", status: http.StatusForbidden, warning: true},
		{name: "server unavailable", status: http.StatusServiceUnavailable, warning: true},
		{name: "offline", offline: true, warning: true},
		{name: "missing credential", missing: true, warning: true},
		{name: "malformed credential", malformed: true, warning: true},
		{name: "unreadable credential", unreadable: true, warning: true},
	} {
		for _, machineReadable := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/json=%t", test.name, machineReadable), func(t *testing.T) {
				now := time.Now().UTC()
				profiles := account.NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
				tokens := &logoutTokens{values: map[string][]byte{}}
				manager := account.Manager{Profiles: profiles, Tokens: tokens}
				access, refresh := strings.Repeat("A", 43), strings.Repeat("R", 43)
				expiry := test.expiry
				if expiry == 0 {
					expiry = time.Hour
				}
				first, err := manager.StoreRefreshableSession("https://c6s.example", "google", "work", access, refresh,
					"usr_work", "org_work", now.Add(-time.Hour), now.Add(expiry), now)
				if err != nil {
					t.Fatal(err)
				}
				other, err := manager.StoreSession("https://c6s.example", "apple", "personal", strings.Repeat("B", 43),
					"usr_personal", "org_personal", now.Add(time.Hour), now)
				if err != nil {
					t.Fatal(err)
				}
				otherCredential := append([]byte(nil), tokens.values[other.ID]...)
				// Sentinel entries ensure only the selected credential key is ever deleted.
				tokens.values["vault-root"] = []byte("synthetic vault root")
				tokens.values["device-identity"] = []byte("synthetic device identity")
				profiles.Select(first.ID)
				if machineReadable {
					if _, err := profiles.SetDefault(other.ID); err != nil {
						t.Fatal(err)
					}
				}
				if test.legacy {
					tokens.values[first.ID] = []byte(access)
				}
				if test.missing {
					delete(tokens.values, first.ID)
					tokens.deleteErr = deviceidentity.ErrNotFound
				}
				if test.malformed {
					tokens.values[first.ID] = []byte(`{"accessToken":"synthetic-secret"}`)
				}
				if test.unreadable {
					tokens.getErr = errors.New("synthetic-secret backend read error")
				}
				var requests int
				login := account.NewLoginService()
				login.HTTPClient = &http.Client{Transport: logoutTransport(func(r *http.Request) (*http.Response, error) {
					requests++
					if r.Method != http.MethodDelete || r.URL.Path != "/v1/sessions/current" || r.URL.Host != "c6s.example" {
						t.Error("logout sent an unexpected request or attempted renewal")
					}
					if r.Header.Get("Authorization") != "Bearer "+access {
						t.Error("logout did not use the decoded access token")
					}
					if test.offline {
						return nil, errors.New("synthetic-secret transport error")
					}
					return &http.Response{StatusCode: test.status, Body: io.NopCloser(strings.NewReader("synthetic-secret response")), Header: make(http.Header)}, nil
				})}
				args := []string{"logout"}
				if machineReadable {
					args = append(args, "--json")
				}
				var stdout, stderr bytes.Buffer
				code := runAccount(args, &stdout, &stderr, profiles, account.NewRefreshingStore(profiles, tokens, login), login, nil, nil, nil, "https://c6s.example")
				if code != 0 {
					t.Fatalf("exit %d", code)
				}
				wantRequests := 1
				if test.missing || test.malformed || test.unreadable {
					wantRequests = 0
				}
				if requests != wantRequests {
					t.Fatalf("requests %d; want %d", requests, wantRequests)
				}
				if strings.Contains(stderr.String(), "revocation could not be confirmed") != test.warning {
					t.Fatalf("unexpected warning: %q", stderr.String())
				}
				if _, ok := tokens.values[first.ID]; ok {
					t.Fatal("selected credential survived")
				}
				document, err := profiles.Load()
				if err != nil || len(document.Profiles) != 1 || document.Profiles[0] != other || document.DefaultProfileID != other.ID {
					t.Fatal("logout changed another profile or the default selection")
				}
				if !bytes.Equal(tokens.values[other.ID], otherCredential) || string(tokens.values["vault-root"]) != "synthetic vault root" || string(tokens.values["device-identity"]) != "synthetic device identity" {
					t.Fatal("logout changed unrelated credentials, vault keys, or device identity")
				}
				if machineReadable {
					var removed account.Profile
					if json.Unmarshal(stdout.Bytes(), &removed) != nil || removed.ID != first.ID {
						t.Fatal("invalid logout JSON")
					}
				} else if stdout.String() != "Logged out work\n" {
					t.Fatal("invalid logout output")
				}
				for _, secret := range []string{access, refresh, "synthetic-secret", "synthetic vault root", "synthetic device identity"} {
					if strings.Contains(stdout.String()+stderr.String(), secret) {
						t.Fatal("logout leaked secret or backend text")
					}
				}
			})
		}
	}
}

func TestLogoutLocalFailures(t *testing.T) {
	for _, stage := range []string{"delete", "profile"} {
		t.Run(stage, func(t *testing.T) {
			now := time.Now().UTC()
			path := filepath.Join(t.TempDir(), "accounts.json")
			profiles := account.NewFileStore(path)
			tokens := &logoutTokens{values: map[string][]byte{}}
			profile, err := (account.Manager{Profiles: profiles, Tokens: tokens}).StoreSession("https://c6s.example", "google", "work", strings.Repeat("A", 43), "usr_work", "org_work", now.Add(time.Hour), now)
			if err != nil {
				t.Fatal(err)
			}
			if stage == "delete" {
				tokens.deleteErr = errors.New("synthetic-secret deletion failure")
			} else {
				tokens.afterDelete = func() {
					if err := os.Rename(path, path+".saved"); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(path, 0o700); err != nil {
						t.Fatal(err)
					}
				}
			}
			login := account.NewLoginService()
			login.HTTPClient = &http.Client{Transport: logoutTransport(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("synthetic-secret offline")
			})}
			var stdout, stderr bytes.Buffer
			code := runAccount([]string{"logout", "--json"}, &stdout, &stderr, profiles, account.NewRefreshingStore(profiles, tokens, login), login, nil, nil, nil, "https://c6s.example")
			if code != 1 || stdout.Len() != 0 || strings.Contains(stderr.String(), "synthetic-secret") {
				t.Fatal("local failure was not reported safely")
			}
			if stage == "delete" {
				if !strings.Contains(stderr.String(), "credential could not be removed") {
					t.Fatal("missing delete failure")
				}
				if _, err := profiles.Resolve(profile.ID); err != nil {
					t.Fatal("profile removed after failed deletion")
				}
				if _, ok := tokens.values[profile.ID]; !ok {
					t.Fatal("credential changed after failed deletion")
				}
			} else {
				if !strings.Contains(stderr.String(), "credential was removed, but account profile could not be removed") {
					t.Fatal("missing partial-cleanup failure")
				}
				if _, ok := tokens.values[profile.ID]; ok {
					t.Fatal("credential restored after profile failure")
				}
			}
		})
	}
}
