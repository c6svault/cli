package account

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/deviceidentity"
)

func TestLogoutAndRefreshShareSessionLock(t *testing.T) {
	for _, first := range []string{"refresh", "logout"} {
		t.Run(first+" first", func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Second)
			entered, release := make(chan struct{}), make(chan struct{})
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(release) }) }
			var refreshes, revocations atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/auth/native/refresh":
					refreshes.Add(1)
					if first == "refresh" {
						close(entered)
						<-release
					}
					var request struct {
						RefreshToken string `json:"refreshToken"`
					}
					if json.NewDecoder(r.Body).Decode(&request) != nil || request.RefreshToken != strings.Repeat("R", 43) {
						t.Error("unexpected refresh credential")
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"accessToken": strings.Repeat("N", 43), "refreshToken": strings.Repeat("S", 43),
						"tokenType": "Bearer", "expiresAt": now.Add(time.Hour), "refreshExpiresAt": now.Add(24 * time.Hour),
						"user": map[string]any{"id": "usr_test", "personalOrganizationId": "org_test", "state": "active", "createdAt": now},
					})
				case "/v1/sessions/current":
					revocations.Add(1)
					if first == "logout" {
						close(entered)
						<-release
					}
					want := strings.Repeat("A", 43)
					if first == "refresh" {
						want = strings.Repeat("N", 43)
					}
					if r.Method != http.MethodDelete || r.Header.Get("Authorization") != "Bearer "+want {
						t.Error("logout did not revoke the current stored access token")
					}
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Error("unexpected endpoint")
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer server.Close()
			defer unblock()
			path := filepath.Join(t.TempDir(), "accounts.json")
			tokens := &synchronizedRefreshTokens{memoryTokens: newMemoryTokens()}
			profile, err := (Manager{Profiles: NewFileStore(path), Tokens: tokens}).StoreRefreshableSession(
				server.URL, "google", "test", strings.Repeat("A", 43), strings.Repeat("R", 43),
				"usr_test", "org_test", now.Add(-time.Hour), now.Add(time.Hour), now)
			if err != nil {
				t.Fatal(err)
			}
			makeStore := func() *RefreshingStore {
				login := NewLoginService()
				login.Now = func() time.Time { return now }
				store := NewRefreshingStore(NewFileStore(path), tokens, login)
				store.Now = func() time.Time { return now }
				return store
			}
			// Independently constructed stores model separate CLI invocations; their
			// instance mutexes do not synchronize with one another.
			refreshing, loggingOut := makeStore(), makeStore()
			refreshDone, logoutDone := make(chan error, 1), make(chan error, 1)
			refresh := func() { _, err := refreshing.Get(profile.ID); refreshDone <- err }
			logout := func() {
				result, err := (Manager{Profiles: loggingOut.Profiles, Tokens: loggingOut}).Logout(context.Background(), loggingOut.Login)
				if err == nil && !result.RevocationConfirmed {
					err = errors.New("revocation not confirmed")
				}
				logoutDone <- err
			}
			if first == "refresh" {
				go refresh()
			} else {
				go logout()
			}
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("first operation never reached gate")
			}
			secondStarted := make(chan struct{})
			go func() {
				close(secondStarted)
				if first == "refresh" {
					logout()
				} else {
					refresh()
				}
			}()
			<-secondStarted
			// The first operation is gated while holding the OS lock. The second must
			// not reach its store or network side effects before that gate is released.
			select {
			case <-refreshDone:
				t.Fatal("refresh completed while first operation was gated")
			case <-logoutDone:
				t.Fatal("logout completed while first operation was gated")
			case <-time.After(50 * time.Millisecond):
			}
			unblock()
			select {
			case err := <-logoutDone:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("logout blocked")
			}
			select {
			case err := <-refreshDone:
				if first == "refresh" && err != nil {
					t.Fatal(err)
				}
				if first == "logout" && !errors.Is(err, deviceidentity.ErrNotFound) {
					t.Fatal("refresh accessed logged-out credentials")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("refresh blocked")
			}
			wantRefreshes := int32(0)
			if first == "refresh" {
				wantRefreshes = 1
			}
			if refreshes.Load() != wantRefreshes || revocations.Load() != 1 {
				t.Fatal("unexpected session requests")
			}
			if _, err := tokens.Get(profile.ID); !errors.Is(err, deviceidentity.ErrNotFound) {
				t.Fatal("credential resurrected after logout")
			}
			document, err := NewFileStore(path).Load()
			if err != nil || len(document.Profiles) != 0 {
				t.Fatal("profile resurrected after logout")
			}
			// A later command also cannot refresh or recover the removed credential.
			if _, err := makeStore().Get(profile.ID); !errors.Is(err, deviceidentity.ErrNotFound) {
				t.Fatal("later command restored the logged-out session")
			}
		})
	}
}
