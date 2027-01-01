package account

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// File locks serialize production accesses across processes, but are not Go
// synchronization events recognized by the race detector. Keep the fake store
// independently thread-safe, as the system credential store is.
type synchronizedRefreshTokens struct {
	mu sync.Mutex
	*memoryTokens
}

func (s *synchronizedRefreshTokens) Get(id string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.memoryTokens.Get(id)
}
func (s *synchronizedRefreshTokens) Set(id string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.memoryTokens.Set(id, value)
}
func (s *synchronizedRefreshTokens) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.memoryTokens.Delete(id)
}

// Each CLI invocation constructs its own store. An instance-local mutex alone
// cannot protect a rotating refresh token from concurrent requests.
func TestIndependentStoresSerializeRefreshWithoutReplayingToken(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	var refreshes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			RefreshToken string `json:"refreshToken"`
		}
		if json.NewDecoder(r.Body).Decode(&request) != nil || request.RefreshToken != strings.Repeat("R", 43) || refreshes.Add(1) != 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		// Hold the rotation open so independently constructed stores overlap.
		time.Sleep(50 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"accessToken": strings.Repeat("N", 43), "refreshToken": strings.Repeat("S", 43),
			"tokenType": "Bearer", "expiresAt": now.Add(time.Hour), "refreshExpiresAt": now.Add(30 * 24 * time.Hour),
			"user": map[string]any{"id": "usr_test", "personalOrganizationId": "org_test", "state": "active", "createdAt": now},
		})
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "accounts.json")
	tokens := &synchronizedRefreshTokens{memoryTokens: newMemoryTokens()}
	profile, err := (Manager{Profiles: NewFileStore(path), Tokens: tokens}).StoreRefreshableSession(
		server.URL, "google", "test", strings.Repeat("A", 43), strings.Repeat("R", 43),
		"usr_test", "org_test", now.Add(-time.Minute), now.Add(30*24*time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	start := make(chan struct{})
	for range 8 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			login := NewLoginService()
			login.Now = func() time.Time { return now }
			store := NewRefreshingStore(NewFileStore(path), tokens, login)
			store.Now = func() time.Time { return now }
			<-start
			value, err := store.Get(profile.ID)
			if err != nil || string(value) != strings.Repeat("N", 43) {
				t.Error("concurrent command did not receive the current session")
			}
			clear(value)
		}()
	}
	close(start)
	workers.Wait()
	if refreshes.Load() != 1 {
		t.Fatal("refresh rotation was replayed")
	}
	current, err := NewFileStore(path).Resolve(profile.ID)
	if err != nil || !current.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatal("current account metadata was lost")
	}
}
