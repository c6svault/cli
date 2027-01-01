package account

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type afterWriteTokens struct {
	*memoryTokens
	afterWrite func()
}

func (s *afterWriteTokens) Set(id string, value []byte) error {
	if err := s.memoryTokens.Set(id, value); err != nil {
		return err
	}
	if s.afterWrite != nil {
		s.afterWrite()
	}
	return nil
}

func TestRefreshKeepsRotatedCredentialWhenMetadataUpdateFails(t *testing.T) {
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	var count atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			RefreshToken string `json:"refreshToken"`
		}
		if json.NewDecoder(r.Body).Decode(&request) != nil {
			w.WriteHeader(400)
			return
		}
		n := count.Add(1)
		want, next := strings.Repeat("R", 43), strings.Repeat("S", 43)
		if n == 2 {
			want, next = strings.Repeat("S", 43), strings.Repeat("T", 43)
		}
		if n > 2 || request.RefreshToken != want {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"accessToken":"`+strings.Repeat("N", 43)+`","refreshToken":"`+next+`","tokenType":"Bearer","expiresAt":"2026-09-01T13:00:00Z","refreshExpiresAt":"2026-10-01T12:00:00Z","user":{"id":"usr_test","personalOrganizationId":"org_test","state":"active","createdAt":"2026-08-29T11:00:00Z"}}`)
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "accounts.json")
	profiles := NewFileStore(path)
	tokens := &afterWriteTokens{memoryTokens: newMemoryTokens()}
	manager := Manager{Profiles: profiles, Tokens: tokens}
	profile, err := manager.StoreRefreshableSession(server.URL, "google", "test", strings.Repeat("A", 43), strings.Repeat("R", 43), "usr_test", "org_test", now.Add(-time.Minute), now.Add(30*24*time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	// After storing the rotated pair, simulate unavailable metadata storage.
	badPath := t.TempDir()
	tokens.afterWrite = func() { profiles.path = badPath }
	login := NewLoginService()
	login.Now = func() time.Time { return now }
	store := NewRefreshingStore(profiles, tokens, login)
	store.Now = func() time.Time { return now }
	if _, err = store.Get(profile.ID); !errors.Is(err, ErrSessionMetadataUnavailable) {
		t.Fatalf("error %v", err)
	}
	encoded, err := tokens.Get(profile.ID)
	if err != nil {
		t.Fatal(err)
	}
	current, err := decodeCredential(encoded)
	if err != nil || current.RefreshToken != strings.Repeat("S", 43) {
		t.Fatal("rotated credential was not preserved")
	}
	// Restore only metadata availability; no login and no credential replacement.
	profiles.path = path
	tokens.afterWrite = nil
	value, err := store.Get(profile.ID)
	if err != nil || string(value) != strings.Repeat("N", 43) {
		t.Fatalf("retry failed: %v", err)
	}
	if _, err = store.Get(profile.ID); err != nil {
		t.Fatal(err)
	}
	if count.Load() != 2 {
		t.Fatalf("refresh count %d", count.Load())
	}
}
