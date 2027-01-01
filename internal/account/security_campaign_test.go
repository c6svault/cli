package account

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/deviceidentity"
)

// This seed controls synthetic fixtures only, never production credential
// entropy. Each test owns its source so test order and -shuffle are immaterial.
func securityCampaignRefreshRandom(t *testing.T) *rand.Rand {
	t.Helper()
	seed := int64(20261001)
	if value, ok := os.LookupEnv("C6S_CAMPAIGN_SEED"); ok {
		var err error
		seed, err = strconv.ParseInt(value, 10, 64)
		if err != nil {
			t.Fatal("C6S_CAMPAIGN_SEED must be a signed 64-bit decimal integer")
		}
	}
	return rand.New(rand.NewSource(seed))
}

func securityCampaignRefreshToken(random *rand.Rand) string {
	var data [32]byte
	_, _ = random.Read(data[:])
	return base64.RawURLEncoding.EncodeToString(data[:])
}

func securityCampaignRefreshStore(profiles *FileStore, tokens deviceidentity.Store, now time.Time) *RefreshingStore {
	login := NewLoginService()
	login.Now = func() time.Time { return now }
	store := NewRefreshingStore(profiles, tokens, login)
	store.Now = func() time.Time { return now }
	return store
}

func securityCampaignRefreshReply(w http.ResponseWriter, access, refresh string, expiresAt, refreshExpiresAt time.Time) {
	w.Header().Set("Content-Type", "application/json")
	payload := nativeSessionPayload{
		AccessToken: access, RefreshToken: refresh, TokenType: "Bearer",
		ExpiresAt: expiresAt, RefreshExpiresAt: refreshExpiresAt,
	}
	payload.User.ID = "usr_campaign"
	payload.User.PersonalOrganizationID = "org_campaign"
	payload.User.State = "active"
	payload.User.CreatedAt = expiresAt.Add(-24 * time.Hour)
	_ = json.NewEncoder(w).Encode(payload)
}

func securityCampaignRefreshRequest(r *http.Request, want string) bool {
	var request struct {
		Client       string `json:"client"`
		RefreshToken string `json:"refreshToken"`
	}
	return r.Method == http.MethodPost && r.URL.Path == "/v1/auth/native/refresh" &&
		json.NewDecoder(r.Body).Decode(&request) == nil && request.Client == "cli" && request.RefreshToken == want
}

func TestSecurityCampaignRefreshClockBoundaries(t *testing.T) {
	random := securityCampaignRefreshRandom(t)
	epoch := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	offsets := []time.Duration{-48 * time.Hour, -5 * time.Minute, -time.Nanosecond, 0, time.Nanosecond, 5 * time.Minute, 48 * time.Hour}
	for range 3 {
		offsets = append(offsets, time.Duration(random.Int63n(int64(144*time.Hour)))-72*time.Hour)
	}
	cases := []struct {
		name             string
		accessRemaining  time.Duration
		refreshRemaining time.Duration
		wantRefresh      bool
		wantErr          error
	}{
		{"access_above_threshold", 5*time.Minute + time.Nanosecond, 24 * time.Hour, false, nil},
		{"access_at_threshold", 5 * time.Minute, 24 * time.Hour, true, nil},
		{"access_below_threshold", 5*time.Minute - time.Nanosecond, 24 * time.Hour, true, nil},
		{"access_just_expired", -time.Nanosecond, 24 * time.Hour, true, nil},
		{"refresh_just_valid", 0, time.Nanosecond, true, nil},
		{"refresh_at_expiry", 0, 0, false, ErrSessionRefreshExpired},
		{"refresh_past_expiry", 0, -time.Nanosecond, false, ErrSessionRefreshExpired},
		{"fresh_access_expired_refresh", 5*time.Minute + time.Nanosecond, -time.Nanosecond, false, nil},
	}
	for index, offset := range offsets {
		t.Run(fmt.Sprintf("clock_%02d", index), func(t *testing.T) {
			for _, test := range cases {
				t.Run(test.name, func(t *testing.T) {
					now := epoch.Add(offset)
					access, refresh := securityCampaignRefreshToken(random), securityCampaignRefreshToken(random)
					nextAccess, nextRefresh := securityCampaignRefreshToken(random), securityCampaignRefreshToken(random)
					var requests atomic.Int32
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if requests.Add(1) != 1 || !securityCampaignRefreshRequest(r, refresh) {
							w.WriteHeader(http.StatusUnauthorized)
							return
						}
						securityCampaignRefreshReply(w, nextAccess, nextRefresh, now.Add(time.Hour), now.Add(30*24*time.Hour))
					}))
					defer server.Close()
					profiles := NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
					profiles.random = random
					tokens := newMemoryTokens()
					profile, err := (Manager{Profiles: profiles, Tokens: tokens}).StoreRefreshableSession(
						server.URL, "google", "campaign", access, refresh, "usr_campaign", "org_campaign",
						now.Add(test.accessRemaining), now.Add(test.refreshRemaining), now.Add(-time.Hour))
					if err != nil {
						t.Fatal(err)
					}
					before, err := tokens.Get(profile.ID)
					if err != nil {
						t.Fatal(err)
					}
					store := securityCampaignRefreshStore(profiles, tokens, now)
					wantAccess, wantRequests := access, int32(0)
					if test.wantRefresh {
						wantAccess, wantRequests = nextAccess, 1
					}
					for range 2 {
						value, err := store.Get(profile.ID)
						if !errors.Is(err, test.wantErr) {
							t.Fatalf("clock offset %s: error = %v, want %v", offset, err, test.wantErr)
						}
						if test.wantErr != nil && len(value) != 0 || test.wantErr == nil && string(value) != wantAccess {
							t.Fatal("unexpected access credential result")
						}
						clear(value)
					}
					if got := requests.Load(); got != wantRequests {
						t.Fatalf("refresh requests = %d, want %d", got, wantRequests)
					}
					current, err := profiles.Resolve(profile.ID)
					if err != nil {
						t.Fatal(err)
					}
					encoded, err := tokens.Get(profile.ID)
					if err != nil {
						t.Fatal(err)
					}
					if test.wantRefresh {
						credential, err := decodeCredential(encoded)
						if err != nil || credential.RefreshToken != nextRefresh || credential.AccessToken != nextAccess ||
							!credential.RefreshExpiresAt.Equal(now.Add(30*24*time.Hour)) || !current.ExpiresAt.Equal(now.Add(time.Hour)) || !current.UpdatedAt.Equal(now) {
							t.Fatal("rotation did not persist its credential and expiry metadata")
						}
					} else if !bytes.Equal(before, encoded) || current != profile {
						t.Fatal("non-refreshing lookup mutated the persisted session")
					}
				})
			}
		})
	}
}

func TestSecurityCampaignRefreshResponseClockSkew(t *testing.T) {
	random := securityCampaignRefreshRandom(t)
	epoch := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	expiresAt := epoch.Add(time.Hour)
	offsets := []time.Duration{-24 * time.Hour, 0, time.Hour - time.Nanosecond, time.Hour, time.Hour + time.Nanosecond, 24 * time.Hour}
	for range 4 {
		offsets = append(offsets, time.Duration(random.Int63n(int64(48*time.Hour)))-24*time.Hour)
	}
	for index, offset := range offsets {
		t.Run(fmt.Sprintf("clock_%02d", index), func(t *testing.T) {
			now := epoch.Add(offset)
			access, refresh := securityCampaignRefreshToken(random), securityCampaignRefreshToken(random)
			nextAccess, nextRefresh := securityCampaignRefreshToken(random), securityCampaignRefreshToken(random)
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if requests.Add(1) != 1 || !securityCampaignRefreshRequest(r, refresh) {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				securityCampaignRefreshReply(w, nextAccess, nextRefresh, expiresAt, epoch.Add(30*24*time.Hour))
			}))
			defer server.Close()
			profiles := NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
			profiles.random = random
			tokens := newMemoryTokens()
			profile, err := (Manager{Profiles: profiles, Tokens: tokens}).StoreRefreshableSession(
				server.URL, "google", "campaign", access, refresh, "usr_campaign", "org_campaign",
				now, epoch.Add(30*24*time.Hour), now.Add(-time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			before, err := tokens.Get(profile.ID)
			if err != nil {
				t.Fatal(err)
			}
			value, err := securityCampaignRefreshStore(profiles, tokens, now).Get(profile.ID)
			defer clear(value)
			if expiresAt.After(now) {
				if err != nil || string(value) != nextAccess {
					t.Fatalf("unexpired refresh response was not accepted: %v", err)
				}
			} else {
				if !errors.Is(err, ErrSessionRefreshUnavailable) || len(value) != 0 {
					t.Fatalf("expired refresh response did not fail closed: %v", err)
				}
				after, err := tokens.Get(profile.ID)
				if err != nil || !bytes.Equal(before, after) {
					t.Fatal("invalid refresh response replaced stored credentials")
				}
				current, err := profiles.Resolve(profile.ID)
				if err != nil || current != profile {
					t.Fatal("invalid refresh response changed account metadata")
				}
			}
			if requests.Load() != 1 {
				t.Fatal("refresh response validation caused an unexpected request count")
			}
		})
	}
}

func TestSecurityCampaignRefreshMetadataInterruption(t *testing.T) {
	random := securityCampaignRefreshRandom(t)
	for _, independent := range []bool{false, true} {
		for _, interruptions := range []int{1, 2, 3} {
			t.Run(fmt.Sprintf("independent_%t/interrupted_%d", independent, interruptions), func(t *testing.T) {
				now := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC).Add(time.Duration(random.Int63n(int64(48 * time.Hour))))
				accesses, refreshes := make([]string, interruptions+2), make([]string, interruptions+2)
				for index := range accesses {
					accesses[index], refreshes[index] = securityCampaignRefreshToken(random), securityCampaignRefreshToken(random)
				}
				var requests atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					index := int(requests.Add(1))
					if index >= len(refreshes) || !securityCampaignRefreshRequest(r, refreshes[index-1]) {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					securityCampaignRefreshReply(w, accesses[index], refreshes[index], now.Add(time.Hour), now.Add(30*24*time.Hour))
				}))
				defer server.Close()
				path := filepath.Join(t.TempDir(), "accounts.json")
				profiles := NewFileStore(path)
				profiles.random = random
				tokens := &afterWriteTokens{memoryTokens: newMemoryTokens()}
				profile, err := (Manager{Profiles: profiles, Tokens: tokens}).StoreRefreshableSession(
					server.URL, "google", "campaign", accesses[0], refreshes[0], "usr_campaign", "org_campaign",
					now.Add(-time.Minute), now.Add(30*24*time.Hour), now.Add(-time.Hour))
				if err != nil {
					t.Fatal(err)
				}
				store := securityCampaignRefreshStore(profiles, tokens, now)
				badPath := t.TempDir()
				for attempt := 1; attempt <= interruptions; attempt++ {
					// Inject failure only after the new pair is durable. Restoring
					// metadata access must never restore the consumed old token.
					tokens.afterWrite = func() { store.Profiles.path = badPath }
					value, err := store.Get(profile.ID)
					if !errors.Is(err, ErrSessionMetadataUnavailable) || len(value) != 0 {
						t.Fatalf("interruption %d did not report unavailable metadata: %v", attempt, err)
					}
					store.Profiles.path = path
					tokens.afterWrite = nil
					encoded, err := tokens.Get(profile.ID)
					if err != nil {
						t.Fatal(err)
					}
					credential, err := decodeCredential(encoded)
					if err != nil || credential.RefreshToken != refreshes[attempt] || credential.AccessToken != accesses[attempt] ||
						!credential.RefreshExpiresAt.Equal(now.Add(30*24*time.Hour)) {
						t.Fatal("metadata interruption discarded a rotated credential")
					}
					current, err := NewFileStore(path).Resolve(profile.ID)
					if err != nil || current != profile {
						t.Fatal("injected interruption unexpectedly changed original metadata")
					}
					if independent {
						store = securityCampaignRefreshStore(NewFileStore(path), tokens, now)
					}
				}
				for range 2 {
					value, err := store.Get(profile.ID)
					if err != nil || string(value) != accesses[interruptions+1] {
						t.Fatalf("recovery did not use the last rotated credential: %v", err)
					}
					clear(value)
					store = securityCampaignRefreshStore(NewFileStore(path), tokens, now)
				}
				if requests.Load() != int32(interruptions+1) {
					t.Fatal("recovery replayed a refresh or failed to reuse the recovered session")
				}
				current, err := NewFileStore(path).Resolve(profile.ID)
				if err != nil || !current.ExpiresAt.Equal(now.Add(time.Hour)) || !current.UpdatedAt.Equal(now) {
					t.Fatal("recovery did not repair expiry metadata")
				}
				encoded, err := tokens.Get(profile.ID)
				if err != nil {
					t.Fatal(err)
				}
				credential, err := decodeCredential(encoded)
				if err != nil || credential.AccessToken != accesses[interruptions+1] || credential.RefreshToken != refreshes[interruptions+1] {
					t.Fatal("recovery did not retain the final rotated pair")
				}
			})
		}
	}
}

func TestSecurityCampaignRefreshIndependentStores(t *testing.T) {
	random := securityCampaignRefreshRandom(t)
	for caseIndex, workers := range []int{2, 8, 3 + random.Intn(4)} {
		t.Run(fmt.Sprintf("case_%d/workers_%d", caseIndex, workers), func(t *testing.T) {
			const rounds = 3
			epoch := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC).Add(time.Duration(random.Int63n(int64(48 * time.Hour))))
			accesses, refreshes := make([]string, rounds+1), make([]string, rounds+1)
			for index := range accesses {
				accesses[index], refreshes[index] = securityCampaignRefreshToken(random), securityCampaignRefreshToken(random)
			}
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				index := int(requests.Add(1))
				if index > rounds || !securityCampaignRefreshRequest(r, refreshes[index-1]) {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				// Keep the rotation open while independent CLI-like stores
				// contend for the file lock; the test clock itself never sleeps.
				time.Sleep(10 * time.Millisecond)
				now := epoch.Add(time.Duration(index-1) * 55 * time.Minute)
				securityCampaignRefreshReply(w, accesses[index], refreshes[index], now.Add(time.Hour), epoch.Add(30*24*time.Hour))
			}))
			defer server.Close()
			path := filepath.Join(t.TempDir(), "accounts.json")
			profiles := NewFileStore(path)
			profiles.random = random
			tokens := &synchronizedRefreshTokens{memoryTokens: newMemoryTokens()}
			profile, err := (Manager{Profiles: profiles, Tokens: tokens}).StoreRefreshableSession(
				server.URL, "google", "campaign", accesses[0], refreshes[0], "usr_campaign", "org_campaign",
				epoch.Add(5*time.Minute), epoch.Add(30*24*time.Hour), epoch.Add(-time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			for round := range rounds {
				now := epoch.Add(time.Duration(round) * 55 * time.Minute)
				start := make(chan struct{})
				var ready, finished sync.WaitGroup
				for _, index := range random.Perm(workers) {
					// One clock is exactly at the threshold; all others are
					// slightly ahead, well inside the new token's fresh window.
					offset := time.Duration(index) * time.Second
					store := securityCampaignRefreshStore(NewFileStore(path), tokens, now.Add(offset))
					ready.Add(1)
					finished.Add(1)
					go func() {
						defer finished.Done()
						ready.Done()
						<-start
						value, err := store.Get(profile.ID)
						if err != nil || string(value) != accesses[round+1] {
							t.Errorf("round %d: independent store did not receive the current session: %v", round, err)
						}
						clear(value)
					}()
				}
				ready.Wait()
				close(start)
				finished.Wait()
				if requests.Load() != int32(round+1) {
					t.Fatalf("round %d: rotating refresh token was replayed", round)
				}
				current, err := NewFileStore(path).Resolve(profile.ID)
				if err != nil || !current.ExpiresAt.Equal(now.Add(time.Hour)) {
					t.Fatalf("round %d: current expiry metadata was lost", round)
				}
				encoded, err := tokens.Get(profile.ID)
				if err != nil {
					t.Fatal(err)
				}
				credential, err := decodeCredential(encoded)
				if err != nil || credential.AccessToken != accesses[round+1] || credential.RefreshToken != refreshes[round+1] {
					t.Fatalf("round %d: latest rotated pair was lost", round)
				}
			}
		})
	}
}
