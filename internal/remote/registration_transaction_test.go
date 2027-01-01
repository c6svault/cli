package remote

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
)

// Platform stores synchronize their own access. File locks are cross-process
// admission, not Go race-detector synchronization, so this fake does both.
type transactionState struct {
	mu sync.Mutex
	*memoryState
}

func (s *transactionState) Get(k string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.memoryState.Get(k)
}
func (s *transactionState) Set(k string, v []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.memoryState.Set(k, v)
}
func (s *transactionState) Delete(k string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.memoryState.Delete(k)
}

func TestAllRegistrationWritersSerializeThroughPostBindingTokenCommit(t *testing.T) {
	for _, action := range []string{"enroll", "revoke", "forget"} {
		t.Run(action, func(t *testing.T) {
			fixture, p, keys, reg, device, _ := bindingFixture(t)
			state := &transactionState{memoryState: &memoryState{values: map[string][]byte{stateAccount(p.ID): append([]byte(nil), fixture.values[stateAccount(p.ID)]...)}}}
			tokens := &transactionState{memoryState: &memoryState{values: map[string][]byte{}}}
			path := filepath.Join(t.TempDir(), "accounts.json")
			profiles := account.NewFileStore(path)
			manager := account.Manager{Profiles: profiles, Tokens: tokens}
			now := time.Now().UTC()
			stored, err := manager.StoreRefreshableSession(p.Server, "google", p.Alias, strings.Repeat("A", 43), strings.Repeat("R", 43), p.UserID, p.OrganizationID, p.ExpiresAt, now.Add(24*time.Hour), now)
			if err != nil {
				t.Fatal(err)
			}
			// Use the profile ID allocated by the real manager, retaining vector keys.
			p = stored
			reg.ProfileID = p.ID
			raw, _ := json.Marshal(reg)
			state.Set(stateAccount(p.ID), raw)
			owner, err := manager.CaptureLogin(p.Server, "")
			if err != nil {
				t.Fatal(err)
			}
			defer owner.Close()
			service := NewService(profiles, state)
			service.http = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/v1/me" {
					return bindingResponse(CurrentAccount{ID: p.UserID, PersonalOrganizationID: p.OrganizationID, State: "active", CreatedAt: device.CreatedAt}, 200), nil
				}
				return bindingResponse(device, 200), nil
			})
			binding, err := service.CaptureRebind(p, keys)
			if err != nil {
				t.Fatal(err)
			}
			before, _ := tokens.Get(p.ID)
			bound := make(chan struct{})
			commit := make(chan struct{})
			adopted := make(chan error, 1)
			fresh := account.LoginResult{Server: p.Server, Provider: "google", UserID: p.UserID, OrganizationID: p.OrganizationID, AccessToken: strings.Repeat("B", 43), RefreshToken: strings.Repeat("S", 43), ExpiresAt: now.Add(2 * time.Hour), RefreshExpiresAt: now.Add(48 * time.Hour)}
			go func() {
				_, err := manager.AdoptLogin(context.Background(), owner, fresh, "", now, func(ctx context.Context, candidate account.Profile) error {
					if _, err := service.RebindCaptured(ctx, candidate, fresh.AccessToken, binding); err != nil {
						return err
					}
					close(bound)
					<-commit
					return nil
				})
				adopted <- err
			}()
			select {
			case <-bound:
			case err := <-adopted:
				t.Fatal("adoption ended before binding", err)
			case <-time.After(5 * time.Second):
				t.Fatal("binding timeout")
			}
			writer := NewService(account.NewFileStore(path), state)
			var calls atomic.Int32
			writer.http = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls.Add(1)
				if r.Method == http.MethodDelete {
					return bindingResponse(nil, 204), nil
				}
				return bindingResponse(device, 200), nil
			})
			writer.random = bytes.NewReader(bytes.Repeat([]byte{9}, 128))
			started := make(chan struct{})
			done := make(chan error, 1)
			go func() {
				close(started)
				var err error
				switch action {
				case "enroll":
					_, err = writer.Register(context.Background(), p, strings.Repeat("A", 43), keys, "DEMO PREVIEW original")
				case "revoke":
					_, err = writer.Revoke(context.Background(), p, strings.Repeat("A", 43))
				case "forget":
					err = writer.Forget(p.ID)
				}
				done <- err
			}()
			<-started
			select {
			case err := <-done:
				close(commit)
				t.Fatal("registration writer crossed adoption transaction", err)
			case <-time.After(80 * time.Millisecond):
			}
			current, _ := state.Get(stateAccount(p.ID))
			token, _ := tokens.Get(p.ID)
			if calls.Load() != 0 || !bytes.Equal(current, raw) || !bytes.Equal(before, token) {
				close(commit)
				t.Fatal("writer mutated after binding before commit")
			}
			close(commit)
			if err := <-adopted; err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("writer did not resume after commit")
			}
			token, _ = tokens.Get(p.ID)
			if bytes.Equal(token, before) {
				t.Fatal("fresh token not committed")
			}
			if action == "forget" && calls.Load() != 0 {
				t.Fatal("forget invoked remote mutation")
			}
			if action != "forget" && calls.Load() != 1 {
				t.Fatal("writer did not run once after commit")
			}
		})
	}
}

func TestRegistrationWritersRejectRemovedOwnerBeforeAnyMutation(t *testing.T) {
	fixture, p, keys, _, _, _ := bindingFixture(t)
	state := &transactionState{memoryState: fixture.memoryState}
	profiles := account.NewFileStore(filepath.Join(t.TempDir(), "accounts.json"))
	service := NewService(profiles, state)
	service.http = roundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("removed owner reached network"); return nil, nil })
	before, _ := state.Get(stateAccount(p.ID))
	if _, err := service.Register(context.Background(), p, strings.Repeat("A", 43), keys, "DEMO"); err == nil {
		t.Fatal("removed owner enrolled")
	}
	if _, err := service.Revoke(context.Background(), p, strings.Repeat("A", 43)); err == nil {
		t.Fatal("removed owner revoked")
	}
	after, _ := state.Get(stateAccount(p.ID))
	if !bytes.Equal(before, after) {
		t.Fatal("removed owner state changed")
	}
	// Local cleanup remains possible after logout has removed metadata.
	if err := service.Forget(p.ID); err != nil {
		t.Fatal(err)
	}
}
