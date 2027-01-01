package account

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func adoptionFixture(t *testing.T) (Manager, Profile, LoginResult) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	m := Manager{Profiles: NewFileStore(filepath.Join(t.TempDir(), "accounts.json")), Tokens: newMemoryTokens()}
	p, e := m.StoreRefreshableSession(DefaultServer, "google", "original", strings.Repeat("A", 43), strings.Repeat("R", 43), "usr_test", "org_test", now.Add(time.Hour), now.Add(24*time.Hour), now)
	if e != nil {
		t.Fatal("fixture session")
	}
	return m, p, LoginResult{Server: DefaultServer, Provider: "google", UserID: p.UserID, OrganizationID: p.OrganizationID, AccessToken: strings.Repeat("B", 43), RefreshToken: strings.Repeat("S", 43), ExpiresAt: now.Add(2 * time.Hour), RefreshExpiresAt: now.Add(48 * time.Hour)}
}
func rawAdoptionState(t *testing.T, m Manager, p Profile) ([]byte, []byte) {
	t.Helper()
	a, e := os.ReadFile(m.Profiles.path)
	if e != nil {
		t.Fatal("fixture profiles")
	}
	b, e := readStoredCredential(m.Tokens, p.ID)
	if e != nil {
		t.Fatal("fixture credentials")
	}
	return a, b
}
func assertAdoptionState(t *testing.T, m Manager, p Profile, a, b []byte) {
	t.Helper()
	aa, bb := rawAdoptionState(t, m, p)
	if !bytes.Equal(a, aa) || !bytes.Equal(b, bb) {
		t.Fatal("retained bytes changed")
	}
}
func TestLoginBindingPrecedesCredentialAdoption(t *testing.T) {
	m, p, r := adoptionFixture(t)
	a, b := rawAdoptionState(t, m, p)
	owner, e := m.CaptureLogin(DefaultServer, "")
	if e != nil {
		t.Fatal(e)
	}
	defer owner.Close()
	calls := 0
	adopted, e := m.AdoptLogin(context.Background(), owner, r, "", time.Now(), func(_ context.Context, candidate Profile) error {
		calls++
		if candidate.ID != p.ID || candidate.Server != p.Server || candidate.OrganizationID != p.OrganizationID || !candidate.ExpiresAt.Equal(r.ExpiresAt) {
			t.Fatal("binding ownership changed")
		}
		assertAdoptionState(t, m, p, a, b)
		return nil
	})
	if e != nil || calls != 1 || adopted.ID != p.ID || adopted.Server != p.Server || adopted.Alias != p.Alias {
		t.Fatal("retained adoption failed")
	}
	stored, e := readStoredCredential(m.Tokens, p.ID)
	if e != nil {
		t.Fatal(e)
	}
	c, e := decodeCredential(stored)
	if e != nil || c.AccessToken != r.AccessToken {
		t.Fatal("fresh credential missing")
	}
	doc, e := m.Profiles.Load()
	if e != nil || len(doc.Profiles) != 1 {
		t.Fatal("second profile created")
	}
}
func TestLoginFailureCancellationAndIdentityMismatchPreserveBytes(t *testing.T) {
	for _, name := range []string{"binding_denied", "cancel_during_binding", "cancel_before_binding", "wrong_user", "wrong_org", "wrong_server", "missing_verifier"} {
		t.Run(name, func(t *testing.T) {
			m, p, r := adoptionFixture(t)
			a, b := rawAdoptionState(t, m, p)
			o, e := m.CaptureLogin(DefaultServer, "")
			if e != nil {
				t.Fatal(e)
			}
			defer o.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			verify := func(context.Context, Profile) error {
				calls++
				if name == "cancel_during_binding" {
					cancel()
					return nil
				}
				return errors.New("binding denied")
			}
			switch name {
			case "cancel_before_binding":
				cancel()
			case "wrong_user":
				r.UserID = "usr_other"
			case "wrong_org":
				r.OrganizationID = "org_other"
			case "wrong_server":
				r.Server = "https://other.invalid"
			case "missing_verifier":
				verify = nil
			}
			if _, e = m.AdoptLogin(ctx, o, r, "", time.Now(), verify); e == nil {
				t.Fatal("invalid login adopted")
			}
			assertAdoptionState(t, m, p, a, b)
			if name != "binding_denied" && name != "cancel_during_binding" && calls != 0 {
				t.Fatal("invalid owner reached binding")
			}
		})
	}
}
func TestLateOAuthCannotRecreateRemovedOrChangedOwner(t *testing.T) {
	for _, name := range []string{"logout", "remove", "alias", "credential_rotation", "credential_removal"} {
		t.Run(name, func(t *testing.T) {
			m, p, r := adoptionFixture(t)
			o, e := m.CaptureLogin(DefaultServer, "")
			if e != nil {
				t.Fatal(e)
			}
			defer o.Close()
			switch name {
			case "logout":
				login := NewLoginService()
				login.HTTPClient = &http.Client{Transport: metadataNoNetwork{}}
				if _, e = m.Logout(context.Background(), login); e != nil {
					t.Fatal("fixture logout")
				}
			case "remove":
				if _, e = m.Profiles.Remove(p.ID); e != nil {
					t.Fatal(e)
				}
			case "alias":
				if _, e = m.Profiles.Upsert(p.Server, p.Provider, "changed", p.UserID, p.OrganizationID, p.ExpiresAt, time.Now()); e != nil {
					t.Fatal(e)
				}
			case "credential_rotation":
				if e = m.Tokens.Set(p.ID, []byte(strings.Repeat("Z", 43))); e != nil {
					t.Fatal(e)
				}
			case "credential_removal":
				if e = m.Tokens.Delete(p.ID); e != nil {
					t.Fatal(e)
				}
			}
			before, _ := os.ReadFile(m.Profiles.path)
			credential, credentialErr := readStoredCredential(m.Tokens, p.ID)
			called := false
			if _, e = m.AdoptLogin(context.Background(), o, r, "", time.Now(), func(context.Context, Profile) error { called = true; return nil }); e == nil || called {
				t.Fatal("late callback adopted")
			}
			after, _ := os.ReadFile(m.Profiles.path)
			latest, latestErr := readStoredCredential(m.Tokens, p.ID)
			if !bytes.Equal(before, after) || !bytes.Equal(credential, latest) || (credentialErr == nil) != (latestErr == nil) {
				t.Fatal("late callback restored stale state")
			}
		})
	}
}
func TestCorruptAmbiguousOrLockedLoginIsNeverEmptyOnboarding(t *testing.T) {
	for _, name := range []string{"duplicate_account", "duplicate_json", "case_alias", "trailing", "invalid", "missing_credential"} {
		t.Run(name, func(t *testing.T) {
			m, p, _ := adoptionFixture(t)
			switch name {
			case "duplicate_account":
				doc, e := m.Profiles.Load()
				if e != nil {
					t.Fatal(e)
				}
				copy := p
				copy.ID += "other"
				copy.Alias = "other"
				doc.Profiles = append(doc.Profiles, copy)
				b, _ := jsonMarshalProfile(doc)
				os.WriteFile(m.Profiles.path, b, 0600)
			case "duplicate_json":
				b, _ := os.ReadFile(m.Profiles.path)
				b = bytes.Replace(b, []byte(`"server":`), []byte(`"server":"https://other.invalid","server":`), 1)
				os.WriteFile(m.Profiles.path, b, 0600)
			case "case_alias":
				b, _ := os.ReadFile(m.Profiles.path)
				b = bytes.Replace(b, []byte(`"server":`), []byte(`"Server":"https://other.invalid","server":`), 1)
				os.WriteFile(m.Profiles.path, b, 0600)
			case "trailing":
				f, _ := os.OpenFile(m.Profiles.path, os.O_APPEND|os.O_WRONLY, 0600)
				f.WriteString("{}")
				f.Close()
			case "invalid":
				os.WriteFile(m.Profiles.path, []byte("invalid DEMO"), 0600)
			case "missing_credential":
				m.Tokens.Delete(p.ID)
			}
			before, _ := os.ReadFile(m.Profiles.path)
			if _, e := m.CaptureLogin(DefaultServer, ""); e == nil {
				t.Fatal("corruption treated as empty")
			}
			after, _ := os.ReadFile(m.Profiles.path)
			if !bytes.Equal(before, after) {
				t.Fatal("capture repaired protected profile")
			}
		})
	}
}
func jsonMarshalProfile(doc Document) ([]byte, error) { return json.Marshal(doc) }

// These subprocesses model the platform store with owned atomic files. No real
// Keychain, browser, provider, profile or device is used.
func TestProcessDeathBeforeCredentialCommitPreservesRetainedState(t *testing.T) {
	for _, stage := range []string{"browser", "binding_callback_before_commit"} {
		t.Run(stage, func(t *testing.T) {
			root := t.TempDir()
			now := time.Now().UTC().Truncate(time.Second)
			m := Manager{Profiles: NewFileStore(filepath.Join(root, "accounts.json")), Tokens: &metadataFileTokens{root: root}}
			p, e := m.StoreRefreshableSession(DefaultServer, "google", "original", strings.Repeat("A", 43), strings.Repeat("R", 43), "usr_test", "org_test", now.Add(time.Hour), now.Add(24*time.Hour), now)
			if e != nil {
				t.Fatal("fixture session")
			}
			a, b := rawAdoptionState(t, m, p)
			cmd := exec.Command(os.Args[0], "-test.run=^TestLoginAdoptionChild$")
			cmd.Env = append(os.Environ(), "C6S_LOGIN_DEMO_ROOT="+root, "C6S_LOGIN_DEMO_STAGE="+stage)
			cmd.Stdout = io.Discard
			cmd.Stderr = io.Discard
			if cmd.Start() != nil {
				t.Fatal("child start")
			}
			defer func() { cmd.Process.Kill(); cmd.Wait() }()
			deadline := time.Now().Add(5 * time.Second)
			for {
				if _, e = os.Stat(filepath.Join(root, "paused")); e == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("child boundary missing")
				}
				time.Sleep(10 * time.Millisecond)
			}
			if cmd.Process.Kill() != nil {
				t.Fatal("child kill")
			}
			cmd.Wait()
			assertAdoptionState(t, m, p, a, b)
			reopened := Manager{Profiles: NewFileStore(m.Profiles.path), Tokens: &metadataFileTokens{root: root}}
			owner, e := reopened.CaptureLogin(DefaultServer, "")
			if e != nil || owner.TargetID() != p.ID {
				t.Fatal("restart lost original owner")
			}
			owner.Close()
		})
	}
}
func TestLoginAdoptionChild(t *testing.T) {
	root := os.Getenv("C6S_LOGIN_DEMO_ROOT")
	if root == "" {
		t.Skip("subprocess fixture only")
	}
	m := Manager{Profiles: NewFileStore(filepath.Join(root, "accounts.json")), Tokens: &metadataFileTokens{root: root}}
	o, e := m.CaptureLogin(DefaultServer, "")
	if e != nil {
		os.Exit(70)
	}
	p, e := m.Profiles.Resolve("")
	if e != nil {
		os.Exit(70)
	}
	pause := func() {
		os.WriteFile(filepath.Join(root, "paused"), []byte("paused"), 0600)
		for {
			time.Sleep(time.Second)
		}
	}
	if os.Getenv("C6S_LOGIN_DEMO_STAGE") == "browser" {
		pause()
	}
	r := LoginResult{Server: p.Server, Provider: p.Provider, UserID: p.UserID, OrganizationID: p.OrganizationID, AccessToken: strings.Repeat("B", 43), RefreshToken: strings.Repeat("S", 43), ExpiresAt: p.ExpiresAt.Add(time.Hour), RefreshExpiresAt: p.ExpiresAt.Add(24 * time.Hour)}
	m.AdoptLogin(context.Background(), o, r, "", p.UpdatedAt, func(context.Context, Profile) error { pause(); return nil })
	os.Exit(71)
}
