package account

import (
	"bytes"
	"context"
	"crypto/rand"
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

	"github.com/c6svault/cli/internal/deviceidentity"
)

var metadataTestNow = time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)

// All credentials are synthetic and confined to t.TempDir. Atomic writes model
// the system credential store without touching a real Keychain or account.
type metadataFileTokens struct {
	root string
	gate string
}

func (s *metadataFileTokens) Get(id string) ([]byte, error) {
	data, err := os.ReadFile(filepath.Join(s.root, "tokens", id))
	if errors.Is(err, os.ErrNotExist) {
		err = deviceidentity.ErrNotFound
	}
	return data, err
}

func (s *metadataFileTokens) Set(id string, data []byte) error {
	dir := filepath.Join(s.root, "tokens")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, "token-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), filepath.Join(dir, id)); err != nil {
		return err
	}
	if s.gate == "set" {
		s.gate = "" // Rollback must not enter the gate a second time.
		return metadataProcessGate(s.root)
	}
	return nil
}

func (s *metadataFileTokens) Delete(id string) error {
	if s.gate == "delete" {
		s.gate = ""
		if err := metadataProcessGate(s.root); err != nil {
			return err
		}
	}
	err := os.Remove(filepath.Join(s.root, "tokens", id))
	if errors.Is(err, os.ErrNotExist) {
		err = deviceidentity.ErrNotFound
	}
	return err
}
func (s *metadataFileTokens) Protection() string { return "synthetic-test-only" }

// The canceled logout test must never contact even the synthetic origin.
type metadataNoNetwork struct{}

func (metadataNoNetwork) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, context.Canceled
}

type metadataGatedEntropy struct{ root string }

func (g metadataGatedEntropy) Read(data []byte) (int, error) {
	if err := metadataProcessGate(g.root); err != nil {
		return 0, err
	}
	return io.ReadFull(rand.Reader, data)
}

func metadataProcessGate(root string) error {
	if err := os.WriteFile(filepath.Join(root, "entered"), nil, 0o600); err != nil {
		return err
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(root, "release")); err == nil {
			return nil
		}
		time.Sleep(time.Millisecond)
	}
	return errors.New("synthetic process gate timed out")
}

// This is intentionally an actual test-binary subprocess: Go mutexes cannot
// prove that two separate CLI processes use the same flock namespace.
func TestProfileMetadataProcessWorker(t *testing.T) {
	operation := os.Getenv("C6S_METADATA_OPERATION")
	if operation == "" {
		t.Skip("subprocess helper")
	}
	root := os.Getenv("C6S_METADATA_ROOT")
	store := NewFileStore(filepath.Join(root, "accounts.json"))
	gate := os.Getenv("C6S_METADATA_GATE")
	if gate == "entropy" {
		store.random = metadataGatedEntropy{root}
	}
	tokens := &metadataFileTokens{root: root, gate: gate}
	// Login/logout must use raw credential access even when the CLI supplied
	// a refreshing wrapper, or nested locking can deadlock the transaction.
	wrapped := NewRefreshingStore(store, tokens, nil)
	manager := Manager{Profiles: store, Tokens: wrapped}
	target := os.Getenv("C6S_METADATA_TARGET")
	now := metadataTestNow
	if err := os.WriteFile(filepath.Join(root, "started-"+operation), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var err error
	switch operation {
	case "upsert":
		_, err = store.Upsert("https://synthetic.invalid", "google", "new", "usr_new", "org_new", now.Add(time.Hour), now)
	case "second-upsert":
		_, err = store.Upsert("https://synthetic.invalid", "google", "second", "usr_second", "org_second", now.Add(time.Hour), now)
	case "default", "missing-default":
		_, err = store.SetDefault(target)
	case "remove", "missing-remove":
		_, err = store.Remove(target)
	case "expiry", "missing-expiry":
		_, err = store.UpdateExpiry(target, now.Add(2*time.Hour), now)
	case "logout":
		store.Select(target)
		// Cancellation suppresses remote revocation but must still allow local
		// cleanup once an earlier profile transaction releases the lock.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err = manager.Logout(ctx, &LoginService{HTTPClient: &http.Client{Transport: metadataNoNetwork{}}})
	case "login", "second-login", "login-existing", "login-rollback":
		user, alias, token := "new", "new", "N"
		if strings.HasPrefix(operation, "login-") {
			user, alias = "original", "original"
		}
		if operation == "login-rollback" {
			alias = "invalid alias"
		}
		if operation == "second-login" {
			token = "S"
		}
		if operation == "login-existing" {
			_, err = manager.StoreSession("https://synthetic.invalid", "google", alias, strings.Repeat(token, 43), "usr_"+user, "org_"+user, now.Add(time.Hour), now)
		} else {
			_, err = manager.StoreRefreshableSession("https://synthetic.invalid", "google", alias, strings.Repeat(token, 43), strings.Repeat("R", 43), "usr_"+user, "org_"+user, now.Add(time.Hour), now.Add(24*time.Hour), now)
		}
	case "load":
		_, err = store.Load()
	case "save":
		err = store.Save(Document{Version: profileVersion, Profiles: []Profile{}})
	default:
		t.Fatal("unknown synthetic operation")
	}
	if operation == "login-rollback" {
		if err == nil {
			t.Fatal("invalid login metadata was accepted")
		}
	} else if strings.HasPrefix(operation, "missing-") {
		if !errors.Is(err, ErrAccountNotFound) {
			t.Fatalf("removed profile was not rejected: %v", err)
		}
	} else if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "finished-"+operation), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

type metadataProcess struct {
	cmd      *exec.Cmd
	out      bytes.Buffer
	done     chan struct{}
	err      error
	finished string
}

func startMetadataProcess(t *testing.T, root, operation, target, gate string) *metadataProcess {
	t.Helper()
	p := &metadataProcess{done: make(chan struct{}), finished: filepath.Join(root, "finished-"+operation)}
	p.cmd = exec.Command(os.Args[0], "-test.run=^TestProfileMetadataProcessWorker$", "-test.timeout=15s")
	p.cmd.Env = []string{"C6S_METADATA_ROOT=" + root, "C6S_METADATA_OPERATION=" + operation, "C6S_METADATA_TARGET=" + target, "C6S_METADATA_GATE=" + gate}
	p.cmd.Stdout, p.cmd.Stderr = &p.out, &p.out
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { p.err = p.cmd.Wait(); close(p.done) }()
	t.Cleanup(func() {
		select {
		case <-p.done:
		default:
			_ = p.cmd.Process.Kill()
			<-p.done
		}
	})
	waitMetadataMarker(t, root, "started-"+operation)
	return p
}

func waitMetadataMarker(t *testing.T, root, name string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(root, name)); err == nil {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("subprocess did not reach %s", name)
}

func (p *metadataProcess) wait(t *testing.T) {
	t.Helper()
	select {
	case <-p.done:
		if p.err != nil {
			t.Fatalf("synthetic subprocess failed: %s", p.out.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("profile transaction deadlocked")
	}
}

func (p *metadataProcess) assertBlocked(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(75 * time.Millisecond)
	for time.Now().Before(deadline) {
		// Observe operation completion as well as process exit: race-enabled
		// binaries can deliberately stay alive after their tests finish.
		if _, err := os.Stat(p.finished); err == nil {
			t.Error("profile mutation bypassed the session lock")
			return
		}
		select {
		case <-p.done:
			t.Errorf("profile mutation finished before lock release: %s", p.out.String())
			return
		case <-time.After(time.Millisecond):
		}
	}
}

func metadataFixture(t *testing.T) (string, *FileStore, *metadataFileTokens, Profile, Profile) {
	t.Helper()
	root := t.TempDir()
	store := NewFileStore(filepath.Join(root, "accounts.json"))
	tokens := &metadataFileTokens{root: root}
	manager := Manager{Profiles: store, Tokens: tokens}
	profiles := make([]Profile, 2)
	for i, alias := range []string{"original", "retained"} {
		var err error
		profiles[i], err = manager.StoreSession("https://synthetic.invalid", "google", alias, strings.Repeat("A", 43), "usr_"+alias, "org_"+alias, metadataTestNow.Add(time.Hour), metadataTestNow)
		if err != nil {
			t.Fatal(err)
		}
	}
	return root, store, tokens, profiles[0], profiles[1]
}

func TestProfileMutationsSerializeAcrossProcesses(t *testing.T) {
	cases := []struct{ first, gate, second string }{
		{"upsert", "entropy", "logout"},
		{"upsert", "entropy", "remove"},
		{"upsert", "entropy", "default"},
		{"upsert", "entropy", "expiry"},
		{"upsert", "entropy", "second-upsert"},
		{"upsert", "entropy", "login"},
		{"login", "set", "second-login"},
		{"login-existing", "set", "logout"},
		{"login-rollback", "set", "logout"},
		{"logout", "delete", "upsert"},
		{"logout", "delete", "missing-default"},
		{"logout", "delete", "missing-remove"},
		{"logout", "delete", "missing-expiry"},
	}
	for _, test := range cases {
		t.Run(test.first+"-then-"+test.second, func(t *testing.T) {
			root, store, tokens, original, retained := metadataFixture(t)
			first := startMetadataProcess(t, root, test.first, original.ID, test.gate)
			waitMetadataMarker(t, root, "entered")
			target := original.ID
			if test.second == "default" || test.second == "expiry" {
				target = retained.ID
			}
			second := startMetadataProcess(t, root, test.second, target, "")
			second.assertBlocked(t)
			if err := os.WriteFile(filepath.Join(root, "release"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			first.wait(t)
			second.wait(t)

			document, err := store.Load()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.Resolve(retained.ID); err != nil {
				t.Fatal("unrelated account metadata was lost")
			}
			if data, err := tokens.Get(retained.ID); err != nil || string(data) != strings.Repeat("A", 43) {
				t.Fatal("unrelated credential was changed")
			}
			removed := test.first == "logout" || test.second == "logout" || test.second == "remove"
			wantCount := 2
			if removed {
				wantCount--
				if _, err := store.Resolve(original.ID); !errors.Is(err, ErrAccountNotFound) {
					t.Fatal("removed profile metadata was resurrected")
				}
			}
			if test.first == "logout" || test.second == "logout" {
				if _, err := tokens.Get(original.ID); !errors.Is(err, deviceidentity.ErrNotFound) {
					t.Fatal("logged-out credential was resurrected")
				}
			}
			if test.first == "upsert" || test.first == "login" || test.second == "upsert" {
				wantCount++
				if _, err := store.Resolve("new"); err != nil {
					t.Fatal("new account metadata was lost")
				}
			}
			if test.second == "second-upsert" {
				wantCount++
				if _, err := store.Resolve("second"); err != nil {
					t.Fatal("second account metadata was lost")
				}
			}
			if len(document.Profiles) != wantCount {
				t.Fatalf("account count = %d, want %d", len(document.Profiles), wantCount)
			}
			if test.second == "default" && document.DefaultProfileID != retained.ID {
				t.Fatal("default profile change was lost")
			}
			if test.second == "expiry" {
				p, _ := store.Resolve(retained.ID)
				if !p.ExpiresAt.Equal(metadataTestNow.Add(2 * time.Hour)) {
					t.Fatal("expiry update was lost")
				}
			}
			if test.second == "second-login" || test.second == "login" {
				p, _ := store.Resolve("new")
				data, err := tokens.Get(p.ID)
				credential, decodeErr := decodeCredential(data)
				want := "N"
				if test.second == "second-login" {
					want = "S"
				}
				if err != nil || decodeErr != nil || credential.AccessToken != strings.Repeat(want, 43) {
					t.Fatal("login credential and profile ID diverged")
				}
				entries, err := os.ReadDir(filepath.Join(root, "tokens"))
				if err != nil || len(entries) != len(document.Profiles) {
					t.Fatal("concurrent login left an orphan credential")
				}
			}
		})
	}
}

func TestLegacyMigrationRechecksDocumentAfterLockAcrossProcesses(t *testing.T) {
	root, store, _, original, retained := metadataFixture(t)
	document, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := json.Marshal(map[string]any{"version": 1, "currentId": original.ID, "profiles": document.Profiles})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store.path, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	unlock, err := store.lockSession()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if unlock != nil {
			unlock()
		}
	}()
	loader := startMetadataProcess(t, root, "load", "", "")
	loader.assertBlocked(t)
	// While migration is waiting, a lock-owning transaction removes the selected
	// profile and installs v2. The loader must re-read, never save its stale v1.
	if err := store.saveUnlocked(Document{Version: profileVersion, DefaultProfileID: retained.ID, Profiles: []Profile{retained}}); err != nil {
		t.Fatal(err)
	}
	unlock()
	unlock = nil
	loader.wait(t)
	final, err := store.Load()
	if err != nil || len(final.Profiles) != 1 || final.DefaultProfileID != retained.ID {
		t.Fatal("legacy migration overwrote a committed profile change")
	}
}

func TestWholeDocumentSaveUsesExistingSessionLockAcrossProcesses(t *testing.T) {
	root, store, _, _, _ := metadataFixture(t)
	unlock, err := store.lockSession()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if unlock != nil {
			unlock()
		}
	}()
	saver := startMetadataProcess(t, root, "save", "", "")
	saver.assertBlocked(t)
	unlock()
	unlock = nil
	saver.wait(t)
	final, err := store.Load()
	if err != nil || len(final.Profiles) != 0 {
		t.Fatal("explicit document replacement did not complete")
	}
}

func TestProfileMutationFailureReleasesLock(t *testing.T) {
	root, store, tokens, original, _ := metadataFixture(t)
	if _, err := store.Upsert("https://synthetic.invalid", "google", "invalid alias", "usr_bad", "org_bad", metadataTestNow.Add(time.Hour), metadataTestNow); err == nil {
		t.Fatal("invalid metadata accepted")
	}
	if _, err := (Manager{Profiles: store, Tokens: NewRefreshingStore(store, tokens, nil)}).StoreSession("https://synthetic.invalid", "google", "invalid alias", strings.Repeat("N", 43), "usr_original", "org_original", metadataTestNow.Add(time.Hour), metadataTestNow); err == nil {
		t.Fatal("invalid login accepted")
	}
	if value, err := tokens.Get(original.ID); err != nil || string(value) != strings.Repeat("A", 43) {
		t.Fatal("failed login did not restore the previous credential")
	}
	p := startMetadataProcess(t, root, "default", original.ID, "")
	p.wait(t)
	if data, err := os.ReadFile(store.path); err != nil || bytes.Contains(data, []byte(strings.Repeat("A", 43))) {
		t.Fatalf("metadata contains a credential or is unreadable: %v", err)
	}
}

func TestLegacyProfileTransactionsDoNotReenterLock(t *testing.T) {
	for _, operation := range []string{"logout", "login-existing", "upsert", "default", "remove", "expiry"} {
		t.Run(operation, func(t *testing.T) {
			root, store, _, original, _ := metadataFixture(t)
			document, err := store.Load()
			if err != nil {
				t.Fatal(err)
			}
			legacy, err := json.Marshal(map[string]any{"version": 1, "currentId": original.ID, "profiles": document.Profiles})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(store.path, legacy, 0o600); err != nil {
				t.Fatal(err)
			}
			worker := startMetadataProcess(t, root, operation, original.ID, "")
			worker.wait(t)
			data, err := os.ReadFile(store.path)
			if err != nil || json.Unmarshal(data, &document) != nil || document.Version != profileVersion {
				t.Fatal("transaction did not finish legacy migration")
			}
		})
	}
}
