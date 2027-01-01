package account

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/endpointpolicy"
)

func registryVectors(t *testing.T) []struct {
	Name   string          `json:"name"`
	Input  json.RawMessage `json:"input"`
	Output Document        `json:"output"`
	Reject bool            `json:"reject"`
} {
	t.Helper()
	raw, err := os.ReadFile("testdata/cli-service-registry-v3.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Cases []struct {
			Name   string          `json:"name"`
			Input  json.RawMessage `json:"input"`
			Output Document        `json:"output"`
			Reject bool            `json:"reject"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	return vectors.Cases
}

func TestRegistryMigrationPublicVectorsAndIdempotence(t *testing.T) {
	for _, vector := range registryVectors(t) {
		t.Run(vector.Name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "accounts.json")
			if err := os.WriteFile(path, vector.Input, 0600); err != nil {
				t.Fatal(err)
			}
			store := NewFileStore(path)
			got, err := store.Load()
			raw, readErr := os.ReadFile(path)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if vector.Reject {
				if err == nil || !bytes.Equal(raw, vector.Input) {
					t.Fatal("rejected source was accepted or modified")
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, vector.Output) {
				t.Fatalf("migration mismatch: %v", err)
			}
			again, err := store.Load()
			second, _ := os.ReadFile(path)
			if err != nil || !reflect.DeepEqual(again, got) || !bytes.Equal(raw, second) {
				t.Fatal("migration is not idempotent")
			}
			// Simulate the supported predecessor's strict version check. It must not
			// mistake the new file for a missing account and construct a replacement.
			var predecessor Document
			if json.Unmarshal(raw, &predecessor) != nil || predecessor.Version == 2 {
				t.Fatal("version fence missing")
			}
		})
	}
}

func TestRegistryMigrationInvalidSourceAndCommitFailurePreserveBytes(t *testing.T) {
	source := registryVectors(t)[1].Input
	for _, name := range []string{"unknown", "duplicate", "legacy-service-id", "truncated", "unknown-version", "custom-null-service", "custom-empty-service", "custom-claimed-service", "commit-failure"} {
		t.Run(name, func(t *testing.T) {
			raw := append([]byte(nil), source...)
			switch name {
			case "unknown":
				raw = bytes.Replace(raw, []byte(`"provider"`), []byte(`"unknown"`), 1)
			case "duplicate":
				raw = bytes.Replace(raw, []byte(`"version": 2`), []byte(`"version": 2, "version": 2`), 1)
			case "legacy-service-id":
				raw = bytes.Replace(raw, []byte(`"server":`), []byte(`"serviceId":null,"server":`), 1)
			case "custom-null-service", "custom-empty-service", "custom-claimed-service":
				var document map[string]any
				if err := json.Unmarshal(raw, &document); err != nil {
					t.Fatal(err)
				}
				document["version"] = 3
				profile := document["profiles"].([]any)[0].(map[string]any)
				profile["server"] = "https://custom.example.invalid"
				profile["serviceId"] = nil
				if name == "custom-empty-service" {
					profile["serviceId"] = ""
				}
				if name == "custom-claimed-service" {
					profile["serviceId"] = endpointpolicy.ProductionServiceID
				}
				raw, _ = json.Marshal(document)
			case "truncated":
				raw = raw[:len(raw)-1]
			case "unknown-version":
				raw = bytes.Replace(raw, []byte(`"version": 2`), []byte(`"version": 77`), 1)
			}
			path := filepath.Join(t.TempDir(), "accounts.json")
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			store := NewFileStore(path)
			if name == "commit-failure" {
				store.replace = func(string, string) error { return errors.New("synthetic commit failure") }
			}
			if _, err := store.Load(); err == nil {
				t.Fatal("invalid transition succeeded")
			}
			after, _ := os.ReadFile(path)
			if !bytes.Equal(raw, after) {
				t.Fatal("failed transition replaced the source")
			}
			files, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".accounts-*"))
			if len(files) != 0 {
				t.Fatal("failed transition left a candidate")
			}
		})
	}
}

func TestRegistryMigrationPreservesProtectedSelectorsDuringConcurrentMutation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "accounts.json")
	source := registryVectors(t)[1].Input
	if err := os.WriteFile(path, source, 0600); err != nil {
		t.Fatal(err)
	}
	// Stand-ins for independently stored protected state. The registry transition
	// must not read, move, replace or invent any of these slots.
	slots := []string{"acc_DEMO_PREVIEW-root", "acc_DEMO_PREVIEW-device", "acc_DEMO_PREVIEW-cache"}
	for _, slot := range slots {
		if err := os.WriteFile(filepath.Join(filepath.Dir(path), slot), []byte("DEMO PREVIEW retained protected bytes"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	failures := make(chan error, 16)
	for i := range 16 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			store := NewFileStore(path)
			if i%2 == 0 {
				_, err := store.Load()
				failures <- err
				return
			}
			now := time.Now().UTC()
			_, err := store.Upsert(endpointpolicy.LegacyIdentity, "google", fmt.Sprintf("demo-%d", i), fmt.Sprintf("usr_demo_%d", i), "org_demo", now.Add(time.Hour), now)
			failures <- err
		}(i)
	}
	wg.Wait()
	close(failures)
	for err := range failures {
		if err != nil {
			t.Fatal(err)
		}
	}
	doc, err := NewFileStore(path).Load()
	if err != nil || len(doc.Profiles) != 9 || doc.DefaultProfileID != "acc_DEMO_PREVIEW" {
		t.Fatal("concurrent mutation lost ownership", err)
	}
	for _, p := range doc.Profiles {
		if p.Server != endpointpolicy.Identity || p.ServiceID != endpointpolicy.ProductionServiceID {
			t.Fatal("legacy current selector survived")
		}
	}
	for _, slot := range slots {
		raw, err := os.ReadFile(filepath.Join(filepath.Dir(path), slot))
		if err != nil || string(raw) != "DEMO PREVIEW retained protected bytes" {
			t.Fatal("protected slot changed")
		}
	}
}

func TestLoginMigratesBeforeCapturingAndStillLetsLogoutWin(t *testing.T) {
	m, p, r := adoptionFixture(t)
	originalCredential, err := readStoredCredential(m.Tokens, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	p.Server = endpointpolicy.LegacyIdentity
	p.ServiceID = ""
	raw, _ := json.Marshal(Document{Version: 2, DefaultProfileID: p.ID, Profiles: []Profile{p}})
	if err := os.WriteFile(m.Profiles.path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	snapshot, err := m.CaptureLogin(endpointpolicy.LegacyIdentity, "")
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	if len(snapshot.Candidates()) != 1 || snapshot.TargetID() != p.ID || snapshot.Candidates()[0].Server != endpointpolicy.Identity || strings.Contains(string(snapshot.raw), endpointpolicy.LegacyIdentity) {
		t.Fatal("snapshot captured an unmigrated/replacement profile")
	}
	credential, _ := readStoredCredential(m.Tokens, p.ID)
	if !bytes.Equal(credential, originalCredential) {
		t.Fatal("metadata migration changed credentials")
	}
	if _, err := m.Profiles.Remove(p.ID); err != nil {
		t.Fatal(err)
	}
	_, err = m.AdoptLogin(context.Background(), snapshot, r, "", time.Now(), func(context.Context, Profile) error { return nil })
	if !errors.Is(err, ErrLoginChanged) {
		t.Fatal("late login recreated removed identity", err)
	}
}

// Run in a subprocess so a process interruption cannot execute deferred cleanup.
func TestRegistryMigrationProcessInterruption(t *testing.T) {
	if stage := os.Getenv("C6S_TEST_REGISTRY_CRASH_STAGE"); stage != "" {
		path := os.Getenv("C6S_TEST_REGISTRY_CRASH_PATH")
		store := NewFileStore(path)
		store.replace = func(from, to string) error {
			if stage == "before" {
				os.Exit(81)
			}
			if err := os.Rename(from, to); err != nil {
				return err
			}
			os.Exit(82)
			return nil
		}
		_, _ = store.Load()
		os.Exit(83)
	}
	for _, stage := range []string{"before", "after"} {
		t.Run(stage, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "accounts.json")
			source := registryVectors(t)[1].Input
			if err := os.WriteFile(path, source, 0600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestRegistryMigrationProcessInterruption$")
			cmd.Env = append(os.Environ(), "C6S_TEST_REGISTRY_CRASH_STAGE="+stage, "C6S_TEST_REGISTRY_CRASH_PATH="+path)
			err := cmd.Run()
			var exit *exec.ExitError
			expected := 81
			if stage == "after" {
				expected = 82
			}
			if !errors.As(err, &exit) || exit.ExitCode() != expected {
				t.Fatal("crash boundary not reached", err)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if stage == "before" && !bytes.Equal(raw, source) {
				t.Fatal("interrupted pre-commit changed source")
			}
			doc, err := NewFileStore(path).Load()
			if err != nil || !reflect.DeepEqual(doc, registryVectors(t)[1].Output) {
				t.Fatal("restart did not recover original identity", err)
			}
		})
	}
}
