package command

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/keystore"
	"github.com/c6svault/cli/internal/remote"
)

type blockedCredentialStore struct {
	err                    error
	reads, writes, deletes int
}

func (s *blockedCredentialStore) Get(string) ([]byte, error) { s.reads++; return nil, s.err }
func (s *blockedCredentialStore) Set(string, []byte) error   { s.writes++; return nil }
func (s *blockedCredentialStore) Delete(string) error        { s.deletes++; return nil }
func (*blockedCredentialStore) Protection() string           { return "fixture" }

func TestBlockedCredentialsPreserveStateAndDoNotCallServices(t *testing.T) {
	path := t.TempDir() + "/accounts.json"
	profiles := account.NewFileStore(path)
	_, err := profiles.Upsert("https://c6s.example", "google", "test", "usr_01ARZ3NDEKTSV4RRFFQ69G5FAV", "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", time.Now().Add(time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"whoami", "request"} {
		t.Run(command, func(t *testing.T) {
			store := &blockedCredentialStore{err: fmt.Errorf("sensitive wrapped context: %w", &keystore.AccessError{Code: "keychain_locked", Operation: "read", OSStatus: -25308})}
			refreshing := account.NewRefreshingStore(profiles, store, nil)
			var out, stderr bytes.Buffer
			var code int
			if command == "whoami" {
				code = runAccount([]string{"whoami", "--json"}, &out, &stderr, profiles, refreshing, nil, nil, nil, nil, "https://c6s.example")
			} else {
				// Nil remote dependencies prove creation never reaches a service.
				code = runActionRequest([]string{"create", "--json", "--summary", "test", "--", "/usr/bin/true"}, &out, &stderr, profiles, refreshing, nil, nil)
			}
			var diagnostic map[string]any
			if code != 1 || out.Len() != 0 || json.Unmarshal(stderr.Bytes(), &diagnostic) != nil || diagnostic["code"] != "keychain_locked" {
				t.Fatalf("code %d output %q error %q", code, out.String(), stderr.String())
			}
			if strings.Contains(stderr.String(), "sensitive wrapped context") || strings.Contains(stderr.String(), "session ended") || strings.Contains(stderr.String(), "c6s login") {
				t.Fatalf("unsafe/misleading error %s", &stderr)
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) || store.writes != 0 || store.deletes != 0 || store.reads != 1 {
				t.Fatal("credential failure mutated state")
			}
		})
	}
}

func TestDeviceStatusDoesNotDescribeKeychainDenialAsMissingDevice(t *testing.T) {
	var out, stderr bytes.Buffer
	code := runDevice([]string{"status", "--json"}, &out, &stderr, fakeDeviceService{err: &keystore.AccessError{Code: "keychain_access_denied", Operation: "read", OSStatus: -25293}})
	var diagnostic map[string]any
	if code != 1 || out.Len() != 0 || json.Unmarshal(stderr.Bytes(), &diagnostic) != nil || diagnostic["code"] != "keychain_access_denied" {
		t.Fatalf("code %d: %s %s", code, &out, &stderr)
	}
}

func TestLinuxCredentialFailuresPreserveProfilesBeforeNetworkCalls(t *testing.T) {
	path := t.TempDir() + "/accounts.json"
	profiles := account.NewFileStore(path)
	_, err := profiles.Upsert("https://c6s.example", "google", "synthetic", "usr_01ARZ3NDEKTSV4RRFFQ69G5FAV", "org_01ARZ3NDEKTSV4RRFFQ69G5FAV", time.Now().Add(time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, failure := range []string{"locked", "no_session", "unavailable", "missing_collection", "access_denied", "interaction_required", "invalid", "timeout"} {
		for _, command := range []string{"whoami", "request"} {
			codeName := "secret_service_" + failure
			store := &blockedCredentialStore{err: fmt.Errorf("synthetic-private-detail: %w", &keystore.AccessError{Code: codeName, Operation: "read"})}
			refreshing := account.NewRefreshingStore(profiles, store, nil)
			var out, stderr bytes.Buffer
			var code int
			if command == "whoami" {
				code = runAccount([]string{"whoami", "--json"}, &out, &stderr, profiles, refreshing, nil, nil, nil, nil, "https://c6s.example")
			} else {
				code = runActionRequest([]string{"create", "--json", "--summary", "synthetic", "--", os.Args[0]}, &out, &stderr, profiles, refreshing, nil, nil)
			}
			var diagnostic map[string]any
			if code != 1 || out.Len() != 0 || json.Unmarshal(stderr.Bytes(), &diagnostic) != nil || diagnostic["code"] != codeName {
				t.Fatal("Linux credential failure was not reported before service access")
			}
			if strings.Contains(stderr.String(), "synthetic-private-detail") || strings.Contains(stderr.String(), "Keychain") || strings.Contains(stderr.String(), "Windows") {
				t.Fatal("incorrect or raw Linux error")
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) || store.writes != 0 || store.deletes != 0 || store.reads != 1 {
				t.Fatal("Linux credential failure mutated state")
			}
		}
	}
}

func TestChildJSONFlagDoesNotChangeRequestDiagnostics(t *testing.T) {
	if requestJSONRequested([]string{"create", "--", "/usr/bin/true", "--json"}) {
		t.Fatal("child flag treated as CLI flag")
	}
	if !requestJSONRequested([]string{"create", "--json", "--", "/usr/bin/true"}) {
		t.Fatal("CLI flag ignored")
	}
}

type blockedConnectionVault struct{ connectedRemoteVault }

func (blockedConnectionVault) Status(string) (remote.VaultConnection, error) {
	return remote.VaultConnection{}, &keystore.AccessError{Code: "keychain_locked", Operation: "read"}
}

func TestRequestDoesNotRecommendReconnectForLockedConnectionStore(t *testing.T) {
	var out, stderr bytes.Buffer
	code := createActionRequest(nil, []string{"--summary", "test", "--inject", "itm_1:fld_1:1:TOKEN", "--json", "--", os.Args[0]}, &out, &stderr, account.Profile{}, "fixture", blockedConnectionVault{}, nil)
	var result map[string]any
	if code != 1 || out.Len() != 0 || json.Unmarshal(stderr.Bytes(), &result) != nil || result["code"] != "keychain_locked" || strings.Contains(stderr.String(), "vault connect") {
		t.Fatalf("code %d output %s error %s", code, &out, &stderr)
	}
}
