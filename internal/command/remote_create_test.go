package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/c6svault/cli/internal/account"
	"github.com/c6svault/cli/internal/localvault"
	"github.com/c6svault/cli/internal/remote"
	"github.com/c6svault/cli/internal/typedvault"
)

type createLocalFixture struct {
	syncLocalFixture
	changed bool
}

func (l *createLocalFixture) Create(in localvault.CreateInput) (localvault.ItemSummary, error) {
	item := localvault.Item{ID: scopedUploadID, Kind: in.Kind, Title: in.Title, Favorite: in.Favorite, Revision: 1}
	if l.changed {
		item.Revision++
	}
	l.items = append(l.items, item)
	return localvault.ItemSummary{ID: item.ID, Revision: 1}, nil
}

type createHostedFixture struct {
	syncRemoteFixture
	profileID  string
	connection remote.VaultConnection
}

func (h *createHostedFixture) Snapshot(ctx context.Context, p account.Profile, token string) (remote.VaultSnapshot, error) {
	if p.ID != h.profileID || token != "test-token" {
		return remote.VaultSnapshot{}, remote.ErrSessionExpired
	}
	s, err := h.syncRemoteFixture.Snapshot(ctx, p, token)
	s.Connection = h.connection
	return s, err
}

func (h *createHostedFixture) PutForConnection(ctx context.Context, p account.Profile, token string, item typedvault.Item, c remote.VaultConnection) error {
	if c != h.connection || p.ID != h.profileID || token != "test-token" {
		return remote.ErrNotRegistered
	}
	return h.Put(ctx, p, token, item)
}

func TestRemoteCreateValidationAndLocalDefault(t *testing.T) {
	base := []string{"--kind", "login", "--title", "Example"}
	for _, flags := range [][]string{
		{"--remote"}, {"--yes"},
		{"--remote", "--yes", "--remote"}, {"--remote", "--yes", "--yes"},
		{"--remote", "--yes", "--value", "never-print"},
		{"--remote", "--yes", "--item", "*"},
	} {
		var out, diag bytes.Buffer
		if code := runRemoteCreate(append(base, flags...), &out, &diag, nil, nil, nil, nil); code != 2 || out.Len() != 0 || strings.Contains(diag.String(), "never-print") {
			t.Fatal("invalid flags did not fail safely")
		}
	}
	var out, diag bytes.Buffer
	local := &fakeVault{created: localvault.ItemSummary{ID: scopedUploadID, Title: "Example"}}
	if code := runItem(append([]string{"create"}, base...), nil, &out, &diag, local); code != 0 || diag.Len() != 0 || out.String() != "Created Example ("+scopedUploadID+")\n" {
		t.Fatal("local create changed")
	}
}

func TestRemoteCreate(t *testing.T) {
	profiles := account.NewFileStore(t.TempDir() + "/accounts.json")
	profile, err := profiles.Upsert("https://c6s.example", "google", "personal", "usr_test", "org_test", time.Now().Add(time.Hour), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = profiles.Upsert("https://other.example", "google", "other", "usr_other", "org_other", time.Now().Add(time.Hour), time.Now()); err != nil {
		t.Fatal(err)
	}
	profiles.Select(profile.ID)
	tokens := &syncTokenFixture{values: map[string][]byte{profile.ID: []byte("test-token")}}
	expected := mapLocalItem(localvault.Item{ID: scopedUploadID, Revision: 1, Title: "Example", Kind: "login", Favorite: true})
	for _, tc := range []struct {
		name, status, code string
		puts, bindings     int
	}{
		{"success", "uploaded", "", 1, 1},
		{"identical", "unchanged", "", 0, 1},
		{"conflict", "", "vault_active_item_conflict", 0, 0},
		{"deleted", "not_attempted", "vault_tombstone_conflict", 0, 0},
		{"edited", "not_attempted", "local_item_unavailable", 0, 0},
		{"lost", "unknown", "vault_upload_failed", 1, 0},
		{"denied on write", "rejected", "vault_upload_failed", 1, 0},
		{"receipt", "uploaded", "vault_receipt_failed", 1, 1},
		{"disconnected", "", "preflight", 0, 0},
		{"denied", "", "preflight", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := &createLocalFixture{}
			l.items = []localvault.Item{{ID: "itm_unrelated", Title: "never-print"}}
			h := &createHostedFixture{profileID: profile.ID, connection: remote.VaultConnection{Connected: true, VaultID: "vault", DeviceID: "device"}}
			switch tc.name {
			case "identical", "conflict":
				existing := expected
				existing.Revision = 4
				if tc.name == "conflict" {
					existing.Title = "never-print"
				}
				h.snapshot.Items = []typedvault.Item{existing}
			case "deleted":
				h.snapshot.Tombstones = []remote.VaultTombstone{{ID: expected.ID, Revision: 2}}
			case "edited":
				l.changed = true
			case "lost":
				h.putErr = errors.New("never-print")
			case "denied on write":
				h.putErr = remote.ErrApprovalRequired
			case "receipt":
				l.bindErr = errors.New("never-print")
			case "disconnected":
				h.connection = remote.VaultConnection{}
			case "denied":
				h.readErr = remote.ErrApprovalRequired
			}
			var out, diag bytes.Buffer
			exit := runRemoteCreate([]string{"--remote", "--kind", "login", "--favorite", "--title", "Example", "--yes", "--json"}, &out, &diag, profiles, tokens, l, h)
			if (exit == 0) != (tc.code == "") || (exit == 0) != (diag.Len() == 0) || (exit == 0) != (out.Len() > 0) || strings.Contains(out.String()+diag.String(), "never-print") || strings.Contains(out.String()+diag.String(), "test-token") {
				t.Fatalf("unexpected exit or output channels: %d", exit)
			}
			if l.exports != 0 || h.reads != 1 || len(h.puts) != tc.puts || len(l.bindings) != tc.bindings {
				t.Fatal("unexpected export, snapshot, write or receipt count")
			}
			if tc.code == "preflight" {
				if len(l.items) != 1 || len(l.selected) != 0 {
					t.Fatal("preflight mutated local vault")
				}
				return
			}
			if len(l.items) != 2 || l.items[1].ID != scopedUploadID || !reflect.DeepEqual(l.selected, []string{scopedUploadID}) {
				t.Fatal("wrong item selected or retained")
			}
			if tc.puts == 1 && !reflect.DeepEqual(h.puts[0], expected) {
				t.Fatal("unexpected hosted item")
			}
			if tc.bindings == 1 && l.bindings[0] != scopedUploadID+":"+expected.ID {
				t.Fatal("wrong receipt")
			}
			var result registrationResult
			if err := json.Unmarshal(append(out.Bytes(), diag.Bytes()...), &result); err != nil || !result.LocalCreated || result.LocalID != scopedUploadID || result.HostedID != expected.ID || result.HostedStatus != tc.status || result.Code != tc.code || result.ReceiptRecorded != (exit == 0) {
				t.Fatalf("unexpected registration result: %v %s %s", err, result.Code, result.HostedStatus)
			}
		})
	}
}

// A lost response must be recoverable by exact-ID upload after reopening
// the encrypted, fieldless hosted item.
func TestRemoteCreateScopedRecovery(t *testing.T) {
	local := localvault.Item{ID: scopedUploadID, Revision: 1, Title: "Example", Kind: "login"}
	candidate := mapLocalItem(local)
	root := bytes.Repeat([]byte{9}, 32)
	metadata, secret, err := typedvault.Seal(root, "org_test", "vlt_test", candidate, bytes.NewReader(bytes.Repeat([]byte{7}, 24)))
	if err != nil {
		t.Fatal(err)
	}
	opened, err := typedvault.Open(root, "org_test", "vlt_test", candidate.ID, 1, metadata, secret)
	if err != nil {
		t.Fatal(err)
	}
	store := &syncLocalFixture{items: []localvault.Item{local}}
	hosted := &syncRemoteFixture{snapshot: remote.VaultSnapshot{Items: []typedvault.Item{opened}}}
	code, _, _ := runScopedUpload(t, store, hosted, true)
	if code != 0 || len(hosted.puts) != 0 || len(store.bindings) != 1 {
		t.Fatal("identical registration did not recover the binding without another write")
	}
}
